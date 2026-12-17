//! Профили пользователей Windows и доступ к их кустам реестра.
use crate::winsys::{Key, reg_get_string, reg_open, reg_subkeys, wide};
use std::path::PathBuf;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, LUID};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, SE_PRIVILEGE_ENABLED, TOKEN_ADJUST_PRIVILEGES,
    TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_WRITE, RegLoadKeyW, RegUnLoadKeyW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

pub struct Profile {
    pub sid: String,
    pub path: PathBuf,
}

fn expand(s: &str) -> String {
    let w = wide(s);
    let mut buf = vec![0u16; 32768];
    // SAFETY: буфер на 32768 символов, длина передаётся
    let n = unsafe { ExpandEnvironmentStringsW(w.as_ptr(), buf.as_mut_ptr(), buf.len() as u32) } as usize;
    if n == 0 || n > buf.len() { return s.to_string(); }
    String::from_utf16_lossy(&buf[..n - 1])
}

/// Профили доменных и локальных пользователей (S-1-5-21-*) с существующей папкой.
pub fn list() -> Vec<Profile> {
    let Ok(root) = reg_open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", KEY_READ) else {
        return vec![];
    };
    reg_subkeys(root.0)
        .into_iter()
        .filter(|s| s.starts_with("S-1-5-21-"))
        .filter_map(|sid| {
            let k = reg_open(root.0, &sid, KEY_READ).ok()?;
            let path = PathBuf::from(expand(&reg_get_string(k.0, "ProfileImagePath")?));
            path.is_dir().then_some(Profile { sid, path })
        })
        .collect()
}

fn enable_privileges() {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: токен текущего процесса, закрывается ниже
    if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &mut tok) } == 0 { return; }
    for name in ["SeBackupPrivilege", "SeRestorePrivilege"] {
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        // SAFETY: имя с нулём, luid — выходной параметр
        if unsafe { LookupPrivilegeValueW(std::ptr::null(), wide(name).as_ptr(), &mut luid) } == 0 { continue; }
        let tp = TOKEN_PRIVILEGES { PrivilegeCount: 1, Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }] };
        // SAFETY: tp — корректная структура на одну привилегию
        unsafe { AdjustTokenPrivileges(tok, 0, &tp, 0, std::ptr::null_mut(), std::ptr::null_mut()); }
    }
    // SAFETY: токен открыт выше
    unsafe { CloseHandle(tok); }
}

/// Выгружает загруженный нами куст при выходе из области видимости (в том числе при панике).
struct Loaded {
    key: Option<Key>,
    name: String,
}
impl Drop for Loaded {
    fn drop(&mut self) {
        self.key.take(); // сначала закрыть дескриптор, иначе выгрузка не пройдёт
        // SAFETY: имя загруженного нами куста; ошибка выгрузки не лечится, потому не проверяется
        unsafe { RegUnLoadKeyW(HKEY_USERS, wide(&self.name).as_ptr()); }
    }
}

/// Выполнить `f` с кустом пользователя: уже загруженный `HKU\<SID>` или временно загруженный NTUSER.DAT.
/// Второй аргумент — путь куста в виде для `reg export`.
pub fn with_hive<T>(p: &Profile, f: impl FnOnce(HKEY, &str) -> T) -> Result<T, String> {
    if let Ok(k) = reg_open(HKEY_USERS, &p.sid, KEY_READ | KEY_WRITE) {
        return Ok(f(k.0, &format!("HKU\\{}", p.sid)));
    }
    enable_privileges();
    let name = format!("RCF_{}", p.sid);
    let dat = p.path.join("NTUSER.DAT");
    // SAFETY: обе строки с нулём
    let rc = unsafe { RegLoadKeyW(HKEY_USERS, wide(&name).as_ptr(), wide(&dat.to_string_lossy()).as_ptr()) };
    if rc != 0 {
        // 32 — файл занят: пользователь вошёл на другой сессии
        return Err(format!("не загрузить куст {} (код {rc})", dat.display()));
    }
    let mut g = Loaded { key: None, name };
    g.key = Some(reg_open(HKEY_USERS, &g.name, KEY_READ | KEY_WRITE).map_err(|e| format!("не открыть загруженный куст (код {e})"))?);
    let h = g.key.as_ref().map(|k| k.0).unwrap();
    Ok(f(h, &format!("HKU\\{}", g.name)))
}
