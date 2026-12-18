//! Профили пользователей Windows и доступ к их кустам реестра.
use crate::store::StoreLoc;
use crate::winsys::{Key, reg_get_string, reg_open, reg_subkeys, wide};
use std::path::{Path, PathBuf};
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

#[derive(Clone)]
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

/// Профили пользователей: доменных и локальных (S-1-5-21-*), Entra ID (S-1-12-1-*) — без пустых:
/// нет ни загруженного куста, ни NTUSER.DAT (RegLoadKeyW создал бы его). Диск профиля недоступен — не пустой:
/// останется в списке и попадёт в «не прочитано».
pub fn list() -> Vec<Profile> {
    let Ok(root) = reg_open(HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList", KEY_READ) else {
        return vec![];
    };
    reg_subkeys(root.0)
        .into_iter()
        .filter(|s| (s.starts_with("S-1-5-21-") || s.starts_with("S-1-12-1-")) && !s.contains('.')) // *.bak — остатки сломанных профилей
        .filter_map(|sid| {
            let k = reg_open(root.0, &sid, KEY_READ).ok()?;
            let path = PathBuf::from(expand(&reg_get_string(k.0, "ProfileImagePath")?));
            let no_hive = std::fs::metadata(path.join("NTUSER.DAT")).is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound);
            let disk = path.ancestors().last().is_some_and(Path::is_dir);
            let empty = no_hive && disk && reg_open(HKEY_USERS, &sid, KEY_READ).is_err();
            (!empty).then_some(Profile { sid, path })
        })
        .collect()
}

/// Папка «Личного» пользователя: `<его AppData>\Microsoft\SystemCertificates\My`. Где AppData, записано в его же
/// кусте, а ходим туда мы от SYSTEM — поэтому только настоящие папки внутри профиля, без ссылок и сетевых путей:
/// иначе пользователь направил бы запись в чужую папку. Остальное — Err: профиль не прочитан.
/// shortcut: AppData, перенесённую на сервер или другой диск, не читаем; понадобится — читать от имени пользователя.
pub fn my_dir(hive: HKEY, home: &Path) -> Result<PathBuf, String> {
    let raw = reg_open(hive, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", KEY_READ).ok()
        .and_then(|k| reg_get_string(k.0, "AppData")).unwrap_or_else(|| r"%USERPROFILE%\AppData\Roaming".into());
    let after = |pre: &str| raw.split_at_checked(pre.len()).filter(|(a, _)| a.eq_ignore_ascii_case(pre)).map(|(_, b)| b);
    let bad = |why: &str| Err(format!("папка AppData {why}: {raw}"));
    let Some(rest) = after("%USERPROFILE%").or_else(|| after(&home.to_string_lossy())).filter(|r| r.is_empty() || r.starts_with('\\')) else {
        return bad("не в профиле");
    };
    if rest.contains('%') || rest.contains("..") { return bad("не в профиле"); }
    let data = PathBuf::from(format!("{}{rest}", home.display()));
    let my = data.join(r"Microsoft\SystemCertificates\My");
    if my.ancestors().take_while(|p| *p != home).any(crate::winsys::is_reparse) { return bad("лежит по ссылке"); }
    if !data.is_dir() { return bad("недоступна"); }
    Ok(my)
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
        if std::io::Error::last_os_error().raw_os_error() == Some(1300) {
            crate::applog::log(&format!("привилегия {name} не назначена токену")); // ERROR_NOT_ALL_ASSIGNED
        }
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
        if let Err(rc) = unload(&self.name) {
            crate::applog::log(&format!("куст {} не выгружен (код {rc})", self.name));
        }
    }
}

/// Выгрузка с повторами: дескрипторы закрываются не мгновенно.
fn unload(name: &str) -> Result<(), u32> {
    let mut rc = 0;
    for i in 0..5 {
        // SAFETY: имя с нулём
        rc = unsafe { RegUnLoadKeyW(HKEY_USERS, wide(name).as_ptr()) };
        if rc == 0 { return Ok(()); }
        if i < 4 { std::thread::sleep(std::time::Duration::from_millis(200)); }
    }
    Err(rc)
}

/// Выгрузить все `HKU\RCF_*`, оставшиеся после сбоя; возвращает имена, которые выгрузить не удалось.
pub fn sweep_leftovers() -> Vec<String> {
    enable_privileges();
    reg_subkeys(HKEY_USERS).into_iter().filter(|n| n.starts_with("RCF_")).filter(|n| unload(n).is_err()).collect()
}

/// Выполнить `f` с кустом пользователя: уже загруженный `HKU\<SID>` или временно загруженный NTUSER.DAT.
/// Второй аргумент — путь куста в виде для `reg export`.
pub fn with_hive<T>(p: &Profile, f: impl FnOnce(&StoreLoc, &str) -> T) -> Result<T, String> {
    let loc = |h| my_dir(h, &p.path).map(|d| StoreLoc::UserHive(h, d));
    if let Ok(k) = reg_open(HKEY_USERS, &p.sid, KEY_READ | KEY_WRITE) {
        return Ok(f(&loc(k.0)?, &format!("HKU\\{}", p.sid)));
    }
    enable_privileges();
    let name = format!("RCF_{}", p.sid);
    let dat = p.path.join("NTUSER.DAT");
    // остаток от прежнего сбоя; «не найден» — норма
    // SAFETY: имя с нулём
    unsafe { RegUnLoadKeyW(HKEY_USERS, wide(&name).as_ptr()); }
    // SAFETY: обе строки с нулём
    let rc = unsafe { RegLoadKeyW(HKEY_USERS, wide(&name).as_ptr(), wide(&dat.to_string_lossy()).as_ptr()) };
    if rc != 0 {
        // 32 — файл занят: пользователь вошёл на другой сессии
        return Err(format!("не загрузить куст {} (код {rc})", dat.display()));
    }
    let mut g = Loaded { key: None, name };
    g.key = Some(reg_open(HKEY_USERS, &g.name, KEY_READ | KEY_WRITE).map_err(|e| format!("не открыть загруженный куст (код {e})"))?);
    let h = g.key.as_ref().map(|k| k.0).unwrap();
    Ok(f(&loc(h)?, &format!("HKU\\{}", g.name)))
}
