use std::path::PathBuf;
use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Registry::{
    HKEY, RegCloseKey, RegCreateKeyExW, RegEnumKeyExW, RegEnumValueW, RegOpenKeyExW, RegQueryValueExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
use windows_sys::Win32::Security::{GetTokenInformation, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Строка для WinAPI: UTF-16 с нулём на конце.
pub fn wide(s: &str) -> Vec<u16> { s.encode_utf16().chain([0]).collect() }

/// Запущен ли процесс с повышенными правами (администратор).
pub fn is_admin() -> bool {
    let mut tok: HANDLE = std::ptr::null_mut();
    // SAFETY: токен открываем на чтение и закрываем сразу; буфер — структура нужного размера
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 { return false; }
        let mut el = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(tok, TokenElevation, &mut el as *mut _ as *mut _, size_of::<TOKEN_ELEVATION>() as u32, &mut len) != 0;
        CloseHandle(tok);
        ok && el.TokenIsElevated != 0
    }
}

/// System32 (GetSystemDirectoryW), без доверия переменным окружения.
pub fn system_dir() -> PathBuf {
    let mut b = [0u16; 260];
    // SAFETY: буфер на 260 символов, длина передаётся
    let n = unsafe { GetSystemDirectoryW(b.as_mut_ptr(), b.len() as u32) } as usize;
    if n == 0 || n >= b.len() { return PathBuf::from("C:\\Windows\\System32"); }
    PathBuf::from(String::from_utf16_lossy(&b[..n]))
}

/// Известная папка (SHGetKnownFolderPath), без доверия переменным окружения.
pub fn known_folder(id: &windows_sys::core::GUID) -> Option<PathBuf> {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::SHGetKnownFolderPath;
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: p — выходной параметр; строку освобождаем CoTaskMemFree в любом случае
    let s = unsafe {
        let ok = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p) == 0;
        let s = if ok { from_wide(p) } else { String::new() };
        CoTaskMemFree(p as *const _);
        s
    };
    (!s.is_empty()).then(|| PathBuf::from(s))
}

/// Строка из NUL-завершённого UTF-16.
///
/// # Safety
/// `p` — null или указатель на NUL-завершённую строку.
pub unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() { return String::new(); }
    let mut n = 0;
    // SAFETY: по контракту строка заканчивается нулём
    unsafe { while *p.add(n) != 0 { n += 1; } String::from_utf16_lossy(std::slice::from_raw_parts(p, n)) }
}

/// Открытый раздел реестра, закрывается при Drop.
pub struct Key(pub HKEY);
impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: дескриптор получен от RegOpenKeyExW/RegCreateKeyExW и закрывается один раз
        unsafe { RegCloseKey(self.0); }
    }
}

/// Открыть раздел; Err — код Win32.
#[allow(clippy::not_unsafe_ptr_arg_deref, reason = "HKEY — непрозрачный дескриптор, мы его не разыменовываем; неверный проверяет сама Windows и возвращает код ошибки")]
pub fn reg_open(root: HKEY, path: &str, access: u32) -> Result<Key, u32> {
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: строка с нулём, k — выходной дескриптор
    let rc = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut k) };
    if rc == 0 { Ok(Key(k)) } else { Err(rc) }
}

/// Открыть раздел, создав при отсутствии.
#[allow(clippy::not_unsafe_ptr_arg_deref, reason = "HKEY — непрозрачный дескриптор, мы его не разыменовываем; неверный проверяет сама Windows и возвращает код ошибки")]
pub fn reg_create(root: HKEY, path: &str, access: u32) -> Result<Key, u32> {
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: строка с нулём, k — выходной дескриптор, остальное необязательно
    let rc = unsafe {
        RegCreateKeyExW(root, wide(path).as_ptr(), 0, std::ptr::null(), 0, access, std::ptr::null(), &mut k, std::ptr::null_mut())
    };
    if rc == 0 { Ok(Key(k)) } else { Err(rc) }
}

/// Имена подразделов.
#[allow(clippy::not_unsafe_ptr_arg_deref, reason = "HKEY — непрозрачный дескриптор, мы его не разыменовываем; неверный проверяет сама Windows и возвращает код ошибки")]
pub fn reg_subkeys(k: HKEY) -> Vec<String> {
    let mut out = vec![];
    for i in 0.. {
        let mut buf = [0u16; 512];
        let mut len = buf.len() as u32;
        // SAFETY: буфер и его длина согласованы
        let rc = unsafe {
            RegEnumKeyExW(k, i, buf.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        if rc != 0 { break; }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    out
}

/// Имена значений.
#[allow(clippy::not_unsafe_ptr_arg_deref, reason = "HKEY — непрозрачный дескриптор, мы его не разыменовываем; неверный проверяет сама Windows и возвращает код ошибки")]
pub fn reg_value_names(k: HKEY) -> Vec<String> {
    let mut out = vec![];
    for i in 0.. {
        let mut buf = vec![0u16; 16384];
        let mut len = buf.len() as u32;
        // SAFETY: буфер и его длина согласованы, данные не запрашиваем
        let rc = unsafe {
            RegEnumValueW(k, i, buf.as_mut_ptr(), &mut len, std::ptr::null(), std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut())
        };
        if rc != 0 { break; }
        out.push(String::from_utf16_lossy(&buf[..len as usize]));
    }
    out
}

/// Значение: (тип, байты).
#[allow(clippy::not_unsafe_ptr_arg_deref, reason = "HKEY — непрозрачный дескриптор, мы его не разыменовываем; неверный проверяет сама Windows и возвращает код ошибки")]
pub fn reg_get(k: HKEY, name: &str) -> Option<(u32, Vec<u8>)> {
    let n = wide(name);
    let (mut ty, mut len) = (0u32, 0u32);
    // SAFETY: первый вызов только узнаёт размер
    if unsafe { RegQueryValueExW(k, n.as_ptr(), std::ptr::null(), &mut ty, std::ptr::null_mut(), &mut len) } != 0 { return None; }
    let mut buf = vec![0u8; len as usize];
    // SAFETY: буфер на len байт
    if unsafe { RegQueryValueExW(k, n.as_ptr(), std::ptr::null(), &mut ty, buf.as_mut_ptr(), &mut len) } != 0 { return None; }
    buf.truncate(len as usize);
    Some((ty, buf))
}

/// Строковое значение (REG_SZ/EXPAND_SZ) без завершающих нулей.
pub fn reg_get_string(k: HKEY, name: &str) -> Option<String> {
    let (_, b) = reg_get(k, name)?;
    let w: Vec<u16> = b.as_chunks::<2>().0.iter().map(|c| u16::from_le_bytes(*c)).collect();
    Some(String::from_utf16_lossy(&w).trim_end_matches('\0').to_string())
}

/// `<ProgramData>\RCF` через SHGetKnownFolderPath, без доверия переменным окружения.
/// При первом обращении в процессе папка создаётся и получает защищённые права (см. `secure_dir`).
pub fn rcf_data_dir() -> PathBuf {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};
    static SECURED: std::sync::Once = std::sync::Once::new();
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: p — выходной параметр; строку освобождаем CoTaskMemFree в любом случае
    let base = unsafe {
        let ok = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p) == 0;
        let s = if ok { from_wide(p) } else { String::new() };
        CoTaskMemFree(p as *const _);
        s
    };
    let dir = PathBuf::from(if base.is_empty() { r"C:\ProgramData".into() } else { base }).join("RCF");
    SECURED.call_once(|| if let Err(e) = secure_dir(&dir) {
        // applog::log снова вызвал бы rcf_data_dir изнутри call_once — пишем напрямую
        let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        crate::applog::log_to(&dir.join("logs"), now, &format!("Права на {} не заданы: {e}", dir.display()));
    });
    dir
}

/// `<data>\tmp\<tag>-<pid>-<n>-<наносекунды>`: имя заранее не угадать.
pub fn tmp_path(data: &std::path::Path, tag: &str, n: u64) -> PathBuf {
    let ns = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    data.join("tmp").join(format!("{tag}-{}-{n}-{ns}", std::process::id()))
}

/// Новая папка под `<ProgramData>\RCF\tmp` с защищёнными правами (`secure_dir`); уже существующая — ошибка
/// (её мог подложить кто-то другой). Удаляет вызывающий.
pub fn fresh_tmp(tag: &str) -> Result<PathBuf, String> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let p = tmp_path(&rcf_data_dir(), tag, SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed));
    let parent = p.parent().ok_or("у временной папки нет родителя")?;
    std::fs::create_dir_all(parent).map_err(|e| format!("{}: {e}", parent.display()))?;
    if is_reparse(parent) { return Err(format!("{} — ссылка, не пишу", parent.display())); }
    std::fs::create_dir(&p).map_err(|e| format!("{}: {e}", p.display()))?;
    secure_dir(&p).inspect_err(|_| { let _ = std::fs::remove_dir(&p); })?;
    Ok(p)
}

/// Ссылка (junction, symlink): по ней не пишем и права не ставим — увела бы в чужую папку.
pub fn is_reparse(p: &std::path::Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    std::fs::symlink_metadata(p).is_ok_and(|m| m.file_attributes() & 0x400 != 0) // FILE_ATTRIBUTE_REPARSE_POINT
}

/// Дескриптор безопасности из SDDL; освобождается при Drop.
pub struct SecDesc(pub windows_sys::Win32::Security::PSECURITY_DESCRIPTOR);

impl SecDesc {
    pub fn from_sddl(sddl: &str) -> Option<SecDesc> {
        use windows_sys::Win32::Security::Authorization::{ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1};
        let mut sd = std::ptr::null_mut();
        // SAFETY: строка с нулём, sd — выходной параметр (LocalAlloc, освобождается в Drop)
        let ok = unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(wide(sddl).as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } != 0;
        ok.then_some(SecDesc(sd))
    }
}

impl Drop for SecDesc {
    fn drop(&mut self) {
        // SAFETY: память выделена ConvertStringSecurityDescriptorToSecurityDescriptorW
        unsafe { windows_sys::Win32::Foundation::LocalFree(self.0) };
    }
}

/// Папка с настройками и журналом: владелец — Администраторы, права только SYSTEM и
/// Администраторам (полные) и Пользователям (чтение), без наследования сверху. Уже
/// существующей папке права ставятся заново. Ссылку не трогаем.
pub fn secure_dir(dir: &std::path::Path) -> Result<(), String> {
    use windows_sys::Win32::Security::Authorization::{SE_FILE_OBJECT, SetNamedSecurityInfoW};
    use windows_sys::Win32::Security::{
        DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetSecurityDescriptorOwner, OWNER_SECURITY_INFORMATION,
        PROTECTED_DACL_SECURITY_INFORMATION,
    };
    std::fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    if is_reparse(dir) { return Err(format!("{} — ссылка, права не ставлю", dir.display())); }
    let sd = SecDesc::from_sddl("O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1200a9;;;BU)").ok_or("SDDL не разобран")?;
    let (mut owner, mut dacl) = (std::ptr::null_mut(), std::ptr::null_mut());
    let (mut present, mut defaulted) = (0, 0);
    // SAFETY: sd валиден, выходные указатели смотрят внутрь sd и живут, пока жив sd
    let rc = unsafe {
        GetSecurityDescriptorOwner(sd.0, &mut owner, &mut defaulted);
        GetSecurityDescriptorDacl(sd.0, &mut present, &mut dacl, &mut defaulted);
        SetNamedSecurityInfoW(wide(&dir.to_string_lossy()).as_ptr(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            owner, std::ptr::null_mut(), dacl, std::ptr::null())
    };
    if rc == 0 { Ok(()) } else { Err(format!("права на {} не заданы (код {rc})", dir.display())) }
}

/// Текст в буфер обмена (CF_UNICODETEXT).
pub fn set_clipboard(text: &str) -> Result<(), String> {
    use windows_sys::Win32::Foundation::GlobalFree;
    use windows_sys::Win32::System::DataExchange::{CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData};
    use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
    const CF_UNICODETEXT: u32 = 13;
    let w = wide(text);
    let err = |what: &str| format!("буфер обмена: {what}: {}", std::io::Error::last_os_error());
    // SAFETY: буфер открыт нами и закрывается в конце; память копируется в выделенный блок нужного размера,
    // после успешного SetClipboardData блоком владеет система, иначе освобождаем сами
    unsafe {
        if OpenClipboard(std::ptr::null_mut()) == 0 { return Err(err("не открыт")); }
        let r = (|| {
            EmptyClipboard();
            let h = GlobalAlloc(GMEM_MOVEABLE, w.len() * 2);
            if h.is_null() { return Err(err("нет памяти")); }
            let p = GlobalLock(h) as *mut u16;
            if p.is_null() { GlobalFree(h); return Err(err("блок не закреплён")); }
            std::ptr::copy_nonoverlapping(w.as_ptr(), p, w.len());
            GlobalUnlock(h);
            if SetClipboardData(CF_UNICODETEXT, h).is_null() { GlobalFree(h); return Err(err("не записан")); }
            Ok(())
        })();
        CloseClipboard();
        r
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn wide_nul_terminated() {
        assert_eq!(super::wide("Aя"), vec![0x41, 0x44F, 0]);
        assert_eq!(super::wide(""), vec![0]);
    }

    #[test]
    fn tmp_under_rcf_data_not_temp() {
        let data = std::path::Path::new(r"C:\ProgramData\RCF");
        let (a, b) = (super::tmp_path(data, "reg", 1), super::tmp_path(data, "reg", 2));
        assert_eq!(a.parent(), Some(data.join("tmp").as_path()));
        assert!(!a.starts_with(std::env::temp_dir()));
        assert_ne!(a, b);
    }
}
