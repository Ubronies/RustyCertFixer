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
pub fn reg_open(root: HKEY, path: &str, access: u32) -> Result<Key, u32> {
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: строка с нулём, k — выходной дескриптор
    let rc = unsafe { RegOpenKeyExW(root, wide(path).as_ptr(), 0, access, &mut k) };
    if rc == 0 { Ok(Key(k)) } else { Err(rc) }
}

/// Открыть раздел, создав при отсутствии.
pub fn reg_create(root: HKEY, path: &str, access: u32) -> Result<Key, u32> {
    let mut k: HKEY = std::ptr::null_mut();
    // SAFETY: строка с нулём, k — выходной дескриптор, остальное необязательно
    let rc = unsafe {
        RegCreateKeyExW(root, wide(path).as_ptr(), 0, std::ptr::null(), 0, access, std::ptr::null(), &mut k, std::ptr::null_mut())
    };
    if rc == 0 { Ok(Key(k)) } else { Err(rc) }
}

/// Имена подразделов.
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
    let w: Vec<u16> = b.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
    Some(String::from_utf16_lossy(&w).trim_end_matches('\0').to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn wide_nul_terminated() {
        assert_eq!(super::wide("Aя"), vec![0x41, 0x44F, 0]);
        assert_eq!(super::wide(""), vec![0]);
    }
}

/// `<ProgramData>\RCF` через SHGetKnownFolderPath, без доверия переменным окружения.
pub fn rcf_data_dir() -> PathBuf {
    use windows_sys::Win32::System::Com::CoTaskMemFree;
    use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, SHGetKnownFolderPath};
    let mut p: windows_sys::core::PWSTR = std::ptr::null_mut();
    // SAFETY: p — выходной параметр; строку освобождаем CoTaskMemFree в любом случае
    let base = unsafe {
        let ok = SHGetKnownFolderPath(&FOLDERID_ProgramData, 0, std::ptr::null_mut(), &mut p) == 0;
        let s = if ok { from_wide(p) } else { String::new() };
        CoTaskMemFree(p as *const _);
        s
    };
    PathBuf::from(if base.is_empty() { r"C:\ProgramData".into() } else { base }).join("RCF")
}
