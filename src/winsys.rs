use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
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

#[cfg(test)]
mod tests {
    #[test]
    fn wide_nul_terminated() {
        assert_eq!(super::wide("Aя"), vec![0x41, 0x44F, 0]);
        assert_eq!(super::wide(""), vec![0]);
    }
}
