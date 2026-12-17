#![windows_subsystem = "windows"]

use rcf::winsys::{is_admin, wide};
use slint::ComponentHandle;
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

slint::include_modules!();

fn main() {
    if !is_admin() {
        let (text, title) = (wide("RCF работает только от имени администратора"), wide("RCF"));
        // SAFETY: обе строки UTF-16 с нулём, живут до конца вызова
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR) };
        std::process::exit(1);
    }
    if std::env::args().skip(1).any(|a| a == "--auto" || a == "--auto-logon") {
        // заглушка: автоматический режим появится в следующей задаче
        std::process::exit(0);
    }
    let w = MainWindow::new().unwrap();
    w.run().unwrap();
}
