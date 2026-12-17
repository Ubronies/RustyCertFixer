#![windows_subsystem = "windows"]

use rcf::auto::{AutoTrigger, run_auto};
use rcf::winsys::{is_admin, wide};
use slint::ComponentHandle;
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

slint::include_modules!();

fn main() {
    let trigger = std::env::args().skip(1).find_map(|a| match a.as_str() {
        "--auto" => Some(AutoTrigger::Daily),
        "--auto-logon" => Some(AutoTrigger::Logon),
        _ => None,
    });
    if !is_admin() {
        // из Планировщика окно никто не закроет: только журнал
        if trigger.is_some() {
            rcf::applog::log("Авторежим запущен без прав администратора, выход");
            std::process::exit(1);
        }
        let (text, title) = (wide("RCF работает только от имени администратора"), wide("RCF"));
        // SAFETY: обе строки UTF-16 с нулём, живут до конца вызова
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR) };
        std::process::exit(1);
    }
    if let Some(t) = trigger {
        std::process::exit(run_auto(t));
    }
    let w = MainWindow::new().unwrap();
    w.run().unwrap();
}
