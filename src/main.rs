#![windows_subsystem = "windows"]

mod app;
#[cfg(debug_assertions)]
mod demo;

use rcf::auto::run_auto;
use rcf::winsys::{is_admin, wide};
use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};

slint::include_modules!();

fn main() {
    // только отладочная сборка: выдуманные ключи для скриншотов, без прав администратора и без действий
    #[cfg(debug_assertions)]
    if std::env::args().any(|a| a == "--demo") {
        app::run(Some(demo::world(rcf::winsys::now())));
        return;
    }
    let auto = std::env::args().any(|a| a == "--auto");
    if !is_admin() {
        // из Планировщика окно никто не закроет: только журнал
        if auto {
            rcf::applog::log("Авторежим запущен без прав администратора, выход");
            std::process::exit(1);
        }
        let (text, title) = (wide("RCF работает только от имени администратора"), wide("RCF"));
        // SAFETY: обе строки UTF-16 с нулём, живут до конца вызова
        unsafe { MessageBoxW(std::ptr::null_mut(), text.as_ptr(), title.as_ptr(), MB_OK | MB_ICONERROR) };
        std::process::exit(1);
    }
    if !auto && std::env::args().any(|a| a == rcf::install::UNINSTALL_ARG) {
        rcf::install::uninstall();
        return;
    }
    if let Ok(me) = std::env::current_exe() { rcf::update::cleanup(&me); }
    if auto { std::process::exit(run_auto()); }
    // копия не из Program Files\RCF: ставит себя туда и запускает установленную
    if rcf::install::take_over() { return; }
    app::run(None);
}
