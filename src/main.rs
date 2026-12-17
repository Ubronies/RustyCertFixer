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
        let now = time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        app::run(Some(demo::world(now)));
        return;
    }
    // `--auto-logon` — от старой задачи при входе: окно от SYSTEM не открываем, задачу убираем
    let trigger = std::env::args().skip(1).find(|a| a == "--auto" || a == "--auto-logon");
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
    if trigger.is_none() && std::env::args().any(|a| a == rcf::install::UNINSTALL_ARG) {
        rcf::install::uninstall();
        return;
    }
    if let Ok(me) = std::env::current_exe() { rcf::update::cleanup(&me); }
    match trigger.as_deref() {
        Some("--auto") => std::process::exit(run_auto()),
        Some(_) => {
            rcf::applog::log("Запуск от старой задачи при входе: задачи входа больше нет, удаляю её");
            if let Err(e) = rcf::task::delete_legacy_logon() { rcf::applog::log(&e); }
            std::process::exit(0);
        }
        None => {}
    }
    // копия не из Program Files\RCF: ставит себя туда и запускает установленную
    if rcf::install::take_over() { return; }
    app::run(None);
}
