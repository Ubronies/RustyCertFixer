//! Авторежим из Планировщика: `--auto` (ежедневно) и `--auto-logon` (при входе).
use crate::ops::{Action, Effects, World, execute_with, plan_delete_expired, plan_install, plan_rename};
use crate::settings::Settings;
use crate::status::{Status, status};
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoTrigger { Daily, Logon }

type Load<'a> = &'a mut dyn FnMut() -> Result<World, String>;

/// Пустой план не выполняется (иначе копятся пустые zip). false — шаг не удался.
fn apply(w: &World, plan: Vec<Action>, name: &str, eff: &mut dyn Effects, log: &mut dyn FnMut(&str)) -> bool {
    if plan.is_empty() { return true; }
    log(&format!("{name}: {} действий", plan.len()));
    match execute_with(w, &plan, name, log, eff) {
        Ok(_) => true,
        Err(e) => { log(&format!("{name}: {e}")); false }
    }
}

/// Перечитать снимок между шагами; ошибка — шаг не удался.
fn reload(load: Load, log: &mut dyn FnMut(&str)) -> Option<World> {
    load().map_err(|e| log(&format!("Повторное чтение не удалось: {e}"))).ok()
}

/// Обновление → скан → имена → установка всем → отзыв → удаление истёкших (если `auto_delete`).
/// Нет диска K — 0; любой не удавшийся шаг — 1.
pub fn run_daily_with(s: &Settings, load: Load, eff: &mut dyn Effects, log: &mut dyn FnMut(&str), revoked: &mut dyn FnMut(&[u8]) -> bool) -> i32 {
    let mut ok = true;
    if s.auto_update {
        match crate::update::check_and_apply() {
            Ok(Some(m)) => log(&m),
            Ok(None) => {}
            Err(e) => { log(&format!("Обновление: {e}")); ok = false; }
        }
    }
    let w = match load() {
        Ok(w) => w,
        Err(e) => { log(&format!("Авторежим: {e}, ничего не делаю")); return 0; }
    };
    let plan = plan_rename(&w, log);
    ok &= apply(&w, plan, "rename", eff, log);
    let Some(w) = reload(load, log) else { return 1 };
    if w.k_volume.is_none() {
        log("Установка пропущена: том диска K не определён");
    } else {
        ok &= apply(&w, plan_install(&w, None), "install", eff, log);
    }
    // отозванные только отмечаются: проверку может обмануть кэш CRL
    let mut seen = HashSet::new();
    for c in &w.containers {
        let Some(ci) = &c.cert else { continue };
        if (w.gost_only && !ci.gost) || !matches!(status(c, w.now, 0, false), Status::Valid | Status::Soon) { continue; }
        if seen.insert(ci.thumbprint) && revoked(&ci.der) {
            log(&format!("Отозван: {} ({}), не удаляю", c.folder, c.name));
        }
    }
    if s.auto_delete {
        let Some(w) = reload(load, log) else { return 1 };
        ok &= apply(&w, plan_delete_expired(&w), "delete", eff, log);
    }
    log(if ok { "Авторежим (ежедневно) завершён" } else { "Авторежим (ежедневно) завершён с ошибками" });
    if ok { 0 } else { 1 }
}

/// Установка недостающего каждому загруженному профилю (`load` даёт только их).
pub fn run_logon_with(load: Load, eff: &mut dyn Effects, log: &mut dyn FnMut(&str)) -> i32 {
    let w = match load() {
        Ok(w) => w,
        Err(e) => { log(&format!("Авторежим при входе: {e}, ничего не делаю")); return 0; }
    };
    let mut ok = true;
    if w.k_volume.is_none() {
        log("Установка пропущена: том диска K не определён");
    } else {
        for p in &w.profiles {
            ok &= apply(&w, plan_install(&w, Some(&p.sid)), "install", eff, log);
        }
    }
    log(if ok { "Авторежим (вход) завершён" } else { "Авторежим (вход) завершён с ошибками" });
    if ok { 0 } else { 1 }
}

/// Точка входа `--auto` / `--auto-logon`: мьютекс, настоящая система, журнал.
pub fn run_auto(trigger: AutoTrigger) -> i32 {
    use crate::winsys::wide;
    use windows_sys::Win32::Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError};
    use windows_sys::Win32::System::Threading::CreateMutexW;
    let log = &mut |l: &str| crate::applog::log(l);
    // SAFETY: имя с нулём; хэндл держим до конца запуска
    let m = unsafe { CreateMutexW(std::ptr::null(), 0, wide(r"Global\RCF_auto").as_ptr()) };
    // SAFETY: GetLastError сразу после CreateMutexW
    if m.is_null() || unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        log("Авторежим уже идёт, этот запуск пропущен");
        // SAFETY: хэндл наш, закрываем один раз
        if !m.is_null() { unsafe { CloseHandle(m) }; }
        return 0;
    }
    let s = Settings::load();
    let rc = if !s.auto {
        log("Авторежим выключен в настройках, ничего не делаю");
        0
    } else {
        let root = Path::new(r"K:\");
        let now = || time::OffsetDateTime::now_local().unwrap_or_else(|_| time::OffsetDateTime::now_utc());
        let loaded_only = trigger == AutoTrigger::Logon;
        let mut load = || crate::world::load_world(root, now(), loaded_only, &mut |l| crate::applog::log(l));
        let mut eff = crate::ops::RealEffects::new();
        match trigger {
            AutoTrigger::Daily => run_daily_with(&s, &mut load, &mut eff, log,
                &mut |der| crate::revoke::check(der, 15000) == crate::revoke::Revocation::Revoked),
            AutoTrigger::Logon => run_logon_with(&mut load, &mut eff, log),
        }
    };
    // SAFETY: хэндл наш, закрываем один раз
    unsafe { CloseHandle(m) };
    rc
}
