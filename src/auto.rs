//! Авторежим из Планировщика: `--auto` (ежедневно) и `--auto-logon` (при входе).
use crate::ops::{Action, Effects, World, execute_with, plan_delete_expired, plan_install, plan_rename};
use crate::settings::Settings;
use crate::status::{Status, status};
use crate::world::LoadError;
use std::collections::HashSet;
use std::path::Path;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AutoTrigger { Daily, Logon }

type Load<'a> = &'a mut dyn FnMut() -> Result<World, crate::world::LoadError>;

/// Пустой план не выполняется (иначе копятся пустые zip). false — шаг не удался.
fn apply(w: &World, plan: Vec<Action>, name: &str, eff: &mut dyn Effects, log: &mut dyn FnMut(&str)) -> bool {
    if plan.is_empty() { return true; }
    log(&format!("{name}: {} действий", plan.len()));
    match execute_with(w, &plan, name, log, eff) {
        Ok(_) => true,
        Err(e) => { log(&format!("{name}: {e}")); false }
    }
}

/// Чтение снимка. Err(код выхода): нет K — 0 (или 1, если до этого уже был сбой), иное — 1.
fn get(load: Load, ok: bool, log: &mut dyn FnMut(&str)) -> Result<World, i32> {
    match load() {
        Ok(w) => Ok(w),
        Err(LoadError::NoK) => { log("Диска K нет, авторежим ничего не делает"); Err(if ok { 0 } else { 1 }) }
        Err(LoadError::Other(e)) => { log(&format!("Чтение не удалось: {e}")); Err(1) }
    }
}

fn done(what: &str, ok: bool, log: &mut dyn FnMut(&str)) -> i32 {
    log(&format!("Авторежим ({what}) завершён{}", if ok { "" } else { " с ошибками" }));
    if ok { 0 } else { 1 }
}

/// Обновление → скан → имена → установка всем → отзыв → удаление истёкших (если `auto_delete`).
/// Нет диска K — 0; любой не удавшийся шаг — 1. Сбой обновления только в журнал (без сети — норма).
pub fn run_daily_with(s: &Settings, load: Load, eff: &mut dyn Effects, log: &mut dyn FnMut(&str), revoked: &mut dyn FnMut(&[u8]) -> bool) -> i32 {
    if s.auto_update {
        match crate::update::check_and_apply() {
            Ok(Some(v)) => log(&format!("Обновление: установлена версия {v}, заработает при следующем запуске")),
            Ok(None) => {}
            Err(e) => log(&format!("Обновление: {e}")),
        }
    }
    let mut ok = true;
    let w = match get(load, ok, log) { Ok(w) => w, Err(rc) => return rc };
    if w.incomplete.is_empty() {
        let plan = plan_rename(&w, log);
        ok &= apply(&w, plan, "rename", eff, log);
    } else {
        // непрочитанное хранилище не перепривязать: его ссылки на старое имя сломались бы
        log(&format!("Переименование пропущено: не прочитано — {}", w.incomplete.join(", ")));
    }
    let w = match get(load, ok, log) { Ok(w) => w, Err(rc) => return rc };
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
        let w = match get(load, ok, log) { Ok(w) => w, Err(rc) => return rc };
        if w.incomplete.is_empty() {
            ok &= apply(&w, plan_delete_expired(&w, log), "delete", eff, log);
        } else {
            // не видя всех хранилищ, нельзя решить, что безопасно удалять
            log(&format!("Удаление истёкших пропущено: не прочитано — {}", w.incomplete.join(", ")));
        }
    }
    done("ежедневно", ok, log)
}

/// Установка недостающего каждому загруженному профилю (`load` даёт только их).
pub fn run_logon_with(load: Load, eff: &mut dyn Effects, log: &mut dyn FnMut(&str)) -> i32 {
    let w = match get(load, true, log) { Ok(w) => w, Err(rc) => return rc };
    let mut ok = true;
    if w.k_volume.is_none() {
        log("Установка пропущена: том диска K не определён");
    } else {
        for p in &w.profiles {
            ok &= apply(&w, plan_install(&w, Some(&p.sid)), "install", eff, log);
        }
    }
    done("вход", ok, log)
}

/// Владение мьютексом `Global\RCF_auto`: авторежим и ручные действия окна не идут одновременно.
pub struct AutoLock(windows_sys::Win32::Foundation::HANDLE);

impl Drop for AutoLock {
    fn drop(&mut self) {
        use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::ReleaseMutex};
        // SAFETY: мьютексом владеем мы (получен ожиданием в этом потоке), хэндл закрывается один раз
        unsafe { ReleaseMutex(self.0); CloseHandle(self.0); }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LockError {
    /// Занят другим запуском дольше `wait_ms`.
    Busy,
    /// Мьютекс не создан или не открыт (причина и в журнале).
    Other(String),
}

/// Ждать мьютекс до `wait_ms`. Брошенный мьютекс (упавший прошлый запуск) считается полученным.
pub fn auto_lock(wait_ms: u32) -> Result<AutoLock, LockError> {
    use windows_sys::Win32::Foundation::{CloseHandle, WAIT_ABANDONED, WAIT_OBJECT_0, WAIT_TIMEOUT};
    use windows_sys::Win32::System::Threading::{CreateMutexW, WaitForSingleObject};
    let fail = |e: String| {
        crate::applog::log(&format!("Мьютекс авторежима: {e}"));
        Err(LockError::Other(e))
    };
    // доступ SYSTEM и администраторам: окно (админ) открывает мьютекс, созданный задачей от SYSTEM
    let Some(sd) = crate::winsys::SecDesc::from_sddl("D:(A;;GA;;;SY)(A;;GA;;;BA)") else {
        return fail("дескриптор безопасности не создан".into());
    };
    let sa = windows_sys::Win32::Security::SECURITY_ATTRIBUTES {
        nLength: size_of::<windows_sys::Win32::Security::SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd.0,
        bInheritHandle: 0,
    };
    // SAFETY: имя с нулём, sa и дескриптор живут до конца вызова
    let h = unsafe { CreateMutexW(&sa, 0, crate::winsys::wide(r"Global\RCF_auto").as_ptr()) };
    if h.is_null() {
        return fail(format!("не открыт: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: хэндл валиден
    match unsafe { WaitForSingleObject(h, wait_ms) } {
        WAIT_OBJECT_0 | WAIT_ABANDONED => Ok(AutoLock(h)),
        r => {
            let err = std::io::Error::last_os_error();
            // SAFETY: хэндл наш, закрываем один раз
            unsafe { CloseHandle(h) };
            if r == WAIT_TIMEOUT { Err(LockError::Busy) } else { fail(format!("ожидание не удалось: {err}")) }
        }
    }
}

/// Точка входа `--auto` / `--auto-logon`: мьютекс, настоящая система, журнал. Паника — в журнал, код 1.
pub fn run_auto(trigger: AutoTrigger) -> i32 {
    std::panic::catch_unwind(|| run_auto_inner(trigger)).unwrap_or_else(|p| {
        let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
        crate::applog::log(&format!("Авторежим: внутренняя ошибка, работа прервана: {msg}"));
        1
    })
}

fn run_auto_inner(trigger: AutoTrigger) -> i32 {
    let log = &mut |l: &str| crate::applog::log(l);
    // вход не теряем: ждём до 10 минут; ежедневный при занятом мьютексе пропускается
    let wait = if trigger == AutoTrigger::Logon { 600_000 } else { 0 };
    let _lock = match auto_lock(wait) {
        Ok(l) => l,
        Err(LockError::Busy) => {
            log("Авторежим: другой запуск RCF ещё идёт, этот пропущен");
            return 0;
        }
        Err(LockError::Other(e)) => {
            log(&format!("Авторежим пропущен: мьютекс недоступен ({e})"));
            return 1;
        }
    };
    let s = Settings::load_for_auto();
    if !s.auto {
        log("Авторежим выключен в настройках, ничего не делаю");
        return 0;
    }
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
}
