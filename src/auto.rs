//! Авторежим из Планировщика: `--auto` (ежедневно). Задачи при входе нет: сертификаты стоят в
//! «Локальном компьютере» и видны всем пользователям сразу.
use crate::ops::{Action, Effects, World, execute_with, mark_revoked, plan_delete_expired, plan_install, plan_rename};
use crate::settings::Settings;
use crate::world::LoadError;
use std::collections::HashSet;
use std::path::Path;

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

/// Обновление → скан → отзыв (`revoked(der)` — подтверждённый отзыв, `out_of_time()` — бюджет времени вышел)
/// → удаление истёкших и отозванных (если `auto_delete`) → имена → установка всем (кроме отозванных); как «Навести порядок».
/// Нет диска K — 0; любой не удавшийся шаг — 1. Сбой обновления только в журнал (без сети — норма).
pub fn run_daily_with(s: &Settings, load: Load, eff: &mut dyn Effects, log: &mut dyn FnMut(&str),
                      revoked: &mut dyn FnMut(&[u8]) -> bool, out_of_time: &mut dyn FnMut() -> bool) -> i32 {
    if s.auto_update {
        match crate::update::check_and_apply() {
            Ok(Some(v)) => log(&format!("Обновление: установлена версия {v}, заработает при следующем запуске")),
            Ok(None) => {}
            Err(e) => log(&format!("Обновление: {e}")),
        }
    }
    let mut ok = true;
    let mut w = match get(load, ok, log) { Ok(w) => w, Err(rc) => return rc };
    let (n, m) = mark_revoked(&mut w, revoked, out_of_time);
    if n < m { log(&format!("Авторежим: проверка отзыва остановлена по времени, проверено {n} из {m}")); }
    let rev: HashSet<[u8; 20]> = w.revoked.clone();
    for c in &w.containers {
        if c.cert.as_ref().is_some_and(|ci| rev.contains(&ci.thumbprint)) { log(&format!("Отозван: {} ({})", c.folder, c.name)); }
    }
    // отпечатки при переименовании не меняются: набор переносится на перечитанные снимки
    let get = |load: Load, ok: bool, log: &mut dyn FnMut(&str)| get(load, ok, log).map(|w| World { revoked: rev.clone(), ..w });
    if s.auto_delete {
        // проверка отзыва могла идти до 10 минут: удаляем по свежему снимку
        let w = match get(load, ok, log) { Ok(w) => w, Err(rc) => return rc };
        if w.incomplete.is_empty() {
            ok &= apply(&w, plan_delete_expired(&w, log), "delete", eff, log);
        } else {
            // не видя всех хранилищ, нельзя решить, что безопасно удалять
            log(&format!("Удаление истёкших и отозванных пропущено: не прочитано — {}", w.incomplete.join(", ")));
        }
    }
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
        ok &= apply(&w, plan_install(&w), "install", eff, log);
    }
    done("ежедневно", ok, log)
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

/// Точка входа `--auto`: мьютекс, настоящая система, журнал. Паника — в журнал, код 1.
pub fn run_auto() -> i32 {
    std::panic::catch_unwind(run_auto_inner).unwrap_or_else(|p| {
        let msg = p.downcast_ref::<&str>().map(|s| s.to_string()).or_else(|| p.downcast_ref::<String>().cloned()).unwrap_or_default();
        crate::applog::log(&format!("Авторежим: внутренняя ошибка, работа прервана: {msg}"));
        1
    })
}

fn run_auto_inner() -> i32 {
    let log = &mut |l: &str| crate::applog::log(l);
    // при занятом мьютексе запуск пропускается: следующий — через сутки
    let _lock = match auto_lock(0) {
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
    let mut load = || crate::world::load_world(root, now(), &mut |l| crate::applog::log(l));
    let mut eff = crate::ops::RealEffects::new();
    // ночью сеть может висеть на каждом сертификате: вся проверка отзыва — не дольше 10 минут
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(600);
    run_daily_with(&s, &mut load, &mut eff, log,
        &mut |der| crate::revoke::check(der, 15000) == crate::revoke::Revocation::Revoked,
        &mut || std::time::Instant::now() >= deadline)
}
