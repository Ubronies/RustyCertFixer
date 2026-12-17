//! Снимок системы для операций: диск K, «Личные» хранилища профилей и компьютера, ключи в реестре.
//! Общий для окна и авторежима; трогает настоящую систему, поэтому без модульных тестов.
use crate::ops::{LOCAL_MACHINE, World, volume_of};
use crate::store::{StoreLoc, unique_name};
use crate::winsys::reg_open;
use std::path::Path;
use time::OffsetDateTime;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoadError {
    /// Диска K нет: авторежиму нечего делать, это не ошибка.
    NoK,
    Other(String),
}

impl std::fmt::Display for LoadError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self { LoadError::NoK => f.write_str("диска K нет"), LoadError::Other(e) => f.write_str(e) }
    }
}
use windows_sys::Win32::System::Registry::{HKEY_USERS, KEY_READ};

/// `loaded_only` — только профили, чей куст уже загружен в `HKU` (кто сейчас в системе).
/// Пропущенный профиль или нечитаемое хранилище компьютера не прерывают чтение, а попадают в `incomplete`.
pub fn load_world(root: &Path, now: OffsetDateTime, loaded_only: bool, log: &mut dyn FnMut(&str)) -> Result<World, LoadError> {
    for l in crate::profiles::sweep_leftovers() { log(&format!("Куст HKU\\{l} после прошлого сбоя не выгружен")); }
    let containers = match crate::container::scan(root) {
        Ok(c) => c,
        Err(_) if !root.is_dir() => return Err(LoadError::NoK),
        Err(e) => return Err(LoadError::Other(format!("Диск {} не прочитан: {e}", root.display()))),
    };
    let mut profiles = crate::profiles::list();
    if loaded_only {
        profiles.retain(|p| reg_open(HKEY_USERS, &p.sid, KEY_READ).is_ok());
    }
    let (mut stores, mut incomplete) = (vec![], vec![]);
    profiles.retain(|p| match crate::profiles::with_hive(p, |h, _| crate::store::list(&StoreLoc::UserHive(h))) {
        Ok(Ok(v)) => { stores.push((p.sid.clone(), v)); true }
        Ok(Err(e)) | Err(e) => {
            let what = format!("профиль {}", p.path.display());
            log(&format!("{what} пропущен: {e}"));
            incomplete.push(what);
            false
        }
    });
    match crate::store::list(&StoreLoc::LocalMachine) {
        Ok(v) => stores.push((LOCAL_MACHINE.into(), v)),
        Err(e) => {
            log(&format!("Хранилище компьютера не прочитано: {e}"));
            incomplete.push("хранилище компьютера".into());
        }
    }
    let k_volume = containers.iter().filter(|c| c.complete && !c.name.is_empty())
        .find_map(|c| unique_name(&crate::container::reader_fqcn(root, &c.name), 80).ok().and_then(|u| volume_of(&u)));
    if k_volume.is_none() { log("Том диска K не определён: установка и удаление по уникальным именам отключены"); }
    Ok(World { root: root.into(), containers, stores, reg: crate::cpreg::list(), now, gost_only: true, k_volume, profiles, incomplete })
}
