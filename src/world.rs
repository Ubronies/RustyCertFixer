//! Снимок системы для операций: диск K, «Личные» хранилища профилей и компьютера, ключи в реестре.
//! Общий для окна и авторежима; трогает настоящую систему, поэтому без модульных тестов.
use crate::ops::{LOCAL_MACHINE, World, volume_of};
use crate::store::{StoreLoc, unique_name};
use crate::winsys::reg_open;
use std::path::Path;
use time::OffsetDateTime;
use windows_sys::Win32::System::Registry::{HKEY_USERS, KEY_READ};

/// `loaded_only` — только профили, чей куст уже загружен в `HKU` (кто сейчас в системе).
pub fn load_world(root: &Path, now: OffsetDateTime, loaded_only: bool, log: &mut dyn FnMut(&str)) -> Result<World, String> {
    for l in crate::profiles::sweep_leftovers() { log(&format!("Куст HKU\\{l} после прошлого сбоя не выгружен")); }
    let containers = crate::container::scan(root).map_err(|e| format!("Диск {} недоступен: {e}", root.display()))?;
    let mut profiles = crate::profiles::list();
    if loaded_only {
        profiles.retain(|p| reg_open(HKEY_USERS, &p.sid, KEY_READ).is_ok());
    }
    let mut stores = vec![];
    profiles.retain(|p| match crate::profiles::with_hive(p, |h, _| crate::store::list(&StoreLoc::UserHive(h))) {
        Ok(Ok(v)) => { stores.push((p.sid.clone(), v)); true }
        Ok(Err(e)) | Err(e) => { log(&format!("Профиль {} пропущен: {e}", p.path.display())); false }
    });
    stores.push((LOCAL_MACHINE.into(), crate::store::list(&StoreLoc::LocalMachine)?));
    let k_volume = containers.iter().filter(|c| c.complete && !c.name.is_empty())
        .find_map(|c| unique_name(&crate::container::reader_fqcn(root, &c.name), 80).ok().and_then(|u| volume_of(&u)));
    if k_volume.is_none() { log("Том диска K не определён: установка и удаление по уникальным именам отключены"); }
    Ok(World { root: root.into(), containers, stores, reg: crate::cpreg::list(), now, gost_only: true, k_volume, profiles })
}
