mod common;
use common::{Spec, make_cert};
use rcf::auto::run_daily_with;
use rcf::container::{encode_name_key, reader_fqcn, scan};
use rcf::naming::container_name;
use rcf::ops::{Effects, World};
use rcf::profiles::Profile;
use rcf::settings::Settings;
use rcf::world::LoadError;
use rcf::store::{ProvInfo, StoredCert};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use time::{OffsetDateTime, macros::datetime};

const NOW: OffsetDateTime = datetime!(2026-12-17 03:00 UTC);
const VALID: OffsetDateTime = datetime!(2028-03-16 0:00 UTC);
const EXPIRED: OffsetDateTime = datetime!(2025-01-01 0:00 UTC);
const VOL: &str = r"FAT12\TESTVOL_X";
const S1: &str = "S-1-5-21-1-1-1-1001";
const FILES: [&str; 6] = ["header.key", "name.key", "masks.key", "masks2.key", "primary.key", "primary2.key"];

fn mk(root: &Path, folder: &str, name: &str, not_after: OffsetDateTime) {
    let d = root.join(folder);
    fs::create_dir_all(&d).unwrap();
    for f in FILES { fs::write(d.join(f), b"x").unwrap(); }
    fs::write(d.join("name.key"), encode_name_key(name).unwrap()).unwrap();
    let mut h = vec![1u8; 10];
    h.extend(make_cert(Spec { not_after, ..Spec::default() }));
    fs::write(d.join("header.key"), h).unwrap();
}

/// Снимок tempdir-«диска K» с одним профилем; `stores` — что уже стоит в «Личном» компьютера.
fn world(root: &Path, stores: Vec<StoredCert>, vol: Option<&str>) -> World {
    World {
        root: root.into(),
        containers: scan(root).unwrap(),
        stores: vec![(S1.into(), vec![]), ("LocalMachine".into(), stores)],
        reg: vec![],
        now: NOW,
        k_volume: vol.map(Into::into),
        profiles: vec![Profile { sid: S1.into(), path: root.join("profile") }],
        incomplete: vec![],
        revoked: Default::default(),
    }
}

/// Записывающая подделка: ничего настоящего не трогает.
struct Fake {
    root: PathBuf,
    calls: Vec<String>,
    fail_add: bool,
}
impl Effects for Fake {
    fn unique_name(&mut self, fqcn: &str, _t: u32) -> Result<String, String> {
        let name = fqcn.rsplit('\\').next().unwrap();
        scan(&self.root).unwrap().into_iter().find(|c| c.name == name).map(|c| format!(r"{VOL}\{}\0001", c.folder)).ok_or_else(|| "нет контейнера".into())
    }
    fn store_add(&mut self, loc: &str, _der: &[u8], prov: &ProvInfo) -> Result<(), String> {
        self.calls.push(format!("add {loc} {}", prov.container));
        if self.fail_add { Err("хранилище занято".into()) } else { Ok(()) }
    }
    fn store_remove(&mut self, loc: &str, thumb: &[u8; 20]) -> Result<(), String> {
        self.calls.push(format!("remove {loc} {:02X}", thumb[0]));
        Ok(())
    }
    fn reg_remove(&mut self, key_path: &str) -> Result<(), String> {
        self.calls.push(format!("regrm {key_path}"));
        Ok(())
    }
    fn export_branch(&mut self, loc_or_key: &str) -> Result<Vec<(String, Vec<u8>)>, String> { Ok(vec![(".reg".into(), format!("fake {loc_or_key}").into_bytes())]) }
}
fn fake(root: &Path) -> Fake { Fake { root: root.into(), calls: vec![], fail_add: false } }

fn zips(root: &Path) -> Vec<String> {
    let mut v: Vec<String> = fs::read_dir(root.join("_RCF").join("backup")).map(|rd| rd.map(|e| e.unwrap().file_name().into_string().unwrap()).collect()).unwrap_or_default();
    v.sort();
    v
}

fn settings(auto_delete: bool) -> Settings { Settings { auto: true, auto_delete, auto_update: false, soon_days: 30 } }

fn daily(root: &Path, s: &Settings, vol: Option<&str>, eff: &mut Fake, revoked: bool) -> (i32, Vec<String>) {
    let mut log = vec![];
    let rc = run_daily_with(s, &mut || Ok(world(root, vec![], vol)), eff, &mut |l| log.push(l.to_string()), &mut |_| revoked, &mut || false);
    (rc, log)
}

#[test]
fn daily_keeps_expired_without_auto_delete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "old.000", "oldname", VALID);
    mk(r, "exp.000", "exp", EXPIRED);
    let mut f = fake(r);
    let (rc, log) = daily(r, &settings(false), Some(VOL), &mut f, false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(r.join("exp.000").is_dir());
    assert!(!r.join("old.000").exists(), "не переименован: {log:#?}");
    assert!(f.calls.iter().any(|c| c.starts_with("add LocalMachine")), "{:?}", f.calls);
    assert!(!f.calls.iter().any(|c| c.starts_with(&format!("add {S1}"))), "в профили не ставим: {:?}", f.calls);
    assert!(!f.calls.iter().any(|c| c.starts_with("remove") || c.starts_with("regrm")), "{:?}", f.calls);
    let z = zips(r);
    assert_eq!(z.len(), 2, "{z:?}");
    assert!(z[0].contains("_install") || z[1].contains("_install"), "{z:?}");
    assert!(z.iter().all(|n| !n.contains("delete")), "{z:?}");
}

#[test]
fn daily_auto_delete_removes_expired() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "exp.000", "exp", EXPIRED);
    let (rc, log) = daily(r, &settings(true), Some(VOL), &mut fake(r), false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(!r.join("exp.000").exists(), "{log:#?}");
    let z = zips(r);
    assert!(z.len() == 1 && z[0].contains("_delete"), "{z:?}");
}

#[test]
fn daily_empty_plans_make_no_zip_and_revoked_kept_without_auto_delete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: VALID, ..Spec::default() });
    let ci = rcf::cert::parse_der(&der).unwrap();
    let (name, folder) = (container_name(&ci, &HashSet::new()), rcf::naming::folder_name(&ci, &HashSet::new()).unwrap());
    mk(r, &folder, &name, VALID);
    let prov = ProvInfo { container: reader_fqcn(r, &name), prov_name: "P".into(), prov_type: 80, key_spec: 1 };
    let installed = vec![StoredCert { cert: scan(r).unwrap()[0].cert.clone().unwrap(), prov: Some(prov) }];
    let mut f = fake(r);
    let mut log = vec![];
    let rc = run_daily_with(&settings(false), &mut || Ok(world(r, installed.clone(), Some(VOL))), &mut f,
        &mut |l| log.push(l.to_string()), &mut |_| true, &mut || false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(f.calls.is_empty(), "{:?}", f.calls);
    assert!(!r.join("_RCF").exists(), "{log:#?}");
    assert!(r.join(&folder).is_dir());
    assert!(log.iter().any(|l| l.contains("Отозван") && l.contains(&folder)), "{log:#?}");
}

#[test]
fn daily_without_volume_skips_install() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "old.000", "oldname", VALID);
    let mut f = fake(r);
    let (rc, log) = daily(r, &settings(false), None, &mut f, false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(!f.calls.iter().any(|c| c.starts_with("add")), "{:?}", f.calls);
    assert!(log.iter().any(|l| l.contains("Установка пропущена")), "{log:#?}");
    assert!(zips(r).iter().all(|n| !n.contains("install")));
}

#[test]
fn daily_without_k_returns_0() {
    let mut f = Fake { root: PathBuf::from(r"Z:\nope"), calls: vec![], fail_add: false };
    let mut log = vec![];
    let rc = run_daily_with(&settings(true), &mut || Err(LoadError::NoK), &mut f, &mut |l| log.push(l.to_string()), &mut |_| false, &mut || false);
    assert_eq!(rc, 0);
    assert!(f.calls.is_empty());
    assert!(log.iter().any(|l| l.contains("K")), "{log:#?}");
}

#[test]
fn daily_installs_once_into_local_machine_and_reports_failure() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: VALID, ..Spec::default() });
    let ci = rcf::cert::parse_der(&der).unwrap();
    let (name, folder) = (container_name(&ci, &HashSet::new()), rcf::naming::folder_name(&ci, &HashSet::new()).unwrap());
    mk(r, &folder, &name, VALID);
    let mut f = fake(r);
    let (rc, log) = daily(r, &settings(false), Some(VOL), &mut f, false);
    assert_eq!(rc, 0, "{log:#?}");
    assert_eq!(f.calls, [format!(r"add LocalMachine {VOL}\{folder}\0001")]);

    let mut f = Fake { fail_add: true, ..fake(r) };
    assert_eq!(daily(r, &settings(false), Some(VOL), &mut f, false).0, 1);
}

#[test]
fn daily_skips_delete_when_world_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "exp.000", "exp", EXPIRED);
    let mut f = fake(r);
    let mut log = vec![];
    let rc = run_daily_with(&settings(true), &mut || Ok(World { incomplete: vec!["профиль Иванов".into()], ..world(r, vec![], Some(VOL)) }),
        &mut f, &mut |l| log.push(l.to_string()), &mut |_| false, &mut || false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(r.join("exp.000").is_dir());
    assert!(f.calls.is_empty(), "{:?}", f.calls);
    assert!(log.iter().any(|l| l.contains("Удаление истёкших и отозванных пропущено") && l.contains("профиль Иванов")), "{log:#?}");
}

#[test]
fn load_errors_other_than_no_k_give_1() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "old.000", "oldname", VALID);
    let other = || Err(LoadError::Other("реестр недоступен".into()));
    let mut log = vec![];
    assert_eq!(run_daily_with(&settings(false), &mut other.clone(), &mut fake(r), &mut |l| log.push(l.to_string()), &mut |_| false, &mut || false), 1);
    assert!(log.iter().any(|l| l.contains("реестр недоступен")), "{log:#?}");
    // первая загрузка удалась, повторная — нет
    let mut n = 0;
    let mut flaky = || { n += 1; if n == 1 { Ok(world(r, vec![], Some(VOL))) } else { Err(LoadError::Other("сбой".into())) } };
    assert_eq!(run_daily_with(&settings(false), &mut flaky, &mut fake(r), &mut |_| {}, &mut |_| false, &mut || false), 1);
    // K пропал посреди запуска — как и при первой загрузке, не ошибка
    let mut n = 0;
    let mut gone = || { n += 1; if n == 1 { Ok(world(r, vec![], Some(VOL))) } else { Err(LoadError::NoK) } };
    assert_eq!(run_daily_with(&settings(false), &mut gone, &mut fake(r), &mut |_| {}, &mut |_| false, &mut || false), 0);
}

#[test]
fn daily_skips_rename_when_world_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "old.000", "oldname", VALID);
    let mut f = fake(r);
    let mut log = vec![];
    let rc = run_daily_with(&settings(false), &mut || Ok(World { incomplete: vec!["профиль Иванов".into()], ..world(r, vec![], Some(VOL)) }),
        &mut f, &mut |l| log.push(l.to_string()), &mut |_| false, &mut || false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(r.join("old.000").is_dir(), "{log:#?}");
    assert!(log.iter().any(|l| l.contains("Переименование пропущено") && l.contains("профиль Иванов")), "{log:#?}");
}

#[test]
fn daily_auto_delete_removes_revoked_with_injected_check() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "rev.000", "rev", VALID);
    let mut f = fake(r);
    let mut log = vec![];
    let mut asked = 0;
    let rc = run_daily_with(&settings(true), &mut || Ok(world(r, vec![], Some(VOL))), &mut f,
        &mut |l| log.push(l.to_string()), &mut |_| { asked += 1; true }, &mut || false);
    assert_eq!(rc, 0, "{log:#?}");
    assert_eq!(asked, 1, "один сертификат — одна проверка");
    assert!(!f.calls.iter().any(|c| c.starts_with("add")), "отозванный не ставим: {:?}", f.calls);
    assert!(scan(r).unwrap().is_empty(), "папка отозванного удалена: {log:#?}");
    assert!(zips(r).iter().any(|z| z.contains("_delete")), "{:?}", zips(r));
}

#[test]
fn daily_revocation_check_stops_on_time_budget() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "rev.000", "rev", VALID);
    let mut log = vec![];
    let mut asked = 0;
    let rc = run_daily_with(&settings(true), &mut || Ok(world(r, vec![], Some(VOL))), &mut fake(r),
        &mut |l| log.push(l.to_string()), &mut |_| { asked += 1; true }, &mut || true);
    assert_eq!(rc, 0, "{log:#?}");
    assert_eq!(asked, 0);
    assert!(log.iter().any(|l| l.contains("проверка отзыва остановлена по времени, проверено 0 из 1")), "{log:#?}");
    assert_eq!(scan(r).unwrap().len(), 1, "не проверенный не удаляется");
}

#[test]
fn daily_deletes_before_rename_and_install() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "exp.000", "exp", EXPIRED);
    mk(r, "old.000", "oldname", VALID);
    let (rc, log) = daily(r, &settings(true), Some(VOL), &mut fake(r), false);
    assert_eq!(rc, 0, "{log:#?}");
    let z = zips(r);
    let pos = |k: &str| log.iter().position(|l| l.starts_with(k)).unwrap_or_else(|| panic!("{k}: {log:#?}"));
    assert!(pos("delete:") < pos("rename:") && pos("rename:") < pos("install:"), "{log:#?}");
    assert_eq!(z.len(), 3, "{z:?}");
}

#[test]
fn daily_rereads_world_after_revocation_check_before_delete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "exp.000", "exp", EXPIRED);
    // за время проверки отзыва к папке привязали продлённый сертификат: папку удалять нельзя
    let mut renewed = scan(r).unwrap()[0].cert.clone().unwrap();
    renewed.thumbprint = [7; 20];
    renewed.not_after = VALID;
    renewed.key_not_after = None;
    let link = StoredCert { cert: renewed, prov: Some(ProvInfo { container: format!(r"{VOL}\exp.000\0001"), prov_name: "P".into(), prov_type: 80, key_spec: 1 }) };
    let mut n = 0;
    let mut load = || { n += 1; Ok(world(r, if n == 1 { vec![] } else { vec![link.clone()] }, Some(VOL))) };
    let mut log = vec![];
    let rc = run_daily_with(&settings(true), &mut load, &mut fake(r), &mut |l| log.push(l.to_string()), &mut |_| false, &mut || false);
    assert_eq!(rc, 0, "{log:#?}");
    assert!(r.join("exp.000").is_dir(), "{log:#?}");
    assert!(log.iter().any(|l| l.contains("exp.000") && l.contains("действующий сертификат")), "{log:#?}");
}

#[test]
fn daily_copied_folder_is_settled_in_one_night() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "abc.000", "oldname", VALID);
    fs::create_dir(r.join("abc-copy")).unwrap();
    for f in FILES { fs::copy(r.join("abc.000").join(f), r.join("abc-copy").join(f)).unwrap(); }
    let mut f = fake(r);
    let (rc, log) = daily(r, &settings(true), Some(VOL), &mut f, false);
    assert_eq!(rc, 0, "{log:#?}");
    assert_eq!(f.calls.len(), 1, "{:?}", f.calls);
    assert!(f.calls[0].starts_with("add LocalMachine"), "{:?}", f.calls);
    let (names, n) = (scan(r).unwrap().iter().map(|c| (c.folder.clone(), c.name.clone())).collect::<HashSet<_>>(), zips(r).len());
    daily(r, &settings(true), Some(VOL), &mut fake(r), false);
    assert_eq!(scan(r).unwrap().iter().map(|c| (c.folder.clone(), c.name.clone())).collect::<HashSet<_>>(), names);
    assert_eq!(zips(r).iter().filter(|z| z.contains("rename")).count(), 1, "{n}: {:?}", zips(r));
}
