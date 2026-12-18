mod common;
use common::{Spec, make_cert};
use rcf::cert::{CertInfo, KeyAlg, parse_der};
use rcf::container::{Container, encode_name_key, read_name_key, reader_fqcn, scan};
use rcf::naming::{container_name, folder_name};
use rcf::ops::*;
use rcf::store::{ProvInfo, StoredCert};
use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};
use time::{OffsetDateTime, macros::datetime};

const NOW: OffsetDateTime = datetime!(2026-12-17 12:00 UTC);
const VALID: OffsetDateTime = datetime!(2028-03-16 0:00 UTC);
const EXPIRED: OffsetDateTime = datetime!(2025-01-01 0:00 UTC);
const VOL: &str = r"FAT12\TESTVOL_X";
const S1: &str = "S-1-5-21-1-1-1-1001";
const S2: &str = "S-1-5-21-1-1-1-1002";
const FILES: [&str; 6] = ["header.key", "name.key", "masks.key", "masks2.key", "primary.key", "primary2.key"];

/// Выдуманный ГОСТ-сертификат с заданным сроком и отпечатком.
fn cert(until: OffsetDateTime, t: u8) -> CertInfo {
    let mut c = parse_der(&make_cert(Spec { not_after: until, ..Spec::default() })).unwrap();
    c.thumbprint = [t; 20];
    c.gost = true;
    c.key_alg = KeyAlg::Gost2012_256;
    c
}

fn cont(root: &Path, folder: &str, name: &str, cert: Option<CertInfo>, complete: bool, from_cer: bool) -> Container {
    Container { dir: root.join(folder), folder: folder.into(), name: name.into(), complete, cert, cert_from_cer: from_cer }
}

fn stored(cert: CertInfo, container: &str) -> StoredCert {
    StoredCert {
        cert,
        prov: Some(ProvInfo { container: container.into(), prov_name: "P".into(), prov_type: 80, key_spec: 1 }),
    }
}

fn world(root: &Path, containers: Vec<Container>, stores: Vec<(&str, Vec<StoredCert>)>) -> World {
    World {
        root: root.into(),
        containers,
        stores: stores.into_iter().map(|(l, v)| (l.to_string(), v)).collect(),
        reg: vec![],
        now: NOW,
        k_volume: Some(VOL.into()),
        profiles: vec![],
        incomplete: vec![],
        revoked: Default::default(),
    }
}

fn uniq(folder: &str) -> String { format!(r"{VOL}\{folder}\0001") }

/// Контейнер на диске: сертификат в header.key после мусора.
fn mk(root: &Path, folder: &str, name: &str, der: &[u8]) {
    let d = root.join(folder);
    fs::create_dir_all(d.join("backup (1)")).unwrap();
    for f in FILES { fs::write(d.join(f), b"x").unwrap(); }
    fs::write(d.join("backup (1)").join("old.key"), b"y").unwrap();
    fs::write(d.join("name.key"), encode_name_key(name).unwrap()).unwrap();
    let mut h = vec![1u8; 10];
    h.extend(der);
    fs::write(d.join("header.key"), h).unwrap();
}

/// Записывающая подделка: ничего настоящего не трогает.
struct Fake {
    root: PathBuf,
    calls: Vec<String>,
    fail_export: Option<&'static str>,
    /// номер вызова store_add (с 1), который вернёт ошибку
    fail_add_at: Option<usize>,
    adds: usize,
    /// unique_name открывает только контейнер «oldname»
    only_old_unique: bool,
}
impl Fake {
    fn new(root: &Path) -> Self {
        Fake { root: root.into(), calls: vec![], fail_export: None, fail_add_at: None, adds: 0, only_old_unique: false }
    }
    fn mutations(&self) -> Vec<&String> { self.calls.iter().filter(|c| !c.starts_with("export")).collect() }
}
impl Effects for Fake {
    fn unique_name(&mut self, fqcn: &str, _t: u32) -> Result<String, String> {
        let name = fqcn.rsplit('\\').next().unwrap();
        if self.only_old_unique && name != "oldname" { return Err("не открыть".into()); }
        scan(&self.root).unwrap().into_iter().find(|c| c.name == name).map(|c| uniq(&c.folder)).ok_or_else(|| "нет контейнера".into())
    }
    fn store_add(&mut self, loc: &str, _der: &[u8], prov: &ProvInfo) -> Result<(), String> {
        self.calls.push(format!("add {loc} {}", prov.container));
        self.adds += 1;
        if self.fail_add_at == Some(self.adds) { return Err("хранилище занято".into()); }
        Ok(())
    }
    fn store_remove(&mut self, loc: &str, thumb: &[u8; 20]) -> Result<(), String> {
        self.calls.push(format!("remove {loc} {:02X}", thumb[0]));
        Ok(())
    }
    fn reg_remove(&mut self, key_path: &str) -> Result<(), String> {
        self.calls.push(format!("regrm {key_path}"));
        Ok(())
    }
    fn export_branch(&mut self, loc_or_key: &str) -> Result<Vec<(String, Vec<u8>)>, String> {
        self.calls.push(format!("export {loc_or_key}"));
        if self.fail_export == Some(loc_or_key) { return Err("куст занят".into()); }
        Ok(vec![(".reg".into(), format!("fake {loc_or_key}").into_bytes()), ("/AB12".into(), b"cert".to_vec())])
    }
}

fn zip_names(p: &Path) -> Vec<String> {
    let z = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    z.file_names().map(|n| n.unwrap().to_string()).collect()
}

fn set_readonly(p: &Path) {
    let mut perm = fs::metadata(p).unwrap().permissions();
    perm.set_readonly(true);
    fs::set_permissions(p, perm).unwrap();
}

#[test]
fn rename_skips_already_named_and_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let c1 = cert(VALID, 1);
    let (good_name, good_folder) = (container_name(&c1, &HashSet::new()), folder_name(&c1, &HashSet::new()).unwrap());
    let w = world(r, vec![
        cont(r, &good_folder, &good_name, Some(c1), true, false),
        cont(r, "inc.000", "inc", Some(cert(datetime!(2029-01-01 0:00 UTC), 2)), false, false),
        cont(r, "exp.000", "exp", Some(cert(EXPIRED, 3)), true, false),
        cont(r, "broken.000", "broken", None, true, false),
        cont(r, "same.000", "same", Some(cert(VALID, 4)), true, false), // тот же человек и дата, что у первого
    ], vec![]);
    let a = plan_rename(&w, &mut |_| {});
    assert_eq!(a.len(), 1, "{a:?}");
    let Action::Rename { dir, new_folder, new_name, old_name } = &a[0] else { panic!("{a:?}") };
    assert_eq!(dir, &r.join("same.000"));
    assert_eq!(old_name, "same");
    assert_eq!(new_name, &format!("{good_name}_2"));
    assert_ne!(new_folder.to_lowercase(), good_folder.to_lowercase());
    assert!(new_folder.len() <= 12);
}

#[test]
fn delete_never_touches_token_certs() {
    let t = tempfile::tempdir().unwrap();
    let w = world(t.path(), vec![], vec![(S1, vec![
        stored(cert(EXPIRED, 1), r"\\.\Aktiv Rutoken lite 0\x"),
        stored(cert(EXPIRED, 2), r"FAT12\OTHERVOL_Y\flash.000\ABCD"), // флешка
        stored(cert(EXPIRED, 3), r"\\.\HDIMAGE\x"),
        StoredCert { cert: cert(EXPIRED, 4), prov: None },
    ])]);
    assert_eq!(plan_delete_expired(&w, &mut |_| {}), vec![]);
}

#[test]
fn delete_removes_orphan_fat12_certs() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let mut rsa = cert(EXPIRED, 4);
    rsa.gost = false;
    let w = world(r, vec![cont(r, "alive.000", "alive", Some(cert(VALID, 9)), true, false)], vec![
        (S1, vec![
            stored(cert(EXPIRED, 1), &reader_fqcn(r, "gone")),
            stored(cert(EXPIRED, 2), &uniq("gone.000")),
            stored(cert(EXPIRED, 3), r"\\.\REGISTRY\gone"),
            stored(rsa, &reader_fqcn(r, "gone")),            // не ГОСТ
            stored(cert(EXPIRED, 5), &reader_fqcn(r, "alive")), // контейнер есть
            stored(cert(EXPIRED, 6), &uniq("alive.000")),
        ]),
        ("LocalMachine", vec![stored(cert(EXPIRED, 1), &reader_fqcn(r, "gone"))]),
    ]);
    let got: HashSet<String> = plan_delete_expired(&w, &mut |_| {}).iter().map(|a| format!("{a:?}")).collect();
    let want: HashSet<String> = [(S1, 1), (S1, 2), (S1, 3), ("LocalMachine", 1)]
        .iter().map(|(l, t)| format!("{:?}", Action::DeleteStoreCert { loc: l.to_string(), thumb: [*t; 20] })).collect();
    assert_eq!(got, want);
}

#[test]
fn delete_keeps_valid() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![
        cont(r, "valid.000", "valid", Some(cert(VALID, 1)), true, false),
        cont(r, "exp.000", "exp", Some(cert(EXPIRED, 2)), true, false),
        cont(r, "cer.000", "cer", Some(cert(EXPIRED, 3)), true, true), // сертификат из .cer не сверен с ключом
        cont(r, "broken.000", "broken", None, true, false),
    ], vec![(S1, vec![
        stored(cert(VALID, 1), &uniq("valid.000")),
        stored(cert(EXPIRED, 2), &uniq("exp.000")),
        stored(cert(VALID, 7), &reader_fqcn(r, "gone")), // ссылка битая, но срок не вышел
    ])]);
    assert_eq!(plan_delete_expired(&w, &mut |_| {}), vec![
        Action::DeleteStoreCert { loc: S1.into(), thumb: [2; 20] },
        Action::DeleteDir { dir: r.join("exp.000") },
    ]);
}

#[test]
fn install_uses_primary_of_duplicates() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![
        cont(r, "f1", "b-name", Some(cert(VALID, 1)), true, false),
        cont(r, "f2", "a-name", Some(cert(VALID, 1)), true, false),
        cont(r, "exp", "exp", Some(cert(EXPIRED, 2)), true, false),
        cont(r, "cer", "cer", Some(cert(VALID, 3)), true, true),
        cont(r, "inc", "inc", Some(cert(VALID, 4)), false, false),
        cont(r, "done", "done", Some(cert(VALID, 5)), true, false),
        cont(r, "tok", "tok", Some(cert(VALID, 6)), true, false),
    ], vec![
        (S1, vec![]),
        (LOCAL_MACHINE, vec![stored(cert(VALID, 5), &uniq("done")), stored(cert(VALID, 6), r"\\.\Aktiv Rutoken lite 0\x")]),
    ]);
    assert_eq!(plan_install(&w), vec![Action::Install { thumb: [1; 20], fqcn: reader_fqcn(r, "a-name") }]);
}

#[test]
fn install_only_into_local_machine() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![
        cont(r, "a.000", "a", Some(cert(VALID, 1)), true, false),
        cont(r, "b.000", "b", Some(cert(VALID, 2)), true, false),
    ], vec![
        // в профилях уже стоит — не важно: ставим один раз на компьютер
        (S1, vec![stored(cert(VALID, 1), &uniq("a.000"))]),
        (S2, vec![]),
        (LOCAL_MACHINE, vec![stored(cert(VALID, 2), &uniq("b.000"))]),
    ]);
    assert_eq!(plan_install(&w), vec![Action::Install { thumb: [1; 20], fqcn: reader_fqcn(r, "a") }]);
    // хранилище компьютера не прочитано — не ставим вслепую
    let unread = World { stores: w.stores.iter().filter(|(l, _)| l != LOCAL_MACHINE).cloned().collect(), ..w.clone() };
    assert_eq!(plan_install(&unread), vec![]);
}

#[test]
fn execute_install_adds_to_local_machine_only() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let w = disk_world(r, &der, vec![(S1, vec![]), (S2, vec![]), (LOCAL_MACHINE, vec![])]);
    let a = plan_install(&w);
    assert_eq!(a.len(), 1, "{a:?}");
    let mut fake = Fake::new(r);
    execute_with(&w, &a, "install", &mut |_| {}, &mut fake).unwrap();
    assert_eq!(fake.calls, vec![format!("export {LOCAL_MACHINE}"), format!("add {LOCAL_MACHINE} {}", uniq("abcd.000"))]);
}

fn disk_world(r: &Path, der: &[u8], stores: Vec<(&str, Vec<StoredCert>)>) -> World {
    mk(r, "abcd.000", "oldname", der);
    let cs = scan(r).unwrap();
    world(r, cs, stores)
}

#[test]
fn execute_rename_rolls_back_folder_on_name_key_error() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let w = disk_world(r, &der, vec![]);
    let a = plan_rename(&w, &mut |_| {});
    assert_eq!(a.len(), 1);
    let nk = r.join("abcd.000").join("name.key");
    // запись запрещена правами: сорвётся уже после переименования папки
    let deny = std::process::Command::new(rcf::winsys::system_dir().join("icacls.exe")).arg(&nk).args(["/deny", "*S-1-1-0:(WD)"]).output().unwrap();
    assert!(deny.status.success());
    let mut fake = Fake::new(r);
    let mut log = vec![];
    let err = execute_with(&w, &a, "names", &mut |s| log.push(s.to_string()), &mut fake).unwrap_err();
    assert!(err.contains("1 ошиб"), "{err}");
    assert_eq!(read_name_key(&fs::read(&nk).unwrap()).as_deref(), Some("oldname"));
    let dirs: Vec<String> = fs::read_dir(r).unwrap().flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    assert_eq!(dirs.len(), 2, "{dirs:?}"); // abcd.000 и _RCF
    assert_eq!(log.iter().filter(|l| l.starts_with("Ошибка")).count(), 1, "{log:?}");
    assert!(log.iter().any(|l| l.contains("name.key не записан") && l.contains("переименование отменено")), "{log:?}");
    assert!(fake.mutations().is_empty());
}

#[test]
fn execute_aborts_when_backup_fails() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let w = disk_world(r, &der, vec![(S1, vec![stored(parse_der(&der).unwrap(), &uniq("abcd.000"))]), (LOCAL_MACHINE, vec![])]);
    fs::write(r.join("_RCF"), b"file, not dir").unwrap();
    let mut a = plan_rename(&w, &mut |_| {});
    a.extend(plan_install(&w));
    assert_eq!(a.len(), 2, "{a:?}");
    let mut fake = Fake::new(r);
    assert!(execute_with(&w, &a, "names", &mut |_| {}, &mut fake).is_err());
    assert!(r.join("abcd.000").is_dir());
    assert_eq!(read_name_key(&fs::read(r.join("abcd.000").join("name.key")).unwrap()).as_deref(), Some("oldname"));
    assert!(fake.mutations().is_empty(), "{:?}", fake.calls);
}

#[test]
fn execute_rename_relinks_and_backs_up() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let ci = parse_der(&der).unwrap();
    let w = disk_world(r, &der, vec![
        (S1, vec![stored(ci.clone(), &uniq("abcd.000"))]),
        (S2, vec![stored(cert(VALID, 9), &uniq("other.000"))]),
    ]);
    let a = plan_rename(&w, &mut |_| {});
    let Action::Rename { new_folder, new_name, .. } = &a[0] else { panic!() };
    let mut fake = Fake::new(r);
    let zip = execute_with(&w, &a, "names", &mut |_| {}, &mut fake).unwrap();
    assert!(!r.join("abcd.000").exists());
    assert_eq!(read_name_key(&fs::read(r.join(new_folder).join("name.key")).unwrap()).as_deref(), Some(new_name.as_str()));
    assert_eq!(fake.calls, vec![format!("export {S1}"), format!("add {S1} {}", uniq(new_folder))]);
    let names = zip_names(&zip);
    for n in ["keys/abcd.000/name.key", "keys/abcd.000/backup (1)/old.key", "reg/0.reg", "reg/0/AB12", "manifest.txt"] {
        assert!(names.iter().any(|x| x == n), "{n} not in {names:?}");
    }
}

#[test]
fn execute_delete_removes_dir_and_cert() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: EXPIRED, ..Spec::default() });
    let mut ci = parse_der(&der).unwrap();
    ci.gost = true;
    let mut w = disk_world(r, &der, vec![(S1, vec![stored(ci.clone(), &uniq("abcd.000"))])]);
    w.containers[0].cert.as_mut().unwrap().gost = true;
    let a = plan_delete_expired(&w, &mut |_| {});
    assert_eq!(a.len(), 2, "{a:?}");
    let mut fake = Fake::new(r);
    let zip = execute_with(&w, &a, "delete", &mut |_| {}, &mut fake).unwrap();
    assert!(!r.join("abcd.000").exists());
    assert_eq!(fake.mutations(), vec![&format!("remove {S1} {:02X}", ci.thumbprint[0])]);
    let names = zip_names(&zip);
    let cer = format!("certs/{}.cer", ci.thumbprint.iter().map(|b| format!("{b:02X}")).collect::<String>());
    for n in ["keys/abcd.000/header.key", "keys/abcd.000/backup (1)/old.key", "reg/0.reg", cer.as_str(), "manifest.txt"] {
        assert!(names.iter().any(|x| x == n), "{n} not in {names:?}");
    }
    let mut m = String::new();
    std::io::Read::read_to_string(&mut zip::ZipArchive::new(fs::File::open(&zip).unwrap()).unwrap().by_name("manifest.txt").unwrap(), &mut m).unwrap();
    assert!(m.starts_with(&describe(&w, &a)) && m.contains(&cer[6..46]) && m.contains(S1), "{m}");
}

#[test]
fn execute_refuses_unplanned_delete() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = disk_world(r, &make_cert(Spec::default()), vec![]);
    let a = vec![Action::DeleteDir { dir: r.join("abcd.000") }];
    let mut fake = Fake::new(r);
    assert!(execute_with(&w, &a, "delete", &mut |_| {}, &mut fake).is_err());
    assert!(r.join("abcd.000").join("header.key").exists());
}

#[test]
fn describe_groups_by_certificate_for_people() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let exp = cert(EXPIRED, 0xAB);
    let ok = cert(VALID, 1);
    let mut w = world(r, vec![
        cont(r, "x.000", "x", Some(exp.clone()), true, false),
        cont(r, "Lebedev2", "Lebedev копия", Some(ok.clone()), true, false),
    ], vec![(S1, vec![]), (S2, vec![]), ("S-1-5-21-9-9-9-9999", vec![]), (LOCAL_MACHINE, vec![])]);
    w.profiles = vec![
        rcf::profiles::Profile { sid: S1.into(), path: r"C:\Users\ivanov".into() },
        rcf::profiles::Profile { sid: S2.into(), path: r"C:\Users\petrova".into() },
    ];
    let a = vec![
        Action::DeleteStoreCert { loc: LOCAL_MACHINE.into(), thumb: [0xAB; 20] },
        Action::DeleteStoreCert { loc: S1.into(), thumb: [0xAB; 20] },
        Action::DeleteStoreCert { loc: S2.into(), thumb: [0xAB; 20] },
        Action::DeleteDir { dir: r.join("x.000") },
        Action::Rename { dir: r.join("Lebedev2"), new_folder: "Lebe2-280316".into(), new_name: "Primerov_IP_do_16.03.2028".into(), old_name: "Lebedev копия".into() },
        Action::Install { thumb: [1; 20], fqcn: "f".into() },
        Action::DeleteStoreCert { loc: "S-1-5-21-9-9-9-9999".into(), thumb: [0x5C; 20] }, // сирота: владельца не знаем
    ];
    let d = describe(&w, &a);
    let groups: Vec<&str> = d.split("\n\n").collect();
    assert_eq!(groups.len(), 3, "{d}");
    // владелец: фамилия и инициалы, организация, срок; строки действий с отступом
    assert!(groups[0].starts_with("Примеров И. П., ООО \"Ромашка\" — до 01.01.2025\n"), "{d}");
    assert!(groups[0].contains("   удалить сертификат у 2 пользователей: ivanov, petrova"), "{d}");
    assert!(groups[0].contains("   удалить сертификат из «Локального компьютера»"), "{d}");
    assert!(groups[0].contains(&format!("   удалить папку {}", r.join("x.000").display())), "{d}");
    assert!(groups[1].contains("   Lebedev2 → Lebe2-280316 (контейнер: Primerov_IP_do_16.03.2028)"), "{d}");
    assert!(groups[1].contains("   установить на компьютер (для всех пользователей)"), "{d}");
    // сирота: короткий хвост отпечатка; профиль без папки — SID
    assert!(groups[2].starts_with("Сертификат 5C5C5C5C…"), "{d}");
    assert!(groups[2].contains("у пользователя S-1-5-21-9-9-9-9999"), "{d}");
    // ни полных отпечатков, ни SID известных профилей
    assert!(!d.contains(&"AB".repeat(20)) && !d.contains(S1), "{d}");

    // для manifest.txt: тот же текст и машинный раздел в конце
    let m = describe_manifest(&w, &a);
    assert!(m.starts_with(&d), "{m}");
    assert!(m.contains(&"AB".repeat(20)) && m.contains(S1) && m.contains("Локальный компьютер"), "{m}");
}

#[test]
fn rename_logs_when_folder_names_exhausted() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let c = cert(VALID, 1);
    let mut taken = HashSet::new();
    while let Some(f) = folder_name(&c, &taken) { taken.insert(f); }
    let mut cs: Vec<Container> = taken.iter().map(|f| cont(r, f, f, None, true, false)).collect();
    cs.push(cont(r, "x.000", "x", Some(c), true, false));
    let w = world(r, cs, vec![]);
    let mut log = vec![];
    assert_eq!(plan_rename(&w, &mut |s| log.push(s.to_string())), vec![]);
    assert!(log.iter().any(|l| l.contains("x.000")), "{log:?}");
}

#[test]
fn execute_delete_same_cert_in_many_stores() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: EXPIRED, ..Spec::default() });
    let ci = parse_der(&der).unwrap();
    let st = || vec![stored(ci.clone(), &uniq("abcd.000"))];
    let w = disk_world(r, &der, vec![(S1, st()), (S2, st()), ("LocalMachine", st())]);
    let a = plan_delete_expired(&w, &mut |_| {});
    assert_eq!(a.len(), 4, "{a:?}");
    let mut fake = Fake::new(r);
    execute_with(&w, &a, "delete", &mut |_| {}, &mut fake).unwrap();
    assert_eq!(fake.mutations().len(), 3, "{:?}", fake.calls);
    assert!(!r.join("abcd.000").exists());
}

#[test]
fn execute_rename_skips_when_store_not_backed() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let w = disk_world(r, &der, vec![(S1, vec![stored(parse_der(&der).unwrap(), &uniq("abcd.000"))])]);
    let a = plan_rename(&w, &mut |_| {});
    let mut fake = Fake::new(r);
    fake.fail_export = Some(S1);
    assert!(execute_with(&w, &a, "names", &mut |_| {}, &mut fake).is_err());
    assert!(r.join("abcd.000").join("name.key").exists());
    assert_eq!(read_name_key(&fs::read(r.join("abcd.000").join("name.key")).unwrap()).as_deref(), Some("oldname"));
    assert!(fake.mutations().is_empty());
}

#[test]
fn execute_rename_refuses_when_unique_does_not_match() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    // ссылка на ту же папку, но КриптоПро даёт другое уникальное имя (другие 4 знака)
    let w = disk_world(r, &der, vec![(S1, vec![stored(parse_der(&der).unwrap(), &format!(r"{VOL}\abcd.000\9999"))])]);
    let a = plan_rename(&w, &mut |_| {});
    let mut fake = Fake::new(r);
    assert!(execute_with(&w, &a, "names", &mut |_| {}, &mut fake).is_err());
    assert_eq!(read_name_key(&fs::read(r.join("abcd.000").join("name.key")).unwrap()).as_deref(), Some("oldname"));
    assert!(fake.mutations().is_empty());
}

#[test]
fn execute_delete_rechecks_header_on_disk() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: EXPIRED, ..Spec::default() });
    let w = disk_world(r, &der, vec![]);
    let a = plan_delete_expired(&w, &mut |_| {});
    assert_eq!(a, vec![Action::DeleteDir { dir: r.join("abcd.000") }]);
    // после плана в папку положили другой (действующий) ключ
    let mut h = vec![1u8; 10];
    h.extend(make_cert(Spec::default()));
    fs::write(r.join("abcd.000").join("header.key"), h).unwrap();
    assert!(execute_with(&w, &a, "delete", &mut |_| {}, &mut Fake::new(r)).is_err());
    assert!(r.join("abcd.000").is_dir());
}

#[test]
fn execute_refuses_ambiguous_name() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    mk(r, "one.000", "same", &der);
    mk(r, "two.000", "same", &der);
    let w = world(r, scan(r).unwrap(), vec![(S1, vec![])]);
    let a = vec![Action::Install { thumb: parse_der(&der).unwrap().thumbprint, fqcn: reader_fqcn(r, "same") }];
    let mut fake = Fake::new(r);
    assert!(execute_with(&w, &a, "install", &mut |_| {}, &mut fake).is_err());
    assert!(fake.mutations().is_empty());
}

#[test]
fn execute_rename_undoes_when_store_add_fails() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let ci = parse_der(&der).unwrap();
    let w = disk_world(r, &der, vec![(S1, vec![stored(ci.clone(), &uniq("abcd.000"))]), (S2, vec![stored(ci, &uniq("abcd.000"))])]);
    let a = plan_rename(&w, &mut |_| {});
    let Action::Rename { new_folder, .. } = &a[0] else { panic!() };
    let mut fake = Fake::new(r);
    fake.fail_add_at = Some(2);
    assert!(execute_with(&w, &a, "names", &mut |_| {}, &mut fake).is_err());
    assert_eq!(fake.mutations(), vec![
        &format!("add {S1} {}", uniq(new_folder)),
        &format!("add {S2} {}", uniq(new_folder)),
        &format!("add {S1} {}", uniq("abcd.000")), // возвращена старая привязка
    ]);
    assert_eq!(read_name_key(&fs::read(r.join("abcd.000").join("name.key")).unwrap()).as_deref(), Some("oldname"));
    assert!(!r.join(new_folder).exists());
}

#[test]
fn execute_rename_undoes_when_new_unique_fails() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let w = disk_world(r, &der, vec![(S1, vec![stored(parse_der(&der).unwrap(), &uniq("abcd.000"))])]);
    let a = plan_rename(&w, &mut |_| {});
    let mut fake = Fake::new(r);
    fake.only_old_unique = true;
    let mut log = vec![];
    assert!(execute_with(&w, &a, "names", &mut |s| log.push(s.to_string()), &mut fake).is_err());
    assert_eq!(read_name_key(&fs::read(r.join("abcd.000").join("name.key")).unwrap()).as_deref(), Some("oldname"));
    assert!(log.iter().any(|l| l.contains("переименование отменено")), "{log:?}");
    assert!(fake.mutations().is_empty());
}

#[test]
fn execute_install_skips_foreign_copy() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    let ci = parse_der(&der).unwrap();
    let w = disk_world(r, &der, vec![(LOCAL_MACHINE, vec![stored(ci.clone(), r"\\.\Aktiv Rutoken lite 0\x")])]);
    assert_eq!(plan_install(&w), vec![]);
    let a = vec![Action::Install { thumb: ci.thumbprint, fqcn: reader_fqcn(r, "oldname") }];
    let mut fake = Fake::new(r);
    let mut log = vec![];
    execute_with(&w, &a, "install", &mut |s| log.push(s.to_string()), &mut fake).unwrap();
    assert!(fake.mutations().is_empty(), "{:?}", fake.calls);
    assert!(log.iter().any(|l| l.contains("другом носителе")), "{log:?}");
}

#[test]
fn install_keeps_existing_registry_link() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let mut w = world(r, vec![cont(r, "k.000", "k", Some(cert(VALID, 1)), true, false)],
        vec![(LOCAL_MACHINE, vec![stored(cert(VALID, 1), r"\\.\REGISTRY\r1")])]);
    assert_eq!(plan_install(&w).len(), 1); // контейнера в реестре уже нет — ставим на K
    w.reg = vec![rcf::cpreg::RegContainer { key_path: r"HKLM\SOFTWARE\Crypto Pro\Settings\Keys\r1".into(), name: "r1".into(), cert: None }];
    assert_eq!(plan_install(&w), vec![]);
}

#[test]
fn delete_keeps_folder_linked_to_renewed_cert() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    // в header.key — истёкший сертификат, но к этой же папке привязан продлённый (другой отпечаток)
    let w = world(r, vec![cont(r, "exp.000", "exp", Some(cert(EXPIRED, 2)), true, false)], vec![(S1, vec![
        stored(cert(EXPIRED, 2), &uniq("exp.000")),
        stored(cert(VALID, 7), &uniq("exp.000")),
    ])]);
    let mut log = vec![];
    assert_eq!(plan_delete_expired(&w, &mut |s| log.push(s.to_string())), vec![Action::DeleteStoreCert { loc: S1.into(), thumb: [2; 20] }]);
    assert!(log.iter().any(|l| l.contains("exp.000") && l.contains("действующий сертификат") && l.contains(&"07".repeat(20))), "{log:?}");
}

#[test]
fn execute_delete_dir_rechecks_valid_link() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: EXPIRED, ..Spec::default() });
    let w = disk_world(r, &der, vec![(S1, vec![stored(cert(VALID, 7), &uniq("abcd.000"))])]);
    let a = vec![Action::DeleteDir { dir: r.join("abcd.000") }];
    let mut log = vec![];
    assert!(execute_with(&w, &a, "delete", &mut |s| log.push(s.to_string()), &mut Fake::new(r)).is_err());
    assert!(r.join("abcd.000").is_dir());
    assert!(log.iter().any(|l| l.contains("действующий сертификат")), "{log:?}");
}

fn revoked(w: World, t: &[u8]) -> World { World { revoked: t.iter().map(|&b| [b; 20]).collect(), ..w } }

#[test]
fn revoked_on_k_deletes_dir_and_store_certs() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![cont(r, "rev.000", "rev", Some(cert(VALID, 3)), true, false)], vec![
        (S1, vec![stored(cert(VALID, 3), &uniq("rev.000"))]),
        (LOCAL_MACHINE, vec![stored(cert(VALID, 3), &reader_fqcn(r, "rev"))]),
    ]);
    // отзыв не подтверждён (Good/Unknown) — ничего
    assert_eq!(plan_delete_expired(&w, &mut |_| {}), vec![]);
    assert_eq!(plan_install(&revoked(w.clone(), &[3])), vec![], "отозванный не ставим");
    assert_eq!(plan_delete_expired(&revoked(w, &[3]), &mut |_| {}), vec![
        Action::DeleteStoreCert { loc: S1.into(), thumb: [3; 20] },
        Action::DeleteStoreCert { loc: LOCAL_MACHINE.into(), thumb: [3; 20] },
        Action::DeleteDir { dir: r.join("rev.000") },
    ]);
}

#[test]
fn revoked_without_k_folder_and_foreign_untouched() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = revoked(world(r, vec![], vec![(S1, vec![
        stored(cert(VALID, 4), &reader_fqcn(r, "gone")),
        stored(cert(VALID, 5), r"\\.\Aktiv Rutoken lite 0\x"),
        stored(cert(VALID, 6), r"\\.\HDIMAGE\x"),
    ])]), &[4, 5, 6]);
    assert_eq!(plan_delete_expired(&w, &mut |_| {}), vec![Action::DeleteStoreCert { loc: S1.into(), thumb: [4; 20] }]);
}

#[test]
fn revoked_folder_kept_when_valid_unrevoked_cert_links_to_it() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![cont(r, "rev.000", "rev", Some(cert(VALID, 3)), true, false)], vec![(S1, vec![
        stored(cert(VALID, 3), &uniq("rev.000")),
        stored(cert(VALID, 7), &uniq("rev.000")), // продлённый на тот же ключ
    ])]);
    let mut log = vec![];
    assert_eq!(plan_delete_expired(&revoked(w.clone(), &[3]), &mut |s| log.push(s.to_string())),
        vec![Action::DeleteStoreCert { loc: S1.into(), thumb: [3; 20] }]);
    assert!(log.iter().any(|l| l.contains("rev.000")), "{log:?}");
    // продлённый тоже отозван — папку можно
    assert_eq!(plan_delete_expired(&revoked(w, &[3, 7]), &mut |_| {}).len(), 3);
}

#[test]
fn execute_deletes_revoked_only_when_in_set() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: VALID, ..Spec::default() });
    let ci = parse_der(&der).unwrap();
    let w = disk_world(r, &der, vec![(S1, vec![stored(ci.clone(), &uniq("abcd.000"))])]);
    let rw = World { revoked: [ci.thumbprint].into(), ..w.clone() };
    let a = plan_delete_expired(&rw, &mut |_| {});
    assert_eq!(a.len(), 2, "{a:?}");
    assert!(describe(&rw, &a).lines().next().unwrap().contains("отозван"), "{}", describe(&rw, &a));
    // без отпечатка в наборе перепроверка не пропускает
    assert!(execute_with(&w, &a, "delete", &mut |_| {}, &mut Fake::new(r)).is_err());
    assert!(r.join("abcd.000").is_dir());
    let mut fake = Fake::new(r);
    execute_with(&rw, &a, "delete", &mut |_| {}, &mut fake).unwrap();
    assert!(!r.join("abcd.000").exists());
    assert_eq!(fake.mutations(), vec![&format!("remove {S1} {:02X}", ci.thumbprint[0])]);
}

#[test]
fn revocation_candidates_skip_expired_foreign_and_duplicates() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![
        cont(r, "a.000", "a", Some(cert(VALID, 1)), true, false),
        cont(r, "b.000", "b", Some(cert(EXPIRED, 2)), true, false),
    ], vec![
        (S1, vec![stored(cert(VALID, 1), &uniq("a.000")), stored(cert(VALID, 4), &reader_fqcn(r, "gone")),
                  stored(cert(VALID, 5), r"\\.\HDIMAGE\x")]),
        (LOCAL_MACHINE, vec![stored(cert(VALID, 4), &reader_fqcn(r, "gone"))]),
    ]);
    let got: Vec<u8> = revocation_candidates(&w).iter().map(|c| c.thumbprint[0]).collect();
    assert_eq!(got, vec![1, 4]);
    let mut w = w;
    let mut asked = vec![];
    assert_eq!(mark_revoked(&mut w, &mut |der| { asked.push(der.len()); asked.len() == 2 }, &mut || false), (2, 2));
    assert_eq!(asked.len(), 2);
    assert_eq!(w.revoked, [[4u8; 20]].into());
    // время вышло после первого: второй не проверяется и остаётся «не проверен»
    let mut w2 = World { revoked: Default::default(), ..w };
    let mut ticks = 0;
    assert_eq!(mark_revoked(&mut w2, &mut |_| true, &mut || { ticks += 1; ticks > 1 }), (1, 2));
    assert_eq!(w2.revoked, [[1u8; 20]].into());
}

/// Папка, скопированная в Проводнике: то же содержимое, то же имя в name.key.
fn copy_folder(r: &Path, from: &str, to: &str) {
    fs::create_dir(r.join(to)).unwrap();
    for f in FILES { fs::copy(r.join(from).join(f), r.join(to).join(f)).unwrap(); }
}

#[test]
fn rename_separates_folder_copied_in_explorer() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec::default());
    mk(r, "abc.000", "oldname", &der);
    copy_folder(r, "abc.000", "abc-copy");
    let w = world(r, scan(r).unwrap(), vec![(LOCAL_MACHINE, vec![])]);
    let mut fake = Fake::new(r);
    execute_with(&w, &plan_rename(&w, &mut |_| {}), "names", &mut |_| {}, &mut fake).unwrap();
    let w = world(r, scan(r).unwrap(), vec![(LOCAL_MACHINE, vec![])]);
    assert_eq!(w.containers.len(), 2);
    assert_ne!(w.containers[0].name, w.containers[1].name);
    assert_eq!(plan_rename(&w, &mut |_| {}), vec![], "со второго раза переименовывать нечего");
    execute_with(&w, &plan_install(&w), "install", &mut |_| {}, &mut fake).unwrap();
    assert_eq!(fake.mutations().len(), 1, "{:?}", fake.calls);
}

#[test]
fn rename_keeps_linked_original_and_moves_its_copy() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let c = cert(VALID, 1);
    let (name, folder) = (container_name(&c, &HashSet::new()), folder_name(&c, &HashSet::new()).unwrap());
    // копия раньше по списку, но ссылка из хранилища ведёт на оригинал: имя остаётся ему
    let w = world(r, vec![
        cont(r, "A-copy", &name, Some(c.clone()), true, false),
        cont(r, &folder, &name, Some(c.clone()), true, false),
    ], vec![(LOCAL_MACHINE, vec![stored(c, &uniq(&folder))])]);
    let mut log = vec![];
    let a = plan_rename(&w, &mut |s| log.push(s.to_string()));
    assert_eq!(a.len(), 1, "{a:?}");
    assert!(matches!(&a[0], Action::Rename { dir, new_name, .. } if *dir == r.join("A-copy") && *new_name == format!("{name}_2")), "{a:?}");
}

#[test]
fn shared_name_with_links_is_skipped_in_plan() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let (d1, d2) = (make_cert(Spec::default()), make_cert(Spec { not_after: VALID, ..Spec::default() }));
    mk(r, "one.000", "same", &d1);
    mk(r, "two.000", "same", &d2);
    // ссылка по дружественному имени: чья она — не понять
    let w = world(r, scan(r).unwrap(), vec![(S1, vec![stored(parse_der(&d2).unwrap(), &reader_fqcn(r, "same"))]), (LOCAL_MACHINE, vec![])]);
    let mut log = vec![];
    assert_eq!(plan_rename(&w, &mut |s| log.push(s.to_string())), vec![]);
    assert!(log.iter().any(|l| l.contains("one.000") && l.contains("носят несколько папок")), "{log:?}");
    assert_eq!(plan_install(&w), vec![], "имя не развести — КриптоПро откроет неизвестно какую папку");
    // и перед выполнением проверка стоит сама по себе
    let a = vec![Action::Rename { dir: r.join("one.000"), new_folder: "One-280316".into(), new_name: "One".into(), old_name: "same".into() }];
    let mut fake = Fake::new(r);
    assert!(execute_with(&w, &a, "names", &mut |_| {}, &mut fake).is_err());
    assert!(r.join("one.000").is_dir() && r.join("two.000").is_dir());
    assert!(fake.mutations().is_empty(), "{:?}", fake.calls);
}

#[test]
fn install_of_copied_folder_waits_for_names() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let c = cert(VALID, 1);
    let w = world(r, vec![
        cont(r, "a.000", "same", Some(c.clone()), true, false),
        cont(r, "b.000", "same", Some(c), true, false),
    ], vec![(LOCAL_MACHINE, vec![])]);
    // имена разведёт «Привести имена» — установка обещана; при неполном снимке имён не будет — и установки тоже
    assert_eq!(plan_install(&w).len(), 1);
    assert_eq!(plan_install(&World { incomplete: vec!["профиль".into()], ..w }), vec![]);
}

#[test]
fn rename_skips_folder_linked_to_renewed_cert() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![cont(r, "k.000", "k", Some(cert(VALID, 1)), true, false)], vec![(S1, vec![stored(cert(VALID, 7), &uniq("k.000"))])]);
    let mut log = vec![];
    assert_eq!(plan_rename(&w, &mut |s| log.push(s.to_string())), vec![]);
    assert!(log.iter().any(|l| l.contains("k.000") && l.contains("другой сертификат")), "{log:?}");
}

fn reg_container(name: &str, c: CertInfo) -> rcf::cpreg::RegContainer {
    rcf::cpreg::RegContainer { key_path: format!(r"HKLM\SOFTWARE\Crypto Pro\Settings\Users\{S1}\Keys\{name}"), name: name.into(), cert: Some(c) }
}

#[test]
fn delete_keeps_registry_container_linked_to_renewed_cert() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    // дружественная и уникальная форма ссылки на контейнер в реестре
    for link in [r"\\.\REGISTRY\RegKey", r"REGISTRY\\regkey"] {
        let mut w = world(r, vec![], vec![(S1, vec![stored(cert(VALID, 7), link)])]);
        w.reg = vec![reg_container("regkey", cert(EXPIRED, 2)), reg_container("other", cert(EXPIRED, 3))];
        let mut log = vec![];
        assert_eq!(plan_delete_expired(&w, &mut |s| log.push(s.to_string())), vec![Action::DeleteRegContainer { key_path: w.reg[1].key_path.clone() }]);
        assert!(log.iter().any(|l| l.contains("regkey") && l.contains("действующий сертификат")), "{log:?}");
        // перепроверка перед удалением
        let mut fake = Fake::new(r);
        assert!(execute_with(&w, &[Action::DeleteRegContainer { key_path: w.reg[0].key_path.clone() }], "delete", &mut |_| {}, &mut fake).is_err());
        assert!(fake.mutations().is_empty(), "{:?}", fake.calls);
    }
}

#[test]
fn keys_stay_while_some_profile_is_unread() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = make_cert(Spec { not_after: EXPIRED, ..Spec::default() });
    let mut w = disk_world(r, &der, vec![(S1, vec![stored(parse_der(&der).unwrap(), &uniq("abcd.000"))])]);
    w.reg = vec![reg_container("regkey", cert(EXPIRED, 2))];
    w.incomplete = vec!["профиль Иванов".into()];
    let mut log = vec![];
    let a = plan_delete_expired(&w, &mut |s| log.push(s.to_string()));
    assert!(matches!(&a[..], [Action::DeleteStoreCert { .. }]), "только сертификат из прочитанного хранилища: {a:?}");
    assert!(log.iter().any(|l| l.contains("abcd.000") && l.contains("профиль Иванов")), "{log:?}");
    let keys = [Action::DeleteDir { dir: r.join("abcd.000") }, Action::DeleteRegContainer { key_path: w.reg[0].key_path.clone() }];
    let mut fake = Fake::new(r);
    assert!(execute_with(&w, &keys, "delete", &mut |_| {}, &mut fake).unwrap_err().contains("2 ошиб"));
    assert!(r.join("abcd.000").is_dir() && fake.mutations().is_empty());
}

#[test]
fn busy_folder_does_not_block_others() {
    use std::os::windows::fs::OpenOptionsExt;
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let der = || make_cert(Spec { not_after: EXPIRED, ..Spec::default() });
    mk(r, "a.000", "a", &der());
    mk(r, "b.000", "b", &der());
    let hold = fs::OpenOptions::new().read(true).share_mode(0).open(r.join("b.000").join("masks.key")).unwrap();
    let w = world(r, scan(r).unwrap(), vec![]);
    let a = plan_delete_expired(&w, &mut |_| {});
    let mut log = vec![];
    let e = execute_with(&w, &a, "delete", &mut |s| log.push(s.to_string()), &mut Fake::new(r)).unwrap_err();
    assert!(e.contains("1 ошиб"), "{e}");
    assert!(!r.join("a.000").exists() && r.join("b.000").is_dir());
    assert!(log.iter().any(|l| l.contains("Ошибка") && l.contains("masks.key")), "{log:?}");
    // осталась только занятая: ничего не делается, и пустой копии нет
    let zips = || fs::read_dir(r.join("_RCF").join("backup")).unwrap().count();
    assert_eq!(zips(), 1);
    let w = world(r, scan(r).unwrap(), vec![]);
    assert!(execute_with(&w, &plan_delete_expired(&w, &mut |_| {}), "delete", &mut |_| {}, &mut Fake::new(r)).unwrap_err().contains("ничего не менялось"));
    assert_eq!(zips(), 1);
    drop(hold);
}

#[test]
fn rename_leaves_correct_original_and_names_only_the_copy() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let c = cert(VALID, 1);
    let (name, folder) = (container_name(&c, &HashSet::new()), folder_name(&c, &HashSet::new()).unwrap());
    let w = world(r, vec![
        cont(r, &folder, &name, Some(c.clone()), true, false),
        cont(r, "z-copy", &name, Some(c), true, false),
    ], vec![(LOCAL_MACHINE, vec![])]);
    let a = plan_rename(&w, &mut |_| {});
    assert!(matches!(&a[..], [Action::Rename { dir, .. }] if *dir == r.join("z-copy")), "{a:?}");
}

/// Чья ссылка, по непривычной записи не понять — но удалить ключ под действующим сертификатом нельзя.
#[test]
fn unusual_links_still_protect_the_key() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let dead = || cert(EXPIRED, 2);
    for link in ["KeyName", r"\\.\FAT12_K\FAT12\1234_LABEL\k.000\0001", r"FAT12\1234_OLDLABEL\K.000\0001", r"HDIMAGE\\KeyName"] {
        let w = world(r, vec![cont(r, "k.000", "keyname", Some(dead()), true, false)], vec![(S1, vec![stored(cert(VALID, 7), link)])]);
        let mut log = vec![];
        assert_eq!(plan_delete_expired(&w, &mut |s| log.push(s.to_string())), vec![], "{link}");
        assert!(log.iter().any(|l| l.contains("действующий сертификат")), "{log:?}");
    }
    let mut w = world(r, vec![], vec![(S1, vec![stored(cert(VALID, 7), "RegKey")])]);
    w.reg = vec![reg_container("regkey", dead())];
    assert_eq!(plan_delete_expired(&w, &mut |_| {}), vec![]);
    // имя без указания диска: перевести такую ссылку нечем — не переименовываем
    let w = world(r, vec![cont(r, "k.000", "keyname", Some(cert(VALID, 1)), true, false)], vec![(S1, vec![stored(cert(VALID, 1), "KeyName")])]);
    let mut log = vec![];
    assert_eq!(plan_rename(&w, &mut |s| log.push(s.to_string())), vec![]);
    assert!(log.iter().any(|l| l.contains("k.000") && l.contains("без указания диска")), "{log:?}");
}

#[test]
fn expired_store_cert_goes_with_its_registry_container() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let mut w = world(r, vec![], vec![(S1, vec![stored(cert(EXPIRED, 2), r"REGISTRY\\regkey")])]);
    w.reg = vec![reg_container("regkey", cert(EXPIRED, 2))];
    let a = plan_delete_expired(&w, &mut |_| {});
    assert!(matches!(&a[..], [Action::DeleteStoreCert { .. }, Action::DeleteRegContainer { .. }]), "{a:?}");
}

#[test]
fn busy_folder_is_not_deleted_in_part() {
    use std::os::windows::fs::OpenOptionsExt;
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "a.000", "a", &make_cert(Spec { not_after: EXPIRED, ..Spec::default() }));
    // открыт на чтение, как антивирусом: в копию попадёт, но удалить нельзя
    let hold = fs::OpenOptions::new().read(true).share_mode(1).open(r.join("a.000").join("masks.key")).unwrap();
    let w = world(r, scan(r).unwrap(), vec![]);
    let a = plan_delete_expired(&w, &mut |_| {});
    assert!(execute_with(&w, &a, "delete", &mut |_| {}, &mut Fake::new(r)).is_err());
    for f in FILES { assert!(r.join("a.000").join(f).is_file(), "{f}"); }
    drop(hold);
    execute_with(&w, &a, "delete", &mut |_| {}, &mut Fake::new(r)).unwrap();
    assert!(!r.join("a.000").exists());
    assert_eq!(fs::read_dir(r.join("_RCF").join("tmp")).unwrap().count(), 0);
}

#[test]
fn rename_writes_readonly_name_key() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "a.000", "a", &make_cert(Spec::default()));
    set_readonly(&r.join("a.000").join("name.key"));
    let w = world(r, scan(r).unwrap(), vec![]);
    execute_with(&w, &plan_rename(&w, &mut |_| {}), "names", &mut |_| {}, &mut Fake::new(r)).unwrap();
    assert_eq!(plan_rename(&world(r, scan(r).unwrap(), vec![]), &mut |_| {}), vec![]);
}

#[test]
fn install_of_key_cryptopro_cannot_open_makes_no_zip() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "a.000", "a", &make_cert(Spec::default()));
    let w = world(r, scan(r).unwrap(), vec![(LOCAL_MACHINE, vec![])]);
    let mut fake = Fake::new(r);
    fake.only_old_unique = true;
    assert!(execute_with(&w, &plan_install(&w), "install", &mut |_| {}, &mut fake).unwrap_err().contains("ничего не менялось"));
    assert!(!r.join("_RCF").exists());
}

/// Действует хоть один из двух сертификатов контейнера — ключ остаётся, в плане и перед самим удалением.
#[test]
fn second_cert_in_header_protects_the_key() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let (dead, live) = (make_cert(Spec { not_after: EXPIRED, ..Spec::default() }), make_cert(Spec { not_after: VALID, ..Spec::default() }));
    for (folder, a, b) in [("a.000", &dead, &live), ("b.000", &live, &dead)] {
        mk(r, folder, folder, a);
        let h = r.join(folder).join("header.key");
        fs::write(&h, [fs::read(&h).unwrap(), b.clone()].concat()).unwrap();
    }
    let mut w = world(r, scan(r).unwrap(), vec![]);
    // действующий ещё и отозван — лишние обе папки
    w.revoked = [parse_der(&live).unwrap().thumbprint].into();
    assert_eq!(plan_delete_expired(&w, &mut |_| {}).len(), 2);
    w.revoked.clear();
    assert_eq!(plan_delete_expired(&w, &mut |_| {}), vec![]);
    let a = [Action::DeleteDir { dir: r.join("a.000") }];
    assert!(execute_with(&w, &a, "delete", &mut |_| {}, &mut Fake::new(r)).is_err());
    assert!(r.join("a.000").is_dir());
}

#[test]
fn key_with_unreadable_name_is_not_deleted() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    mk(r, "a.000", "a", &make_cert(Spec { not_after: EXPIRED, ..Spec::default() }));
    fs::write(r.join("a.000").join("name.key"), b"?").unwrap();
    // ссылка есть, но по имени её не узнать
    let w = world(r, scan(r).unwrap(), vec![(S1, vec![stored(cert(VALID, 7), &reader_fqcn(r, "a"))])]);
    let mut log = vec![];
    assert_eq!(plan_delete_expired(&w, &mut |s| log.push(s.to_string())), vec![]);
    assert!(log.iter().any(|l| l.contains("a.000") && l.contains("имя")), "{log:?}");
}
