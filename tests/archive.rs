mod common;
use common::{Spec, make_cert};
use rcf::archive::*;
use rcf::cert::parse_der;
use rcf::container::{encode_name_key, read_name_key, scan};
use rcf::ops::*;
use rcf::store::{ProvInfo, StoredCert};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use time::{OffsetDateTime, macros::datetime};

const NOW: OffsetDateTime = datetime!(2026-12-17 12:00 UTC);
const VALID: OffsetDateTime = datetime!(2028-03-16 0:00 UTC);
const EXPIRED: OffsetDateTime = datetime!(2025-01-01 0:00 UTC);
const FILES: [&str; 6] = ["header.key", "name.key", "masks.key", "masks2.key", "primary.key", "primary2.key"];

fn der(until: OffsetDateTime) -> Vec<u8> { make_cert(Spec { not_after: until, ..Spec::default() }) }

/// Контейнер в `parent/folder`: сертификат в header.key после мусора, рядом `backup (1)`.
fn mk(parent: &Path, folder: &str, der: &[u8], complete: bool) -> PathBuf {
    let d = parent.join(folder);
    fs::create_dir_all(d.join("backup (1)")).unwrap();
    for f in FILES { fs::write(d.join(f), b"x").unwrap(); }
    if !complete { fs::remove_file(d.join("primary.key")).unwrap(); }
    fs::write(d.join("backup (1)").join("old.key"), b"y").unwrap();
    fs::write(d.join("name.key"), encode_name_key("recv").unwrap()).unwrap();
    let mut h = vec![1u8; 10];
    h.extend(der);
    fs::write(d.join("header.key"), h).unwrap();
    d
}

fn world(root: &Path, stores: Vec<(&str, Vec<StoredCert>)>) -> World {
    World {
        root: root.into(),
        containers: scan(root).unwrap(),
        stores: stores.into_iter().map(|(l, v)| (l.to_string(), v)).collect(),
        reg: vec![],
        now: NOW,
        k_volume: Some(r"FAT12\TESTVOL_X".into()),
        profiles: vec![],
        incomplete: vec![],
        revoked: Default::default(),
    }
}

struct Fake { root: PathBuf, calls: Vec<String>, fail_add: bool }
impl Effects for Fake {
    fn unique_name(&mut self, fqcn: &str, _t: u32) -> Result<String, String> {
        let name = fqcn.rsplit('\\').next().unwrap();
        scan(&self.root).unwrap().into_iter().find(|c| c.name == name)
            .map(|c| format!(r"FAT12\TESTVOL_X\{}\0001", c.folder)).ok_or_else(|| "нет контейнера".into())
    }
    fn store_add(&mut self, loc: &str, _der: &[u8], prov: &ProvInfo) -> Result<(), String> {
        self.calls.push(format!("add {loc} {}", prov.container));
        if self.fail_add { return Err("хранилище занято".into()); }
        Ok(())
    }
    fn store_remove(&mut self, loc: &str, _t: &[u8; 20]) -> Result<(), String> { self.calls.push(format!("remove {loc}")); Ok(()) }
    fn reg_remove(&mut self, k: &str) -> Result<(), String> { self.calls.push(format!("regrm {k}")); Ok(()) }
    fn export_branch(&mut self, k: &str) -> Result<Vec<(String, Vec<u8>)>, String> { Ok(vec![(".reg".into(), format!("fake {k}").into_bytes())]) }
}

fn zip_names(p: &Path) -> Vec<String> {
    let z = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    z.file_names().map(|n| n.unwrap().to_string()).collect()
}

/// zip из (имя, данные); `deflate` — со сжатием.
fn make_zip(path: &Path, entries: &[(&str, &[u8])], deflate: bool) {
    let mut z = zip::ZipWriter::new(fs::File::create(path).unwrap());
    let m = if deflate { zip::CompressionMethod::Deflated } else { zip::CompressionMethod::Stored };
    for (n, d) in entries {
        z.start_file(*n, zip::write::SimpleFileOptions::default().compression_method(m)).unwrap();
        z.write_all(d).unwrap();
    }
    z.finish().unwrap();
}

#[test]
fn finds_one_container_with_backup_subdir() {
    let t = tempfile::tempdir().unwrap();
    let c = mk(&t.path().join("a/b"), "k1", &der(VALID), true);
    // «backup (1)» с копией контейнера внутри — не второй контейнер
    let inner = c.join("backup (1)");
    for f in FILES { fs::write(inner.join(f), b"z").unwrap(); }
    fs::create_dir_all(t.path().join("empty")).unwrap();
    let found = find_containers(t.path());
    assert_eq!(found, vec![c]);
}

#[test]
fn finds_several_containers() {
    let t = tempfile::tempdir().unwrap();
    mk(t.path(), "k1", &der(VALID), true);
    mk(&t.path().join("sub"), "k2", &der(VALID), true);
    assert_eq!(find_containers(t.path()).len(), 2);
}

#[test]
fn zip_roundtrip_extract() {
    let t = tempfile::tempdir().unwrap();
    let z = t.path().join("in.zip");
    make_zip(&z, &[("a/один.key", b"data1"), ("a/b/two.key", b"data2")], true);
    let out = t.path().join("out");
    extract(&z, &out).unwrap();
    assert_eq!(fs::read(out.join("a/один.key")).unwrap(), b"data1");
    assert_eq!(fs::read(out.join("a/b/two.key")).unwrap(), b"data2");
}

#[test]
fn zip_cp866_names_decoded() {
    let t = tempfile::tempdir().unwrap();
    let z = t.path().join("in.zip");
    // «Ключи/ёж.key» в CP866 без флага UTF-8
    let raw: &[u8] = b"\x8A\xAB\xEE\xE7\xA8/\xF1\xA6.key";
    let mut f = fs::File::create(&z).unwrap();
    f.write_all(&raw_zip(raw, b"hi")).unwrap();
    drop(f);
    let out = t.path().join("out");
    extract(&z, &out).unwrap();
    assert_eq!(fs::read(out.join("Ключи").join("ёж.key")).unwrap(), b"hi");
}

/// zip с одной записью Stored и сырым именем (CRC считаем сами), флаги общего назначения = 0.
fn raw_zip(name: &[u8], data: &[u8]) -> Vec<u8> {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 { crc = if crc & 1 != 0 { (crc >> 1) ^ 0xEDB8_8320 } else { crc >> 1 }; }
    }
    let crc = !crc;
    let mut o = vec![];
    let hdr = |o: &mut Vec<u8>, central: bool, flags: u16| {
        o.extend(if central { &b"PK\x01\x02"[..] } else { &b"PK\x03\x04"[..] });
        if central { o.extend(20u16.to_le_bytes()); }
        o.extend(20u16.to_le_bytes());
        o.extend(flags.to_le_bytes());
        o.extend(0u16.to_le_bytes()); // stored
        o.extend(0u16.to_le_bytes());
        o.extend(0x21u16.to_le_bytes()); // дата 1980-01-01
        o.extend(crc.to_le_bytes());
        o.extend((data.len() as u32).to_le_bytes());
        o.extend((data.len() as u32).to_le_bytes());
        o.extend((name.len() as u16).to_le_bytes());
        o.extend(0u16.to_le_bytes());
        if central { o.extend([0u8; 10]); }
    };
    hdr(&mut o, false, 0);
    o.extend(name);
    o.extend(data);
    let cd = o.len();
    hdr(&mut o, true, 0);
    o.extend(0u32.to_le_bytes()); // смещение локального заголовка = 0
    o.extend(name);
    let cd_len = o.len() - cd;
    o.extend(b"PK\x05\x06\0\0\0\0\x01\0\x01\0");
    o.extend((cd_len as u32).to_le_bytes());
    o.extend((cd as u32).to_le_bytes());
    o.extend(0u16.to_le_bytes());
    o
}

#[test]
fn zip_slip_rejected() {
    let t = tempfile::tempdir().unwrap();
    for bad in ["../evil.key", "a/../../evil.key", "/abs/evil.key", "C:/evil.key", r"..\evil.key"] {
        let z = t.path().join("in.zip");
        fs::write(&z, raw_zip(bad.as_bytes(), b"q")).unwrap();
        let out = t.path().join("out");
        let e = extract(&z, &out).unwrap_err();
        assert!(e.contains("небезопас"), "{bad}: {e}");
        assert!(!t.path().join("evil.key").exists());
        let _ = fs::remove_dir_all(&out);
    }
}

#[test]
fn zip_encrypted_rejected() {
    let t = tempfile::tempdir().unwrap();
    let z = t.path().join("in.zip");
    let mut b = raw_zip(b"a.key", b"q");
    b[6] |= 1; // локальный заголовок: бит шифрования
    let cd = b.windows(4).position(|w| w == b"PK\x01\x02").unwrap();
    b[cd + 8] |= 1;
    fs::write(&z, b).unwrap();
    let e = extract(&z, &t.path().join("out")).unwrap_err();
    assert!(e.starts_with("Архивы 7z и архивы с паролем не поддерживаются"), "{e}");
}

#[test]
fn rejects_7z() {
    let t = tempfile::tempdir().unwrap();
    // по сигнатуре при чужом расширении и по расширению при чужой сигнатуре
    let a = t.path().join("a.zip");
    fs::write(&a, b"7z\xBC\xAF\x27\x1C\0\x04rest").unwrap();
    let b = t.path().join("b.7z");
    fs::write(&b, b"whatever").unwrap();
    for p in [a, b] {
        let e = extract(&p, &t.path().join("out")).unwrap_err();
        assert!(e.starts_with("Архивы 7z и архивы с паролем не поддерживаются"), "{e}");
    }
}

#[test]
fn detects_zip_by_magic_not_extension() {
    let t = tempfile::tempdir().unwrap();
    let z = t.path().join("in.dat");
    make_zip(&z, &[("x.key", b"1")], false);
    extract(&z, &t.path().join("out")).unwrap();
    assert!(t.path().join("out/x.key").exists());
}

#[test]
fn unknown_format_rejected() {
    let t = tempfile::tempdir().unwrap();
    let f = t.path().join("x.bin");
    fs::write(&f, b"plain text").unwrap();
    assert!(extract(&f, &t.path().join("out")).is_err());
}

#[test]
fn folder_is_searched_in_place() {
    let t = tempfile::tempdir().unwrap();
    let root = t.path();
    let c = mk(root, "k1", &der(VALID), true);
    // выбран сам диск K: временная папка лежит внутри него, копирование ушло бы в себя
    let tmp = root.join("_RCF/tmp/import-20261218-120000");
    assert_eq!(find_source(root, &tmp).unwrap(), vec![c]);
    assert!(!tmp.exists());
    // архив распаковывается во временную папку
    let z = root.join("in.zip");
    make_zip(&z, &[("a/header.key", b"1"), ("a/name.key", b"2")], false);
    assert_eq!(find_source(&z, &tmp).unwrap(), vec![tmp.join("a")]);
}

#[test]
fn skips_existing_thumbprint() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    let d = der(VALID);
    mk(&root, "have", &d, true);
    let new = mk(&src, "new", &der(VALID), true);
    let dup = mk(&src, "dup", &d, true);
    let w = world(&root, vec![]);
    let (items, msgs) = plan_import(&w, &[new.clone(), dup]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].src, new);
    assert_eq!(msgs.len(), 1);
    assert!(msgs[0].contains("уже есть на K"), "{msgs:?}");
}

#[test]
fn skips_expired_and_no_cert_and_flags_incomplete() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let exp = mk(&src, "exp", &der(EXPIRED), true);
    let nocert = mk(&src, "nocert", &der(VALID), true);
    fs::write(nocert.join("header.key"), b"nothing here").unwrap();
    let inc = mk(&src, "inc", &der(VALID), false);
    let w = world(&root, vec![]);
    let (items, msgs) = plan_import(&w, &[exp, nocert, inc.clone()]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].src, inc);
    assert!(!items[0].complete);
    assert!(msgs.iter().any(|m| m.contains("истёк 01.01.2025")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("нет сертификата")), "{msgs:?}");
    assert!(msgs.iter().any(|m| m.contains("неполный контейнер")), "{msgs:?}");
}

#[test]
fn import_copies_names_and_installs() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let d = der(VALID);
    let c = mk(&src, "weird name", &d, true);
    fs::write(c.join("a.backup"), b"bk").unwrap();
    let w = world(&root, vec![("S-1-5-21-1-1-1-1001", vec![]), ("LocalMachine", vec![])]);
    let (items, _) = plan_import(&w, std::slice::from_ref(&c));
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    let mut log = vec![];
    let zip = import_with(&w, &items, &mut |m| log.push(m.to_string()), &mut eff).unwrap();
    assert!(zip.exists());
    // имена по правилам naming; в name.key — имя контейнера
    let cs = scan(&root).unwrap();
    assert_eq!(cs.len(), 1);
    let cert = parse_der(&d).unwrap();
    assert_eq!(cs[0].folder, rcf::naming::folder_name(&cert, &Default::default()).unwrap());
    assert_eq!(cs[0].name, rcf::naming::container_name(&cert, &Default::default()));
    assert_eq!(read_name_key(&fs::read(cs[0].dir.join("name.key")).unwrap()).unwrap(), cs[0].name);
    assert!(cs[0].dir.join("backup (1)/old.key").exists());
    assert!(cs[0].dir.join("a.backup").exists());
    assert_eq!(fs::read(c.join("name.key")).unwrap(), encode_name_key("recv").unwrap(), "источник не тронут");
    // установлено
    assert_eq!(eff.calls.iter().filter(|c| c.starts_with("add LocalMachine")).count(), 1, "{:?}", eff.calls);
    // tmp пуст
    let tmp = root.join("_RCF/tmp");
    assert!(!tmp.exists() || fs::read_dir(&tmp).unwrap().count() == 0);
}

#[test]
fn import_backs_up_sources_even_when_nothing_to_install() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let c = mk(&src, "k", &der(VALID), true);
    let w = world(&root, vec![]); // хранилище компьютера не прочитано — ставить некуда
    let (items, _) = plan_import(&w, &[c]);
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    let zip = import_with(&w, &items, &mut |_| {}, &mut eff).unwrap();
    assert!(zip.to_string_lossy().ends_with("_import.zip"), "{zip:?}");
    assert!(zip_names(&zip).iter().any(|n| n == "src/0/header.key"), "{:?}", zip_names(&zip));
    assert!(eff.calls.iter().all(|c| !c.starts_with("add")));
}

#[test]
fn import_avoids_name_collisions() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    // два разных сертификата одного человека и даты
    let a = mk(&src, "a", &der(VALID), true);
    let b = mk(&src, "b", &der(VALID), true);
    let w = world(&root, vec![]);
    let (items, _) = plan_import(&w, &[a, b]);
    assert_eq!(items.len(), 2);
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    import_with(&w, &items, &mut |_| {}, &mut eff).unwrap();
    let cs = scan(&root).unwrap();
    assert_eq!(cs.len(), 2);
    assert_ne!(cs[0].folder.to_lowercase(), cs[1].folder.to_lowercase());
    assert_ne!(cs[0].name.to_lowercase(), cs[1].name.to_lowercase());
}

#[test]
fn import_failed_leaves_nothing_on_k() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let c = mk(&src, "k", &der(VALID), true);
    let w = world(&root, vec![]);
    let (items, _) = plan_import(&w, std::slice::from_ref(&c));
    fs::remove_dir_all(&c).unwrap(); // источник исчез до копирования
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    assert!(import_with(&w, &items, &mut |_| {}, &mut eff).is_err());
    assert!(scan(&root).unwrap().is_empty());
    let tmp = root.join("_RCF/tmp");
    assert!(!tmp.exists() || fs::read_dir(&tmp).unwrap().count() == 0);
}

#[test]
fn duplicate_in_archive_prefers_complete_copy() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let d = der(VALID);
    let inc = mk(&src, "a-inc", &d, false);
    let full = mk(&src, "b-full", &d, true);
    let w = world(&root, vec![]);
    let (items, msgs) = plan_import(&w, &[inc.clone(), full.clone()]);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].src, full);
    assert!(items[0].complete);
    assert!(msgs.iter().any(|m| m.contains("a-inc") && m.contains("копия уже есть в архиве")), "{msgs:?}");
    assert!(msgs.iter().all(|m| !m.contains("уже есть на K") && !m.contains("неполный")), "{msgs:?}");
    // и наоборот: полная первая, неполная вторая — остаётся полная
    let (items, msgs) = plan_import(&w, &[full.clone(), inc]);
    assert_eq!(items[0].src, full);
    assert!(msgs.iter().any(|m| m.contains("a-inc") && m.contains("копия уже есть в архиве")), "{msgs:?}");
}

#[test]
fn install_failure_reports_zip_and_count() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let c = mk(&src, "k", &der(VALID), true);
    let w = world(&root, vec![("S-1-5-21-1-1-1-1001", vec![]), ("LocalMachine", vec![])]);
    let (items, _) = plan_import(&w, &[c]);
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: true };
    let mut log = vec![];
    let e = import_with(&w, &items, &mut |m| log.push(m.to_string()), &mut eff).unwrap_err();
    assert!(e.contains("Скопировано папок: 1"), "{e}");
    assert!(e.contains("_import.zip"), "{e}");
    assert!(log.iter().any(|m| m.contains("скопирован как")), "{log:?}");
    assert_eq!(scan(&root).unwrap().len(), 1, "скопированное остаётся на K");
}

#[test]
fn zip_bomb_rejected() {
    assert!(size_ok(MAX_FILE, 0).is_ok());
    assert!(size_ok(MAX_FILE + 1, 0).is_err());
    assert!(size_ok(MAX_FILE, MAX_TOTAL - MAX_FILE + 1).is_err());
    let t = tempfile::tempdir().unwrap();
    let z = t.path().join("in.zip");
    let big = vec![0u8; MAX_FILE as usize + 1];
    make_zip(&z, &[("big.key", &big)], true);
    let out = t.path().join("out");
    let e = extract(&z, &out).unwrap_err();
    assert!(e.contains("слишком большой файл в архиве"), "{e}");
    assert!(!out.join("big.key").exists());
}

#[test]
fn windows_device_names_and_trailing_dots_rejected() {
    let t = tempfile::tempdir().unwrap();
    for bad in ["CON", "nul.key", "dir/Aux.txt", "com1", "LPT9.x", "a./x.key", "a /x.key", "dir./"] {
        let z = t.path().join("in.zip");
        fs::write(&z, raw_zip(bad.as_bytes(), b"q")).unwrap();
        let e = extract(&z, &t.path().join("out")).unwrap_err();
        assert!(e.contains("небезопас"), "{bad}: {e}");
    }
    // обычные имена, в том числе похожие, проходят
    let z = t.path().join("ok.zip");
    make_zip(&z, &[("console/com10.key", b"1"), ("lpt/x.key", b"2")], false);
    extract(&z, &t.path().join("ok")).unwrap();
}

#[test]
fn preexisting_valid_container_is_not_installed() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    mk(&root, "old.000", &der(VALID), true); // уже на K, не установлен, не импортируется
    let c = mk(&src, "k", &der(VALID), true);
    let w = world(&root, vec![("S-1-5-21-1-1-1-1001", vec![]), ("LocalMachine", vec![])]);
    let (items, _) = plan_import(&w, &[c]);
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    import_with(&w, &items, &mut |_| {}, &mut eff).unwrap();
    let adds: Vec<_> = eff.calls.iter().filter(|c| c.starts_with("add")).collect();
    assert_eq!(adds.len(), 1, "{:?}", eff.calls);
    assert!(!adds[0].contains("recv"), "поставлен старый контейнер: {adds:?}");
}

#[test]
fn item_is_skipped_when_no_folder_name_left() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let d = der(VALID);
    let cert = parse_der(&d).unwrap();
    let mut taken = std::collections::HashSet::new();
    while let Some(n) = rcf::naming::folder_name(&cert, &taken) {
        fs::create_dir_all(root.join(&n)).unwrap(); // занятая папка без name.key
        taken.insert(n);
    }
    let c = mk(&src, "k", &d, true);
    let w = world(&root, vec![]);
    let (items, _) = plan_import(&w, &[c]);
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    let mut log = vec![];
    let e = import_with(&w, &items, &mut |m| log.push(m.to_string()), &mut eff).unwrap_err();
    assert!(e.contains("ничего не скопировано"), "{e}");
    assert!(log.iter().any(|m| m.contains("не удалось подобрать имя")), "{log:?}");
}

#[test]
fn tmp_dir_removed_on_drop_and_leftovers_swept() {
    let t = tempfile::tempdir().unwrap();
    let tmp = t.path().join("_RCF").join("tmp");
    let p = tmp.join("import-20261217-120000");
    fs::create_dir_all(p.join("key.000")).unwrap();
    fs::write(p.join("key.000").join("primary.key"), b"x").unwrap();
    drop(TmpDir::new(p.clone()));
    assert!(!p.exists());
    drop(TmpDir::new(tmp.join("never-created"))); // нет папки — не ошибка

    let left = tmp.join("import-20261216-030000");
    fs::create_dir_all(&left).unwrap();
    let other = tmp.join("Ivanov.000"); // не наш остаток (place() кладёт сюда на время копирования)
    fs::create_dir_all(&other).unwrap();
    assert_eq!(sweep_import_tmp(t.path()), 1);
    assert!(!left.exists() && other.exists());
    assert_eq!(sweep_import_tmp(&t.path().join("nope")), 0);
}

#[test]
fn partial_import_is_an_error() {
    let t = tempfile::tempdir().unwrap();
    let (src, root) = (t.path().join("src"), t.path().join("K"));
    fs::create_dir_all(&root).unwrap();
    let (a, b) = (mk(&src, "k1", &der(VALID), true), mk(&src, "k2", &der(VALID), true));
    let w = world(&root, vec![("LocalMachine", vec![])]);
    let (items, _) = plan_import(&w, &[a, b]);
    // источник второго ключа занят другой программой
    use std::os::windows::fs::OpenOptionsExt;
    let hold = fs::OpenOptions::new().read(true).share_mode(0).open(items[1].src.join("masks.key")).unwrap();
    let mut eff = Fake { root: root.clone(), calls: vec![], fail_add: false };
    let mut log = vec![];
    let e = import_with(&w, &items, &mut |m| log.push(m.to_string()), &mut eff).unwrap_err();
    assert!(e.contains("не скопировано 1 из 2") && e.contains("_import.zip"), "{e}");
    assert!(log.iter().any(|m| m.contains("masks.key")), "{log:?}");
    // первый ключ при этом скопирован и установлен
    assert_eq!(scan(&root).unwrap().len(), 1);
    assert_eq!(eff.calls.iter().filter(|c| c.starts_with("add")).count(), 1, "{:?}", eff.calls);
    drop(hold);
}
