use rcf::backup::*;
use std::fs;
use std::io::Read;
use time::macros::datetime;

const NOW: time::OffsetDateTime = datetime!(2026-12-17 03:00:04 +3);

fn read_zip(p: &std::path::Path) -> Vec<(String, zip::CompressionMethod, Vec<u8>)> {
    let mut z = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    (0..z.len()).map(|i| {
        let mut f = z.by_index(i).unwrap();
        let mut v = vec![];
        f.read_to_end(&mut v).unwrap();
        (f.name().unwrap().to_string(), f.compression(), v)
    }).collect()
}

#[test]
fn name_format() {
    let root = tempfile::tempdir().unwrap();
    let b = Backup::begin(root.path(), "auto", NOW).unwrap();
    let p = b.finish("m").unwrap();
    assert_eq!(p, root.path().join("_RCF/backup/2026-12-17_030004_auto.zip"));
}

#[test]
fn same_second_gets_suffix() {
    let root = tempfile::tempdir().unwrap();
    let p1 = Backup::begin(root.path(), "auto", NOW).unwrap().finish("a").unwrap();
    let p2 = Backup::begin(root.path(), "auto", NOW).unwrap().finish("b").unwrap();
    let p3 = Backup::begin(root.path(), "auto", NOW).unwrap().finish("c").unwrap();
    assert!(p1.ends_with("2026-12-17_030004_auto.zip"));
    assert!(p2.ends_with("2026-12-17_030004_auto_2.zip"));
    assert!(p3.ends_with("2026-12-17_030004_auto_3.zip"));
    assert_eq!(read_zip(&p1)[0].2, b"a");
}

#[test]
fn zip_is_stored_and_verified() {
    let root = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    let k = src.path().join("ключ копия.000");
    fs::create_dir_all(k.join("backup (1)")).unwrap();
    fs::write(k.join("header.key"), vec![7u8; 5000]).unwrap();
    fs::write(k.join("name.key"), b"abc").unwrap();
    fs::write(k.join("backup (1)").join("old.backup"), b"old").unwrap();
    let mut b = Backup::begin(root.path(), "delete", NOW).unwrap();
    b.add_dir(&k, "keys/ключ копия.000").unwrap();
    b.add_bytes("extra.bin", &[1, 2, 3]).unwrap();
    let p = b.finish("манифест").unwrap();
    let e = read_zip(&p);
    assert!(e.iter().all(|(_, m, _)| *m == zip::CompressionMethod::Stored));
    let get = |n: &str| e.iter().find(|x| x.0 == n).unwrap_or_else(|| panic!("нет {n}")).2.clone();
    assert_eq!(get("keys/ключ копия.000/header.key"), vec![7u8; 5000]);
    assert_eq!(get("keys/ключ копия.000/name.key"), b"abc");
    assert_eq!(get("keys/ключ копия.000/backup (1)/old.backup"), b"old");
    assert_eq!(get("extra.bin"), [1, 2, 3]);
    assert_eq!(get("manifest.txt"), "манифест".as_bytes());
}

#[test]
fn finish_fails_on_corruption() {
    let root = tempfile::tempdir().unwrap();
    let mut b = Backup::begin(root.path(), "auto", NOW).unwrap();
    b.add_bytes("a.bin", b"UNIQUE-PAYLOAD-123").unwrap();
    let r = b.finish_with_tamper("m", |p| {
        let mut d = fs::read(p).unwrap();
        let at = d.windows(18).position(|w| w == b"UNIQUE-PAYLOAD-123").unwrap();
        d[at] ^= 0xFF;
        fs::write(p, d).unwrap();
    });
    assert!(r.is_err());
    assert_eq!(fs::read_dir(root.path().join("_RCF/backup")).unwrap().count(), 0);
}

#[test]
fn add_dir_missing_is_err() {
    let root = tempfile::tempdir().unwrap();
    let mut b = Backup::begin(root.path(), "auto", NOW).unwrap();
    assert!(b.add_dir(&root.path().join("нет такой"), "x").is_err());
}

#[cfg(windows)]
#[test]
fn export_reg_writes_utf16() {
    let d = tempfile::tempdir().unwrap();
    let out = d.path().join("c.reg");
    export_reg(r"HKCU\Console", &out).unwrap();
    assert_eq!(&fs::read(&out).unwrap()[..2], &[0xFF, 0xFE]);
    assert!(export_reg(r"HKCU\Нет\Такого\Ключа", &d.path().join("x.reg")).is_err());
}

#[test]
fn reg_of_unloaded_profile_points_to_its_sid() {
    let utf16 = |s: &str| -> Vec<u8> { [0xFF, 0xFE].into_iter().chain(s.encode_utf16().flat_map(u16::to_le_bytes)).collect() };
    let sid = "S-1-5-21-1-1-1-1001";
    let b = utf16(&format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_USERS\\RCF_{sid}\\Software\\X]\r\n\"Имя\"=hex:01\r\n"));
    assert_eq!(reg_for_sid(&b, sid), utf16(&format!("Windows Registry Editor Version 5.00\r\n\r\n[HKEY_USERS\\{sid}\\Software\\X]\r\n\"Имя\"=hex:01\r\n")));
}

fn backup_files(root: &std::path::Path) -> usize {
    fs::read_dir(root.join("_RCF/backup")).unwrap().count()
}

#[test]
fn failed_add_makes_finish_err() {
    let root = tempfile::tempdir().unwrap();
    let mut b = Backup::begin(root.path(), "auto", NOW).unwrap();
    b.add_bytes("ok.bin", b"x").unwrap();
    assert!(b.add_dir(&root.path().join("нет"), "x").is_err());
    assert!(b.finish("m").is_err());
    assert_eq!(backup_files(root.path()), 0);
}

#[test]
fn failed_add_bytes_makes_finish_err() {
    let root = tempfile::tempdir().unwrap();
    let mut b = Backup::begin(root.path(), "auto", NOW).unwrap();
    b.add_bytes("a", b"1").unwrap();
    assert!(b.add_bytes("a", b"2").is_err()); // дубль имени
    assert!(b.finish("m").is_err());
    assert_eq!(backup_files(root.path()), 0);
}

#[test]
fn drop_without_finish_removes_file() {
    let root = tempfile::tempdir().unwrap();
    let mut b = Backup::begin(root.path(), "auto", NOW).unwrap();
    b.add_bytes("a", b"1").unwrap();
    drop(b);
    assert_eq!(backup_files(root.path()), 0);
}

#[test]
fn bad_action_and_names_rejected() {
    let root = tempfile::tempdir().unwrap();
    for a in ["", "a/b", "..", "дел", "a b"] {
        assert!(Backup::begin(root.path(), a, NOW).is_err(), "{a}");
    }
    let mut b = Backup::begin(root.path(), "del-1", NOW).unwrap();
    assert!(b.add_bytes("", b"1").is_err());
}

#[test]
fn backslash_normalized_and_empty_dir_kept() {
    let root = tempfile::tempdir().unwrap();
    let src = tempfile::tempdir().unwrap();
    fs::create_dir(src.path().join("пустая")).unwrap();
    let mut b = Backup::begin(root.path(), "auto", NOW).unwrap();
    b.add_dir(src.path(), r"keys\k1").unwrap();
    let p = b.finish("m").unwrap();
    let z = zip::ZipArchive::new(fs::File::open(p).unwrap()).unwrap();
    let names: Vec<_> = z.file_names().map(|n| n.unwrap().to_string()).collect();
    assert!(names.contains(&"keys/k1/".to_string()), "{names:?}");
    assert!(names.contains(&"keys/k1/пустая/".to_string()), "{names:?}");
}
