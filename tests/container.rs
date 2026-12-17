mod common;
use common::{Spec, make_cert};
use rcf::cert::parse_der;
use rcf::container::*;
use rcf::status::{Status, status};
use std::fs;
use std::path::Path;
use time::{Duration, OffsetDateTime, macros::datetime};

const FILES: [&str; 6] = ["header.key", "name.key", "masks.key", "masks2.key", "primary.key", "primary2.key"];

fn mk(root: &Path, folder: &str, name: &str, cert: Option<&[u8]>, complete: bool) {
    let d = root.join(folder);
    fs::create_dir_all(&d).unwrap();
    for f in FILES {
        if !complete && f == "primary2.key" { continue; }
        fs::write(d.join(f), b"x").unwrap();
    }
    fs::write(d.join("name.key"), encode_name_key(name).unwrap()).unwrap();
    let mut h = vec![1u8; 10];
    if let Some(c) = cert { h.extend(c); }
    fs::write(d.join("header.key"), h).unwrap();
}

fn cont(cert: Option<&[u8]>, complete: bool) -> Container {
    Container {
        dir: "x".into(), folder: "f".into(), name: "n".into(), complete,
        cert: cert.map(|c| parse_der(c).unwrap()), cert_from_cer: false,
    }
}

#[test]
fn name_key_roundtrip() {
    for n in ["a", "Ivanov-2024", &"b".repeat(150), &"c".repeat(255)] {
        let e = encode_name_key(n).unwrap();
        assert_eq!(e[0], 0x30);
        assert_eq!(read_name_key(&e).as_deref(), Some(n));
    }
    assert_eq!(&encode_name_key(&"b".repeat(150)).unwrap()[..3], &[0x30, 0x81, 0x99]);
}

#[test]
fn read_real_layout() {
    let mut b = vec![0x30, 0x1B, 0x16, 0x19];
    b.extend(b"abcdefghijklmnopqrstuvwxy");
    assert_eq!(read_name_key(&b).as_deref(), Some("abcdefghijklmnopqrstuvwxy"));
    b.extend([0u8; 270]); // хвост после DER игнорируется
    assert_eq!(read_name_key(&b).as_deref(), Some("abcdefghijklmnopqrstuvwxy"));
    let mut c = vec![0x30, 0x04, 0x16, 0x02, 0xCF, 0xE0]; // CP1251 «Па»
    assert_eq!(read_name_key(&c).as_deref(), Some("Па"));
    c[3] = 9; // длина больше данных
    assert_eq!(read_name_key(&c), None);
    assert_eq!(read_name_key(b"junk"), None);
}

#[test]
fn scan_finds_containers_and_skips_rcf() {
    let t = tempfile::tempdir().unwrap();
    mk(t.path(), "one", "alpha", None, true);
    mk(t.path(), "two", "beta", None, false);
    mk(t.path(), "_RCF", "skipme", None, true);
    fs::create_dir(t.path().join("empty")).unwrap();
    let mut cs = scan(t.path()).unwrap();
    cs.sort_by(|a, b| a.folder.cmp(&b.folder));
    assert_eq!(cs.len(), 2);
    assert_eq!((cs[0].folder.as_str(), cs[0].name.as_str(), cs[0].complete), ("one", "alpha", true));
    assert_eq!((cs[1].folder.as_str(), cs[1].name.as_str(), cs[1].complete), ("two", "beta", false));
    assert!(cs[0].cert.is_none());
}

#[test]
fn cert_from_header_and_cer_fallback() {
    let t = tempfile::tempdir().unwrap();
    let der = make_cert(Spec::default());
    mk(t.path(), "in_header", "a", Some(&der), true);
    mk(t.path(), "cer", "b", None, true);
    fs::write(t.path().join("cer").join("cert_exchange.cer"), &der).unwrap();
    let cs = scan(t.path()).unwrap();
    let h = cs.iter().find(|c| c.folder == "in_header").unwrap();
    assert!(h.cert.is_some() && !h.cert_from_cer);
    let c = cs.iter().find(|c| c.folder == "cer").unwrap();
    assert!(c.cert.is_some() && c.cert_from_cer);
    assert_eq!(c.cert.as_ref().unwrap().thumbprint, h.cert.as_ref().unwrap().thumbprint);
}

#[test]
fn cer_pem_and_ambiguity() {
    let t = tempfile::tempdir().unwrap();
    let der = make_cert(Spec::default());
    let other = make_cert(Spec { unstructured: Some("x"), ..Spec::default() });
    mk(t.path(), "pem", "a", None, true);
    let pem = pem_of(&der);
    fs::write(t.path().join("pem").join("my.cer"), pem).unwrap();
    mk(t.path(), "two", "b", None, true);
    fs::write(t.path().join("two").join("a.cer"), &other).unwrap();
    fs::write(t.path().join("two").join("b.cer"), &other).unwrap();
    let cs = scan(t.path()).unwrap();
    assert!(cs.iter().find(|c| c.folder == "pem").unwrap().cert.is_some());
    assert!(cs.iter().find(|c| c.folder == "two").unwrap().cert.is_none()); // нет cert_exchange.cer, не единственный
}

fn pem_of(der: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::from("-----BEGIN CERTIFICATE-----\n");
    for (i, ch) in der.chunks(3).enumerate() {
        let n = ch.iter().enumerate().fold(0u32, |a, (k, b)| a | (*b as u32) << (16 - 8 * k));
        for k in 0..4 {
            s.push(if k <= ch.len() { A[(n >> (18 - 6 * k) & 63) as usize] as char } else { '=' });
        }
        if i % 16 == 15 { s.push('\n'); }
    }
    s + "\n-----END CERTIFICATE-----\n"
}

#[test]
fn reader_name() {
    assert_eq!(reader_fqcn(Path::new("K:\\"), "abc"), "\\\\.\\FAT12_K\\abc");
    assert_eq!(reader_fqcn(Path::new("d:\\"), "abc"), "\\\\.\\FAT12_D\\abc");
}

#[test]
fn status_order() {
    let now = datetime!(2026-12-17 0:00 UTC);
    let old = make_cert(Spec { not_after: datetime!(2025-01-01 0:00 UTC), ..Spec::default() });
    let ok = make_cert(Spec::default());
    assert_eq!(status(&cont(None, true), now, 30, false), Status::Broken);
    assert_eq!(status(&cont(Some(&old), false), now, 30, true), Status::Expired);
    assert_eq!(status(&cont(Some(&ok), false), now, 30, true), Status::Incomplete);
    assert_eq!(status(&cont(Some(&ok), true), now, 30, true), Status::Revoked);
    assert_eq!(status(&cont(Some(&ok), true), now, 30, false), Status::Valid);
}

#[test]
fn soon_boundary() {
    let end = datetime!(2027-01-16 0:00 UTC);
    let c = cont(Some(&make_cert(Spec { not_after: end, ..Spec::default() })), true);
    let at = |days: i64| status(&c, end - Duration::days(days), 30, false);
    assert_eq!(at(30), Status::Soon);
    assert_eq!(at(31), Status::Valid);
    assert_eq!(status(&c, OffsetDateTime::from_unix_timestamp(0).unwrap(), 30, false), Status::Valid);
}

#[test]
fn duplicates_and_primary() {
    let a = make_cert(Spec::default());
    let b = make_cert(Spec { unstructured: Some("x"), ..Spec::default() });
    let mut cs = vec![cont(Some(&a), false), cont(Some(&b), true), cont(Some(&a), true), cont(Some(&a), true), cont(None, true)];
    cs[0].name = "z".into(); cs[2].name = "m".into(); cs[3].name = "c".into();
    let d = duplicates(&cs);
    assert_eq!(d.len(), 1);
    let idx = &d[&cs[0].cert.as_ref().unwrap().thumbprint];
    assert_eq!(idx, &vec![0, 2, 3]);
    assert_eq!(primary_of(&cs, idx), 3); // полный раньше неполного, затем по имени
}

#[test]
fn encode_limits_and_boundaries() {
    assert!(encode_name_key("Иванов").is_none());
    assert!(encode_name_key(&"a".repeat(256)).is_none());
    assert_eq!(&encode_name_key(&"a".repeat(127)).unwrap()[..4], &[0x30, 0x81, 0x81, 0x16]); // inner 129 -> 81 81
    assert_eq!(&encode_name_key(&"a".repeat(125)).unwrap()[..4], &[0x30, 0x7F, 0x16, 0x7D]); // outer 127 short
    assert_eq!(&encode_name_key(&"a".repeat(128)).unwrap()[..6], &[0x30, 0x81, 0x83, 0x16, 0x81, 0x80]);
    assert_eq!(&encode_name_key(&"a".repeat(255)).unwrap()[..7], &[0x30, 0x82, 0x01, 0x02, 0x16, 0x81, 0xFF]);
}

#[test]
fn scan_errors_and_unreadable_name() {
    let t = tempfile::tempdir().unwrap();
    assert!(scan(&t.path().join("nope")).is_err());
    let d = t.path().join("bad");
    fs::create_dir(&d).unwrap();
    fs::create_dir(d.join("name.key")).unwrap(); // есть, но не читается как файл
    let cs = scan(t.path()).unwrap();
    assert_eq!(cs.len(), 1);
    assert_eq!(cs[0].name, "");
}

#[test]
fn duplicates_ignore_cer_certs() {
    let a = make_cert(Spec::default());
    let mut cs = vec![cont(Some(&a), true), cont(Some(&a), true)];
    assert_eq!(duplicates(&cs).len(), 1);
    cs[1].cert_from_cer = true;
    assert!(duplicates(&cs).is_empty());
}

#[test]
fn scan_skips_junctions() {
    let t = tempfile::tempdir().unwrap();
    let (root, out) = (t.path().join("k"), t.path().join("outside"));
    fs::create_dir_all(&root).unwrap();
    mk(&out, "real.000", "real", None, true);
    let st = std::process::Command::new("cmd").arg("/C").arg("mklink").arg("/J")
        .arg(root.join("junc.000")).arg(out.join("real.000")).output().unwrap();
    assert!(st.status.success(), "{st:?}");
    assert!(root.join("junc.000").join("name.key").exists());
    assert!(scan(&root).unwrap().is_empty());
}
