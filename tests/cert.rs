mod common;
use common::{Spec, make_cert};
use rcf::cert::*;
use sha1::{Digest, Sha1};
use time::macros::datetime;

#[test]
fn parse_reads_subject_fields() {
    let c = parse_der(&make_cert(Spec::default())).unwrap();
    assert_eq!(c.cn, "Примеров Игорь Петрович");
    assert_eq!(c.surname.as_deref(), Some("Примеров"));
    assert_eq!(c.given.as_deref(), Some("Игорь Петрович"));
    assert_eq!(c.org.as_deref(), Some("ООО \"Ромашка\""));
    assert_eq!(c.inn.as_deref(), Some("770000000000"));
    assert_eq!(c.inn_le.as_deref(), Some("7700000000"));
    assert_eq!(c.snils.as_deref(), Some("00000000000"));
    assert_eq!(c.kpp, None);
    assert_eq!(c.serial_hex, "12ABCD");
    assert!(c.gost);
    assert_eq!(c.key_alg, KeyAlg::Gost2012_256);
    let rsa = parse_der(&make_cert(Spec { gost: false, ..Spec::default() })).unwrap();
    assert!(!rsa.gost);
    assert_eq!(rsa.key_alg, KeyAlg::Other);
}

#[test]
fn kpp_from_unstructured_name() {
    let der = make_cert(Spec { unstructured: Some("INN=7700000000/KPP=770001001/OGRN=1027700000000"), ..Spec::default() });
    assert_eq!(parse_der(&der).unwrap().kpp.as_deref(), Some("770001001"));
}

#[test]
fn thumbprint_is_sha1_of_der() {
    let der = make_cert(Spec::default());
    let c = parse_der(&der).unwrap();
    assert_eq!(c.thumbprint[..], Sha1::digest(&der)[..]);
}

#[test]
fn expires_uses_key_period() {
    let c = parse_der(&make_cert(Spec { key_period_end: Some("20240619000000Z"), ..Spec::default() })).unwrap();
    assert_eq!(c.key_not_after, Some(datetime!(2024-06-19 0:00 UTC)));
    assert_eq!(c.expires(), datetime!(2024-06-19 0:00 UTC));
}

#[test]
fn expires_without_key_period() {
    let c = parse_der(&make_cert(Spec::default())).unwrap();
    assert_eq!(c.key_not_after, None);
    assert_eq!(c.expires(), c.not_after);
}

#[test]
fn find_skips_garbage_sequences() {
    let der = make_cert(Spec::default());
    let mut buf = vec![0x30, 0x82, 0x00, 0x10];
    buf.extend((1..=16u8).map(|x| x.wrapping_mul(37)));
    buf.extend(&der);
    buf.extend([7u8; 20]);
    assert_eq!(find_in_header(&buf).unwrap().der, der);
}

#[test]
fn find_returns_none_without_cert() {
    assert!(find_in_header(&[0u8; 3000]).is_none());
}

#[test]
fn find_survives_truncated_input() {
    let der = make_cert(Spec::default());
    assert!(find_in_header(&der[..der.len() - 10]).is_none());
    assert!(find_in_header(&[0, 0, 0, 0x30, 0x82, 0x01]).is_none());
    assert!(find_in_header(&[0x30, 0x82, 0x01]).is_none());
}

/// КриптоПро кладёт в header.key и цепочку УЦ: она живёт дольше, но владелец ключа — не она.
#[test]
fn header_with_ca_chain_gives_the_owner() {
    let owner = make_cert(Spec { not_after: time::macros::datetime!(2025-01-02 00:00 UTC), ..Spec::default() });
    let (ca, root) = (make_cert(Spec { ca: true, ..Spec::default() }), make_cert(Spec { ca: true, ..Spec::default() }));
    for order in [[&owner, &ca, &root], [&ca, &owner, &root]] {
        let c = find_in_header(&order.map(|x| [&[1u8; 7][..], x].concat()).concat()).unwrap();
        assert_eq!(c.der, owner);
        assert!(c.also.is_empty());
    }
}

/// Ключи обмена и подписи в одном контейнере — два сертификата владельца: главный первый, второй тоже известен.
#[test]
fn header_with_two_owner_certs_keeps_both() {
    let (a, b) = (make_cert(Spec::default()), make_cert(Spec { not_after: time::macros::datetime!(2025-01-02 00:00 UTC), ..Spec::default() }));
    let c = find_in_header(&[&[1u8; 7][..], &a, &[0u8; 5], &b, &[2u8; 9]].concat()).unwrap();
    assert_eq!((c.der, c.also.len(), &c.also[0].der), (a, 1, &b));
}
