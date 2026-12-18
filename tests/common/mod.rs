//! Генератор тестовых сертификатов (все данные выдуманные).
use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, DnValue, KeyPair, PKCS_ECDSA_P256_SHA256, SerialNumber};
use time::{OffsetDateTime, macros::datetime};

pub struct Spec {
    pub not_after: OffsetDateTime,
    /// notAfter из 2.5.29.16, GeneralizedTime "YYYYMMDDHHMMSSZ".
    pub key_period_end: Option<&'static str>,
    /// Значение unstructuredName (1.2.840.113549.1.9.2) в subject.
    pub unstructured: Option<&'static str>,
    /// Ключ ГОСТ 2012-256: только такие сертификаты программа и берёт в работу.
    pub gost: bool,
    /// Сертификат удостоверяющего центра.
    pub ca: bool,
}

impl Default for Spec {
    fn default() -> Self {
        Spec { not_after: datetime!(2038-04-28 0:00 UTC), key_period_end: None, unstructured: None, gost: true, ca: false }
    }
}

fn oid(s: &str) -> DnType {
    DnType::CustomDnType(s.split('.').map(|x| x.parse().unwrap()).collect())
}

pub fn make_cert(spec: Spec) -> Vec<u8> {
    let mut p = CertificateParams::new(vec![]).unwrap();
    let mut dn = DistinguishedName::new();
    let s = |v: &str| DnValue::Utf8String(v.into());
    dn.push(DnType::CommonName, s("Примеров Игорь Петрович"));
    dn.push(oid("2.5.4.4"), s("Примеров"));
    dn.push(oid("2.5.4.42"), s("Игорь Петрович"));
    dn.push(DnType::OrganizationName, s("ООО \"Ромашка\""));
    dn.push(oid("1.2.643.3.131.1.1"), s("770000000000"));
    dn.push(oid("1.2.643.100.4"), s("7700000000"));
    dn.push(oid("1.2.643.100.3"), s("00000000000"));
    if let Some(u) = spec.unstructured {
        dn.push(oid("1.2.840.113549.1.9.2"), s(u));
    }
    p.distinguished_name = dn;
    p.not_before = datetime!(2023-04-28 0:00 UTC);
    p.not_after = spec.not_after;
    if spec.ca { p.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained); }
    p.serial_number = Some(SerialNumber::from(vec![0x12, 0xAB, 0xCD]));
    if let Some(end) = spec.key_period_end {
        // SEQUENCE { [1] IMPLICIT GeneralizedTime }
        let mut der = vec![0x30, (2 + end.len()) as u8, 0x81, end.len() as u8];
        der.extend(end.as_bytes());
        p.custom_extensions.push(CustomExtension::from_oid_content(&[2, 5, 29, 16], der));
    }
    let mut der = p.self_signed(&KeyPair::generate_for(&PKCS_ECDSA_P256_SHA256).unwrap()).unwrap().der().to_vec();
    if spec.gost {
        // rcgen не умеет ГОСТ: в алгоритме ключа (ecPublicKey, prime256v1) ставим OID ГОСТ той же длины; подпись не сверяется
        let ec = b"\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01\x06\x08\x2A\x86\x48\xCE\x3D\x03\x01\x07";
        let gost = b"\x06\x08\x2A\x85\x03\x07\x01\x01\x01\x01\x06\x07\x2A\x86\x48\xCE\x3D\x02\x01";
        let at = der.windows(ec.len()).position(|w| w == ec).unwrap();
        der[at..at + ec.len()].copy_from_slice(gost);
    }
    der
}
