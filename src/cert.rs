//! Сертификат из `header.key` контейнера КриптоПро.

use sha1::{Digest, Sha1};
use time::OffsetDateTime;
use x509_parser::extensions::{GeneralName, ParsedExtension};
use x509_parser::certificate::X509Certificate;
use x509_parser::prelude::FromDer;
use x509_parser::x509::X509Name;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum KeyAlg {
    Gost2001,
    Gost2012_256,
    Gost2012_512,
    Other,
}

#[derive(Debug, Clone)]
pub struct CertInfo {
    pub der: Vec<u8>,
    pub thumbprint: [u8; 20],
    pub cn: String,
    pub surname: Option<String>,
    pub given: Option<String>,
    pub org: Option<String>,
    pub inn: Option<String>,
    pub inn_le: Option<String>,
    pub kpp: Option<String>,
    pub snils: Option<String>,
    pub serial_hex: String,
    pub issuer_cn: String,
    pub not_before: OffsetDateTime,
    pub not_after: OffsetDateTime,
    pub key_not_after: Option<OffsetDateTime>,
    pub gost: bool,
    pub key_alg: KeyAlg,
}

impl CertInfo {
    /// Реальный срок годности: раньше из срока сертификата и срока закрытого ключа.
    pub fn expires(&self) -> OffsetDateTime {
        self.key_not_after.map_or(self.not_after, |k| k.min(self.not_after))
    }
}

const OID_PKUP: &str = "2.5.29.16";
const OID_UNSTRUCTURED: &str = "1.2.840.113549.1.9.2";

/// Значение атрибута: BMPString — UTF-16BE, остальное (UTF8/Printable/Numeric/IA5) — байты как текст.
fn attr_text(any: &x509_parser::der_parser::asn1_rs::Any) -> String {
    if any.tag().0 == 30 {
        let u: Vec<u16> = any.data.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&u)
    } else {
        String::from_utf8_lossy(any.data).into_owned()
    }
}

fn find_attr(name: &X509Name, oid: &str) -> Option<String> {
    name.iter_attributes()
        .find(|a| a.attr_type().to_id_string() == oid)
        .map(|a| attr_text(a.attr_value()))
}

/// KPP лежит текстом "INN=.../KPP=.../OGRN=..." в unstructuredName.
fn kpp_from(name: &X509Name) -> Option<String> {
    let text = find_attr(name, OID_UNSTRUCTURED)?;
    let rest = &text[text.find("KPP=")? + 4..];
    let kpp: String = rest.chars().take_while(char::is_ascii_digit).collect();
    (!kpp.is_empty()).then_some(kpp)
}

/// PrivateKeyUsagePeriod: SEQUENCE { [0] notBefore OPTIONAL, [1] notAfter OPTIONAL }, GeneralizedTime.
fn key_not_after(value: &[u8]) -> Option<OffsetDateTime> {
    // shortcut: только короткая форма длины (расширение крошечное)
    let mut body = match value { [0x30, l, rest @ ..] if rest.len() == *l as usize => rest, _ => return None };
    while body.len() >= 2 {
        let (tag, len) = (body[0], body[1] as usize);
        let item = body.get(2..2 + len)?;
        if tag == 0x81 {
            let s = std::str::from_utf8(item).ok()?;
            let fmt = time::macros::format_description!("[year][month][day][hour][minute][second]Z");
            return time::PrimitiveDateTime::parse(s, fmt).ok().map(|d| d.assume_utc());
        }
        body = &body[2 + len..];
    }
    None
}

pub fn parse_der(der: &[u8]) -> Result<CertInfo, String> {
    let (rest, cert) = X509Certificate::from_der(der).map_err(|e| e.to_string())?;
    if !rest.is_empty() {
        return Err("лишние байты после сертификата".into());
    }
    let subj = cert.subject();
    let mut kpp = kpp_from(subj);
    let mut key_end = None;
    for ext in cert.extensions() {
        if ext.oid.to_id_string() == OID_PKUP {
            key_end = key_not_after(ext.value);
        } else if let ParsedExtension::SubjectAlternativeName(san) = ext.parsed_extension() {
            for gn in &san.general_names {
                if let GeneralName::DirectoryName(n) = gn {
                    kpp = kpp.or_else(|| kpp_from(n));
                }
            }
        }
    }
    let alg = cert.public_key().algorithm.algorithm.to_id_string();
    let key_alg = match alg.as_str() {
        "1.2.643.7.1.1.1.1" => KeyAlg::Gost2012_256,
        "1.2.643.7.1.1.1.2" => KeyAlg::Gost2012_512,
        "1.2.643.2.2.19" => KeyAlg::Gost2001,
        _ => KeyAlg::Other,
    };
    let mut thumbprint = [0u8; 20];
    thumbprint.copy_from_slice(&Sha1::digest(der));
    Ok(CertInfo {
        der: der.to_vec(),
        thumbprint,
        cn: find_attr(subj, "2.5.4.3").unwrap_or_default(),
        surname: find_attr(subj, "2.5.4.4"),
        given: find_attr(subj, "2.5.4.42"),
        org: find_attr(subj, "2.5.4.10"),
        inn: find_attr(subj, "1.2.643.3.131.1.1"),
        inn_le: find_attr(subj, "1.2.643.100.4"),
        kpp,
        snils: find_attr(subj, "1.2.643.100.3"),
        serial_hex: cert.raw_serial().iter().map(|b| format!("{b:02X}")).collect(),
        issuer_cn: find_attr(cert.issuer(), "2.5.4.3").unwrap_or_default(),
        not_before: cert.validity().not_before.to_datetime(),
        not_after: cert.validity().not_after.to_datetime(),
        key_not_after: key_end,
        gost: alg.starts_with("1.2.643."),
        key_alg,
    })
}

/// Перебор смещений `30 82 HH LL`; первый ГОСТ-сертификат, иначе первый разобравшийся.
pub fn find_in_header(bytes: &[u8]) -> Option<CertInfo> {
    let mut first = None;
    for i in 0..bytes.len().saturating_sub(4) {
        if bytes[i] != 0x30 || bytes[i + 1] != 0x82 {
            continue;
        }
        let len = u16::from_be_bytes([bytes[i + 2], bytes[i + 3]]) as usize + 4;
        let Some(slice) = bytes.get(i..i + len) else { continue };
        if let Ok(c) = parse_der(slice) {
            if c.gost {
                return Some(c);
            }
            first.get_or_insert(c);
        }
    }
    first
}

#[cfg(test)]
mod tests {
    use super::*;
    use rcgen::{CertificateParams, CustomExtension, DistinguishedName, DnType, DnValue, KeyPair, SerialNumber};
    use time::macros::datetime;

    fn oid(s: &str) -> DnType {
        DnType::CustomDnType(s.split('.').map(|x| x.parse().unwrap()).collect())
    }

    fn make_cert(not_after: OffsetDateTime, key_period_end: Option<&str>) -> Vec<u8> {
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
        p.distinguished_name = dn;
        p.not_before = datetime!(2023-04-28 0:00 UTC);
        p.not_after = not_after;
        p.serial_number = Some(SerialNumber::from(vec![0x12, 0xAB, 0xCD]));
        if let Some(end) = key_period_end {
            // SEQUENCE { [1] IMPLICIT GeneralizedTime }
            let mut der = vec![0x30, (2 + end.len()) as u8, 0x81, end.len() as u8];
            der.extend(end.as_bytes());
            p.custom_extensions.push(CustomExtension::from_oid_content(&[2, 5, 29, 16], der));
        }
        p.self_signed(&KeyPair::generate().unwrap()).unwrap().der().to_vec()
    }

    #[test]
    fn parse_reads_subject_fields() {
        let c = parse_der(&make_cert(datetime!(2038-04-28 0:00 UTC), None)).unwrap();
        assert_eq!(c.cn, "Примеров Игорь Петрович");
        assert_eq!(c.surname.as_deref(), Some("Примеров"));
        assert_eq!(c.given.as_deref(), Some("Игорь Петрович"));
        assert_eq!(c.org.as_deref(), Some("ООО \"Ромашка\""));
        assert_eq!(c.inn.as_deref(), Some("770000000000"));
        assert_eq!(c.inn_le.as_deref(), Some("7700000000"));
        assert_eq!(c.snils.as_deref(), Some("00000000000"));
        assert_eq!(c.serial_hex, "12ABCD");
        assert!(!c.gost);
        assert_eq!(c.key_alg, KeyAlg::Other);
    }

    #[test]
    fn expires_uses_key_period() {
        let c = parse_der(&make_cert(datetime!(2038-04-28 0:00 UTC), Some("20240619000000Z"))).unwrap();
        assert_eq!(c.key_not_after, Some(datetime!(2024-06-19 0:00 UTC)));
        assert_eq!(c.expires(), datetime!(2024-06-19 0:00 UTC));
    }

    #[test]
    fn expires_without_key_period() {
        let c = parse_der(&make_cert(datetime!(2038-04-28 0:00 UTC), None)).unwrap();
        assert_eq!(c.key_not_after, None);
        assert_eq!(c.expires(), c.not_after);
    }

    #[test]
    fn find_skips_garbage_sequences() {
        let der = make_cert(datetime!(2038-04-28 0:00 UTC), None);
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
}
