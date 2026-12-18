use rcf::cert::{CertInfo, KeyAlg};
use rcf::naming::*;
use std::collections::HashSet;
use time::macros::datetime;

fn cert(cn: &str, sn: Option<&str>, g: Option<&str>, org: Option<&str>, until: time::OffsetDateTime) -> CertInfo {
    CertInfo {
        der: vec![], thumbprint: [0; 20], cn: cn.into(),
        surname: sn.map(Into::into), given: g.map(Into::into), org: org.map(Into::into),
        inn: None, inn_le: None, kpp: None, snils: None, serial_hex: String::new(), issuer_cn: String::new(),
        not_before: datetime!(2025-01-01 0:00 UTC), not_after: until, key_not_after: None,
        gost: true, key_alg: KeyAlg::Gost2012_256, also: vec![],
    }
}
fn none() -> HashSet<String> { HashSet::new() }

#[test]
fn translit_table() {
    assert_eq!(translit("Щукин Ёжик Юрьевич"), "Shchukin Ezhik Yurevich");
    assert_eq!(translit("Объём"), "Obem");
    assert_eq!(translit("Хлеб Цой Ыы Эй"), "Khleb Tsoy Yy Ey");
}

#[test]
fn person() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2026-08-08 0:00 UTC));
    assert_eq!(container_name(&c, &none()), "Primerov_IP_do_08.08.2026");
}

#[test]
fn employee() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), Some("ООО \"Альфа-Лог\""), datetime!(2026-08-08 0:00 UTC));
    assert_eq!(container_name(&c, &none()), "Primerov_IP_OOO_Alfa-Log_do_08.08.2026");
}

const ORG: &str = "ООО \"ЛОГИСТИЧЕСКАЯ КОМПАНИЯ РОМАШКА\"";
fn org_cert() -> CertInfo {
    cert(ORG, Some("Сидоров"), Some("Андрей Викторович"), Some(ORG), datetime!(2028-03-16 0:00 UTC))
}

#[test]
fn organization() {
    assert_eq!(container_name(&org_cert(), &none()), "OOO_Logisticheskaya_Kompaniya_Romashka_Sidorov_AV_do_16.03.2028");
}

#[test]
fn org_short_cuts_by_word() {
    assert_eq!(org_short(ORG, 40), "OOO_Logisticheskaya_Kompaniya_Romashka");
    let s = org_short(ORG, 35);
    assert_eq!(s, "OOO_Logisticheskaya_Kompaniya");
    assert!(!s.ends_with('_') && s.len() <= 35);
}

#[test]
fn collision_container() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2026-08-08 0:00 UTC));
    let mut t = none();
    t.insert("Primerov_IP_do_08.08.2026".into());
    assert_eq!(container_name(&c, &t), "Primerov_IP_do_08.08.2026_2");
    t.insert("Primerov_IP_do_08.08.2026_2".into());
    assert_eq!(container_name(&c, &t), "Primerov_IP_do_08.08.2026_3");
}

#[test]
fn folder_basic() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2026-08-08 0:00 UTC));
    assert_eq!(folder_name(&c, &none()).unwrap(), "Prime-260808");
    assert_eq!(folder_name(&org_cert(), &none()).unwrap(), "Logis-280316");
}

#[test]
fn folder_collision() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2026-08-08 0:00 UTC));
    let mut t = none();
    t.insert("Prime-260808".into());
    assert_eq!(folder_name(&c, &t).unwrap(), "Prim2-260808");
    for d in 2..=9 { t.insert(format!("Prim{d}-260808")); }
    assert_eq!(folder_name(&c, &t).unwrap(), "Pri22-260808"); // все девять заняты: меняем ещё и 4-ю букву
}

#[test]
fn folder_short_surname() {
    let c = cert("Ли Ян", Some("Ли"), Some("Ян"), None, datetime!(2026-08-08 0:00 UTC));
    let mut t = none();
    assert_eq!(folder_name(&c, &t).unwrap(), "Li-260808");
    t.insert("Li-260808".into());
    assert_eq!(folder_name(&c, &t).unwrap(), "Li2-260808");
}

#[test]
fn fallback_to_cn() {
    let c = cert("Петров Пётр Петрович", None, None, None, datetime!(2026-01-02 0:00 UTC));
    assert_eq!(container_name(&c, &none()), "Petrov_PP_do_02.01.2026");
}

#[test]
fn folder_rules() {
    let al: Vec<char> = "абвгдежзийклмнопрстуфхцчшщъыьэюя".chars().collect();
    let mut x: u64 = 12345;
    let mut next = |n: usize| { x = x.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407); ((x >> 33) as usize) % n };
    for _ in 0..200 {
        let mut w = |len: usize| -> String { (0..len).map(|_| al[next(al.len())]).collect() };
        let (s, g1, g2) = (w(3 + 8), w(5), w(7));
        let g = format!("{g1} {g2}");
        let c = cert(&format!("{s} {g}"), Some(&s), Some(&g), None, datetime!(2027-11-30 0:00 UTC));
        let f = folder_name(&c, &none()).unwrap();
        assert!(f.len() <= 12 && f.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'), "{f}");
    }
}

#[test]
fn name_limit() {
    let long = "ООО \"ОЧЕНЬ ДЛИННОЕ НАЗВАНИЕ ОРГАНИЗАЦИИ КОТОРОЕ НЕ ВЛЕЗАЕТ НИКУДА\"";
    let c = cert(long, Some("Достоевский-Мышкин"), Some("Фёдор Михайлович Иванович"), Some(long), datetime!(2028-03-16 0:00 UTC));
    let n = container_name(&c, &none());
    assert!(n.len() <= NAME_MAX, "{n}");
    assert!(n.ends_with("_do_16.03.2028"), "{n}");
    let mut t = none();
    t.insert(n.clone());
    let n2 = container_name(&c, &t);
    assert!(n2.len() <= NAME_MAX && n2.ends_with("_2"), "{n2}");
}

#[test]
fn folder_exhausted() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2026-08-08 0:00 UTC));
    let mut t = none();
    t.insert("Prime-260808".into());
    for a in '2'..='9' {
        t.insert(format!("Prim{a}-260808"));
        for b in '2'..='9' { t.insert(format!("Pri{a}{b}-260808")); }
    }
    assert_eq!(folder_name(&c, &t), None);
}

#[test]
fn org_without_person() {
    let c = cert(ORG, None, None, Some(ORG), datetime!(2028-03-16 0:00 UTC));
    assert_eq!(container_name(&c, &none()), "OOO_Logisticheskaya_Kompaniya_Romashka_do_16.03.2028");
}

#[test]
fn surname_only() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), None, None, datetime!(2026-08-08 0:00 UTC));
    assert_eq!(container_name(&c, &none()), "Primerov_do_08.08.2026");
}

#[test]
fn taken_is_case_insensitive() {
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2026-08-08 0:00 UTC));
    let mut t = none();
    t.insert("PRIME-260808".into());
    assert_eq!(folder_name(&c, &t).unwrap(), "Prim2-260808");
    let mut t = none();
    t.insert("PRIMEROV_IP_DO_08.08.2026".into());
    assert_eq!(container_name(&c, &t), "Primerov_IP_do_08.08.2026_2");
}

#[test]
fn dates_in_moscow_time() {
    // 22:30 UTC — уже 22-е по Москве и Минску (UTC+3)
    let c = cert("Примеров Игорь Петрович", Some("Примеров"), Some("Игорь Петрович"), None, datetime!(2027-01-21 22:30 UTC));
    assert_eq!(container_name(&c, &none()), "Primerov_IP_do_22.01.2027");
    assert_eq!(folder_name(&c, &none()).unwrap(), "Prime-270122");
    assert_eq!(rcf::view::date(datetime!(2027-01-21 22:30 UTC)), "22.01.2027");
}
