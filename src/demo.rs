//! Демо-данные для скриншотов (только отладочная сборка, `--demo`). Все люди и организации выдуманы.
use rcf::cert::{CertInfo, KeyAlg};
use rcf::container::Container;
use rcf::ops::{LOCAL_MACHINE, World};
use rcf::revoke::Revocation;
use rcf::store::{ProvInfo, StoredCert};
use rcf::view::RevCache;
use std::path::PathBuf;
use time::{Duration, OffsetDateTime};

struct K {
    folder: &'static str,
    name: &'static str,
    cn: &'static str,
    fio: (&'static str, &'static str),
    org: Option<&'static str>,
    /// дней от сегодня: начало, срок сертификата, срок ключа
    from: i64,
    to: i64,
    key_to: Option<i64>,
    alg: KeyAlg,
    thumb: u8,
    complete: bool,
    from_cer: bool,
    /// 0 — не стоит на ПК; иначе стоит, а у истёкших столько профилей ещё хранят копию
    users: usize,
}

/// Выдуманные папки профилей (по числу пользователей).
const USERS: [&str; 14] = ["ivanov", "petrova", "sidorov", "kuznetsova", "smirnov", "popova", "vasiliev", "sokolova",
    "mikhailov", "novikova", "fedorov", "morozova", "volkov", "alekseeva"];

fn keys() -> Vec<K> {
    let k = |folder, name, cn, fio, org, from, to, thumb, users| K {
        folder, name, cn, fio, org, from, to, key_to: None, alg: KeyAlg::Gost2012_256, thumb, complete: true, from_cer: false, users,
    };
    vec![
        k("fd7c1a02", "Примеров Игорь Петрович", "Примеров Игорь Петрович", ("Примеров", "Игорь Петрович"), Some("ООО «Альфа-Лог»"), -496, -131, 1, 14),
        K { alg: KeyAlg::Gost2012_512, ..k("OOORomas-280316", "OOO_Romashka_Shirokov_DO_do_16.03.2028", "ООО «Ромашка»", ("Широков", "Денис Олегович"), Some("ООО «Ромашка»"), 89, 455, 2, 14) },
        K { key_to: Some(-546), ..k("6f2e91a0", "6f2e91a0-44c1-4d7b-9a3e-1c58 копия", "Сидорова Анна Павловна", ("Сидорова", "Анна Павловна"), Some("ООО «Ромашка-Электро»"), -912, 4150, 3, 9) },
        k("Kotova-270113", "IP_Kotova_VI_do_13.01.2027", "Котова Вера Ильинична", ("Котова", "Вера Ильинична"), None, -339, 27, 4, 14),
        k("Zvezd-261225", "OOO_Zvezda_Plyus_Belova_IP_do_25.12.2026", "ООО «Звезда Плюс»", ("Белова", "Ирина Петровна"), Some("ООО «Звезда Плюс»"), -357, 8, 5, 12),
        k("Sever-270121", "OOO_Severnyj_port_Lebedev_GR_do_21.01.2027", "Лебедев Глеб Романович", ("Лебедев", "Глеб Романович"), Some(LONG_ORG), -330, 35, 6, 14),
        k("Lebedev2", "Lebedev копия", "Лебедев Глеб Романович", ("Лебедев", "Глеб Романович"), Some(LONG_ORG), -330, 35, 6, 14),
        k("Globu-260724", "OOO_Globus_Morozova_YuA_do_24.07.2026", "ООО «Глобус»", ("Морозова", "Юлия Андреевна"), Some("ООО «Глобус»"), -511, -146, 7, 6),
        K { from_cer: true, ..k("Orbit-270306", "OOO_Orbita_Zajceva_PI_do_06.03.2027", "Зайцева Полина Игоревна", ("Зайцева", "Полина Игоревна"), Some("ООО «Орбита»"), -286, 79, 8, 0) },
        K { alg: KeyAlg::Gost2001, ..k("a91c33f0", "Orlov", "Орлов Степан Ильич", ("Орлов", "Степан Ильич"), Some("ООО «Вектор»"), -1359, -994, 9, 0) },
        K { complete: false, ..k("Petrenko", "Petrenko", "Петренко Дарья Олеговна", ("Петренко", "Дарья Олеговна"), None, -100, 265, 10, 0) },
        k("Vekto-271102", "OOO_Vektor_Gromov_AS_do_02.11.2027", "Громов Артём Сергеевич", ("Громов", "Артём Сергеевич"), Some("ООО «Вектор»"), -46, 320, 11, 14),
        k("Maple-270905", "OOO_Klen_Sokolova_ES_do_05.09.2027", "Соколова Елена Сергеевна", ("Соколова", "Елена Сергеевна"), Some("ООО «Клён»"), -102, 262, 12, 13),
    ]
}

/// Длинное название — проверка переноса в карточке.
const LONG_ORG: &str = "ООО «Северный морской торговый порт и транспортно-логистическая компания»";

fn sid(p: usize) -> String { format!("S-1-5-21-0-0-0-{}", 1001 + p) }

fn inn(t: u8) -> String { format!("77000000{:04}", t as u32 * 37) }

/// Снимок с выдуманными ключами и кэш отзыва (один отозван) на сегодня.
pub fn world(now: OffsetDateTime) -> (World, RevCache) {
    let root = PathBuf::from(r"K:\");
    let day = |d: i64| now + Duration::days(d);
    let mut containers: Vec<Container> = keys().iter().map(|k| {
        let ci = CertInfo {
            der: vec![],
            thumbprint: [k.thumb; 20],
            cn: k.cn.into(),
            surname: Some(k.fio.0.into()),
            given: Some(k.fio.1.into()),
            org: k.org.map(Into::into),
            inn: Some(inn(k.thumb)),
            inn_le: k.org.map(|_| format!("770000{:04}", k.thumb as u32 * 11)),
            kpp: k.org.map(|_| "770001001".into()),
            snils: Some(format!("000000{:05}", k.thumb as u32 * 7)),
            // 40 hex-символов, как у настоящих УЦ: проверка переноса в карточке
            serial_hex: format!("7C00{:02X}1E5A9B00000A{:02X}0000F3D2C1B0A9988776", k.thumb, k.thumb),
            issuer_cn: "УЦ «Пример»".into(),
            not_before: day(k.from),
            not_after: day(k.to),
            key_not_after: k.key_to.map(day),
            gost: true,
            key_alg: k.alg,
            also: vec![],
        };
        Container { dir: root.join(k.folder), folder: k.folder.into(), name: k.name.into(), complete: k.complete, cert: Some(ci), cert_from_cer: k.from_cer }
    }).collect();
    containers.push(Container { dir: root.join("broken01"), folder: "broken01".into(), name: "broken".into(), complete: true, cert: None, cert_from_cer: false });

    // `users > 0` — стоит в «Локальном компьютере»; у истёкших ещё и остатки в профилях (от прошлых версий)
    let mut stores: Vec<(String, Vec<StoredCert>)> = (0..USERS.len()).map(|p| (sid(p), vec![])).collect();
    stores.push((LOCAL_MACHINE.into(), vec![]));
    let lm = stores.len() - 1;
    for (k, c) in keys().iter().zip(&containers) {
        let stored = || StoredCert { cert: c.cert.clone().unwrap(), prov: Some(ProvInfo {
            container: format!(r"\\.\FAT12_K\{}", k.name), prov_name: "Crypto-Pro".into(), prov_type: 80, key_spec: 1 }) };
        if k.users > 0 && !stores[lm].1.iter().any(|s| s.cert.thumbprint == [k.thumb; 20]) { stores[lm].1.push(stored()); }
        if k.key_to.unwrap_or(k.to) >= 0 { continue; }
        for (_, certs) in stores.iter_mut().take(k.users.min(USERS.len())) {
            if !certs.iter().any(|s| s.cert.thumbprint == [k.thumb; 20]) { certs.push(stored()); }
        }
    }
    // «Нет на K»: истёкший (на ПК и у двух пользователей), отозванный (на ПК), действующий (у одного пользователя)
    let orphans = [
        (20u8, "Тихонов Олег Васильевич", "ООО «Полюс»", -700, -40, vec![lm, 0, 1]),
        (21, "Гусева Мария Андреевна", "ООО «Ладога»", -200, 160, vec![lm]),
        (22, "Комаров Илья Степанович", "ООО «Меридиан»", -60, 300, vec![2]),
    ];
    for (t, cn, org, from, to, locs) in orphans {
        let (sn, given) = cn.split_once(' ').unwrap();
        let ci = CertInfo {
            der: vec![], thumbprint: [t; 20], cn: cn.into(), surname: Some(sn.into()), given: Some(given.into()), org: Some(org.into()),
            inn: Some(inn(t)), inn_le: None, kpp: None, snils: None, serial_hex: format!("01D7{t:02X}C0FFEE00000000000000000000000000{t:02X}"),
            issuer_cn: "УЦ «Пример»".into(), not_before: day(from), not_after: day(to), key_not_after: None, gost: true, key_alg: KeyAlg::Gost2012_256, also: vec![],
        };
        let prov = ProvInfo { container: format!(r"\\.\FAT12_K\old_{t}"), prov_name: "Crypto-Pro".into(), prov_type: 80, key_spec: 1 };
        for l in locs { stores[l].1.push(StoredCert { cert: ci.clone(), prov: Some(prov.clone()) }); }
    }
    let profiles = USERS.iter().enumerate()
        .map(|(i, u)| rcf::profiles::Profile { sid: sid(i), path: PathBuf::from(format!(r"C:\Users\{u}")) }).collect();
    let mut cache = RevCache::new();
    cache.insert([12; 20], Revocation::Revoked);
    cache.insert([2; 20], Revocation::Good);
    cache.insert([21; 20], Revocation::Revoked);
    let w = World { root, containers, stores, reg: vec![], now, k_volume: Some(r"FAT12\DEMO_K".into()), profiles, incomplete: vec![], revoked: Default::default() };
    (w, cache)
}
