mod common;
use common::{Spec, make_cert};
use rcf::cert::{CertInfo, KeyAlg, parse_der};
use rcf::container::{Container, reader_fqcn};
use rcf::ops::{Action, LOCAL_MACHINE, World, plan_delete_expired, plan_rename};
use rcf::revoke::Revocation;
use rcf::status::Status;
use rcf::store::{ProvInfo, StoredCert};
use rcf::view::*;
use std::path::Path;
use time::{OffsetDateTime, macros::datetime};

const NOW: OffsetDateTime = datetime!(2026-12-17 12:00 UTC);

/// Выдуманный ГОСТ-сертификат: not_before 28.04.2023, срок и отпечаток заданы.
fn cert(until: OffsetDateTime, key_end: Option<&'static str>, t: u8) -> CertInfo {
    let mut c = parse_der(&make_cert(Spec { not_after: until, key_period_end: key_end, ..Spec::default() })).unwrap();
    c.thumbprint = [t; 20];
    c.gost = true;
    c.key_alg = KeyAlg::Gost2012_256;
    c
}

fn cont(root: &Path, folder: &str, cert: Option<CertInfo>, complete: bool, from_cer: bool) -> Container {
    Container { dir: root.join(folder), folder: folder.into(), name: format!("{folder}-name"), complete, cert, cert_from_cer: from_cer }
}

fn stored(c: &CertInfo) -> StoredCert { stored_at(c, "x") }

fn stored_at(c: &CertInfo, container: &str) -> StoredCert {
    StoredCert { cert: c.clone(), prov: Some(ProvInfo { container: container.into(), prov_name: "P".into(), prov_type: 80, key_spec: 1 }) }
}

fn world(root: &Path, containers: Vec<Container>, stores: Vec<(&str, Vec<StoredCert>)>) -> World {
    World {
        root: root.into(),
        containers,
        stores: stores.into_iter().map(|(l, v)| (l.to_string(), v)).collect(),
        reg: vec![],
        now: NOW,
        gost_only: false,
        k_volume: None,
        profiles: vec![],
        incomplete: vec![],
        revoked: Default::default(),
    }
}

#[test]
fn status_labels_and_colours() {
    assert_eq!((status_label(Status::Valid), status_color(Status::Valid)), ("Действует", 0x23744A));
    assert_eq!((status_label(Status::Soon), status_color(Status::Soon)), ("Скоро истекает", 0xA8650F));
    assert_eq!((status_label(Status::Expired), status_color(Status::Expired)), ("Истёк", 0xB3261E));
    assert_eq!((status_label(Status::Revoked), status_color(Status::Revoked)), ("Отозван", 0xB3261E));
    assert_eq!((status_label(Status::Incomplete), status_color(Status::Incomplete)), ("Неполный", 0x8A93A6));
    assert_eq!((status_label(Status::Broken), status_color(Status::Broken)), ("Нет сертификата", 0x8A93A6));
    assert_eq!((date_color(Status::Valid), date_color(Status::Soon)), (0x14213D, 0xA8650F));
}

#[test]
fn notes_under_key_date() {
    let soon = datetime!(2026-12-27 12:00 UTC);
    assert_eq!(row_note(Status::Soon, soon, NOW), "через 10 дн.");
    assert_eq!(row_note(Status::Expired, datetime!(2025-01-01 0:00 UTC), NOW), "истёк");
    assert_eq!(row_note(Status::Valid, datetime!(2028-01-01 0:00 UTC), NOW), "");
    assert_eq!(row_note(Status::Incomplete, soon, NOW), "неполный");
    assert_eq!(row_note(Status::Revoked, soon, NOW), "отозван");
    assert_eq!(date(datetime!(2024-06-19 0:00 UTC)), "19.06.2024");
}

#[test]
fn status_uses_revocation_cache() {
    let t = tempfile::tempdir().unwrap();
    let c = cont(t.path(), "a", Some(cert(datetime!(2028-01-01 0:00 UTC), None, 1)), true, false);
    let mut cache = RevCache::new();
    assert_eq!(key_status(&c, NOW, 30, &cache), Status::Valid);
    cache.insert([1; 20], Revocation::Revoked);
    assert_eq!(key_status(&c, NOW, 30, &cache), Status::Revoked);
    cache.insert([1; 20], Revocation::Unknown("нет цепочки".into()));
    assert_eq!(key_status(&c, NOW, 30, &cache), Status::Valid);
    assert_eq!(key_status(&c, NOW, 400, &RevCache::new()), Status::Soon);
}

#[test]
fn axis_shared_by_rows_and_bar_fractions() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let cs = vec![
        cont(r, "a", Some(cert(datetime!(2027-06-01 0:00 UTC), None, 1)), true, false),
        cont(r, "b", Some(cert(datetime!(2038-04-28 0:00 UTC), Some("20240619000000Z"), 2)), true, false),
        cont(r, "c", None, true, false),
    ];
    let ax = Axis::for_containers(&cs, NOW);
    // от начала года самого раннего ключа до конца года самого позднего срока (сертификат до 2038 ось не растягивает)
    assert_eq!(ax.start, datetime!(2023-01-01 0:00 UTC));
    assert_eq!(ax.end, datetime!(2028-01-01 0:00 UTC));
    let (a0, a1) = bar(&ax, cs[0].cert.as_ref().unwrap());
    assert!((a0 - ax.frac(datetime!(2023-04-28 0:00 UTC))).abs() < 1e-6);
    assert!(a0 > 0.0 && a0 < a1 && a1 < 1.0, "{a0} {a1}");
    assert_eq!(ax.frac(datetime!(2020-01-01 0:00 UTC)), 0.0);
    assert_eq!(ax.frac(datetime!(2040-01-01 0:00 UTC)), 1.0);
    assert!((ax.frac(datetime!(2025-07-02 12:00 UTC)) - 0.5).abs() < 0.01);
    let years: Vec<i32> = ax.years().iter().map(|y| y.year).collect();
    assert_eq!(years, [2023, 2024, 2025, 2026, 2027]);
}

#[test]
fn axis_without_certs_spans_today() {
    let ax = Axis::for_containers(&[], NOW);
    let f = ax.frac(NOW);
    assert!(f > 0.0 && f < 1.0);
}

#[test]
fn hatched_tail_only_when_key_shorter() {
    let ax = Axis { start: datetime!(2023-01-01 0:00 UTC), end: datetime!(2029-01-01 0:00 UTC) };
    let short = cert(datetime!(2027-01-01 0:00 UTC), Some("20240619000000Z"), 1);
    let (_, end) = bar(&ax, &short);
    assert!((end - ax.frac(datetime!(2024-06-19 0:00 UTC))).abs() < 1e-6);
    assert!((ghost_end(&ax, &short).unwrap() - ax.frac(datetime!(2027-01-01 0:00 UTC))).abs() < 1e-6);
    assert_eq!(ghost_end(&ax, &cert(datetime!(2027-01-01 0:00 UTC), None, 2)), None);
    assert_eq!(ghost_end(&ax, &cert(datetime!(2027-01-01 0:00 UTC), Some("20280101000000Z"), 3)), None);
}

#[test]
fn on_pc_and_leftovers_in_profiles() {
    let t = tempfile::tempdir().unwrap();
    let c1 = cert(datetime!(2028-01-01 0:00 UTC), None, 1);
    let c2 = cert(datetime!(2028-01-01 0:00 UTC), None, 2);
    let w = world(t.path(), vec![], vec![
        ("S-1", vec![stored(&c1), stored(&c2)]),
        ("S-2", vec![stored(&c2)]),
        ("S-3", vec![]),
        (LOCAL_MACHINE, vec![stored(&c1)]),
    ]);
    assert_eq!((on_pc(&w, &[1; 20]), in_profiles(&w, &[1; 20])), (Some(true), 1));
    assert_eq!((on_pc(&w, &[2; 20]), in_profiles(&w, &[2; 20])), (Some(false), 2));
    assert_eq!((on_pc_text(Some(true)), on_pc_text(Some(false)), on_pc_text(None)), ("да", "нет", "—"));
    let unread = World { stores: w.stores.iter().filter(|(l, _)| l != LOCAL_MACHINE).cloned().collect(), ..w };
    assert_eq!(on_pc(&unread, &[1; 20]), None);
}

#[test]
fn filter_counts_and_membership() {
    let s = [Status::Valid, Status::Valid, Status::Soon, Status::Expired, Status::Revoked, Status::Incomplete, Status::Broken];
    assert_eq!(filter_counts(&s, 4), [7, 2, 1, 1, 1, 2, 4]);
    assert!(Filter::Incomplete.has(Status::Broken));
    assert!(!Filter::Valid.has(Status::Soon));
    assert!(Filter::All.has(Status::Expired));
    assert_eq!(Filter::from_index(3), Filter::Expired);
}

#[test]
fn search_name_org_inn_any_case() {
    let t = tempfile::tempdir().unwrap();
    let c = cont(t.path(), "a", Some(cert(datetime!(2028-01-01 0:00 UTC), None, 1)), true, false);
    for q in ["", "  ", "примеров", "ИГОРЬ петрович", "ромашка", "7700000000", "770000000000", "0000"] {
        assert!(matches_query(&c, q), "{q}");
    }
    assert!(!matches_query(&c, "сидорова"));
    assert!(!matches_query(&cont(t.path(), "b", None, true, false), "ромашка"));
}

#[test]
fn key_type_and_source_texts() {
    assert_eq!(key_type(KeyAlg::Gost2012_256), "ГОСТ 2012-256");
    assert_eq!(key_type(KeyAlg::Gost2012_512), "ГОСТ 2012-512");
    assert_eq!(key_type(KeyAlg::Gost2001), "ГОСТ 2001");
    assert_eq!(key_type(KeyAlg::Other), "не ГОСТ");
    let t = tempfile::tempdir().unwrap();
    let c = cert(datetime!(2028-01-01 0:00 UTC), None, 1);
    assert_eq!(cert_source(&cont(t.path(), "a", Some(c.clone()), true, false)), "из контейнера");
    assert_eq!(cert_source(&cont(t.path(), "a", Some(c), true, true)), "из файла .cer");
    assert_eq!(cert_source(&cont(t.path(), "a", None, true, false)), "не прочитан");
}

#[test]
fn rename_preview_from_plan() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = world(r, vec![
        cont(r, "6f2e91a0", Some(cert(datetime!(2028-01-01 0:00 UTC), None, 1)), true, false),
        cont(r, "old", Some(cert(datetime!(2025-01-01 0:00 UTC), None, 2)), true, false),
    ], vec![]);
    let plan = plan_rename(&w, &mut |_| {});
    let p = rename_preview(&plan, &w.containers[0]).expect("переименование в плане");
    assert_eq!((p.old_folder.as_str(), p.old_name.as_str()), ("6f2e91a0", "6f2e91a0-name"));
    let Action::Rename { new_folder, new_name, .. } = &plan[0] else { panic!() };
    assert_eq!((&p.new_folder, &p.new_name), (new_folder, new_name));
    assert_eq!(rename_preview(&plan, &w.containers[1]), None);
}

#[test]
fn plan_filtered_to_selection() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let (e1, e2) = (cert(datetime!(2025-01-01 0:00 UTC), None, 1), cert(datetime!(2025-01-01 0:00 UTC), None, 2));
    let w = world(r, vec![
        cont(r, "e1", Some(e1.clone()), true, false),
        cont(r, "e2", Some(e2.clone()), true, false),
        cont(r, "ok", Some(cert(datetime!(2028-01-01 0:00 UTC), None, 3)), true, false),
    ], vec![]);
    let link = |c: &CertInfo, n: &str| stored_at(c, &reader_fqcn(r, n));
    let w = World { stores: vec![("S-1".into(), vec![link(&e1, "e1-name"), link(&e2, "e2-name")])], ..w };
    let plan = plan_delete_expired(&w, &mut |_| {});
    assert_eq!(plan.len(), 4, "{plan:?}");
    let only1 = for_scope(&w, plan.clone(), &Scope::Checked(vec![0]));
    assert_eq!(only1, vec![
        Action::DeleteStoreCert { loc: "S-1".into(), thumb: [1; 20] },
        Action::DeleteDir { dir: r.join("e1") },
    ]);
    assert_eq!(for_scope(&w, plan.clone(), &Scope::All), plan, "все ключи — план целиком");
    assert_eq!(for_scope(&w, plan.clone(), &Scope::One(1)).len(), 2);
    assert!(for_scope(&w, plan, &Scope::Shown(vec![2])).is_empty());
}

#[test]
fn orphans_relink_duplicates_and_registry_only_where_they_belong() {
    use rcf::cpreg::RegContainer;
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let (a, b) = (cert(datetime!(2025-01-01 0:00 UTC), None, 1), cert(datetime!(2025-01-01 0:00 UTC), None, 2));
    let w = World {
        reg: vec![
            RegContainer { key_path: r"HKLM\SOFTWARE\x\Keys\a".into(), name: "a".into(), cert: Some(a.clone()) },
            RegContainer { key_path: r"HKLM\SOFTWARE\x\Keys\orphan".into(), name: "orphan".into(), cert: Some(cert(datetime!(2025-01-01 0:00 UTC), None, 9)) },
        ],
        ..world(r, vec![
            cont(r, "a1", Some(a.clone()), true, false),
            cont(r, "a2", Some(a.clone()), true, false), // дубль a1
            cont(r, "b", Some(b), true, false),
        ], vec![])
    };
    let plan = vec![
        Action::Relink { thumb: [1; 20], old_fqcn: "x".into(), new_fqcn: "y".into() },
        Action::DeleteStoreCert { loc: "S-1".into(), thumb: [7; 20] }, // сертификат без папки на K
        Action::DeleteDir { dir: r.join("a1") },
        Action::DeleteDir { dir: r.join("a2") },
        Action::DeleteDir { dir: r.join("b") },
        Action::DeleteRegContainer { key_path: r"HKLM\SOFTWARE\x\Keys\a".into() },
        Action::DeleteRegContainer { key_path: r"HKLM\SOFTWARE\x\Keys\orphan".into() },
    ];
    // отмечен один из дублей: его папка, перепривязка и контейнер в реестре по отпечатку; папка дубля — нет
    assert_eq!(for_scope(&w, plan.clone(), &Scope::Checked(vec![0])), vec![plan[0].clone(), plan[2].clone(), plan[5].clone()]);
    // показаны все строки, но фильтр включён: сироты (сертификат без папки, чужой контейнер в реестре) не входят
    let shown = for_scope(&w, plan.clone(), &Scope::Shown(vec![0, 1, 2]));
    assert!(!shown.contains(&plan[1]) && !shown.contains(&plan[6]), "{shown:?}");
    assert_eq!(shown.len(), 5);
    assert_eq!(for_scope(&w, plan.clone(), &Scope::All).len(), 7);
}

#[test]
fn scope_texts() {
    let t = tempfile::tempdir().unwrap();
    let w = world(t.path(), vec![cont(t.path(), "a", None, true, false), cont(t.path(), "b", None, true, false)], vec![]);
    assert_eq!(scope(vec![1], vec![0, 1], true), Scope::Checked(vec![1]));
    assert_eq!(scope(vec![], vec![0], true), Scope::Shown(vec![0]));
    assert_eq!(scope(vec![], vec![0, 1], false), Scope::All);
    assert_eq!(scope_line(&w, &Scope::Checked(vec![1])), "Область: отмеченные — 1");
    assert_eq!(scope_line(&w, &Scope::Shown(vec![0, 1])), "Область: показанные по фильтру — 2");
    assert_eq!(scope_line(&w, &Scope::All), "Область: все ключи, включая сертификаты без папки на K");
    assert_eq!(scope_line(&w, &Scope::One(1)), "Область: ключ b");
    assert_eq!(footer_text(&Scope::Checked(vec![0, 1])), "Выбрано 2");
    assert_eq!(footer_text(&Scope::Shown(vec![0])), "Ничего не отмечено — действие для показанных (1)");
    assert_eq!(footer_text(&Scope::All), "Ничего не отмечено — действие для всех");
    assert_eq!(scope_indices(&w, &Scope::All), vec![0, 1]);
    assert_eq!(scope_indices(&w, &Scope::One(1)), vec![1]);
}

#[test]
fn rows_and_details_from_world() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let short = cert(datetime!(2038-04-28 0:00 UTC), Some("20240619000000Z"), 1);
    let ok = cert(datetime!(2027-06-01 0:00 UTC), None, 2);
    let w = world(r, vec![
        cont(r, "a", Some(short.clone()), true, false),
        cont(r, "b", Some(ok.clone()), true, true),
        cont(r, "c", None, false, false),
    ], vec![("S-1", vec![stored(&ok)]), ("S-2", vec![]), (LOCAL_MACHINE, vec![stored(&ok)])]);
    let ax = Axis::for_containers(&w.containers, NOW);
    let rows = rows(&w, 30, &RevCache::new(), &ax);
    assert_eq!(rows.len(), 3);
    assert_eq!((rows[0].status, rows[0].until.as_str(), rows[0].note.as_str()), (Status::Expired, "19.06.2024", "истёк"));
    assert!(rows[0].ghost_end.is_some());
    assert_eq!((rows[1].title.as_str(), rows[1].subtitle.as_str(), rows[1].on_pc.as_str()), ("Примеров Игорь Петрович", "ООО \"Ромашка\"", "да"));
    assert_eq!(rows[0].on_pc, "нет");
    assert_eq!((rows[2].title.as_str(), rows[2].status), ("c", Status::Broken));

    let mut cache = RevCache::new();
    cache.insert([2; 20], Revocation::Good);
    let plan = plan_rename(&w, &mut |_| {});
    let d = details(&w, 1, 30, &cache, &plan);
    assert_eq!(d.stamp, "Действует до 01.06.2027");
    assert_eq!((d.key_type.as_str(), d.source.as_str(), d.revocation.as_str()), ("ГОСТ 2012-256", "из файла .cer", "не отозван"));
    assert_eq!((d.inn.as_str(), d.inn_le.as_str(), d.snils.as_str(), d.kpp.as_str()), ("770000000000", "7700000000", "00000000000", "—"));
    assert_eq!((d.on_pc.as_str(), d.in_profiles), ("да", 1));
    assert_eq!(d.thumb, "02".repeat(20));
    let d0 = details(&w, 0, 30, &cache, &plan);
    assert_eq!((d0.stamp.as_str(), d0.key_until.as_str(), d0.key_short), ("Истёк 19.06.2024", "19.06.2024 — раньше сертификата", true));
    assert_eq!(d0.cert_until, "28.04.2038");
    assert_eq!(d0.revocation, "не проверен");
    assert_eq!((d.profiles_line.as_str(), d0.profiles_line.as_str()), ("Ещё в профилях: 1", "Ещё в профилях: нет"));
}

#[test]
fn small_texts() {
    assert_eq!(count_text(1), "1 контейнер");
    assert_eq!(count_text(3), "3 контейнера");
    assert_eq!(count_text(12), "12 контейнеров");
    assert_eq!(count_text(50), "50 контейнеров");
    assert_eq!(count_text(22), "22 контейнера");
    assert_eq!(plural(11, "действие", "действия", "действий"), "11 действий");
    assert_eq!(plural(21, "действие", "действия", "действий"), "21 действие");
    assert_eq!(thumb_hex(&[0xAB; 20]), "AB".repeat(20));
    assert_eq!(backup_hint(Path::new(r"K:\"), "rename"), r"K:\_RCF\backup\<дата>_<время>_rename.zip");
    assert_eq!(revocation_text(Some(&Revocation::Unknown("нет корня".into()))), "не проверен: нет корня");
}

#[test]
fn rescope_follows_folders_after_reload() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let c = |f: &str| cont(r, f, None, true, false);
    let old = world(r, vec![c("a"), c("b"), c("c")], vec![]);
    let new = world(r, vec![c("c"), c("a")], vec![]); // b пропала, порядок другой
    assert_eq!(rescope(&old, &new, &Scope::Checked(vec![0, 1])), Scope::Checked(vec![1]));
    assert_eq!(rescope(&old, &new, &Scope::Shown(vec![2, 0])), Scope::Shown(vec![0, 1]));
    assert_eq!(rescope(&old, &new, &Scope::One(2)), Scope::One(0));
    assert_eq!(rescope(&old, &new, &Scope::One(1)), Scope::Shown(vec![]), "пропавшая строка — пустая область");
    assert_eq!(rescope(&old, &new, &Scope::All), Scope::All);
}

#[test]
fn fresh_plan_differs_after_change() {
    // что сверяет окно перед выполнением: план по свежему снимку той же области
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let exp = cert(datetime!(2025-01-01 0:00 UTC), None, 1);
    let old = world(r, vec![cont(r, "e1", Some(exp.clone()), true, false)], vec![]);
    let confirmed = for_scope(&old, plan_delete_expired(&old, &mut |_| {}), &Scope::One(0));
    let same = world(r, vec![cont(r, "e1", Some(exp), true, false)], vec![]);
    assert_eq!(for_scope(&same, plan_delete_expired(&same, &mut |_| {}), &rescope(&old, &same, &Scope::One(0))), confirmed);
    let renewed = world(r, vec![cont(r, "e1", Some(cert(datetime!(2028-01-01 0:00 UTC), None, 2)), true, false)], vec![]);
    assert_ne!(for_scope(&renewed, plan_delete_expired(&renewed, &mut |_| {}), &rescope(&old, &renewed, &Scope::One(0))), confirmed);
}

#[test]
fn no_k_rows_once_per_cert_without_foreign_and_non_gost() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let on_k = cert(datetime!(2028-01-01 0:00 UTC), None, 1);
    let (exp, rev, ok) = (cert(datetime!(2025-01-01 0:00 UTC), None, 2), cert(datetime!(2028-01-01 0:00 UTC), None, 3),
        cert(datetime!(2028-01-01 0:00 UTC), None, 4));
    let mut rsa = cert(datetime!(2025-01-01 0:00 UTC), None, 5);
    rsa.gost = false;
    let gone = reader_fqcn(r, "gone");
    let w = World {
        profiles: vec![rcf::profiles::Profile { sid: "S-1".into(), path: r.join("ivanov") }],
        ..world(r, vec![cont(r, "a", Some(on_k.clone()), true, false)], vec![
            ("S-1", vec![stored_at(&on_k, &gone), stored_at(&exp, &gone), stored_at(&rev, &gone), stored_at(&rsa, &gone),
                         stored_at(&cert(datetime!(2025-01-01 0:00 UTC), None, 6), r"\\.\HDIMAGE\x")]),
            ("S-2", vec![stored_at(&exp, &gone)]),
            (LOCAL_MACHINE, vec![stored_at(&exp, &gone), stored_at(&ok, &gone)]),
        ])
    };
    let n = no_k(&w);
    let got: Vec<(u8, bool, Vec<String>)> = n.iter().map(|x| (x.cert.thumbprint[0], x.on_pc, x.profiles.clone())).collect();
    assert_eq!(got, vec![
        (2, true, vec!["ivanov".to_string(), "S-2".to_string()]),
        (3, false, vec!["ivanov".to_string()]),
        (4, true, vec![]),
    ]);
    let mut cache = RevCache::new();
    cache.insert([3; 20], Revocation::Revoked);
    let ax = Axis::for_containers(&w.containers, NOW);
    let rows = no_k_rows(&w, &n, 30, &cache, &ax);
    let st: Vec<(Status, &str)> = rows.iter().map(|r| (r.status, r.on_pc.as_str())).collect();
    assert_eq!(st, vec![(Status::Expired, "да"), (Status::Revoked, "нет"), (Status::Valid, "да")]);
    let d = no_k_details(&w, &n[0], 30, &cache);
    assert_eq!(d.profiles_line, "Профили: 2 (ivanov, S-2)");
    assert_eq!((d.on_pc.as_str(), d.no_k, d.status), ("да", true, Status::Expired));
    assert_eq!(filter_counts(&[Status::Valid, Status::Expired], n.len())[6], 3);
    assert!(!Filter::NoK.has(Status::Valid));
}

#[test]
fn no_k_scope_narrows_delete_to_those_certs() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let e1 = cert(datetime!(2025-01-01 0:00 UTC), None, 1);
    let gone = |c: &CertInfo| stored_at(c, &reader_fqcn(r, "gone"));
    let (o1, o2) = (cert(datetime!(2025-01-01 0:00 UTC), None, 7), cert(datetime!(2028-01-01 0:00 UTC), None, 8));
    let w = World {
        revoked: [[8; 20]].into(),
        ..world(r, vec![cont(r, "e1", Some(e1.clone()), true, false)],
            vec![("S-1", vec![stored_at(&e1, &reader_fqcn(r, "e1-name")), gone(&o1), gone(&o2)])])
    };
    let plan = plan_delete_expired(&w, &mut |_| {});
    assert_eq!(plan.len(), 4, "{plan:?}");
    let s = Scope::NoK { thumbs: vec![[8; 20]], checked: true };
    assert_eq!(for_scope(&w, plan.clone(), &s), vec![Action::DeleteStoreCert { loc: "S-1".into(), thumb: [8; 20] }]);
    assert!(for_scope(&w, plan.clone(), &Scope::Shown(vec![0])).iter().all(|a| !matches!(a, Action::DeleteStoreCert { thumb, .. } if thumb[0] > 1)),
        "сертификаты без папки на K — только в «все» или отмеченные");
    assert_eq!(for_scope(&w, plan_rename(&w, &mut |_| {}), &s), vec![], "имена и установка их не касаются");
    assert_eq!(rescope(&w, &w, &s), s);
    assert_eq!(scope_line(&w, &s), "Область: сертификаты без папки на K — 1");
    assert_eq!(footer_text(&s), "Выбрано 1");
    assert_eq!(footer_text(&Scope::NoK { thumbs: vec![[7; 20], [8; 20]], checked: false }), "Ничего не отмечено — действие для показанных (2)");
}

#[test]
fn key_short_only_when_shown_dates_differ() {
    let same_day = cert(datetime!(2028-03-16 12:00 UTC), Some("20280316080000Z"), 1);
    assert!(!key_short(&same_day), "ключ кончается за несколько часов в тот же день по UTC+3");
    let earlier = cert(datetime!(2028-03-16 12:00 UTC), Some("20280315080000Z"), 1);
    assert!(key_short(&earlier));
    assert!(!key_short(&cert(datetime!(2028-03-16 12:00 UTC), None, 1)));
}

#[test]
fn tidy_sections_on_world_without_deleted_folders() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let exp = cert(datetime!(2025-01-01 0:00 UTC), None, 1);
    let ok = cert(datetime!(2028-01-01 0:00 UTC), None, 2);
    let w = World {
        k_volume: Some(r"FAT12\T_X".into()),
        ..world(r, vec![cont(r, "e1", Some(exp), true, false), cont(r, "ok", Some(ok.clone()), true, false)],
            vec![(LOCAL_MACHINE, vec![])])
    };
    let td = tidy(&w, &Scope::All, &mut |_| {});
    assert_eq!(td.delete, vec![Action::DeleteDir { dir: r.join("e1") }]);
    assert!(!td.rename_skipped);
    // удаляемая папка не переименовывается и не ставится; остальное — как обычно
    assert!(td.rename.iter().all(|a| matches!(a, Action::Rename { dir, .. } if *dir == r.join("ok"))) && td.rename.len() == 1, "{:?}", td.rename);
    assert_eq!(td.install.len(), 1);
    assert!(matches!(&td.install[0], Action::Install { thumb, .. } if *thumb == [2; 20]));
    // отмечена только истёкшая — после удаления в области ничего
    let one = tidy(&w, &Scope::Checked(vec![0]), &mut |_| {});
    assert_eq!((one.delete.len(), one.rename.len(), one.install.len()), (1, 0, 0));
    // неполный снимок — имена пропускаются (M1)
    let inc = tidy(&World { incomplete: vec!["профиль".into()], ..w.clone() }, &Scope::All, &mut |_| {});
    assert!(inc.rename.is_empty() && inc.rename_skipped);
    // установка после переименования: тот же отпечаток, новое имя
    let renamed = World { containers: vec![Container { name: "new-name".into(), ..cont(r, "new", Some(ok), true, false) }], ..w.clone() };
    let inst = install_promised(&renamed, &td.install);
    assert_eq!(inst, vec![Action::Install { thumb: [2; 20], fqcn: reader_fqcn(r, "new-name") }]);
    assert_eq!(install_promised(&renamed, &[]), vec![]);
}

/// Истёкший e1 и действующий ok (ему нужны имена и установка); `LocalMachine` прочитан.
fn tidy_world(r: &Path) -> World {
    World {
        k_volume: Some(r"FAT12\T_X".into()),
        ..world(r, vec![cont(r, "e1", Some(cert(datetime!(2025-01-01 0:00 UTC), None, 1)), true, false),
                        cont(r, "ok", Some(cert(datetime!(2028-01-01 0:00 UTC), None, 2)), true, false)],
            vec![(LOCAL_MACHINE, vec![])])
    }
}

type Calls = Vec<String>;
fn fake_exec<'a>(calls: &'a mut Calls, fail: &'a str) -> impl FnMut(&World, &[Action], &str) -> Result<std::path::PathBuf, String> + 'a {
    move |_, _, action| {
        calls.push(action.to_string());
        if action == fail { Err("сбой".into()) } else { Ok(format!("{action}.zip").into()) }
    }
}

#[test]
fn run_tidy_step1_mismatch_changes_nothing() {
    let t = tempfile::tempdir().unwrap();
    let w = tidy_world(t.path());
    let td = tidy(&w, &Scope::All, &mut |_| {});
    let renewed = World { containers: w.containers[1..].to_vec(), ..w.clone() }; // e1 уже нет
    let mut calls = vec![];
    let r = run_tidy(&renewed, &td, &Scope::All, &w, &mut || unreachable!(), &mut fake_exec(&mut calls, ""), &mut |_| {});
    assert_eq!(r, None);
    assert!(calls.is_empty());
}

#[test]
fn run_tidy_stale_at_names_reports_delete_zip() {
    let t = tempfile::tempdir().unwrap();
    let w = tidy_world(t.path());
    let td = tidy(&w, &Scope::All, &mut |_| {});
    let gone = World { containers: vec![], ..w.clone() }; // и ok пропал, пока удаляли
    let mut calls = vec![];
    let r = run_tidy(&w, &td, &Scope::All, &w, &mut || Ok((gone.clone(), vec![])), &mut fake_exec(&mut calls, ""), &mut |_| {});
    let e = r.unwrap().unwrap_err();
    assert!(e.contains(STALE) && e.contains("delete-expired.zip") && e.contains("имена"), "{e}");
    assert_eq!(calls, ["delete-expired"]);
}

#[test]
fn run_tidy_install_error_lists_all_zips() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = tidy_world(r);
    let td = tidy(&w, &Scope::All, &mut |_| {});
    let after = World { containers: w.containers[1..].to_vec(), ..w.clone() };
    let rp = plan_rename(&after, &mut |_| {});
    let mut calls = vec![];
    let res = run_tidy(&w, &td, &Scope::All, &w, &mut || Ok((after.clone(), rp.clone())), &mut fake_exec(&mut calls, "install"), &mut |_| {});
    let e = res.unwrap().unwrap_err();
    assert!(e.contains("установка") && e.contains("delete-expired.zip") && e.contains("rename.zip") && e.contains("сбой"), "{e}");
    assert_eq!(calls, ["delete-expired", "rename", "install"]);
}

#[test]
fn run_tidy_skips_empty_steps() {
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let w = World { containers: tidy_world(r).containers[1..].to_vec(), ..tidy_world(r) };
    let td = tidy(&w, &Scope::All, &mut |_| {});
    assert!(td.delete.is_empty());
    let rp = plan_rename(&w, &mut |_| {});
    let mut calls = vec![];
    let ok = run_tidy(&w, &td, &Scope::All, &w, &mut || Ok((w.clone(), rp.clone())), &mut fake_exec(&mut calls, ""), &mut |_| {});
    let m = ok.unwrap().unwrap();
    assert_eq!(calls, ["rename", "install"]);
    assert!(m.contains("rename.zip") && m.contains("install.zip") && !m.contains("delete"), "{m}");
}

#[test]
fn after_delete_drops_folders_store_certs_and_registry() {
    use rcf::cpreg::RegContainer;
    let t = tempfile::tempdir().unwrap();
    let r = t.path();
    let e = cert(datetime!(2025-01-01 0:00 UTC), None, 1);
    let ok = cert(datetime!(2028-01-01 0:00 UTC), None, 2);
    let w = World {
        reg: vec![RegContainer { key_path: r"HKLM\SOFTWARE\x\Keys\e".into(), name: "e".into(), cert: Some(e.clone()) }],
        ..world(r, vec![cont(r, "e1", Some(e.clone()), true, false), cont(r, "ok", Some(ok.clone()), true, false)],
            vec![("S-1", vec![stored(&e), stored(&ok)]), (LOCAL_MACHINE, vec![stored(&e)])])
    };
    let a = after_delete(&w, &[
        Action::Relink { thumb: [2; 20], old_fqcn: "x".into(), new_fqcn: r"\\.\FAT12_K\ok-name".into() },
        Action::DeleteDir { dir: r.join("e1") },
        Action::DeleteStoreCert { loc: "S-1".into(), thumb: [1; 20] },
        Action::DeleteStoreCert { loc: LOCAL_MACHINE.into(), thumb: [1; 20] },
        Action::DeleteRegContainer { key_path: r"HKLM\SOFTWARE\x\Keys\e".into() },
    ]);
    assert_eq!(a.containers.iter().map(|c| c.folder.as_str()).collect::<Vec<_>>(), ["ok"]);
    assert_eq!(a.stores.iter().map(|(l, v)| (l.as_str(), v.len())).collect::<Vec<_>>(), [("S-1", 1), (LOCAL_MACHINE, 0)]);
    assert!(a.reg.is_empty());
    // ссылка `x` сертификата 2 переведена, как сделает шаг удаления
    assert_eq!(a.stores[0].1[0].prov.as_ref().unwrap().container, r"\\.\FAT12_K\ok-name");
}
