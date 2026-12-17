use rcf::applog::{log_to, recent_in, rotate};
use std::fs;
use time::macros::datetime;

#[test]
fn log_appends_with_timestamp() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path().join("logs");
    log_to(&d, datetime!(2026-12-17 03:00:05 +3), "первая");
    log_to(&d, datetime!(2026-12-17 03:00:06 +3), "вторая");
    let s = fs::read_to_string(d.join("rcf-2026-12-17.log")).unwrap();
    assert_eq!(s, "2026-12-17 03:00:05 первая\n2026-12-17 03:00:06 вторая\n");
    log_to(&d, datetime!(2026-12-18 00:00:01 +3), "завтра");
    assert_eq!(recent_in(&d, 2), vec!["2026-12-17 03:00:06 вторая", "2026-12-18 00:00:01 завтра"]);
    assert_eq!(recent_in(&d, 10).len(), 3);
    // нет папки — пусто, без паники
    assert!(recent_in(&t.path().join("nope"), 5).is_empty());
}

#[test]
fn log_rotation_removes_old() {
    let t = tempfile::tempdir().unwrap();
    let d = t.path();
    for f in ["rcf-2026-09-17.log", "rcf-2026-09-18.log", "rcf-2026-12-17.log", "other.log", "rcf-2020-01-01.txt", "rcf-bad.log"] {
        fs::write(d.join(f), "x").unwrap();
    }
    rotate(d, datetime!(2026-12-17 12:00 +3));
    let mut left: Vec<String> = fs::read_dir(d).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    // 17.09 — ровно 91 день назад, удалён; 18.09 — 90 дней, остаётся
    assert_eq!(left, ["other.log", "rcf-2020-01-01.txt", "rcf-2026-09-18.log", "rcf-2026-12-17.log", "rcf-bad.log"]);
}

#[test]
fn log_refuses_reparse_point() {
    let t = tempfile::tempdir().unwrap();
    let target = t.path().join("elsewhere");
    fs::create_dir(&target).unwrap();
    fs::write(target.join("rcf-2020-01-01.log"), "x").unwrap();
    let link = t.path().join("logs");
    let ok = std::process::Command::new("cmd").args(["/c", "mklink", "/J"]).arg(&link).arg(&target)
        .output().unwrap().status.success();
    assert!(ok, "junction не создан");
    log_to(&link, datetime!(2026-12-17 03:00 +3), "мимо");
    rotate(&link, datetime!(2026-12-17 03:00 +3));
    let mut left: Vec<String> = fs::read_dir(&target).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
    left.sort();
    assert_eq!(left, ["rcf-2020-01-01.log"], "по ссылке ничего не пишем и не удаляем");
    // родитель-ссылка тоже не годится
    log_to(&link.join("sub"), datetime!(2026-12-17 03:00 +3), "мимо");
    assert!(!target.join("sub").exists());
}
