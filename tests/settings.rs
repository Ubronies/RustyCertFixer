use rcf::settings::Settings;
use std::fs;

#[test]
fn settings_defaults_and_broken_file() {
    let t = tempfile::tempdir().unwrap();
    let p = t.path().join("RCF").join("settings.toml");
    let d = Settings::load_from(&p); // файла нет
    assert_eq!((d.auto, d.auto_delete, d.auto_update, d.soon_days), (false, false, true, 30));

    let s = Settings { auto: true, auto_delete: true, auto_update: false, soon_days: 14 };
    s.save_to(&p).unwrap();
    assert_eq!(Settings::load_from(&p), s);

    assert!(!p.with_extension("toml.tmp").exists(), "временный файл остался");

    fs::write(&p, "auto = [не toml").unwrap();
    assert_eq!(Settings::load_from(&p), Settings::default());
    let (s, err) = Settings::read(&p);
    assert_eq!(s, Settings::default());
    assert!(err.is_some(), "битый файл должен попасть в журнал");
    assert!(Settings::read(&t.path().join("нет.toml")).1.is_none(), "нет файла — не ошибка");

    // старый файл без новых ключей: недостающие берутся по умолчанию
    fs::write(&p, "auto = true\n").unwrap();
    assert_eq!(Settings::load_from(&p), Settings { auto: true, ..Settings::default() });
}
