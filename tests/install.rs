use rcf::install::{Paths, Start, is_dev_path, on_start, plain, ps_quote, uninstall_command};
use std::path::{Path, PathBuf};

#[test]
fn start_decision() {
    // из Program Files и сборка разработчика — работаем как есть
    assert_eq!(on_start(true, false, Some("0.1.0"), "0.1.0"), Start::Here);
    assert_eq!(on_start(false, true, None, "0.1.0"), Start::Here);
    assert_eq!(on_start(false, true, Some("0.0.1"), "0.1.0"), Start::Here);
    // не установлена или установлена старее — ставим поверх
    assert_eq!(on_start(false, false, None, "0.1.0"), Start::Install);
    assert_eq!(on_start(false, false, Some("0.0.9"), "0.1.0"), Start::Install);
    // та же версия или новее — запускаем установленную, не откатываем
    assert_eq!(on_start(false, false, Some("0.1.0"), "0.1.0"), Start::RunInstalled);
    assert_eq!(on_start(false, false, Some("0.2.0"), "0.1.0"), Start::RunInstalled);
    // непонятная версия в реестре — переустановить
    assert_eq!(on_start(false, false, Some("мусор"), "0.1.0"), Start::Install);
}

#[test]
fn uninstall_string_quoted() {
    assert_eq!(uninstall_command(Path::new(r"C:\Program Files\RCF\rcf.exe")), r#""C:\Program Files\RCF\rcf.exe" --uninstall"#);
}

#[test]
fn paths() {
    let p = Paths::new(Path::new(r"C:\Program Files"), Path::new(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs"));
    assert_eq!(p.dir, PathBuf::from(r"C:\Program Files\RCF"));
    assert_eq!(p.exe, PathBuf::from(r"C:\Program Files\RCF\rcf.exe"));
    assert_eq!(p.folder, PathBuf::from(r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Rusty Inc"));
    assert_eq!(p.lnk, p.folder.join("RCF.lnk"));
    assert_eq!(p.uninstall_lnk, p.folder.join("Удалить RCF.lnk"));
}

#[test]
fn verbatim_prefix_stripped() {
    assert_eq!(plain(Path::new(r"\\?\C:\Program Files\RCF")), r"C:\Program Files\RCF");
    assert_eq!(plain(Path::new(r"C:\Program Files\RCF")), r"C:\Program Files\RCF");
}

#[test]
fn quotes_for_powershell() {
    assert_eq!(ps_quote(r"C:\Users\O'Neil\a.lnk"), r"'C:\Users\O''Neil\a.lnk'");
    assert_eq!(ps_quote("a'; Remove-Item x; '"), "'a''; Remove-Item x; '''");
}

#[test]
fn dev_paths() {
    assert!(is_dev_path(Path::new(r"D:\Claude\Projects\RustyCertFixer\target\release\rcf.exe")));
    assert!(is_dev_path(Path::new(r"D:\X\TARGET\debug\rcf.exe")));
    assert!(!is_dev_path(Path::new(r"C:\Users\a\Downloads\rcf.exe")));
    assert!(!is_dev_path(Path::new(r"C:\Program Files\RCF\rcf.exe")));
}
