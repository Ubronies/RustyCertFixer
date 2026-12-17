use rcf::install::{Installed, Paths, Start, fixed_version, is_dev_path, known_version, on_start, plain, ps_quote, uninstall_command};
use std::path::{Path, PathBuf};

#[test]
fn start_decision() {
    use Installed::*;
    let v = Version("0.1.0");
    // сборка разработчика — всегда как есть
    assert_eq!(on_start(false, true, false, Missing, "0.1.0"), Start::Here);
    assert_eq!(on_start(true, true, false, v, "0.1.0"), Start::Here);
    // установленная копия: всё на месте — работаем, нет ярлыка или записи — дочинить (ручная копия)
    assert_eq!(on_start(true, false, true, v, "0.1.0"), Start::Here);
    assert_eq!(on_start(true, false, false, v, "0.1.0"), Start::Repair);
    // не установлена или установлена старее — ставим поверх
    assert_eq!(on_start(false, false, true, Missing, "0.1.0"), Start::Install);
    assert_eq!(on_start(false, false, true, Version("0.0.9"), "0.1.0"), Start::Install);
    // та же версия или новее — запускаем установленную, не откатываем
    assert_eq!(on_start(false, false, true, v, "0.1.0"), Start::RunInstalled);
    assert_eq!(on_start(false, false, true, Version("0.2.0"), "0.1.0"), Start::RunInstalled);
    // версию установленной не прочитать — не перезаписываем
    assert_eq!(on_start(false, false, true, Unreadable, "0.1.0"), Start::Blocked);
}

#[test]
fn installed_version_sources() {
    use Installed::*;
    // exe нет — установки нет, что бы ни было в реестре
    assert_eq!(known_version(false, None, Some("0.3.0")), Missing);
    // версия из самого exe важнее реестра (ручная копия поверх)
    assert_eq!(known_version(true, Some("0.2.0"), Some("0.1.0")), Version("0.2.0"));
    assert_eq!(known_version(true, None, Some("0.1.0")), Version("0.1.0"));
    assert_eq!(known_version(true, Some("мусор"), Some("0.1.0")), Version("0.1.0"));
    assert_eq!(known_version(true, None, None), Unreadable);
    assert_eq!(known_version(true, Some("мусор"), Some("x")), Unreadable);
}

#[test]
fn fixed_file_version() {
    // VS_FIXEDFILEINFO: FILEVERSION 0, 1, 2, 0 → MS = 0<<16|1, LS = 2<<16|0
    assert_eq!(fixed_version(1, 2 << 16), "0.1.2");
    assert_eq!(fixed_version((1 << 16) | 9, (3 << 16) | 7), "1.9.3");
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
