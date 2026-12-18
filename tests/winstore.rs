mod common;
use common::{Spec, make_cert};
use rcf::cert::{KeyAlg, parse_der};
use rcf::store::*;
use rcf::{cpreg, profiles};
use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, KEY_ALL_ACCESS, RegDeleteTreeW};

fn cert_with(alg: KeyAlg) -> rcf::cert::CertInfo {
    let mut c = parse_der(&make_cert(Spec::default())).unwrap();
    c.key_alg = alg;
    c
}

#[test]
fn same_container_matches_both_forms() {
    let unique = r"FAT12\1234_LABEL\Prime-260808\0001";
    let fqcn = r"\\.\FAT12_K\Primerov_IP_do_08.08.2026";
    assert!(same_container(unique, fqcn, unique));
    assert!(same_container(&unique.to_uppercase(), fqcn, unique));
    assert!(same_container(fqcn, fqcn, unique));
    assert!(same_container(&fqcn.to_lowercase(), fqcn, unique));
    assert!(!same_container(r"FAT12\1234_LABEL\Other\0001", fqcn, unique));
}

#[test]
fn prov_for_maps_algorithms() {
    let u = "x";
    let p = prov_for(&cert_with(KeyAlg::Gost2012_256), u);
    assert_eq!((p.prov_name.as_str(), p.prov_type, p.key_spec), ("Crypto-Pro GOST R 34.10-2012 Cryptographic Service Provider", 80, 1));
    assert_eq!(p.container, u);
    let p = prov_for(&cert_with(KeyAlg::Gost2012_512), u);
    assert_eq!((p.prov_name.as_str(), p.prov_type), ("Crypto-Pro GOST R 34.10-2012 Strong Cryptographic Service Provider", 81));
    let p = prov_for(&cert_with(KeyAlg::Gost2001), u);
    assert_eq!((p.prov_name.as_str(), p.prov_type), ("Crypto-Pro GOST R 34.10-2001 Cryptographic Service Provider", 75));
}

#[test]
fn profiles_list_reads_profile_list() {
    let ps = profiles::list();
    assert!(!ps.is_empty());
    assert!(ps.iter().all(|p| p.sid.starts_with("S-1-") && p.path.is_dir()));
}

#[test]
fn store_list_current_user_reads_only() {
    store_list_ok();
    let _ = cpreg::list(); // только не паникует
}
/// Видим всё, что сама Windows показывает в «Личном» текущего пользователя (она держит его в файлах профиля).
fn store_list_ok() {
    use windows_sys::Win32::Security::Cryptography::*;
    let home = std::path::PathBuf::from(std::env::var("USERPROFILE").unwrap());
    let dir = profiles::my_dir(HKEY_CURRENT_USER, &home).unwrap();
    let ours: Vec<_> = list(&StoreLoc::UserHive(HKEY_CURRENT_USER, dir)).unwrap().iter().map(|s| s.cert.thumbprint).collect();
    // SAFETY: хранилище открыто здесь же, контексты освобождает перечисление
    unsafe {
        let st = CertOpenSystemStoreW(0, rcf::winsys::wide("MY").as_ptr());
        let mut ctx = std::ptr::null();
        let mut missed = 0;
        loop {
            ctx = CertEnumCertificatesInStore(st, ctx);
            if ctx.is_null() { break; }
            let der = std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize);
            missed += parse_der(der).is_ok_and(|c| !ours.contains(&c.thumbprint)) as u32;
        }
        CertCloseStore(st, 0);
        assert_eq!(missed, 0, "из «Личного» не прочитано сертификатов");
    }
}

/// Временный «куст» в HKCU\Software, у каждого теста свой (тесты идут параллельно); удаляется и при сбое теста.
struct Scratch { path: String, key: rcf::winsys::Key, files: tempfile::TempDir }
impl Scratch {
    fn new(tag: &str) -> Scratch {
        let path = format!(r"Software\RCF_TEST_{}_{tag}", std::process::id());
        let key = rcf::winsys::reg_create(HKEY_CURRENT_USER, &path, KEY_ALL_ACCESS).unwrap();
        Scratch { path, key, files: tempfile::tempdir().unwrap() }
    }
    fn loc(&self) -> StoreLoc { StoreLoc::UserHive(self.key.0, self.dir()) }
    fn dir(&self) -> std::path::PathBuf { self.files.path().join("My") }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // SAFETY: чистим только собственный тестовый раздел
        unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, rcf::winsys::wide(&self.path).as_ptr()); }
    }
}

/// Не трогает настоящее «Личное»: корень куста — временный раздел в HKCU.
#[test]
fn store_roundtrip_in_temp_hive() {
    let g = Scratch::new("roundtrip");
    let loc = g.loc();
    let der = make_cert(Spec::default());
    let c = parse_der(&der).unwrap();
    let prov = prov_for(&c, r"FAT12\1234_LABEL\Folder\0001");
    assert!(list(&loc).unwrap().is_empty()); // My ещё нет
    add(&loc, &der, &prov).unwrap();
    let l = list(&loc).unwrap();
    assert_eq!(l.len(), 1);
    assert_eq!(l[0].cert.thumbprint, c.thumbprint);
    assert_eq!(l[0].prov.as_ref().unwrap().container, prov.container);
    remove(&loc, &c.thumbprint).unwrap();
    assert!(list(&loc).unwrap().is_empty());
}

#[test]
fn cpreg_remove_path_validation() {
    let b = r"HKLM\SOFTWARE\WOW6432Node\Crypto Pro\Settings";
    assert!(cpreg::container_path_ok(&format!(r"{b}\Keys\abc")));
    assert!(cpreg::container_path_ok(&format!(r"{b}\Users\S-1-5-21-1\Keys\abc")));
    assert!(cpreg::container_path_ok(r"HKLM\SOFTWARE\Crypto Pro\Settings\Keys\abc"));
    for bad in [format!(r"{b}\Users"), format!(r"{b}\Keys"), format!(r"{b}\Keys\"), b.to_string(), format!(r"{b}\Users\S-1\Keys"), format!(r"{b}\Keys\a\b"), format!(r"{b}\Other\abc")] {
        assert!(!cpreg::container_path_ok(&bad), "{bad}");
    }
}

#[test]
fn decode_ansi_uses_acp() {
    assert_eq!(decode_ansi(b"FAT12\\abc"), "FAT12\\abc");
    // SAFETY: простой запрос кодовой страницы
    if unsafe { windows_sys::Win32::Globalization::GetACP() } == 1251 {
        assert_eq!(decode_ansi(&[0xCF, 0xF0, 0xE8]), "При");
    }
}

/// Нужен настоящий контейнер на K и КриптоПро.
#[test]
#[ignore = "нужен контейнер КриптоПро; RCF_FQCN=\\\\.\\FAT12_K\\<имя>"]
fn unique_name_of_real_container() {
    let fqcn = std::env::var("RCF_FQCN").unwrap();
    let u = unique_name(&fqcn, 80).unwrap();
    assert!(u.starts_with("FAT12\\"), "форма: {}", u.len());
}

/// «Понятное имя», заданное в Windows, переживает перевод ссылки на новую папку.
#[test]
fn friendly_name_survives_relink() {
    use windows_sys::Win32::Security::Cryptography::*;
    let g = Scratch::new("friendly");
    let loc = g.loc();
    let der = make_cert(Spec::default());
    let c = parse_der(&der).unwrap();
    add(&loc, &der, &prov_for(&c, "old")).unwrap();
    // SAFETY: раздел, хранилище и контекст живут до конца блока; строка с нулём
    let friendly = |set: bool| unsafe {
        let k = rcf::winsys::reg_open(g.key.0, r"Software\Microsoft\SystemCertificates\My", KEY_ALL_ACCESS).unwrap();
        let dir = rcf::winsys::wide(&g.dir().to_string_lossy());
        let para = CERT_REGISTRY_STORE_ROAMING_PARA { hKey: k.0, pwszStoreDirectory: dir.as_ptr() as *mut _ };
        let st = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, CERT_REGISTRY_STORE_ROAMING_FLAG, &para as *const _ as *const _);
        let ctx = CertEnumCertificatesInStore(st, std::ptr::null());
        assert!(!ctx.is_null());
        if set {
            let w = rcf::winsys::wide("Основная");
            let b = CRYPT_INTEGER_BLOB { cbData: (w.len() * 2) as u32, pbData: w.as_ptr() as *mut u8 };
            assert_ne!(CertSetCertificateContextProperty(ctx, CERT_FRIENDLY_NAME_PROP_ID, 0, &b as *const _ as *const _), 0);
        }
        let mut len = 0u32;
        let has = CertGetCertificateContextProperty(ctx, CERT_FRIENDLY_NAME_PROP_ID, std::ptr::null_mut(), &mut len) != 0;
        CertFreeCertificateContext(ctx);
        CertCloseStore(st, 0);
        has
    };
    assert!(friendly(true));
    add(&loc, &der, &prov_for(&c, "new")).unwrap();
    assert!(friendly(false));
    assert_eq!(list(&loc).unwrap()[0].prov.as_ref().unwrap().container, "new");
}

/// «Личное» пользователя — это файлы профиля: запись, чтение, удаление, а занятый файл — ошибка, а не «пусто».
#[test]
fn user_certs_live_in_profile_files() {
    use std::os::windows::fs::OpenOptionsExt;
    let g = Scratch::new("files");
    let loc = g.loc();
    assert!(list(&loc).unwrap().is_empty());
    let der = make_cert(Spec::default());
    let c = parse_der(&der).unwrap();
    add(&loc, &der, &prov_for(&c, "x")).unwrap();
    let file = g.dir().join("Certificates").join(c.thumbprint.iter().map(|b| format!("{b:02X}")).collect::<String>());
    assert!(file.is_file());
    assert_eq!(list(&loc).unwrap()[0].prov.as_ref().unwrap().container, "x");
    // Windows молча пропускает файл, который занят или открыт кем-то на запись, и испорченный
    for (write, share) in [(false, 0), (true, 7)] {
        let hold = std::fs::OpenOptions::new().read(true).write(write).share_mode(share).open(&file).unwrap();
        assert!(list(&loc).is_err(), "{write} {share}");
        drop(hold);
    }
    std::fs::write(g.dir().join("Certificates").join("0".repeat(40)), b"junk").unwrap();
    assert!(list(&loc).err().unwrap().contains(&"0".repeat(40)));
    std::fs::remove_file(g.dir().join("Certificates").join("0".repeat(40))).unwrap();
    // как в README: файл из копии, положенный обратно, возвращает сертификат со ссылкой на ключ
    let copy = std::fs::read(&file).unwrap();
    remove(&loc, &c.thumbprint).unwrap();
    assert!(!file.exists() && list(&loc).unwrap().is_empty());
    std::fs::write(&file, copy).unwrap();
    assert_eq!(list(&loc).unwrap()[0].prov.as_ref().unwrap().container, "x");
}

/// Путь задаёт сам пользователь, а ходит по нему SYSTEM: только внутри профиля и без ссылок. Иначе — «не прочитано».
#[test]
fn my_dir_stays_inside_the_profile() {
    let g = Scratch::new("appdata");
    let home = g.files.path();
    let my = |base: &std::path::Path| base.join(r"Microsoft\SystemCertificates\My");
    assert!(profiles::my_dir(g.key.0, home).is_err(), "AppData нет на месте");
    std::fs::create_dir_all(home.join(r"AppData\Roaming")).unwrap();
    assert_eq!(profiles::my_dir(g.key.0, home).unwrap(), my(&home.join(r"AppData\Roaming")));
    let k = rcf::winsys::reg_create(g.key.0, r"Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders", KEY_ALL_ACCESS).unwrap();
    let dir = |v: &str| {
        let w = rcf::winsys::wide(v);
        // SAFETY: раздел открыт, размер в байтах верный
        assert_eq!(unsafe { windows_sys::Win32::System::Registry::RegSetValueExW(k.0, rcf::winsys::wide("AppData").as_ptr(), 0, 2, w.as_ptr() as *const u8, w.len() as u32 * 2) }, 0);
        profiles::my_dir(g.key.0, home)
    };
    let h = home.to_string_lossy().to_uppercase();
    std::fs::create_dir(home.join("Moved")).unwrap();
    assert_eq!(dir(r"%UserProfile%\Moved").unwrap(), my(&home.join("Moved")));
    assert_eq!(dir(&format!(r"{h}\Moved")).unwrap(), my(&home.join("Moved")));
    let other = tempfile::tempdir().unwrap();
    let up = format!(r"%USERPROFILE%\..\{}", other.path().file_name().unwrap().to_string_lossy());
    assert!(other.path().is_dir());
    for bad in [&*other.path().to_string_lossy(), &up, &up.replace('\\', "/").replacen('/', "\\", 1), r"\\127.0.0.1\нет\AppData", r"%USERPROFILE%\%USERNAME%", &format!("{h}2\\Moved"), ""] {
        assert!(dir(bad).is_err(), "{bad}");
    }
    // ссылка внутри профиля увела бы запись в чужую папку
    std::fs::create_dir_all(my(home).parent().unwrap()).unwrap();
    let link = std::process::Command::new(rcf::winsys::system_dir().join("cmd.exe")).args(["/c", "mklink", "/J"]).arg(my(home)).arg(other.path()).output().unwrap();
    assert!(link.status.success());
    assert!(dir("%USERPROFILE%").is_err());
}

/// Как в README: сертификат, который лежит в реестре («Локальный компьютер», старые профили), возвращается вместе со
/// ссылкой на ключ двойным щелчком по .reg из копии.
#[test]
fn registry_cert_is_restored_from_reg_export() {
    use windows_sys::Win32::Security::Cryptography::*;
    let g = Scratch::new("restore");
    let der = make_cert(Spec::default());
    {
        let k = rcf::winsys::reg_create(g.key.0, r"Software\Microsoft\SystemCertificates\My", KEY_ALL_ACCESS).unwrap();
        let name = rcf::winsys::wide("x");
        // SAFETY: раздел, строка и контекст живут до конца блока
        unsafe {
            let st = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k.0 as *const _);
            let mut ctx = std::ptr::null_mut();
            assert_ne!(CertAddEncodedCertificateToStore(st, X509_ASN_ENCODING, der.as_ptr(), der.len() as u32, CERT_STORE_ADD_ALWAYS, &mut ctx), 0);
            let mut info: CRYPT_KEY_PROV_INFO = std::mem::zeroed();
            (info.pwszContainerName, info.pwszProvName) = (name.as_ptr() as *mut _, name.as_ptr() as *mut _);
            assert_ne!(CertSetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, 0, &info as *const _ as *const _), 0);
            CertFreeCertificateContext(ctx);
            CertCloseStore(st, 0);
        }
    }
    let linked = || list(&g.loc()).unwrap().iter().map(|s| s.prov.as_ref().unwrap().container.clone()).collect::<Vec<_>>();
    assert_eq!(linked(), ["x"]);
    assert!(!g.dir().exists(), "чтение ничего не переносит из реестра в файлы");
    let my = format!(r"{}\Software\Microsoft\SystemCertificates\My", g.path);
    let reg = g.files.path().join("0.reg");
    rcf::backup::export_reg(&format!(r"HKCU\{my}"), &reg).unwrap();
    // SAFETY: раздел этого же теста
    assert_eq!(unsafe { RegDeleteTreeW(HKEY_CURRENT_USER, rcf::winsys::wide(&my).as_ptr()) }, 0);
    assert!(linked().is_empty());
    assert!(std::process::Command::new(rcf::winsys::system_dir().join("reg.exe")).arg("import").arg(&reg).output().unwrap().status.success());
    assert_eq!(linked(), ["x"]);
}
