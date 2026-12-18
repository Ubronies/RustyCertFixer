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
    assert!(ps.iter().all(|p| p.sid.starts_with("S-1-5-21-") && p.path.is_dir()));
}

#[test]
fn store_list_current_user_reads_only() {
    store_list_ok();
    let _ = cpreg::list(); // только не паникует
}
fn store_list_ok() {
    list(&StoreLoc::UserHive(HKEY_CURRENT_USER)).unwrap();
}

/// Временный «куст» в HKCU\Software, у каждого теста свой (тесты идут параллельно); удаляется и при сбое теста.
struct Scratch { path: String, key: rcf::winsys::Key }
impl Scratch {
    fn new(tag: &str) -> Scratch {
        let path = format!(r"Software\RCF_TEST_{}_{tag}", std::process::id());
        let key = rcf::winsys::reg_create(HKEY_CURRENT_USER, &path, KEY_ALL_ACCESS).unwrap();
        Scratch { path, key }
    }
    fn loc(&self) -> StoreLoc { StoreLoc::UserHive(self.key.0) }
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
        let st = CertOpenStore(CERT_STORE_PROV_REG, 0, 0, 0, k.0 as *const _);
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

/// Как в README: удалённый сертификат возвращается вместе со ссылкой на ключ двойным щелчком по .reg из копии.
#[test]
fn removed_cert_is_restored_from_reg_export() {
    let g = Scratch::new("restore");
    let loc = g.loc();
    let der = make_cert(Spec::default());
    let c = parse_der(&der).unwrap();
    add(&loc, &der, &prov_for(&c, "x")).unwrap();
    let t = tempfile::tempdir().unwrap();
    let reg = t.path().join("0.reg");
    rcf::backup::export_reg(&format!(r"HKCU\{}\Software\Microsoft\SystemCertificates\My", g.path), &reg).unwrap();
    remove(&loc, &c.thumbprint).unwrap();
    assert!(list(&loc).unwrap().is_empty());
    assert!(std::process::Command::new(rcf::winsys::system_dir().join("reg.exe")).arg("import").arg(&reg).output().unwrap().status.success());
    let l = list(&loc).unwrap();
    assert_eq!((l.len(), l[0].prov.as_ref().unwrap().container.as_str()), (1, "x"));
}
