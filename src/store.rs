//! Хранилище «Личное» (My): куст пользователя или локальный компьютер.
use crate::cert::{CertInfo, KeyAlg, parse_der};
use crate::view::thumb_hex;
use crate::winsys::{Key, from_wide, reg_create, reg_open, wide};
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::Cryptography::*;
use windows_sys::Win32::Globalization::{CP_ACP, MultiByteToWideChar};
use windows_sys::Win32::System::Registry::{HKEY, KEY_READ, KEY_WRITE};

#[derive(Clone)]
pub struct ProvInfo {
    pub container: String,
    pub prov_name: String,
    pub prov_type: u32,
    pub key_spec: u32,
}

#[derive(Clone)]
pub struct StoredCert {
    pub cert: CertInfo,
    pub prov: Option<ProvInfo>,
}

pub enum StoreLoc {
    /// Куст пользователя и папка его «Личного» (`profiles::my_dir`): сертификаты пользователей Windows держит в
    /// файлах `Certificates\<отпечаток>` этой папки, в реестре — только не перенесённые туда старые.
    UserHive(HKEY, PathBuf),
    LocalMachine,
}

const MY_KEY: &str = r"Software\Microsoft\SystemCertificates\My";

/// Открытое хранилище; закрывается при Drop (до закрытия раздела реестра).
struct Store {
    h: HCERTSTORE,
    _key: Key,
}
impl Drop for Store {
    fn drop(&mut self) {
        // SAFETY: хранилище открыто нами и закрывается один раз
        unsafe { CertCloseStore(self.h, 0); }
    }
}

/// Файлы сертификатов пользователя, как в `backup::tree`; папки нет — пусто.
pub fn cert_files(my: &Path) -> Result<Vec<(String, PathBuf, bool)>, String> {
    let dir = my.join("Certificates");
    match std::fs::metadata(&dir) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(vec![]),
        _ => crate::backup::tree(&dir, "").map_err(|e| e.to_string()),
    }
}

/// `None` — хранилища нет (только при чтении, это «пусто»). Чтение ничего не меняет; при записи Windows сама
/// переносит сертификаты пользователя, оставшиеся в реестре, в файлы.
/// «Локальный компьютер» открывается через раздел `HKLM\SOFTWARE\Microsoft\SystemCertificates\My`:
/// ровно та ветка, что уходит в zip-копию (системное хранилище добавило бы ещё групповую политику и т.п.).
fn open(loc: &StoreLoc, write: bool) -> Result<Option<Store>, String> {
    let (root, dir) = match loc {
        StoreLoc::UserHive(root, dir) => (*root, Some(dir)),
        StoreLoc::LocalMachine => (windows_sys::Win32::System::Registry::HKEY_LOCAL_MACHINE, None),
    };
    let files = dir.map_or(Ok(vec![]), |d| cert_files(d))?;
    let key = if write || !files.is_empty() { reg_create(root, MY_KEY, KEY_READ | KEY_WRITE) } else { reg_open(root, MY_KEY, KEY_READ) };
    let key = match key {
        Ok(k) => k,
        Err(2) => return Ok(None), // ERROR_FILE_NOT_FOUND
        Err(e) => return Err(format!("раздел «Личное» не открыт (код {e})")),
    };
    let ro = if write { 0 } else { CERT_STORE_READONLY_FLAG };
    let wdir = wide(&dir.map_or(Default::default(), |d| d.to_string_lossy()));
    let para = CERT_REGISTRY_STORE_ROAMING_PARA { hKey: key.0, pwszStoreDirectory: wdir.as_ptr() as *mut u16 };
    let (flags, pv) = match dir {
        Some(_) => (ro | CERT_REGISTRY_STORE_ROAMING_FLAG, &para as *const _ as *const c_void),
        None => (ro, key.0 as *const c_void),
    };
    // SAFETY: pvPara — открытый HKEY (живёт дольше хранилища: поле _key) или структура с ним, живая до конца вызова
    let h = unsafe { CertOpenStore(CERT_STORE_PROV_REG, 0, 0, flags, pv) };
    if h.is_null() { return Err(format!("CertOpenStore: {}", std::io::Error::last_os_error())); }
    Ok(Some(Store { h, _key: key }))
}

fn prov_of(ctx: *const CERT_CONTEXT) -> Option<ProvInfo> {
    let mut len = 0u32;
    // SAFETY: первый вызов узнаёт размер
    if unsafe { CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, std::ptr::null_mut(), &mut len) } == 0 { return None; }
    let mut buf = vec![0u64; (len as usize).div_ceil(8)]; // u64 — выравнивание под структуру
    // SAFETY: буфер не меньше len байт
    if unsafe { CertGetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, buf.as_mut_ptr() as *mut c_void, &mut len) } == 0 { return None; }
    // SAFETY: система записала структуру, указатели внутри ведут в тот же буфер
    unsafe {
        let p = &*(buf.as_ptr() as *const CRYPT_KEY_PROV_INFO);
        Some(ProvInfo { container: from_wide(p.pwszContainerName), prov_name: from_wide(p.pwszProvName), prov_type: p.dwProvType, key_spec: p.dwKeySpec })
    }
}

/// Все сертификаты хранилища. Занятый или испорченный файл Windows молча пропускает — здесь это Err.
pub fn list(loc: &StoreLoc) -> Result<Vec<StoredCert>, String> {
    let Some(st) = open(loc, false)? else { return Ok(vec![]) };
    let (mut out, mut seen) = (vec![], vec![]);
    let mut ctx: *const CERT_CONTEXT = std::ptr::null();
    loop {
        // SAFETY: предыдущий контекст функция освобождает сама
        ctx = unsafe { CertEnumCertificatesInStore(st.h, ctx) };
        if ctx.is_null() { break; }
        // SAFETY: контекст валиден до следующего вызова
        let der = unsafe { std::slice::from_raw_parts((*ctx).pbCertEncoded, (*ctx).cbCertEncoded as usize) };
        seen.push(crate::cert::thumbprint(der));
        if let Ok(cert) = parse_der(der) {
            out.push(StoredCert { cert, prov: prov_of(ctx) });
        }
    }
    if let StoreLoc::UserHive(_, my) = loc
        && let Some(f) = cert_files(my)?.iter().find(|f| !f.2 && !seen.iter().any(|t| f.0[1..].eq_ignore_ascii_case(&thumb_hex(t)))) {
        return Err(format!("файл сертификата занят или испорчен: {}", f.1.display()));
    }
    Ok(out)
}

/// Добавить сертификат с привязкой к ключу; существующий с тем же отпечатком заменяется,
/// его прочие свойства («понятное имя» и т. п.) остаются.
pub fn add(loc: &StoreLoc, der: &[u8], prov: &ProvInfo) -> Result<(), String> {
    let st = open(loc, true)?.unwrap();
    let (cont, name) = (wide(&prov.container), wide(&prov.prov_name));
    let info = CRYPT_KEY_PROV_INFO {
        pwszContainerName: cont.as_ptr() as *mut u16,
        pwszProvName: name.as_ptr() as *mut u16,
        dwProvType: prov.prov_type,
        dwFlags: 0,
        cProvParam: 0,
        rgProvParam: std::ptr::null_mut(),
        dwKeySpec: prov.key_spec,
    };
    let mut ctx: *mut CERT_CONTEXT = std::ptr::null_mut();
    // SAFETY: der — валидный срез, ctx — выходной параметр
    if unsafe { CertAddEncodedCertificateToStore(st.h, X509_ASN_ENCODING, der.as_ptr(), der.len() as u32, CERT_STORE_ADD_REPLACE_EXISTING_INHERIT_PROPERTIES, &mut ctx) } == 0 {
        return Err(format!("добавление сертификата: {}", std::io::Error::last_os_error()));
    }
    // SAFETY: info и обе строки живут до конца вызова; Set копирует данные
    let ok = unsafe { CertSetCertificateContextProperty(ctx, CERT_KEY_PROV_INFO_PROP_ID, 0, &info as *const _ as *const c_void) };
    let err = std::io::Error::last_os_error();
    // SAFETY: контекст получен от Add
    unsafe { CertFreeCertificateContext(ctx); }
    if ok == 0 { return Err(format!("сертификат добавлен без привязки ключа: {err}")); }
    Ok(())
}

/// Удалить сертификат по отпечатку; отсутствие — не ошибка.
pub fn remove(loc: &StoreLoc, thumb: &[u8; 20]) -> Result<(), String> {
    let st = open(loc, true)?.unwrap();
    let blob = CRYPT_INTEGER_BLOB { cbData: 20, pbData: thumb.as_ptr() as *mut u8 };
    loop {
        // SAFETY: blob живёт до конца вызова
        let ctx = unsafe { CertFindCertificateInStore(st.h, X509_ASN_ENCODING, 0, CERT_FIND_SHA1_HASH, &blob as *const _ as *const c_void, std::ptr::null()) };
        if ctx.is_null() { return Ok(()); }
        // SAFETY: Delete освобождает контекст при любом исходе
        if unsafe { CertDeleteCertificateFromStore(ctx) } == 0 {
            return Err(format!("удаление сертификата: {}", std::io::Error::last_os_error()));
        }
    }
}

/// Уникальное имя контейнера (`FAT12\<том>_<метка>\<папка>\<NNNN>`), как КриптоПро пишет в привязку.
pub fn unique_name(fqcn: &str, prov_type: u32) -> Result<String, String> {
    let mut prov: usize = 0;
    // SAFETY: имя с нулём; провайдер по умолчанию для типа; CRYPT_SILENT — без окон, контейнер только открывается
    if unsafe { CryptAcquireContextW(&mut prov, wide(fqcn).as_ptr(), std::ptr::null(), prov_type, CRYPT_SILENT) } == 0 {
        return Err(format!("CryptAcquireContext: {}", std::io::Error::last_os_error()));
    }
    let mut buf = [0u8; 512];
    let mut len = buf.len() as u32;
    // SAFETY: буфер и длина согласованы
    let ok = unsafe { CryptGetProvParam(prov, PP_UNIQUE_CONTAINER, buf.as_mut_ptr(), &mut len, 0) };
    let err = std::io::Error::last_os_error();
    // SAFETY: провайдер получен выше
    unsafe { CryptReleaseContext(prov, 0); }
    if ok == 0 { return Err(format!("PP_UNIQUE_CONTAINER: {err}")); }
    Ok(decode_ansi(&buf[..len as usize]).trim_end_matches('\0').to_string())
}

/// Текст в ANSI-кодировке системы (CP_ACP), как отдаёт PP_UNIQUE_CONTAINER.
pub fn decode_ansi(b: &[u8]) -> String {
    if b.is_empty() { return String::new(); }
    // SAFETY: первый вызов узнаёт длину, второй пишет в буфер этой длины
    unsafe {
        let n = MultiByteToWideChar(CP_ACP, 0, b.as_ptr(), b.len() as i32, std::ptr::null_mut(), 0);
        if n <= 0 { return String::from_utf8_lossy(b).into_owned(); }
        let mut w = vec![0u16; n as usize];
        MultiByteToWideChar(CP_ACP, 0, b.as_ptr(), b.len() as i32, w.as_mut_ptr(), n);
        String::from_utf16_lossy(&w)
    }
}

/// Привязка по алгоритму ключа сертификата; dwFlags=0 — см. report (0x40 у пробы — следствие -silent).
pub fn prov_for(c: &CertInfo, unique: &str) -> ProvInfo {
    let (prov_name, prov_type) = match c.key_alg {
        KeyAlg::Gost2012_512 => ("Crypto-Pro GOST R 34.10-2012 Strong Cryptographic Service Provider", 81),
        KeyAlg::Gost2001 => ("Crypto-Pro GOST R 34.10-2001 Cryptographic Service Provider", 75),
        _ => ("Crypto-Pro GOST R 34.10-2012 Cryptographic Service Provider", 80),
    };
    ProvInfo { container: unique.to_string(), prov_name: prov_name.to_string(), prov_type, key_spec: 1 }
}

/// Привязка указывает на этот контейнер (дружественное или уникальное имя, без учёта регистра).
pub fn same_container(prov_container: &str, fqcn: &str, unique: &str) -> bool {
    let p = prov_container.to_lowercase();
    p == fqcn.to_lowercase() || p == unique.to_lowercase()
}
