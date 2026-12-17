//! Контейнеры на токенах и копирование их на K средствами КриптоПро (csptest). ПИН и пароль не принимаем и не храним.
use crate::cert::{CertInfo, parse_der};
use crate::container::{reader_fqcn, scan};
use crate::naming::folder_name;
use crate::store::decode_ansi;
use crate::winsys::wide;
use std::collections::HashSet;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use windows_sys::Win32::Security::Cryptography::*;

#[derive(Clone)]
pub struct TokenContainer {
    pub fqcn: String,
    pub reader: String,
    pub cert: Option<CertInfo>,
    /// Тип провайдера, на котором контейнер найден (нужен csptest).
    pub prov_type: u32,
}

const CRYPT_FQCN_FLAG: u32 = 0x10;
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// Имя считывателя: `\\.\Name\cont` -> `Name`.
fn reader_of(fqcn: &str) -> String {
    fqcn.strip_prefix(r"\\.\").unwrap_or(fqcn).split('\\').next().unwrap_or("").to_string()
}

/// Не диски и не реестр: только настоящие считыватели токенов.
pub fn is_token_reader(fqcn: &str) -> bool {
    let up = reader_of(fqcn).to_uppercase();
    !(up.is_empty() || up.starts_with("FAT12") || up == "REGISTRY" || up == "HDIMAGE" || up == "FLASH")
}

fn enum_fqcns(prov_type: u32) -> Vec<String> {
    let mut prov: usize = 0;
    // SAFETY: контекст без контейнера, без окон
    if unsafe { CryptAcquireContextW(&mut prov, std::ptr::null(), std::ptr::null(), prov_type, CRYPT_VERIFYCONTEXT | CRYPT_SILENT) } == 0 {
        return vec![];
    }
    let mut out = vec![];
    let mut flag = CRYPT_FIRST;
    loop {
        let mut buf = [0u8; 1024];
        let mut len = buf.len() as u32;
        // SAFETY: буфер и длина согласованы
        if unsafe { CryptGetProvParam(prov, PP_ENUMCONTAINERS, buf.as_mut_ptr(), &mut len, flag | CRYPT_FQCN_FLAG) } == 0 { break; }
        out.push(decode_ansi(&buf[..len as usize]).trim_end_matches('\0').to_string());
        flag = CRYPT_NEXT;
    }
    // SAFETY: провайдер получен выше
    unsafe { CryptReleaseContext(prov, 0); }
    out
}

/// Сертификат контейнера; если нужен ПИН (CRYPT_SILENT) или сертификата нет — None.
fn cert_of(fqcn: &str, prov_type: u32) -> Option<CertInfo> {
    let mut prov: usize = 0;
    // SAFETY: имя с нулём; CRYPT_SILENT — никогда не спрашиваем ПИН при просмотре
    if unsafe { CryptAcquireContextW(&mut prov, wide(fqcn).as_ptr(), std::ptr::null(), prov_type, CRYPT_SILENT) } == 0 { return None; }
    let mut res = None;
    let mut key: usize = 0;
    // SAFETY: prov открыт
    if unsafe { CryptGetUserKey(prov, AT_KEYEXCHANGE, &mut key) } != 0 || unsafe { CryptGetUserKey(prov, AT_SIGNATURE, &mut key) } != 0 {
        let mut buf = vec![0u8; 8192];
        let mut len = buf.len() as u32;
        // SAFETY: буфер и длина согласованы
        if unsafe { CryptGetKeyParam(key, KP_CERTIFICATE, buf.as_mut_ptr(), &mut len, 0) } != 0 {
            res = parse_der(&buf[..len as usize]).ok();
        }
        // SAFETY: ключ получен выше
        unsafe { CryptDestroyKey(key); }
    }
    // SAFETY: провайдер получен выше
    unsafe { CryptReleaseContext(prov, 0); }
    res
}

/// Всё без окон: перечисление VERIFYCONTEXT|SILENT, сертификат — SILENT.
pub fn list_token_containers() -> Vec<TokenContainer> {
    let mut seen = HashSet::new();
    let mut out = vec![];
    for t in [80u32, 81, 75] {
        for fqcn in enum_fqcns(t) {
            if !is_token_reader(&fqcn) || !seen.insert(fqcn.to_lowercase()) { continue; }
            out.push(TokenContainer { reader: reader_of(&fqcn), cert: cert_of(&fqcn, t), fqcn, prov_type: t });
        }
    }
    out
}

/// Первый существующий csptest.exe среди каталогов Program Files.
pub fn find_csptest(dirs: &[PathBuf]) -> Option<PathBuf> {
    dirs.iter().map(|d| d.join(r"Crypto Pro\CSP\csptest.exe")).find(|p| p.is_file())
}

fn program_dirs() -> Vec<PathBuf> {
    ["ProgramW6432", "ProgramFiles", "ProgramFiles(x86)"].iter().filter_map(|v| std::env::var_os(v)).map(PathBuf::from).collect()
}

/// Аргументы csptest; `-silent` нет — КриптоПро сам спросит ПИН и пароль.
pub fn keycopy_args(src: &TokenContainer, dest: &str) -> Vec<String> {
    let t = src.prov_type.to_string();
    ["-keycopy", "-contsrc", &src.fqcn, "-contdest", dest, "-typesrc", &t, "-typedest", &t].iter().map(|s| s.to_string()).collect()
}

/// Код из строки `[ErrorCode: 0x...]` вывода csptest.
pub fn error_code(out: &str) -> Option<u32> {
    let i = out.rfind("ErrorCode: 0x")? + "ErrorCode: 0x".len();
    let hex: String = out[i..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    u32::from_str_radix(&hex, 16).ok()
}

fn copy_error(out: &str) -> String {
    match error_code(out) {
        // shortcut: коды неэкспортируемого ключа не проверены на токене — NTE_BAD_KEY_STATE/NTE_PERM по справке CAPI; уточнить при ручной проверке
        Some(0x8009000B) | Some(0x80090010) => "ключ на токене неэкспортируемый — КриптоПро не даёт его скопировать".into(),
        Some(0x8010006E) | Some(1223) => "копирование отменено".into(),
        Some(c) => format!("csptest: ошибка {c:#010X}"),
        None => "csptest: ошибка без кода".into(),
    }
}

/// Папка под `root`, в чьём `name.key` записано `name`.
pub fn find_by_name_key(root: &Path, name: &str) -> Option<PathBuf> {
    scan(root).ok()?.into_iter().find(|c| c.name == name).map(|c| c.dir)
}

pub fn copy_to_root(src: &TokenContainer, root: &Path, new_name: &str) -> Result<PathBuf, String> {
    let exe = find_csptest(&program_dirs()).ok_or("csptest.exe не найден — КриптоПро CSP не установлен?")?;
    let dest = reader_fqcn(root, new_name);
    let o = std::process::Command::new(exe).args(keycopy_args(src, &dest)).creation_flags(CREATE_NO_WINDOW)
        .output().map_err(|e| format!("csptest не запущен: {e}"))?;
    let text = String::from_utf8_lossy(&o.stdout).into_owned();
    if error_code(&text).is_none_or(|c| c != 0) { return Err(copy_error(&text)); }
    let dir = find_by_name_key(root, new_name).ok_or("КриптоПро скопировал ключ, но папка не найдена на диске")?;
    let Some(cert) = src.cert.as_ref() else { return Ok(dir) };
    let taken: HashSet<String> = std::fs::read_dir(root).map_err(|e| e.to_string())?.flatten().map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    match folder_name(cert, &taken) {
        Some(f) if dir.file_name().is_some_and(|n| n != f.as_str()) => {
            let to = root.join(&f);
            std::fs::rename(&dir, &to).map_err(|e| format!("переименование папки: {e}"))?;
            Ok(to)
        }
        Some(_) => Ok(dir),
        None => { eprintln!("rcf: имя папки по сертификату не получилось, оставлено {}", dir.display()); Ok(dir) }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn list_tokens_excludes_disk_readers() {
        assert!(!is_token_reader(r"\\.\FAT12_K\x"));
        assert!(!is_token_reader(r"\\.\FAT12_Z_label\x"));
        assert!(!is_token_reader(r"\\.\REGISTRY\x"));
        assert!(!is_token_reader(r"\\.\HDIMAGE\x"));
        assert!(!is_token_reader(r"\\.\FLASH\x"));
        assert!(is_token_reader(r"\\.\Aktiv Rutoken lite 0\x"));
    }

    #[test]
    fn find_by_name_key_in_tempdir() {
        let t = tempfile::tempdir().unwrap();
        let d = t.path().join("abc.000");
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("name.key"), crate::container::encode_name_key("new-one").unwrap()).unwrap();
        assert_eq!(find_by_name_key(t.path(), "new-one"), Some(d));
        assert_eq!(find_by_name_key(t.path(), "other"), None);
    }

    #[test]
    fn args_and_codes() {
        let c = TokenContainer { fqcn: r"\\.\Tok 0\a".into(), reader: "Tok 0".into(), cert: None, prov_type: 80 };
        let a = keycopy_args(&c, r"\\.\FAT12_K\n");
        assert!(!a.iter().any(|x| x == "-silent"));
        assert_eq!(&a[..5], ["-keycopy", "-contsrc", r"\\.\Tok 0\a", "-contdest", r"\\.\FAT12_K\n"]);
        assert_eq!(error_code("x\n[ErrorCode: 0x8009000B]"), Some(0x8009000B));
        assert_eq!(error_code("[ErrorCode: 0x00000000]"), Some(0));
        assert_eq!(error_code("нет"), None);
    }

    #[test]
    fn csptest_search() {
        let t = tempfile::tempdir().unwrap();
        assert!(find_csptest(&[t.path().to_path_buf()]).is_none());
        let p = t.path().join(r"Crypto Pro\CSP");
        std::fs::create_dir_all(&p).unwrap();
        std::fs::write(p.join("csptest.exe"), b"").unwrap();
        assert!(find_csptest(&[t.path().to_path_buf()]).is_some());
    }

    /// Ручной запуск: `cargo test manual_list -- --ignored --nocapture`; без токена список пуст.
    #[test]
    #[ignore]
    fn manual_list() {
        println!("count={}", list_token_containers().len());
    }
}
