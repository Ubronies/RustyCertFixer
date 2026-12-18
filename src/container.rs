//! Контейнеры КриптоПро на диске: папка с шестью `.key`-файлами.
use crate::cert::CertInfo;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

#[derive(Clone)]
pub struct Container {
    pub dir: PathBuf,
    pub folder: String,
    pub name: String,
    pub complete: bool,
    pub cert: Option<CertInfo>,
    pub cert_from_cer: bool,
}

/// Без любого из них контейнер неполный.
pub const FILES: [&str; 6] = ["header.key", "name.key", "masks.key", "masks2.key", "primary.key", "primary2.key"];

/// Только первый уровень; `_RCF`, ссылки (junction, symlink) и папки без `name.key` пропускаются.
pub fn scan(root: &Path) -> std::io::Result<Vec<Container>> {
    let rd = std::fs::read_dir(root)?;
    let mut out = vec![];
    for e in rd.flatten() {
        let dir = e.path();
        let folder = e.file_name().to_string_lossy().into_owned();
        // ссылка увела бы удаление и переименование за пределы K
        if !dir.is_dir() || folder.eq_ignore_ascii_case("_RCF") || crate::winsys::is_reparse(&dir) {
            continue;
        }
        if !dir.join("name.key").exists() { continue }
        // нечитаемый name.key — контейнер остаётся в списке с пустым именем
        let name = std::fs::read(dir.join("name.key")).ok().and_then(|b| read_name_key(&b)).unwrap_or_default();
        let complete = FILES.iter().all(|f| dir.join(f).is_file());
        let mut cert = std::fs::read(dir.join("header.key")).ok().and_then(|h| crate::cert::find_in_header(&h));
        let mut cert_from_cer = false;
        if cert.is_none() {
            cert = cer_fallback(&dir);
            cert_from_cer = cert.is_some();
        }
        out.push(Container { dir, folder, name, complete, cert, cert_from_cer });
    }
    Ok(out)
}

/// shortcut: открытый ключ из header.key не разбираем, поэтому по ключу не сверяем;
/// берём единственный .cer, иначе cert_exchange.cer. Когда понадобится сверка — сравнить SPKI.
fn cer_fallback(dir: &Path) -> Option<CertInfo> {
    let cers: Vec<PathBuf> = std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x.eq_ignore_ascii_case("cer"))).collect();
    let pick = if cers.len() == 1 {
        cers.first()
    } else {
        cers.iter().find(|p| p.file_name().is_some_and(|n| n.eq_ignore_ascii_case("cert_exchange.cer")))
    }?;
    let b = std::fs::read(pick).ok()?;
    let der = match x509_parser::pem::parse_x509_pem(&b) {
        Ok((_, pem)) => pem.contents,
        Err(_) => b,
    };
    crate::cert::parse_der(&der).ok()
}

fn cp1251(b: u8) -> char {
    match b {
        0..=0x7F => b as char,
        0xA8 => 'Ё',
        0xB8 => 'ё',
        0xC0..=0xFF => char::from_u32(0x410 + (b - 0xC0) as u32).unwrap(),
        _ => '?',
    }
}

/// DER `30 L 16 L bytes` (длина в короткой или длинной форме); хвост после DER игнорируется.
pub fn read_name_key(bytes: &[u8]) -> Option<String> {
    fn len(b: &[u8]) -> Option<(usize, &[u8])> {
        let (&f, rest) = b.split_first()?;
        if f < 0x80 {
            return Some((f as usize, rest));
        }
        let n = (f & 0x7F) as usize;
        if n == 0 || n > 2 || rest.len() < n {
            return None;
        }
        Some((rest[..n].iter().fold(0, |a, &x| a << 8 | x as usize), &rest[n..]))
    }
    let (&t, r) = bytes.split_first()?;
    if t != 0x30 { return None; }
    let (l, r) = len(r)?;
    let r = r.get(..l)?;
    let (&t, r) = r.split_first()?;
    if t != 0x16 { return None; }
    let (l, r) = len(r)?;
    Some(r.get(..l)?.iter().map(|&b| cp1251(b)).collect())
}

/// None, если имя не ASCII (иначе получится CP1251-кракозябра) или длиннее 255.
pub fn encode_name_key(name: &str) -> Option<Vec<u8>> {
    if !name.is_ascii() || name.len() > 255 { return None }
    fn len(n: usize) -> Vec<u8> {
        match n {
            0..=127 => vec![n as u8],
            128..=255 => vec![0x81, n as u8],
            _ => vec![0x82, (n >> 8) as u8, n as u8],
        }
    }
    let mut inner = vec![0x16];
    inner.extend(len(name.len()));
    inner.extend(name.as_bytes());
    let mut out = vec![0x30];
    out.extend(len(inner.len()));
    out.extend(inner);
    Some(out)
}

/// `K:\` -> `\\.\FAT12_K\name`; путь не с буквой диска (tempdir) даёт букву `_`.
pub fn reader_fqcn(root: &Path, name: &str) -> String {
    let s = root.to_string_lossy();
    let letter = match s.as_bytes() {
        [l, b':', ..] if l.is_ascii_alphabetic() => l.to_ascii_uppercase() as char,
        _ => '_',
    };
    format!("\\\\.\\FAT12_{letter}\\{name}")
}

pub fn duplicates(cs: &[Container]) -> HashMap<[u8; 20], Vec<usize>> {
    let mut m: HashMap<[u8; 20], Vec<usize>> = HashMap::new();
    for (i, c) in cs.iter().enumerate() {
        // сертификат из .cer с ключом не сверен — в дубликаты не берём
        if let (Some(ci), false) = (&c.cert, c.cert_from_cer) {
            m.entry(ci.thumbprint).or_default().push(i);
        }
    }
    m.retain(|_, v| v.len() > 1);
    m
}

/// Полный раньше неполного, затем по имени.
pub fn primary_of(cs: &[Container], idx: &[usize]) -> usize {
    *idx.iter().min_by_key(|&&i| (!cs[i].complete, cs[i].name.as_str(), cs[i].folder.as_str())).expect("idx не пуст")
}
