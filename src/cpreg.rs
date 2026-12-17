//! Контейнеры КриптоПро в реестре (HKLM).
use crate::cert::{CertInfo, find_in_header, parse_der};
use crate::winsys::{reg_get, reg_open, reg_subkeys, reg_value_names, wide};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, RegDeleteTreeW};

#[derive(Clone)]
pub struct RegContainer {
    /// Путь в виде для `reg export` и удаления: `HKLM\SOFTWARE\...`.
    pub key_path: String,
    pub name: String,
    pub cert: Option<CertInfo>,
}

const BASES: [&str; 2] = [r"SOFTWARE\WOW6432Node\Crypto Pro\Settings", r"SOFTWARE\Crypto Pro\Settings"];

fn cert_of(k: windows_sys::Win32::System::Registry::HKEY) -> Option<CertInfo> {
    // shortcut: берём первое двоичное значение, где нашёлся сертификат; настоящий разбор header.key не нужен
    reg_value_names(k).iter().filter_map(|n| reg_get(k, n)).find_map(|(_, b)| parse_der(&b).ok().or_else(|| find_in_header(&b)))
}

fn scan(parent: &str, out: &mut Vec<RegContainer>) {
    let Ok(keys) = reg_open(HKEY_LOCAL_MACHINE, parent, KEY_READ) else { return };
    for name in reg_subkeys(keys.0) {
        let cert = reg_open(keys.0, &name, KEY_READ).ok().and_then(|k| cert_of(k.0));
        out.push(RegContainer { key_path: format!(r"HKLM\{parent}\{name}"), name, cert });
    }
}

/// `Users\*\Keys\*` и `Keys\*` под обоими путями (32- и 64-разрядным).
pub fn list() -> Vec<RegContainer> {
    let mut out = vec![];
    for base in BASES {
        scan(&format!(r"{base}\Keys"), &mut out);
        if let Ok(users) = reg_open(HKEY_LOCAL_MACHINE, &format!(r"{base}\Users"), KEY_READ) {
            for sid in reg_subkeys(users.0) {
                scan(&format!(r"{base}\Users\{sid}\Keys"), &mut out);
            }
        }
    }
    out
}

/// Путь ровно одного контейнера: `<база>\Keys\<имя>` или `<база>\Users\<SID>\Keys\<имя>`.
pub fn container_path_ok(key_path: &str) -> bool {
    let Some(rest) = key_path.strip_prefix(r"HKLM\") else { return false };
    BASES.iter().any(|b| {
        let Some(r) = rest.strip_prefix(b).and_then(|r| r.strip_prefix('\\')) else { return false };
        let seg: Vec<&str> = r.split('\\').collect();
        seg.iter().all(|s| !s.is_empty()) && matches!(seg.as_slice(), ["Keys", _] | ["Users", _, "Keys", _])
    })
}

/// Удалить раздел контейнера со всем содержимым.
pub fn remove(c: &RegContainer) -> Result<(), String> {
    if !container_path_ok(&c.key_path) { return Err(format!("чужой путь: {}", c.key_path)); }
    let sub = &c.key_path[r"HKLM\".len()..];
    // SAFETY: строка с нулём, путь проверен выше
    let rc = unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, wide(sub).as_ptr()) };
    if rc == 0 { Ok(()) } else { Err(format!("не удалить {} (код {rc})", c.key_path)) }
}
