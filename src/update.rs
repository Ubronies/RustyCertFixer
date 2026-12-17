//! Обновление с GitHub Releases. Новый exe ставится только с подписью ed25519: программа работает
//! от администратора и SYSTEM, неподписанная или подменённая сборка не должна запуститься.
use std::path::{Path, PathBuf};

pub const REPO: &str = "Ubronies/RustyCertFixer";
/// Открытый ключ выпусков; закрытый лежит вне репозитория (`%USERPROFILE%\.rcf-release\release.key`).
pub const PUBKEY: [u8; 32] = [0x5d, 0x3a, 0x70, 0xf0, 0x7e, 0x4a, 0x33, 0x2d, 0xb0, 0x92, 0xbb, 0xa8, 0x0f, 0x24, 0xd9, 0xec, 0x2b, 0xcf, 0xe9, 0x2c, 0x1d, 0xbf, 0x74, 0x61, 0xf8, 0x8b, 0xcd, 0x1f, 0xb8, 0xab, 0x21, 0x1e];
const MAX_BYTES: usize = 50 * 1024 * 1024;
const NOT_FOUND: &str = "GitHub ответил 404";

#[derive(Debug, Clone, PartialEq)]
pub struct Release {
    /// «0.2.0» без «v»
    pub version: String,
    pub exe_url: Option<String>,
    pub sig_url: Option<String>,
}

/// «v1.2.3» / «1.2» → (1, 2, 3); хвост вроде «-beta» отбрасывается.
pub fn parse_version(s: &str) -> Option<(u32, u32, u32)> {
    let s = s.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut it = core.split('.').map(|p| p.parse::<u32>());
    let major = it.next()?.ok()?;
    let minor = it.next().unwrap_or(Ok(0)).ok()?;
    let patch = it.next().unwrap_or(Ok(0)).ok()?;
    Some((major, minor, patch))
}

/// Версия релиза строго новее нашей (понижать нельзя).
pub fn is_newer(release: &str, current: &str) -> bool {
    matches!((parse_version(release), parse_version(current)), (Some(r), Some(c)) if r > c)
}

/// Ссылка на файл релиза нашего репозитория (чужие хосты не качаем).
pub fn url_allowed(url: &str) -> bool { url.starts_with(&format!("https://github.com/{REPO}/releases/download/")) }

/// Ответ `releases/latest` → версия и ссылки на `rcf.exe` и `rcf.exe.sig` (только наши).
pub fn parse_release(json: &str) -> Option<Release> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = v.get("tag_name")?.as_str()?;
    parse_version(tag)?;
    let urls: Vec<&str> = v.get("assets")?.as_array()?.iter()
        .filter_map(|a| a.get("browser_download_url")?.as_str())
        .filter(|u| url_allowed(u))
        .collect();
    let find = |name: &str| urls.iter().find(|u| u.rsplit('/').next() == Some(name)).map(|u| u.to_string());
    Some(Release { version: tag.trim_start_matches(['v', 'V']).to_string(), exe_url: find("rcf.exe"), sig_url: find("rcf.exe.sig") })
}

/// Подпись ed25519 (64 байта) над точными байтами exe, проверка нашим `PUBKEY`.
pub fn verify_sig(exe: &[u8], sig: &[u8]) -> Result<(), String> { verify_with(&PUBKEY, exe, sig) }

pub fn verify_with(key: &[u8; 32], exe: &[u8], sig: &[u8]) -> Result<(), String> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| "неверный открытый ключ")?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| "подпись должна быть 64 байта")?;
    key.verify_strict(exe, &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| "подпись не совпала".to_string())
}

/// GET по https через WinHTTP (прокси системы, редиректы сам). Тело не больше `max` байт.
fn https_get(url: &str, max: usize) -> Result<Vec<u8>, String> {
    use windows_sys::Win32::Networking::WinHttp::*;
    let rest = url.strip_prefix("https://").ok_or("только https")?;
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
    let w = crate::winsys::wide;
    let (agent, host_w, path_w, get) = (w("RCF"), w(host), w(&path), w("GET"));
    let hdr = w("Accept: application/vnd.github+json\r\n");
    struct H(*mut core::ffi::c_void);
    // SAFETY: хэндл WinHTTP закрывается один раз
    impl Drop for H { fn drop(&mut self) { if !self.0.is_null() { unsafe { WinHttpCloseHandle(self.0) }; } } }
    let err = |what: &str| format!("{what}: ошибка {}", std::io::Error::last_os_error());
    // SAFETY: строки с NUL живут до конца функции, хэндлы закрывает H
    unsafe {
        let s = H(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0));
        if s.0.is_null() { return Err(err("WinHTTP")); }
        WinHttpSetTimeouts(s.0, 0, 15_000, 30_000, 30_000);
        let c = H(WinHttpConnect(s.0, host_w.as_ptr(), 443, 0));
        if c.0.is_null() { return Err(err("соединение")); }
        let r = H(WinHttpOpenRequest(c.0, get.as_ptr(), path_w.as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), WINHTTP_FLAG_SECURE));
        if r.0.is_null() { return Err(err("запрос")); }
        if WinHttpSendRequest(r.0, hdr.as_ptr(), u32::MAX, std::ptr::null(), 0, 0, 0) == 0 { return Err(err("нет связи с GitHub")); }
        if WinHttpReceiveResponse(r.0, std::ptr::null_mut()) == 0 { return Err(err("нет ответа GitHub")); }
        let (mut code, mut len) = (0u32, 4u32);
        WinHttpQueryHeaders(r.0, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, std::ptr::null(), (&mut code as *mut u32).cast(), &mut len, std::ptr::null_mut());
        if code == 404 { return Err(NOT_FOUND.into()); }
        if code != 200 { return Err(format!("GitHub ответил {code}")); }
        let mut body = Vec::new();
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            let mut n = 0u32;
            if WinHttpReadData(r.0, buf.as_mut_ptr().cast(), buf.len() as u32, &mut n) == 0 { return Err(err("обрыв загрузки")); }
            if n == 0 { break; }
            body.extend_from_slice(&buf[..n as usize]);
            if body.len() > max { return Err("файл больше допустимого размера".into()); }
        }
        Ok(body)
    }
}

fn old_path(exe: &Path) -> PathBuf { exe.with_extension("exe.old") }

/// Шаги 3–5: текущий exe → `.old`, `new` на его место; не вышло — `.old` назад.
fn place(exe: &Path, new: &Path) -> Result<(), String> {
    let old = old_path(exe);
    let _ = std::fs::remove_file(&old);
    std::fs::rename(exe, &old).map_err(|e| format!("{}: {e}", exe.display()))?;
    if let Err(e) = std::fs::rename(new, exe) {
        let _ = std::fs::rename(&old, exe);
        return Err(format!("{}: {e}", exe.display()));
    }
    Ok(())
}

/// Записать `<exe>.new` и поставить на место (запущенный exe переименовать можно, удалить — нет).
pub fn swap_in(exe: &Path, new_bytes: &[u8]) -> Result<(), String> {
    let tmp = exe.with_extension("exe.new");
    std::fs::write(&tmp, new_bytes).map_err(|e| format!("{}: {e}", tmp.display()))?;
    place(exe, &tmp).inspect_err(|_| { let _ = std::fs::remove_file(&tmp); })
}

/// На старте: убрать `.old` от прошлого обновления (не вышло — не страшно).
pub fn cleanup(exe: &Path) { let _ = std::fs::remove_file(old_path(exe)); }

/// Ok(Some(текст для журнала)) — установлена новая версия, заработает со следующего запуска.
pub fn check_and_apply() -> Result<Option<String>, String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    cleanup(&exe);
    let body = match https_get(&format!("https://api.github.com/repos/{REPO}/releases/latest"), 1024 * 1024) {
        Ok(b) => b,
        Err(e) if e == NOT_FOUND => return Ok(None),
        Err(e) => return Err(e),
    };
    let r = parse_release(&String::from_utf8_lossy(&body)).ok_or("непонятный ответ GitHub")?;
    if !is_newer(&r.version, env!("CARGO_PKG_VERSION")) { return Ok(None); }
    let (Some(exe_url), Some(sig_url)) = (r.exe_url, r.sig_url) else {
        return Err(format!("в выпуске {} нет rcf.exe и rcf.exe.sig, не ставлю", r.version));
    };
    let bytes = https_get(&exe_url, MAX_BYTES)?;
    let sig = https_get(&sig_url, 1024)?;
    verify_sig(&bytes, &sig)?;
    swap_in(&exe, &bytes)?;
    Ok(Some(format!("Обновление: установлена версия {}, заработает при следующем запуске", r.version)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(seed: u8) -> SigningKey { SigningKey::from_bytes(&[seed; 32]) }
    fn pubk(k: &SigningKey) -> [u8; 32] { k.verifying_key().to_bytes() }
    fn url(f: &str) -> String { format!("https://github.com/{REPO}/releases/download/v0.2.0/{f}") }

    #[test]
    fn sig_ok() {
        let k = key(1);
        let sig = k.sign(b"exe bytes").to_bytes();
        assert!(verify_with(&pubk(&k), b"exe bytes", &sig).is_ok());
    }

    #[test]
    fn sig_wrong_key() {
        let sig = key(1).sign(b"exe bytes").to_bytes();
        assert!(verify_with(&pubk(&key(2)), b"exe bytes", &sig).is_err());
        // настоящий ключ выпусков не принимает подпись тестового
        assert!(verify_sig(b"exe bytes", &sig).is_err());
    }

    #[test]
    fn sig_tampered_byte() {
        let k = key(1);
        let sig = k.sign(b"exe bytes").to_bytes();
        assert!(verify_with(&pubk(&k), b"exe bytez", &sig).is_err());
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(verify_with(&pubk(&k), b"exe bytes", &bad).is_err());
        assert!(verify_with(&pubk(&k), b"exe bytes", &sig[..63]).is_err());
        assert!(verify_with(&pubk(&k), b"exe bytes", &[]).is_err());
    }

    #[test]
    fn versions() {
        assert_eq!(parse_version("v1.2.3"), Some((1, 2, 3)));
        assert_eq!(parse_version("0.2"), Some((0, 2, 0)));
        assert_eq!(parse_version("v0.1.0-beta"), Some((0, 1, 0)));
        assert_eq!(parse_version("latest"), None);
        assert!(is_newer("v0.2.0", "0.1.9"));
        assert!(is_newer("0.1.1", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.1.0"));
        assert!(!is_newer("0.1.0", "0.1.9"), "понижать версию нельзя");
        assert!(!is_newer("junk", "0.1.0"));
    }

    #[test]
    fn url_allow_list() {
        assert!(url_allowed(&url("rcf.exe")));
        assert!(!url_allowed("https://evil.example/rcf.exe"));
        assert!(!url_allowed("http://github.com/Ubronies/RustyCertFixer/releases/download/v1/rcf.exe"));
        assert!(!url_allowed("https://github.com/Ubronies/RustyCertFixer-evil/releases/download/v1/rcf.exe"));
        assert!(!url_allowed("https://github.com/Other/RustyCertFixer/releases/download/v1/rcf.exe"));
        assert!(!url_allowed("https://github.com.evil.example/Ubronies/RustyCertFixer/releases/download/v1/rcf.exe"));
    }

    #[test]
    fn release_requires_sig_asset() {
        let both = format!(r#"{{"tag_name":"v0.2.0","assets":[
            {{"browser_download_url":"https://evil.example/rcf.exe"}},
            {{"browser_download_url":"{}"}},{{"browser_download_url":"{}"}}]}}"#, url("rcf.exe"), url("rcf.exe.sig"));
        let r = parse_release(&both).unwrap();
        assert_eq!((r.version.as_str(), r.exe_url, r.sig_url), ("0.2.0", Some(url("rcf.exe")), Some(url("rcf.exe.sig"))));
        let no_sig = format!(r#"{{"tag_name":"v0.2.0","assets":[{{"browser_download_url":"{}"}}]}}"#, url("rcf.exe"));
        assert_eq!(parse_release(&no_sig).unwrap().sig_url, None);
        // подпись с чужого хоста не берётся
        let foreign = format!(r#"{{"tag_name":"v0.2.0","assets":[{{"browser_download_url":"{}"}},{{"browser_download_url":"https://evil.example/rcf.exe.sig"}}]}}"#, url("rcf.exe"));
        assert_eq!(parse_release(&foreign).unwrap().sig_url, None);
        assert_eq!(parse_release("not json"), None);
        assert_eq!(parse_release(r#"{"tag_name":"nightly","assets":[]}"#), None);
    }

    #[test]
    fn swap_renames_and_cleans() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("rcf.exe");
        std::fs::write(&exe, b"MZold").unwrap();
        swap_in(&exe, b"MZnew").unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZnew");
        assert_eq!(std::fs::read(old_path(&exe)).unwrap(), b"MZold");
        assert!(!exe.with_extension("exe.new").exists());
        cleanup(&exe);
        assert!(!old_path(&exe).exists());
    }

    #[test]
    fn swap_rolls_back_when_rename_into_place_fails() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("rcf.exe");
        std::fs::write(&exe, b"MZold").unwrap();
        // .new — каталог: запись файла не удастся, текущий exe не тронут
        std::fs::create_dir(exe.with_extension("exe.new")).unwrap();
        assert!(swap_in(&exe, b"MZnew").is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZold");
        assert!(!old_path(&exe).exists());
    }

    #[test]
    fn rollback_helper_restores_old() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("rcf.exe");
        std::fs::write(&exe, b"MZold").unwrap();
        // шаг 4 не удаётся (нет .new): exe должен вернуться на место
        assert!(place(&exe, &exe.with_extension("exe.new")).is_err());
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZold");
    }
}
