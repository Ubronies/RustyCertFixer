//! Обновление с GitHub Releases. Новый exe ставится только с подписью ed25519: программа работает
//! от администратора и SYSTEM, неподписанная или подменённая сборка не должна запуститься.
use std::path::{Path, PathBuf};

pub const REPO: &str = "Ubronies/RustyCertFixer";
/// Открытый ключ выпусков; закрытый лежит вне репозитория (`%USERPROFILE%\.rcf-release\release.key`).
pub const PUBKEY: [u8; 32] = [0x5d, 0x3a, 0x70, 0xf0, 0x7e, 0x4a, 0x33, 0x2d, 0xb0, 0x92, 0xbb, 0xa8, 0x0f, 0x24, 0xd9, 0xec, 0x2b, 0xcf, 0xe9, 0x2c, 0x1d, 0xbf, 0x74, 0x61, 0xf8, 0x8b, 0xcd, 0x1f, 0xb8, 0xab, 0x21, 0x1e];
const MAX_BYTES: usize = 50 * 1024 * 1024;
const TOTAL_BUDGET: std::time::Duration = std::time::Duration::from_secs(300);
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

/// Ровно «v<число>.<число>.<число>»: метки с суффиксом и короткие не выпуски.
pub fn is_release_tag(tag: &str) -> bool {
    let Some(rest) = tag.strip_prefix('v') else { return false };
    let parts: Vec<&str> = rest.split('.').collect();
    parts.len() == 3 && parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && p.parse::<u32>().is_ok())
}

/// Ответ `releases/latest` → версия и ссылки на `rcf.exe` и `rcf.exe.sig` (только наши).
pub fn parse_release(json: &str) -> Option<Release> {
    let v: serde_json::Value = serde_json::from_str(json).ok()?;
    let tag = v.get("tag_name")?.as_str()?;
    if !is_release_tag(tag) { return None; }
    let urls: Vec<&str> = v.get("assets")?.as_array()?.iter()
        .filter_map(|a| a.get("browser_download_url")?.as_str())
        .filter(|u| url_allowed(u))
        .collect();
    let find = |name: &str| urls.iter().find(|u| u.rsplit('/').next() == Some(name)).map(|u| u.to_string());
    Some(Release { version: tag.trim_start_matches(['v', 'V']).to_string(), exe_url: find("rcf.exe"), sig_url: find("rcf.exe.sig") })
}

/// Что подписывается: версия связана с exe, старый подписанный выпуск не выдать за новый.
pub fn signed_message(exe: &[u8], version: &str) -> Vec<u8> {
    let mut m = b"RCF-release\0".to_vec();
    m.extend_from_slice(version.as_bytes());
    m.push(0);
    m.extend_from_slice(exe);
    m
}

/// Подпись ed25519 (64 байта) над версией и точными байтами exe, проверка нашим `PUBKEY`.
pub fn verify_sig(exe: &[u8], sig: &[u8], version: &str) -> Result<(), String> { verify_with(&PUBKEY, exe, sig, version) }

pub fn verify_with(key: &[u8; 32], exe: &[u8], sig: &[u8], version: &str) -> Result<(), String> {
    let key = ed25519_dalek::VerifyingKey::from_bytes(key).map_err(|_| "неверный открытый ключ")?;
    let sig: [u8; 64] = sig.try_into().map_err(|_| "подпись должна быть 64 байта")?;
    key.verify_strict(&signed_message(exe, version), &ed25519_dalek::Signature::from_bytes(&sig)).map_err(|_| "подпись не совпала".to_string())
}

const TRUSTED_INSTALLER: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
/// Запись, дозапись, удаление в папке, смена прав и владельца, GENERIC_WRITE/ALL.
const WRITE_BITS: u32 = 0x2 | 0x4 | 0x40 | 0x1_0000 | 0x4_0000 | 0x8_0000 | 0x4000_0000 | 0x1000_0000 | 0x200_0000; // + MAXIMUM_ALLOWED

/// Чистое решение по владельцу и ACE (тип, SID строкой, маска). Запрещающие (1, 6, 10, 12) пропускаем;
/// любой другой тип, кроме обычного разрешающего (0), — небезопасно (закрыто по умолчанию).
pub fn dir_verdict(owner: &str, aces: &[(u8, String, u32)]) -> Result<(), String> {
    let ok = |sid: &str| matches!(sid, "S-1-5-32-544" | "S-1-5-18" | "S-1-3-0") || sid == TRUSTED_INSTALLER;
    if !ok(owner) || owner == "S-1-3-0" { return Err(format!("владелец {owner}, не Администраторы")); }
    for (ty, sid, mask) in aces {
        match ty {
            1 | 6 | 10 | 12 => {} // запрещающие (в т.ч. объектные)
            0 if mask & WRITE_BITS == 0 || ok(sid) => {}
            0 => return Err(format!("{sid} может писать")),
            t => return Err(format!("ACE неизвестного типа {t}")),
        }
    }
    Ok(())
}

/// `path` лежит внутри `root` (по компонентам, без учёта регистра; «..» — нет).
pub fn under_root(path: &Path, root: &Path) -> bool {
    use std::path::Component;
    if path.components().chain(root.components()).any(|c| c == Component::ParentDir) { return false; }
    let lower = |p: &Path| p.components().map(|c| c.as_os_str().to_string_lossy().to_lowercase()).collect::<Vec<_>>();
    let (p, r) = (lower(path), lower(root));
    !r.is_empty() && p.len() > r.len() && p[..r.len()] == r[..]
}

/// Папки от `root` (не включая) до `dir` (включая), сверху вниз.
pub fn dirs_between(root: &Path, dir: &Path) -> Vec<PathBuf> {
    let mut v: Vec<PathBuf> = dir.ancestors().take_while(|a| under_root(a, root)).map(Path::to_path_buf).collect();
    v.reverse();
    v
}

/// Program Files (FOLDERID_ProgramFiles) после canonicalize — с префиксом `\\?\`.
pub fn program_files() -> Result<PathBuf, String> {
    let s = crate::winsys::known_folder(&windows_sys::Win32::UI::Shell::FOLDERID_ProgramFiles).ok_or("Program Files не определена")?;
    std::fs::canonicalize(s).map_err(|e| format!("Program Files: {e}"))
}

const MOVE_HINT: &str = "Перенесите RCF в C:\\Program Files\\RCF (папка и файл — только для администраторов)";

/// Настоящий путь exe (после canonicalize), если он в Program Files и папка с файлом доступны на запись только администраторам.
pub fn trusted_exe() -> Result<PathBuf, String> {
    trusted_path(&std::env::current_exe().map_err(|e| format!("путь к программе не определён: {e}"))?)
}

/// То же для любого exe (после установки проверяем копию в Program Files).
pub fn trusted_path(exe: &Path) -> Result<PathBuf, String> {
    let exe = std::fs::canonicalize(exe).map_err(|e| format!("{}: {e}", exe.display()))?;
    let check = || -> Result<(), String> {
        let root = program_files()?;
        if !under_root(&exe, &root) { return Err(format!("{} вне {}", exe.display(), root.display())); }
        for d in dirs_between(&root, exe.parent().ok_or("у exe нет папки")?) { acl_safe(&d)?; }
        acl_safe(&exe)
    };
    check().map_err(|e| format!("{MOVE_HINT}: {e}"))?;
    Ok(exe)
}

/// Папка или файл недоступны на запись обычным пользователям: иначе подмена exe выполнится от SYSTEM.
pub fn acl_safe(dir: &Path) -> Result<(), String> {
    use windows_sys::Win32::Foundation::LocalFree;
    use windows_sys::Win32::Security::Authorization::{ConvertSidToStringSidW, GetNamedSecurityInfoW, SE_FILE_OBJECT};
    use windows_sys::Win32::Security::{ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, GetAce, OWNER_SECURITY_INFORMATION};
    let sid_str = |sid: *mut core::ffi::c_void| -> Option<String> {
        let mut p: *mut u16 = std::ptr::null_mut();
        // SAFETY: sid валиден (из дескриптора), p выделяет система и освобождаем ниже
        unsafe {
            if ConvertSidToStringSidW(sid, &mut p) == 0 { return None; }
            let r = crate::winsys::from_wide(p);
            LocalFree(p.cast());
            Some(r)
        }
    };
    let (mut owner, mut dacl, mut sd) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
    // SAFETY: путь с нулём; выходные указатели смотрят внутрь sd, который освобождаем в конце
    let rc = unsafe {
        GetNamedSecurityInfoW(crate::winsys::wide(&dir.to_string_lossy()).as_ptr(), SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), &mut dacl, std::ptr::null_mut(), &mut sd)
    };
    if rc != 0 { return Err(format!("права папки {} не прочитаны (код {rc})", dir.display())); }
    let r = (|| {
        let owner = sid_str(owner).ok_or("владелец папки не разобран")?;
        if dacl.is_null() { return Err("у папки нет списка доступа (все могут писать)".to_string()); }
        let mut allow: Vec<(u8, String, u32)> = Vec::new();
        // SAFETY: dacl — ACL внутри sd; индексы в пределах AceCount
        unsafe {
            for i in 0..(*(dacl as *const ACL)).AceCount as u32 {
                let mut ace: *mut core::ffi::c_void = std::ptr::null_mut();
                if GetAce(dacl, i, &mut ace) == 0 { return Err("список доступа не прочитан".to_string()); }
                let a = ace as *const ACCESS_ALLOWED_ACE;
                let ty = (*a).Header.AceType;
                if matches!(ty, 6 | 12) { continue; }
                // раскладка с SID известна только у типов 0, 1, 10: остальные не разбираем, вердикт откажет
                if !matches!(ty, 0 | 1 | 10) { allow.push((ty, String::new(), 0)); continue; }
                let sid = sid_str((&(*a).SidStart as *const u32).cast_mut().cast()).ok_or("SID не разобран")?;
                allow.push((ty, sid, (*a).Mask));
            }
        }
        dir_verdict(&owner, &allow)
    })();
    // SAFETY: sd выделен GetNamedSecurityInfoW
    unsafe { LocalFree(sd) };
    r.map_err(|e| format!("{}: {e}", dir.display()))
}

/// GET по https через WinHTTP (прокси системы, редиректы сам). Тело не больше `max` байт.
fn https_get(url: &str, max: usize, deadline: std::time::Instant) -> Result<Vec<u8>, String> {
    if std::time::Instant::now() > deadline { return Err("загрузка длится дольше 5 минут".into()); }
    use windows_sys::Win32::Networking::WinHttp::*;
    let rest = url.strip_prefix("https://").ok_or("только https")?;
    let (host, path) = rest.split_once('/').map_or((rest, "/".to_string()), |(h, p)| (h, format!("/{p}")));
    let w = crate::winsys::wide;
    let (agent, host_w, path_w, get) = (w("RCF"), w(host), w(&path), w("GET"));
    let hdr = w("Accept: application/vnd.github+json\r\n");
    let api = host == "api.github.com";
    struct H(*mut core::ffi::c_void);
    // SAFETY: хэндл WinHTTP закрывается один раз
    impl Drop for H { fn drop(&mut self) { if !self.0.is_null() { unsafe { WinHttpCloseHandle(self.0) }; } } }
    let err = |what: &str| format!("{what}: ошибка {}", std::io::Error::last_os_error());
    // SAFETY: строки с NUL живут до конца функции, хэндлы закрывает H
    unsafe {
        let s = H(WinHttpOpen(agent.as_ptr(), WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY, std::ptr::null(), std::ptr::null(), 0));
        if s.0.is_null() { return Err(err("WinHTTP")); }
        WinHttpSetTimeouts(s.0, 30_000, 15_000, 30_000, 30_000);
        let c = H(WinHttpConnect(s.0, host_w.as_ptr(), 443, 0));
        if c.0.is_null() { return Err(err("соединение")); }
        let r = H(WinHttpOpenRequest(c.0, get.as_ptr(), path_w.as_ptr(), std::ptr::null(), std::ptr::null(), std::ptr::null(), WINHTTP_FLAG_SECURE));
        if r.0.is_null() { return Err(err("запрос")); }
        let (h, hl) = if api { (hdr.as_ptr(), u32::MAX) } else { (std::ptr::null(), 0) };
        if WinHttpSendRequest(r.0, h, hl, std::ptr::null(), 0, 0, 0) == 0 { return Err(err("нет связи с GitHub")); }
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
            if std::time::Instant::now() > deadline { return Err("загрузка длится дольше 5 минут".into()); }
            if body.len() > max { return Err("файл больше допустимого размера".into()); }
        }
        Ok(body)
    }
}

fn old_path(exe: &Path) -> PathBuf { exe.with_extension("exe.old") }

/// Шаги 3–5: текущий exe → `.old`, `new` на его место; не вышло — `.old` назад. Exe ещё нет (первая установка) — просто `new` на место.
fn place(exe: &Path, new: &Path) -> Result<(), String> {
    let old = old_path(exe);
    let _ = std::fs::remove_file(&old);
    let had = exe.exists();
    if had { std::fs::rename(exe, &old).map_err(|e| format!("{}: {e}", exe.display()))?; }
    if let Err(e) = std::fs::rename(new, exe) {
        if had && restore_old(exe).is_err() {
            return Err(format!("rcf.exe отсутствует, восстановите из {}: {e}", old.display()));
        }
        return Err(format!("{}: {e}", exe.display()));
    }
    Ok(())
}

/// Откат `place`: `.old` обратно на место exe; `.old` нет (первая установка) — exe просто убирается.
pub fn restore_old(exe: &Path) -> Result<(), String> {
    let old = old_path(exe);
    let _ = std::fs::remove_file(exe);
    if old.exists() { std::fs::rename(&old, exe).map_err(|e| format!("{}: {e}", old.display())) }
    else if exe.exists() { Err(format!("{} не удалён", exe.display())) } else { Ok(()) }
}

/// Записать `<exe>.new` и поставить на место (запущенный exe переименовать можно, удалить — нет).
pub fn swap_in(exe: &Path, new_bytes: &[u8]) -> Result<(), String> {
    let tmp = exe.with_extension("exe.new");
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(new_bytes)?;
        f.sync_all()
    };
    write().map_err(|e| { let _ = std::fs::remove_file(&tmp); format!("{}: {e}", tmp.display()) })?;
    place(exe, &tmp).inspect_err(|_| { let _ = std::fs::remove_file(&tmp); })
}

/// На старте: убрать `.old` от прошлого обновления (не вышло — не страшно).
pub fn cleanup(exe: &Path) { let _ = std::fs::remove_file(old_path(exe)); }

/// Идёт замена exe: окно в это время не закрывается.
pub static SWAPPING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Ok(Some(версия)) — установлена новая версия, заработает со следующего запуска. Загрузка идёт без мьютекса
/// авторежима (сеть может висеть минутами), он берётся только на замену exe; в ночном запуске он уже у этого
/// потока, повторный захват Windows разрешает.
pub fn check_and_apply() -> Result<Option<String>, String> {
    use std::sync::atomic::Ordering::SeqCst;
    let exe = trusted_exe()?;
    let deadline = std::time::Instant::now() + TOTAL_BUDGET;
    let body = match https_get(&format!("https://api.github.com/repos/{REPO}/releases/latest"), 1024 * 1024, deadline) {
        Ok(b) => b,
        Err(e) if e == NOT_FOUND => return Ok(None),
        Err(e) => return Err(e),
    };
    let r = parse_release(&String::from_utf8_lossy(&body)).ok_or("непонятный ответ GitHub")?;
    if !is_newer(&r.version, env!("CARGO_PKG_VERSION")) { return Ok(None); }
    let (Some(exe_url), Some(sig_url)) = (r.exe_url, r.sig_url) else {
        return Err(format!("в выпуске {} нет rcf.exe и rcf.exe.sig, не ставлю", r.version));
    };
    let bytes = https_get(&exe_url, MAX_BYTES, deadline)?;
    let sig = https_get(&sig_url, 1024, deadline)?;
    verify_sig(&bytes, &sig, &r.version)?;
    let _lock = crate::auto::auto_lock(30_000)
        .map_err(|_| format!("версия {} скачана, но RCF занят другой работой: поставится при следующем запуске", r.version))?;
    SWAPPING.store(true, SeqCst);
    let done = swap_in(&exe, &bytes);
    if done.is_ok() { crate::install::set_registered_version(&exe, &r.version); }
    SWAPPING.store(false, SeqCst);
    done.map(|()| Some(r.version))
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
        let sig = k.sign(&signed_message(b"exe bytes", "0.1.0")).to_bytes();
        assert!(verify_with(&pubk(&k), b"exe bytes", &sig, "0.1.0").is_ok());
    }

    #[test]
    fn sig_wrong_key() {
        let sig = key(1).sign(&signed_message(b"exe bytes", "0.1.0")).to_bytes();
        assert!(verify_with(&pubk(&key(2)), b"exe bytes", &sig, "0.1.0").is_err());
        // настоящий ключ выпусков не принимает подпись тестового
        assert!(verify_sig(b"exe bytes", &sig, "0.1.0").is_err());
    }

    #[test]
    fn sig_tampered_byte() {
        let k = key(1);
        let sig = k.sign(&signed_message(b"exe bytes", "0.1.0")).to_bytes();
        assert!(verify_with(&pubk(&k), b"exe bytez", &sig, "0.1.0").is_err());
        let mut bad = sig;
        bad[10] ^= 1;
        assert!(verify_with(&pubk(&k), b"exe bytes", &bad, "0.1.0").is_err());
        assert!(verify_with(&pubk(&k), b"exe bytes", &sig[..63], "0.1.0").is_err());
        assert!(verify_with(&pubk(&k), b"exe bytes", &[], "0.1.0").is_err());
    }

    #[test]
    fn sig_bound_to_version() {
        let k = key(1);
        let sig = k.sign(&signed_message(b"exe", "0.1.0")).to_bytes();
        assert!(verify_with(&pubk(&k), b"exe", &sig, "0.1.0").is_ok());
        assert!(verify_with(&pubk(&k), b"exe", &sig, "0.1.1").is_err(), "старую сборку не выдать за новую");
        // подпись только над байтами exe (старый формат) не годится
        assert!(verify_with(&pubk(&k), b"exe", &k.sign(b"exe").to_bytes(), "0.1.0").is_err());
    }

    fn ace(t: u8, s: &str, m: u32) -> (u8, String, u32) { (t, s.to_string(), m) }

    #[test]
    fn dir_verdict_rules() {
        let ba = "S-1-5-32-544";
        assert!(dir_verdict(ba, &[ace(0, "S-1-5-18", 0x1f01ff), ace(0, ba, 0x1f01ff), ace(0, "S-1-5-32-545", 0x1200a9), ace(0, "S-1-3-0", 0x1000_0000)]).is_ok());
        assert!(dir_verdict(ba, &[ace(0, "S-1-5-32-545", 0x2)]).is_err());
        assert!(dir_verdict(ba, &[ace(0, "S-1-1-0", 0x4_0000)]).is_err());
        assert!(dir_verdict(ba, &[ace(0, "S-1-1-0", 0x200_0000)]).is_err(), "MAXIMUM_ALLOWED");
        assert!(dir_verdict(ba, &[ace(0, "S-1-5-21-1-2-3-1001", 0x1f01ff)]).is_err());
        assert!(dir_verdict("S-1-5-21-1-2-3-1001", &[]).is_err(), "чужой владелец");
    }

    #[test]
    fn dir_verdict_ace_types() {
        let ba = "S-1-5-32-544";
        // запрещающие пропускаются, даже с маской записи
        assert!(dir_verdict(ba, &[ace(1, "S-1-1-0", 0x1f01ff), ace(10, "S-1-1-0", 0x1f01ff)]).is_ok());
        // ACE других типов (callback, object, ...) — закрыто по умолчанию
        for t in [6u8, 12] { assert!(dir_verdict(ba, &[ace(t, "S-1-1-0", 0x1f01ff)]).is_ok(), "тип {t}"); }
        for t in [2u8, 4, 5, 7, 9, 11, 13, 200] { assert!(dir_verdict(ba, &[ace(t, "S-1-5-18", 0)]).is_err(), "тип {t}"); }
    }

    #[test]
    fn file_acl_checked_too() {
        let d = tempfile::tempdir().unwrap();
        let f = d.path().join("x.exe");
        std::fs::write(&f, b"MZ").unwrap();
        assert!(acl_safe(&f).is_err());
    }

    #[test]
    fn under_root_by_components() {
        let root = Path::new(r"C:\Program Files");
        assert!(under_root(Path::new(r"C:\Program Files\RCF\rcf.exe"), root));
        assert!(under_root(Path::new(r"c:\PROGRAM FILES\rcf\rcf.exe"), root), "регистр");
        assert!(!under_root(Path::new(r"C:\Program FilesX\RCF\rcf.exe"), root), "префикс не папка");
        assert!(!under_root(Path::new(r"C:\Program Files\..\Users\u\rcf.exe"), root), "..");
        assert!(!under_root(root, root));
        assert!(!under_root(Path::new(r"D:\Program Files\RCF\rcf.exe"), root));
    }

    #[test]
    fn dirs_between_walks_every_level() {
        let root = Path::new(r"C:\Program Files");
        let got = dirs_between(root, Path::new(r"C:\Program Files\Vendor\RCF"));
        assert_eq!(got, [PathBuf::from(r"C:\Program Files\Vendor"), PathBuf::from(r"C:\Program Files\Vendor\RCF")]);
        assert!(dirs_between(root, root).is_empty());
        assert!(dirs_between(root, Path::new(r"C:\Users\u")).is_empty());
    }

    #[test]
    fn user_writable_dir_denied() {
        let d = tempfile::tempdir().unwrap();
        assert!(acl_safe(d.path()).is_err());
    }

    /// Зависит от ПК: `cargo test -- --ignored program_files_allowed`.
    #[test]
    #[ignore]
    fn program_files_allowed() {
        acl_safe(Path::new(r"C:\Program Files")).unwrap();
    }

    #[test]
    fn release_tag_exact() {
        for ok in ["v0.1.0", "v10.20.30"] { assert!(is_release_tag(ok), "{ok}"); }
        for bad in ["0.1.0", "v0.1", "v0.1.0.0", "v0.1.x", "v0.1.0-beta", "v0.1.0+1", "v+1.0.0", "v..", "v1.-1.0", "v 1.0.0", "v99999999999.0.0", ""] { assert!(!is_release_tag(bad), "{bad}"); }
    }

    #[test]
    fn tags_with_suffix_rejected() {
        assert_eq!(parse_release(r#"{"tag_name":"v0.2.0-beta","assets":[]}"#), None);
        assert_eq!(parse_release(r#"{"tag_name":"v0.2.0+1","assets":[]}"#), None);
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
    fn restore_old_after_swap() {
        let d = tempfile::tempdir().unwrap();
        let exe = d.path().join("rcf.exe");
        std::fs::write(&exe, b"MZold").unwrap();
        swap_in(&exe, b"MZnew").unwrap();
        restore_old(&exe).unwrap();
        assert_eq!(std::fs::read(&exe).unwrap(), b"MZold");
        assert!(!old_path(&exe).exists());
        // первая установка: прежнего exe не было — новый просто убирается
        let fresh = d.path().join("fresh.exe");
        swap_in(&fresh, b"MZnew").unwrap();
        restore_old(&fresh).unwrap();
        assert!(!fresh.exists());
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
