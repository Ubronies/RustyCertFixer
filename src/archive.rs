//! Импорт ключей из архива (zip, rar) или папки: распаковка, поиск контейнеров, копирование на K под правильными именами.
use crate::backup::Backup;
use crate::cert::{CertInfo, find_in_header};
use crate::container::{encode_name_key, scan};
use crate::naming::{container_name, folder_name};
use crate::ops::{Action, Effects, RealEffects, World, execute_with, plan_install};
use std::collections::HashSet;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

pub struct ImportItem {
    pub src: PathBuf,
    pub cert: CertInfo,
    pub complete: bool,
}

const NO_7Z: &str = "Архивы 7z и архивы с паролем не поддерживаются: распакуйте вручную и укажите папку";
const FILES: [&str; 6] = ["header.key", "name.key", "masks.key", "masks2.key", "primary.key", "primary2.key"];

fn cp866(b: &[u8]) -> String {
    b.iter().map(|&c| match c {
        0..=0x7F => c as char,
        0x80..=0xAF => char::from_u32(0x410 + (c - 0x80) as u32).unwrap(),
        0xE0..=0xEF => char::from_u32(0x440 + (c - 0xE0) as u32).unwrap(),
        0xF0 => 'Ё',
        0xF1 => 'ё',
        _ => '?', // псевдографика в именах ключей не встречается
    }).collect()
}

/// Относительный путь внутри архива; `..`, абсолютные пути и буквы дисков отвергаются.
fn safe_rel(name: &str) -> Result<PathBuf, String> {
    let n = name.replace('\\', "/");
    let bad = || format!("небезопасный путь в архиве: {name}");
    if n.starts_with('/') || n.contains('\0') { return Err(bad()); }
    let mut p = PathBuf::new();
    for part in n.split('/').filter(|s| !s.is_empty() && *s != ".") {
        if part == ".." || part.contains(':') { return Err(bad()); }
        p.push(part);
    }
    Ok(p)
}

fn write_file(into: &Path, rel: &Path, data: &[u8]) -> Result<(), String> {
    let out = into.join(rel);
    if let Some(p) = out.parent() { fs::create_dir_all(p).map_err(|e| e.to_string())?; }
    fs::write(&out, data).map_err(|e| format!("{}: {e}", out.display()))
}

fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let to = dst.join(e.file_name());
        if e.file_type()?.is_dir() { copy_dir(&e.path(), &to)? } else { fs::copy(e.path(), &to)?; }
    }
    Ok(())
}

/// Тип по сигнатуре, расширение — только для 7z.
pub fn extract(path: &Path, into: &Path) -> Result<(), String> {
    if path.is_dir() { return copy_dir(path, into).map_err(|e| e.to_string()); }
    let mut head = [0u8; 8];
    let n = fs::File::open(path).and_then(|mut f| f.read(&mut head)).map_err(|e| format!("{}: {e}", path.display()))?;
    let head = &head[..n];
    let ext_7z = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("7z"));
    if ext_7z || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) { return Err(NO_7Z.into()); }
    if head.starts_with(b"PK") { extract_zip(path, into) }
    else if head.starts_with(b"Rar!\x1A\x07") { extract_rar(path, into) }
    else { Err("Неизвестный формат: нужен zip, rar или папка".into()) }
}

// shortcut: распаковка целиком в память по файлу, без лимита размера; в архиве с ключами файлы по килобайту
fn extract_zip(path: &Path, into: &Path) -> Result<(), String> {
    let mut z = zip::ZipArchive::new(fs::File::open(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    for i in 0..z.len() {
        let (raw, enc) = {
            let f = z.by_index_raw(i).map_err(|e| e.to_string())?;
            (f.name_raw().to_vec(), f.encrypted())
        };
        if enc { return Err(NO_7Z.into()); }
        // без флага UTF-8 имена из Windows — CP866
        let name = String::from_utf8(raw.clone()).unwrap_or_else(|_| cp866(&raw));
        let rel = safe_rel(&name)?;
        let mut f = z.by_index(i).map_err(|e| e.to_string())?;
        if f.is_dir() || name.ends_with('/') || name.ends_with('\\') {
            fs::create_dir_all(into.join(&rel)).map_err(|e| e.to_string())?;
            continue;
        }
        let mut buf = vec![];
        f.read_to_end(&mut buf).map_err(|e| format!("{name}: {e}"))?;
        write_file(into, &rel, &buf)?;
    }
    Ok(())
}

fn extract_rar(path: &Path, into: &Path) -> Result<(), String> {
    let mut ar = unrar::Archive::new(path).open_for_processing().map_err(|e| format!("{NO_7Z} ({e})"))?;
    loop {
        let h = match ar.read_header() {
            Ok(Some(h)) => h,
            Ok(None) => return Ok(()),
            Err(e) => return Err(format!("{NO_7Z} ({e})")),
        };
        let e = h.entry();
        if e.is_encrypted() { return Err(NO_7Z.into()); }
        if !e.is_file() { ar = h.skip().map_err(|e| e.to_string())?; continue; }
        let rel = safe_rel(&e.filename.to_string_lossy())?;
        let (data, next) = h.read().map_err(|e| e.to_string())?;
        write_file(into, &rel, &data)?;
        ar = next;
    }
}

fn is_container(d: &Path) -> bool { d.join("header.key").is_file() && d.join("name.key").is_file() }

/// В найденный контейнер не заходим: его `backup (n)` — не отдельный контейнер.
pub fn find_containers(dir: &Path) -> Vec<PathBuf> {
    if is_container(dir) { return vec![dir.to_path_buf()]; }
    let mut subs: Vec<PathBuf> = fs::read_dir(dir).into_iter().flatten().flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir())).map(|e| e.path()).collect();
    subs.sort();
    subs.iter().flat_map(|s| find_containers(s)).collect()
}

fn folder_of(p: &Path) -> String { p.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default() }

pub fn plan_import(w: &World, found: &[PathBuf]) -> (Vec<ImportItem>, Vec<String>) {
    let mut items: Vec<ImportItem> = vec![];
    let mut msgs = vec![];
    for src in found {
        let f = folder_of(src);
        let Some(cert) = fs::read(src.join("header.key")).ok().and_then(|h| find_in_header(&h)) else {
            msgs.push(format!("{f}: нет сертификата"));
            continue;
        };
        let have = w.containers.iter().any(|c| c.cert.as_ref().is_some_and(|x| x.thumbprint == cert.thumbprint && !c.cert_from_cer))
            || items.iter().any(|i| i.cert.thumbprint == cert.thumbprint);
        if have { msgs.push(format!("{f}: уже есть на K")); continue; }
        let d = cert.expires();
        if d < w.now {
            msgs.push(format!("{f}: истёк {:02}.{:02}.{}", d.day(), d.month() as u8, d.year()));
            continue;
        }
        let complete = FILES.iter().all(|n| src.join(n).is_file());
        if !complete { msgs.push(format!("{f}: неполный контейнер")); }
        items.push(ImportItem { src: src.clone(), cert, complete });
    }
    (items, msgs)
}

pub fn import(w: &World, items: &[ImportItem], log: &mut dyn FnMut(&str)) -> Result<PathBuf, String> {
    let mut eff = RealEffects::new();
    import_with(w, items, log, &mut eff)
}

/// Копия в `_RCF/tmp`, затем переименование на место: недокопированной папки на K не остаётся.
fn place(src: &Path, root: &Path, folder: &str, name_key: &[u8]) -> Result<(), String> {
    let tmp = root.join("_RCF").join("tmp").join(folder);
    let _ = fs::remove_dir_all(&tmp);
    let r = copy_dir(src, &tmp)
        .and_then(|_| fs::write(tmp.join("name.key"), name_key))
        .and_then(|_| fs::rename(&tmp, root.join(folder)));
    if let Err(e) = r {
        let _ = fs::remove_dir_all(&tmp);
        return Err(e.to_string());
    }
    Ok(())
}

pub fn import_with(w: &World, items: &[ImportItem], log: &mut dyn FnMut(&str), eff: &mut dyn Effects) -> Result<PathBuf, String> {
    if items.is_empty() { return Err("нечего импортировать".into()); }
    // копия полученного: «любое изменение через zip»
    let mut b = Backup::begin(&w.root, "import", w.now).map_err(|e| e.to_string())?;
    let mut manifest = String::from("Импорт ключей. Источники:\n");
    for (n, it) in items.iter().enumerate() {
        b.add_dir(&it.src, &format!("src/{n}")).map_err(|e| format!("{}: {e}", it.src.display()))?;
        manifest += &format!("src/{n} <- {}\n", it.src.display());
    }
    let backup = b.finish(&manifest).map_err(|e| e.to_string())?;

    let mut taken: HashSet<String> = fs::read_dir(&w.root).map_err(|e| e.to_string())?.flatten()
        .map(|e| e.file_name().to_string_lossy().into_owned()).collect();
    taken.extend(w.containers.iter().map(|c| c.name.clone()));
    let mut thumbs = HashSet::new();
    for it in items {
        let f = folder_of(&it.src);
        let name = container_name(&it.cert, &taken);
        let (Some(folder), Some(key)) = (folder_name(&it.cert, &taken), encode_name_key(&name)) else {
            log(&format!("{f}: не удалось подобрать имя, пропущен"));
            continue;
        };
        match place(&it.src, &w.root, &folder, &key) {
            Ok(()) => {
                log(&format!("{f}: скопирован как {folder} ({name})"));
                taken.insert(folder);
                taken.insert(name);
                thumbs.insert(it.cert.thumbprint);
            }
            Err(e) => log(&format!("{f}: не скопирован: {e}")),
        }
    }
    if thumbs.is_empty() { return Err("ничего не скопировано".into()); }
    let w2 = World { containers: scan(&w.root).map_err(|e| e.to_string())?, ..w.clone() };
    let acts: Vec<Action> = plan_install(&w2, None).into_iter()
        .filter(|a| matches!(a, Action::Install { thumb, .. } if thumbs.contains(thumb))).collect();
    if acts.is_empty() { return Ok(backup); }
    execute_with(&w2, &acts, "install", log, eff)
}
