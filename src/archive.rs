//! Импорт ключей из архива (zip, rar) или папки: распаковка архива, поиск контейнеров, копирование на K под правильными именами.
use crate::backup::{Backup, tree};
use crate::cert::{CertInfo, find_in_header};
use crate::container::{FILES, encode_name_key, scan};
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
        // имена устройств Windows (с любым расширением) и компоненты с точкой или пробелом на конце
        let stem = part.split('.').next().unwrap_or("").trim_end().to_ascii_uppercase();
        let device = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || ((stem.starts_with("COM") || stem.starts_with("LPT")) && stem.len() == 4 && matches!(stem.as_bytes()[3], b'1'..=b'9'));
        if part == ".." || part.contains(':') || device || part.ends_with('.') || part.ends_with(' ') { return Err(bad()); }
        p.push(part);
    }
    Ok(p)
}

pub const MAX_FILE: u64 = 10 * 1024 * 1024;
pub const MAX_TOTAL: u64 = 200 * 1024 * 1024;
const TOO_BIG: &str = "слишком большой файл в архиве";

/// Защита от архивов-бомб: файл не больше `MAX_FILE`, весь архив не больше `MAX_TOTAL`.
pub fn size_ok(entry: u64, total_before: u64) -> Result<(), String> {
    if entry > MAX_FILE || total_before.saturating_add(entry) > MAX_TOTAL { Err(TOO_BIG.into()) } else { Ok(()) }
}

fn write_file(into: &Path, rel: &Path, data: &[u8]) -> Result<(), String> {
    let out = into.join(rel);
    if let Some(p) = out.parent() { fs::create_dir_all(p).map_err(|e| e.to_string())?; }
    fs::write(&out, data).map_err(|e| format!("{}: {e}", out.display()))
}

/// Ссылки (junction, symlink) не копируются: увели бы за пределы выбранной папки.
fn copy_dir(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for e in fs::read_dir(src)? {
        let e = e?;
        let to = dst.join(e.file_name());
        if crate::winsys::is_reparse(&e.path()) { continue; }
        if e.file_type()?.is_dir() { copy_dir(&e.path(), &to)? } else { fs::copy(e.path(), &to)?; }
    }
    Ok(())
}

/// Тип по сигнатуре, расширение — только для 7z.
pub fn extract(path: &Path, into: &Path) -> Result<(), String> {
    let mut head = [0u8; 8];
    let n = fs::File::open(path).and_then(|mut f| f.read(&mut head)).map_err(|e| format!("{}: {e}", path.display()))?;
    let head = &head[..n];
    let ext_7z = path.extension().is_some_and(|e| e.eq_ignore_ascii_case("7z"));
    if ext_7z || head.starts_with(&[0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C]) { return Err(NO_7Z.into()); }
    if head.starts_with(b"PK") { extract_zip(path, into) }
    else if head.starts_with(b"Rar!\x1A\x07") { extract_rar(path, into) }
    else { Err("Неизвестный формат: нужен zip, rar или папка".into()) }
}

fn extract_zip(path: &Path, into: &Path) -> Result<(), String> {
    let mut z = zip::ZipArchive::new(fs::File::open(path).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    let mut total = 0u64;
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
        size_ok(f.size(), total)?;
        let mut buf = vec![];
        // заявленный размер в заголовке может лгать — читаем не больше лимита
        f.by_ref().take(MAX_FILE + 1).read_to_end(&mut buf).map_err(|e| format!("{name}: {e}"))?;
        size_ok(buf.len() as u64, total)?;
        total += buf.len() as u64;
        write_file(into, &rel, &buf)?;
    }
    Ok(())
}

fn extract_rar(path: &Path, into: &Path) -> Result<(), String> {
    use unrar::error::Code;
    let fail = |e: unrar::error::UnrarError| match e.code {
        Code::MissingPassword | Code::BadPassword => NO_7Z.to_string(),
        _ => format!("не удалось прочитать архив rar: {e}"),
    };
    let mut ar = unrar::Archive::new(path).open_for_processing().map_err(fail)?;
    let mut total = 0u64;
    loop {
        let h = match ar.read_header().map_err(fail)? {
            Some(h) => h,
            None => return Ok(()),
        };
        let e = h.entry();
        if e.is_encrypted() { return Err(NO_7Z.into()); }
        if !e.is_file() { ar = h.skip().map_err(fail)?; continue; }
        let rel = safe_rel(&e.filename.to_string_lossy())?;
        // shortcut: unrar читает файл в память целиком, поэтому лимит — по заявленному размеру; при росте лимитов читать потоком
        size_ok(e.unpacked_size, total)?;
        let (data, next) = h.read().map_err(fail)?;
        size_ok(data.len() as u64, total)?;
        total += data.len() as u64;
        write_file(into, &rel, &data)?;
        ar = next;
    }
}

/// Контейнеры из архива (распаковывается в `tmp`) или прямо из папки: её не копируем — выбрать могут и сам диск K.
pub fn find_source(path: &Path, tmp: &Path) -> Result<Vec<PathBuf>, String> {
    if path.is_dir() {
        fs::read_dir(path).map_err(|e| format!("папка не читается: {e}"))?;
        return Ok(find_containers(path));
    }
    extract(path, tmp)?;
    Ok(find_containers(tmp))
}

fn is_container(d: &Path) -> bool { d.join("header.key").is_file() && d.join("name.key").is_file() }

/// Временная папка импорта (там распакованные закрытые ключи): удаляется при Drop, в каком бы потоке
/// и каким бы путём ни кончился импорт — отмена, ошибка, паника, закрытие окна.
pub struct TmpDir(PathBuf);

impl TmpDir {
    pub fn new(p: PathBuf) -> TmpDir { TmpDir(p) }
    pub fn path(&self) -> &Path { &self.0 }
}

impl Drop for TmpDir {
    fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); }
}

/// Остатки прошлых импортов и удалений `<root>\_RCF\tmp\import-*` (процесс упал или его убили). Возвращает, сколько удалено.
pub fn sweep_import_tmp(root: &Path) -> usize {
    let Ok(rd) = fs::read_dir(root.join("_RCF").join("tmp")) else { return 0 };
    rd.flatten().filter(|e| e.file_name().to_string_lossy().starts_with("import-") && e.path().is_dir())
        .filter(|e| fs::remove_dir_all(e.path()).is_ok()).count()
}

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
        if w.containers.iter().any(|c| c.cert.as_ref().is_some_and(|x| x.thumbprint == cert.thumbprint && !c.cert_from_cer)) {
            msgs.push(format!("{f}: уже есть на K"));
            continue;
        }
        if cert.expires() < w.now {
            msgs.push(format!("{f}: истёк {}", crate::view::date(cert.expires())));
            continue;
        }
        let complete = FILES.iter().all(|n| src.join(n).is_file());
        let new = ImportItem { src: src.clone(), cert, complete };
        // дубль внутри архива: оставляем полную копию, а не неполную
        match items.iter().position(|i| i.cert.thumbprint == new.cert.thumbprint) {
            None => items.push(new),
            Some(p) if !items[p].complete && new.complete => {
                msgs.push(format!("{}: копия уже есть в архиве", folder_of(&items[p].src)));
                items[p] = new;
            }
            Some(_) => msgs.push(format!("{f}: копия уже есть в архиве")),
        }
    }
    for i in items.iter().filter(|i| !i.complete) { msgs.push(format!("{}: неполный контейнер", folder_of(&i.src))); }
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
    let total = items.len();
    // занятая папка не мешает остальным
    let items: Vec<&ImportItem> = items.iter().filter(|it| tree(&it.src, "")
        .inspect_err(|e| log(&format!("{}: не скопирован: {e}", folder_of(&it.src)))).is_ok()).collect();
    if items.is_empty() { return Err("ничего не скопировано, причины в журнале".into()); }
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
    for it in &items {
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
    if thumbs.is_empty() { return Err("ничего не скопировано, причины в журнале".into()); }
    let w2 = World { containers: scan(&w.root).map_err(|e| e.to_string())?, ..w.clone() };
    let acts: Vec<Action> = plan_install(&w2).into_iter()
        .filter(|a| matches!(a, Action::Install { thumb, .. } if thumbs.contains(thumb))).collect();
    let mut errs = vec![];
    if thumbs.len() < total { errs.push(format!("не скопировано {} из {total}, причины в журнале", total - thumbs.len())); }
    let mut zip = backup.clone();
    if !acts.is_empty() {
        match execute_with(&w2, &acts, "install", log, eff) { Ok(z) => zip = z, Err(e) => errs.push(e) }
    }
    if errs.is_empty() { return Ok(zip); }
    Err(format!("{}. Скопировано папок: {}, копия полученного: {}", errs.join("; "), thumbs.len(), backup.display()))
}
