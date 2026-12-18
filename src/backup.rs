//! Страховочная копия: несжатый zip в `<root>\_RCF\backup`. Любое разрушающее действие
//! сначала кладёт сюда папки ключей; повреждённая копия никогда не считается успехом.
use sha1::{Digest, Sha1};
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use time::macros::format_description;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipArchive, ZipWriter};

pub struct Backup {
    path: PathBuf,
    /// None после finish; незавершённый Backup при Drop удаляет свой файл
    zip: Option<ZipWriter<File>>,
    /// имя записи -> SHA-1 того, что туда положили (для проверки в finish)
    added: HashMap<String, Vec<u8>>,
    /// любая ошибка add_* делает копию неполной: finish её не примет
    failed: bool,
}

impl Drop for Backup {
    fn drop(&mut self) {
        if self.zip.take().is_some() {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn opts() -> SimpleFileOptions {
    SimpleFileOptions::default().compression_method(CompressionMethod::Stored)
}

fn sha(data: &[u8]) -> Vec<u8> {
    Sha1::digest(data).as_slice().to_vec()
}

fn bad(msg: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

fn invalid(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, msg.to_string())
}

/// `\` превращаем в `/`; пустое имя — Err.
fn norm(name: &str) -> io::Result<String> {
    let n = name.replace('\\', "/");
    let n = n.trim_end_matches('/');
    if n.is_empty() { Err(invalid("пустое имя записи")) } else { Ok(n.to_string()) }
}

/// Всё содержимое папки для копии: (имя в zip, путь, папка ли). Ссылка (junction, symlink) или файл, который не
/// открыть, — Err: можно проверить папку до `add_dir`, чья ошибка губит всю копию.
pub fn tree(dir: &Path, as_name: &str) -> io::Result<Vec<(String, PathBuf, bool)>> {
    let at = |e: io::Error| io::Error::new(e.kind(), format!("{}: {e}", dir.display()));
    if crate::winsys::is_reparse(dir) { return Err(invalid(&format!("{} — ссылка, в копию не беру", dir.display()))); }
    if !fs::metadata(dir).map_err(at)?.is_dir() {
        File::open(dir).map_err(at)?;
        return Ok(vec![(as_name.to_string(), dir.to_path_buf(), false)]);
    }
    let mut out = vec![(format!("{as_name}/"), dir.to_path_buf(), true)];
    for e in fs::read_dir(dir).map_err(at)? {
        let e = e?;
        out.extend(tree(&e.path(), &format!("{as_name}/{}", e.file_name().to_string_lossy()))?);
    }
    Ok(out)
}

impl Backup {
    /// Создаёт `root/_RCF/backup/ГГГГ-ММ-ДД_ЧЧММСС_action.zip`; при совпадении имени — `_2`, `_3`…
    /// `action` — только [A-Za-z0-9-].
    pub fn begin(root: &Path, action: &str, now: OffsetDateTime) -> io::Result<Backup> {
        if action.is_empty() || !action.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(invalid("action: допустимы только A-Z a-z 0-9 -"));
        }
        let dir = root.join("_RCF").join("backup");
        fs::create_dir_all(&dir)?;
        let stamp = now
            .format(format_description!("[year]-[month]-[day]_[hour][minute][second]"))
            .map_err(io::Error::other)?;
        for n in 1u32.. {
            let name = if n == 1 { format!("{stamp}_{action}.zip") } else { format!("{stamp}_{action}_{n}.zip") };
            let path = dir.join(name);
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(f) => return Ok(Backup { path, zip: Some(ZipWriter::new(f)), added: HashMap::new(), failed: false }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    fn track<T>(&mut self, r: io::Result<T>) -> io::Result<T> {
        self.failed |= r.is_err();
        r
    }

    /// Рекурсивно, ничего не пропуская (в т.ч. `backup (n)` и `*.backup`). Нечитаемый файл или ссылка
    /// (junction, symlink) — Err, после чего finish тоже вернёт Err.
    pub fn add_dir(&mut self, dir: &Path, as_name: &str) -> io::Result<()> {
        let r = self.add_dir_inner(dir, as_name);
        self.track(r)
    }

    fn add_dir_inner(&mut self, dir: &Path, as_name: &str) -> io::Result<()> {
        for (name, path, is_dir) in tree(dir, &norm(as_name)?)? {
            if is_dir { self.zip.as_mut().unwrap().add_directory(name, opts())?; } else { self.add_bytes_inner(&name, &fs::read(path)?)?; }
        }
        Ok(())
    }

    pub fn add_bytes(&mut self, as_name: &str, data: &[u8]) -> io::Result<()> {
        let r = self.add_bytes_inner(as_name, data);
        self.track(r)
    }

    fn add_bytes_inner(&mut self, as_name: &str, data: &[u8]) -> io::Result<()> {
        let n = norm(as_name)?;
        let z = self.zip.as_mut().unwrap();
        z.start_file(&n, opts())?;
        z.write_all(data)?;
        self.added.insert(n, sha(data));
        Ok(())
    }

    /// Пишет manifest.txt, закрывает файл, перечитывает каждую запись (CRC) и сверяет с добавленным.
    /// Любая беда (в т.ч. прежняя ошибка add_*) — файл удаляется, возвращается Err.
    pub fn finish(self, manifest: &str) -> io::Result<PathBuf> {
        self.finish_with_tamper(manifest, |_| {})
    }

    /// Только для тестов: `tamper` портит закрытый файл до перечитывания.
    #[doc(hidden)]
    pub fn finish_with_tamper(mut self, manifest: &str, tamper: impl FnOnce(&Path)) -> io::Result<PathBuf> {
        let r = if self.failed {
            Err(bad("копия неполная: раньше была ошибка добавления".into()))
        } else {
            self.add_bytes("manifest.txt", manifest.as_bytes())
        };
        // zip взят отсюда: Drop больше не удаляет файл, это делаем сами ниже
        let zip = self.zip.take().unwrap();
        let path = self.path.clone();
        let added = std::mem::take(&mut self.added);
        let r = r
            .and_then(|()| {
                let f = zip.finish()?;
                f.sync_all() // ключи удаляют сразу после копии
            })
            .and_then(|()| {
                tamper(&path);
                verify(&path, &added)
            });
        match r {
            Ok(()) => Ok(path),
            Err(e) => {
                let _ = fs::remove_file(&path);
                Err(e)
            }
        }
    }
}

fn verify(path: &Path, added: &HashMap<String, Vec<u8>>) -> io::Result<()> {
    let mut z = ZipArchive::new(File::open(path)?)?;
    let mut seen = 0;
    for i in 0..z.len() {
        let mut f = z.by_index(i)?;
        if f.is_dir() {
            continue;
        }
        let name = f.name().map_err(io::Error::other)?.to_string();
        if f.compression() != CompressionMethod::Stored {
            return Err(bad(format!("запись {name} сжата")));
        }
        let mut buf = Vec::new();
        f.read_to_end(&mut buf)?; // CRC проверяет сам читатель
        match added.get(&name) {
            Some(h) if *h == sha(&buf) => seen += 1,
            _ => return Err(bad(format!("запись {name} не совпала с добавленной"))),
        }
    }
    if seen != added.len() {
        return Err(bad(format!("в zip {seen} файлов из {}", added.len())));
    }
    Ok(())
}

/// Куст не вошедшего пользователя выгружается под временным именем `HKU\RCF_<SID>`; в копии нужен настоящий путь,
/// иначе .reg потом некуда вернуть.
pub fn reg_for_sid(reg: &[u8], sid: &str) -> Vec<u8> {
    let le = |s: String| s.encode_utf16().flat_map(u16::to_le_bytes).collect::<Vec<u8>>();
    let (from, to) = (le(format!(r"[HKEY_USERS\RCF_{sid}\")), le(format!(r"[HKEY_USERS\{sid}\")));
    let mut out = Vec::with_capacity(reg.len());
    let mut i = 0;
    while i < reg.len() {
        if reg[i..].starts_with(&from) { out.extend(&to); i += from.len(); } else { out.push(reg[i]); i += 1; }
    }
    out
}

/// `reg.exe export "<key>" out /y`; код возврата не 0 — Err с текстом stderr.
pub fn export_reg(key: &str, out: &Path) -> io::Result<()> {
    let mut c = std::process::Command::new(
        crate::winsys::system_dir().join("reg.exe"),
    );
    c.arg("export").arg(key).arg(out).arg("/y");
    #[cfg(windows)]
    std::os::windows::process::CommandExt::creation_flags(&mut c, 0x0800_0000); // без окна консоли
    let o = c.output()?;
    if o.status.success() {
        return Ok(());
    }
    // shortcut: stderr reg.exe в OEM-кодировке, lossy-UTF-8 кириллицу искажает; текст нужен лишь для журнала
    Err(io::Error::other(format!("reg export {key}: {}", String::from_utf8_lossy(&o.stderr).trim())))
}
