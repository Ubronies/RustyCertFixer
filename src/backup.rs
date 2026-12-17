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
    zip: ZipWriter<File>,
    /// имя записи -> SHA-1 того, что туда положили (для проверки в finish)
    added: HashMap<String, Vec<u8>>,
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

impl Backup {
    /// Создаёт `root/_RCF/backup/ГГГГ-ММ-ДД_ЧЧММСС_action.zip`; при совпадении имени — `_2`, `_3`…
    pub fn begin(root: &Path, action: &str, now: OffsetDateTime) -> io::Result<Backup> {
        let dir = root.join("_RCF").join("backup");
        fs::create_dir_all(&dir)?;
        let stamp = now
            .format(format_description!("[year]-[month]-[day]_[hour][minute][second]"))
            .map_err(io::Error::other)?;
        for n in 1u32.. {
            let name = if n == 1 { format!("{stamp}_{action}.zip") } else { format!("{stamp}_{action}_{n}.zip") };
            let path = dir.join(name);
            match fs::OpenOptions::new().write(true).create_new(true).open(&path) {
                Ok(f) => return Ok(Backup { path, zip: ZipWriter::new(f), added: HashMap::new() }),
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => return Err(e),
            }
        }
        unreachable!()
    }

    /// Рекурсивно, ничего не пропуская (в т.ч. `backup (n)` и `*.backup`). Нечитаемый файл — Err.
    pub fn add_dir(&mut self, dir: &Path, as_name: &str) -> io::Result<()> {
        let as_name = as_name.trim_end_matches('/');
        self.zip.add_directory(format!("{as_name}/"), opts())?;
        for e in fs::read_dir(dir)? {
            let e = e?;
            let name = format!("{as_name}/{}", e.file_name().to_string_lossy());
            if e.file_type()?.is_dir() {
                self.add_dir(&e.path(), &name)?;
            } else {
                self.add_bytes(&name, &fs::read(e.path())?)?;
            }
        }
        Ok(())
    }

    pub fn add_bytes(&mut self, as_name: &str, data: &[u8]) -> io::Result<()> {
        self.zip.start_file(as_name, opts())?;
        self.zip.write_all(data)?;
        self.added.insert(as_name.to_string(), sha(data));
        Ok(())
    }

    /// Пишет manifest.txt, закрывает файл, перечитывает каждую запись (CRC) и сверяет с добавленным.
    /// Любая беда — файл удаляется, возвращается Err.
    pub fn finish(self, manifest: &str) -> io::Result<PathBuf> {
        self.finish_with_tamper(manifest, |_| {})
    }

    /// Только для тестов: `tamper` портит закрытый файл до перечитывания.
    #[doc(hidden)]
    pub fn finish_with_tamper(mut self, manifest: &str, tamper: impl FnOnce(&Path)) -> io::Result<PathBuf> {
        let r = self.add_bytes("manifest.txt", manifest.as_bytes());
        let Backup { path, zip, added } = self;
        let r = r.and_then(|()| Ok(zip.finish().map(drop)?)).and_then(|()| {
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

/// `reg.exe export "<key>" out /y`; код возврата не 0 — Err с текстом stderr.
pub fn export_reg(key: &str, out: &Path) -> io::Result<()> {
    let mut c = std::process::Command::new("reg.exe");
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
