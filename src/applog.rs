//! Журнал программы: `<ProgramData>\RCF\logs\rcf-ГГГГ-ММ-ДД.log`, хранится 90 дней.
//! Ничего не возвращает и не паникует: журнал не должен ронять работу.
use std::io::Write;
use std::path::{Path, PathBuf};
use time::macros::format_description;
use time::{Date, Duration, OffsetDateTime};

const KEEP_DAYS: i64 = 90;

fn dir() -> PathBuf { crate::winsys::rcf_data_dir().join("logs") }

fn now() -> OffsetDateTime { OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc()) }

fn file_date(name: &str) -> Option<Date> {
    let d = name.strip_prefix("rcf-")?.strip_suffix(".log")?;
    Date::parse(d, format_description!("[year]-[month]-[day]")).ok()
}

/// Дата-время по местному времени + строка; при первом вызове в процессе — чистка старых файлов.
pub fn log(line: &str) {
    static ROTATED: std::sync::Once = std::sync::Once::new();
    let (d, t) = (dir(), now());
    ROTATED.call_once(|| rotate(&d, t));
    log_to(&d, t, line);
}

pub fn log_to(dir: &Path, now: OffsetDateTime, line: &str) {
    let (Ok(day), Ok(stamp)) = (
        now.format(format_description!("[year]-[month]-[day]")),
        now.format(format_description!("[year]-[month]-[day] [hour]:[minute]:[second]")),
    ) else { return };
    let _ = std::fs::create_dir_all(dir);
    if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("rcf-{day}.log"))) {
        let _ = writeln!(f, "{stamp} {line}");
    }
}

/// Удаляет `rcf-ГГГГ-ММ-ДД.log` старше 90 дней по дате в имени (не по mtime).
pub fn rotate(dir: &Path, now: OffsetDateTime) {
    let Some(cutoff) = now.date().checked_sub(Duration::days(KEEP_DAYS)) else { return };
    let Ok(rd) = std::fs::read_dir(dir) else { return };
    for e in rd.flatten() {
        if file_date(&e.file_name().to_string_lossy()).is_some_and(|d| d < cutoff) {
            let _ = std::fs::remove_file(e.path());
        }
    }
}

/// Последние `n` строк журнала (старые сверху) — для окна.
pub fn recent(n: usize) -> Vec<String> { recent_in(&dir(), n) }

pub fn recent_in(dir: &Path, n: usize) -> Vec<String> {
    let mut files: Vec<PathBuf> = std::fs::read_dir(dir).map(|rd| rd.flatten()
        .filter(|e| file_date(&e.file_name().to_string_lossy()).is_some()).map(|e| e.path()).collect()).unwrap_or_default();
    files.sort();
    let mut out: Vec<String> = vec![];
    for f in files.iter().rev() {
        if out.len() >= n { break; }
        let text = std::fs::read(f).map(|b| String::from_utf8_lossy(&b).into_owned()).unwrap_or_default();
        let lines: Vec<String> = text.lines().map(String::from).collect();
        let take = lines.len().min(n - out.len());
        out.splice(0..0, lines[lines.len() - take..].iter().cloned());
    }
    out
}
