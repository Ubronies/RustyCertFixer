//! Настройки: `<ProgramData>\RCF\settings.toml`. Битый или отсутствующий файл — умолчания.
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)] // недостающие в старом файле ключи берутся из Default
pub struct Settings {
    pub auto: bool,
    pub auto_delete: bool,
    pub auto_update: bool,
    pub soon_days: i64,
}

impl Default for Settings {
    fn default() -> Self { Settings { auto: false, auto_delete: false, auto_update: true, soon_days: 30 } }
}

fn path() -> PathBuf { crate::winsys::rcf_data_dir().join("settings.toml") }

/// Файл, который мог подложить или править обычный пользователь (владелец не Администраторы/SYSTEM или
/// есть право записи), удаляется: иначе чужие настройки включили бы удаление от SYSTEM. true — удалён.
fn drop_untrusted(p: &Path) -> bool {
    if !p.exists() { return false; }
    let Err(e) = crate::update::acl_safe(p) else { return false };
    let r = std::fs::remove_file(p);
    crate::applog::log(&format!("Настройки {}: {e} — файл удалён{}", p.display(),
        r.map_or_else(|e| format!(", но не до конца: {e}"), |()| ", будет создан заново".into())));
    true
}

impl Settings {
    /// Битый файл — умолчания и строка в журнале.
    pub fn load() -> Settings {
        let p = path();
        let (s, err) = Self::read(&p);
        if let Some(e) = err { crate::applog::log(&format!("Настройки {} не прочитаны, беру умолчания: {e}", p.display())); }
        s
    }

    /// Для авторежима (SYSTEM): недоверенный файл удаляется и создаётся заново с умолчаниями.
    pub fn load_for_auto() -> Settings {
        if drop_untrusted(&path()) {
            let d = Settings::default();
            if let Err(e) = d.save() { crate::applog::log(&format!("Настройки не созданы заново: {e}")); }
            return d;
        }
        Self::load()
    }

    pub fn save(&self) -> std::io::Result<()> {
        let p = path();
        if p.parent().is_some_and(crate::winsys::is_reparse) {
            return Err(std::io::Error::other("папка настроек — ссылка, не пишу"));
        }
        drop_untrusted(&p);
        self.save_to(&p)
    }

    pub fn load_from(p: &Path) -> Settings { Self::read(p).0 }

    /// Настройки и ошибка разбора (нет файла — не ошибка).
    pub fn read(p: &Path) -> (Settings, Option<String>) {
        let text = match std::fs::read(p) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return (Settings::default(), None),
            Err(e) => return (Settings::default(), Some(e.to_string())),
        };
        match std::str::from_utf8(&text).map_err(|e| e.to_string()).and_then(|t| toml::from_str(t).map_err(|e| e.to_string())) {
            Ok(s) => (s, None),
            Err(e) => (Settings::default(), Some(e)),
        }
    }

    pub fn save_to(&self, p: &Path) -> std::io::Result<()> {
        if let Some(d) = p.parent() { std::fs::create_dir_all(d)?; }
        // через временный файл: сбой посреди записи не оставит битые настройки
        let tmp = p.with_extension("toml.tmp");
        std::fs::write(&tmp, toml::to_string(self).map_err(std::io::Error::other)?)?;
        std::fs::rename(&tmp, p)
    }
}
