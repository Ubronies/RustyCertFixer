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

impl Settings {
    pub fn load() -> Settings { Self::load_from(&path()) }
    pub fn save(&self) -> std::io::Result<()> { self.save_to(&path()) }

    pub fn load_from(p: &Path) -> Settings {
        std::fs::read_to_string(p).ok().and_then(|s| toml::from_str(&s).ok()).unwrap_or_default()
    }

    pub fn save_to(&self, p: &Path) -> std::io::Result<()> {
        if let Some(d) = p.parent() { std::fs::create_dir_all(d)?; }
        std::fs::write(p, toml::to_string(self).map_err(std::io::Error::other)?)
    }
}
