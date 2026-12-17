//! Установка без установщика, как у остальных программ Rusty Inc (порт RustyRAM `install.rs`):
//! exe — в `Program Files\RCF` (тот же корень, что требует `update::trusted_exe`, — сразу работают
//! авторежим и обновления), ярлыки — в общий «Пуск → Rusty Inc», запись — в «Параметры → Приложения» (HKLM).
//! RCF всегда запущена от администратора, так что UAC здесь не нужен.
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_SET_VALUE, REG_DWORD, REG_SZ, RegDeleteTreeW, RegSetValueExW};
use windows_sys::Win32::UI::WindowsAndMessaging::{IDYES, MB_ICONERROR, MB_ICONINFORMATION, MB_ICONQUESTION, MB_OK, MB_YESNO, MessageBoxW};
use crate::winsys::{reg_create, reg_get_string, reg_open, wide};

pub const UNINSTALL_ARG: &str = "--uninstall";
const UNINSTALL_KEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall\RCF";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const VERSION: &str = env!("CARGO_PKG_VERSION");

/// Где лежит установка; корни — Program Files и общий «Пуск → Программы».
#[derive(Debug, Clone)]
pub struct Paths { pub dir: PathBuf, pub exe: PathBuf, pub folder: PathBuf, pub lnk: PathBuf, pub uninstall_lnk: PathBuf }

impl Paths {
    pub fn new(program_files: &Path, common_programs: &Path) -> Paths {
        let dir = program_files.join("RCF");
        // «Пуск» показывает один уровень папок: «Удалить RCF» лежит рядом, папка общая для программ Rusty Inc
        let folder = common_programs.join("Rusty Inc");
        Paths { exe: dir.join("rcf.exe"), dir, lnk: folder.join("RCF.lnk"), uninstall_lnk: folder.join("Удалить RCF.lnk"), folder }
    }

    /// Настоящие пути этого ПК (без `\\?\`, чтобы годились для ярлыков и реестра).
    pub fn system() -> Result<Paths, String> {
        use windows_sys::Win32::UI::Shell::FOLDERID_CommonPrograms;
        let pf = crate::update::program_files()?;
        let programs = crate::winsys::known_folder(&FOLDERID_CommonPrograms).ok_or("папка «Пуск» не определена")?;
        Ok(Paths::new(Path::new(&plain(&pf)), &programs))
    }
}

/// Путь без префикса `\\?\` (его даёт canonicalize).
pub fn plain(p: &Path) -> String {
    let s = p.to_string_lossy();
    s.strip_prefix(r"\\?\").unwrap_or(&s).to_string()
}

/// PowerShell-строка в одинарных кавычках.
pub fn ps_quote(s: &str) -> String { format!("'{}'", s.replace('\'', "''")) }

pub fn uninstall_command(exe: &Path) -> String { format!("\"{}\" {UNINSTALL_ARG}", exe.display()) }

/// Путь сборки разработчика (`...\target\...`).
pub fn is_dev_path(exe: &Path) -> bool { exe.to_string_lossy().to_lowercase().contains(r"\target\") }

/// Отладочная сборка или exe из папки сборки cargo (в том числе CARGO_TARGET_DIR: в её корне лежит CACHEDIR.TAG).
pub fn is_dev_build() -> bool {
    cfg!(debug_assertions) || std::env::current_exe().is_ok_and(|e| {
        is_dev_path(&e) || e.parent().and_then(Path::parent).is_some_and(|t| t.join("CACHEDIR.TAG").exists())
    })
}

#[derive(Debug, PartialEq, Eq)]
pub enum Start { Here, Install, RunInstalled }

/// Что делать при обычном запуске. `here` — запущены из Program Files\RCF, `dev` — сборка разработчика,
/// `installed` — версия из «Приложений». Нет установки или она старее — ставим; та же или новее — запускаем её.
pub fn on_start(here: bool, dev: bool, installed: Option<&str>, ours: &str) -> Start {
    match installed {
        _ if here || dev => Start::Here,
        Some(v) if crate::update::parse_version(v).is_some() && !crate::update::is_newer(ours, v) => Start::RunInstalled,
        _ => Start::Install,
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a.to_string_lossy().eq_ignore_ascii_case(&b.to_string_lossy()),
        _ => false,
    }
}

/// Версия установленной копии из «Приложений»; нет exe — установки нет.
fn registered_version(p: &Paths) -> Option<String> {
    if !p.exe.exists() { return None; }
    let k = reg_open(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, windows_sys::Win32::System::Registry::KEY_READ).ok()?;
    reg_get_string(k.0, "DisplayVersion")
}

fn message(text: &str, flags: u32) -> i32 {
    let (t, c) = (wide(text), wide("RCF"));
    // SAFETY: строки с NUL, окна-владельца нет
    unsafe { MessageBoxW(std::ptr::null_mut(), t.as_ptr(), c.as_ptr(), flags) }
}

/// Запущена копия не из Program Files: поставить/обновить установку и запустить её. true — этой копии выйти.
pub fn take_over() -> bool {
    if is_dev_build() { return false; }
    let p = match Paths::system() {
        Ok(p) => p,
        Err(e) => { crate::applog::log(&format!("Установка: {e}")); return false; }
    };
    let me = match std::env::current_exe() { Ok(m) => m, Err(_) => return false };
    match on_start(same_file(&me, &p.exe), false, registered_version(&p).as_deref(), VERSION) {
        Start::Here => false,
        Start::RunInstalled => launch(&p.exe).is_ok(),
        Start::Install => match install(&me, &p) {
            Ok(()) => true,
            Err(e) => { message(&e, MB_OK | MB_ICONERROR); true }
        },
    }
}

/// Копия себя в Program Files\RCF, проверка прав, ярлыки, «Приложения», запуск установленной.
fn install(me: &Path, p: &Paths) -> Result<(), String> {
    std::fs::create_dir_all(&p.dir).map_err(|e| format!("RCF не установлена: {}: {e}", p.dir.display()))?;
    if let Err(e) = std::fs::copy(me, &p.exe) {
        // 32 — файл занят: установленная RCF сейчас открыта
        return Err(if e.raw_os_error() == Some(32) {
            format!("RCF уже открыта из {}. Закройте её и запустите эту копию снова — она обновит установку.", p.dir.display())
        } else { format!("RCF не установлена: {}: {e}", p.exe.display()) });
    }
    // папка наследует права Program Files; если кто-то их ослабил — не оставляем exe, который запустит SYSTEM
    if let Err(e) = crate::update::trusted_path(&p.exe) {
        let _ = std::fs::remove_file(&p.exe);
        return Err(format!("RCF не установлена: {e}"));
    }
    shortcuts(p)?;
    register(p)?;
    crate::applog::log(&format!("Установлена версия {VERSION} в {}", p.dir.display()));
    launch(&p.exe).map_err(|e| format!("RCF установлена, но не запустилась: {e}"))
}

fn shortcut(lnk: &Path, target: &Path, args: &str, desc: &str) -> Result<(), String> {
    let script = format!(
        "$s = (New-Object -ComObject WScript.Shell).CreateShortcut({}); $s.TargetPath = {}; $s.Arguments = {}; \
         $s.WorkingDirectory = {}; $s.IconLocation = {}; $s.Description = {}; $s.Save()",
        ps_quote(&lnk.to_string_lossy()), ps_quote(&target.to_string_lossy()), ps_quote(args),
        ps_quote(&target.parent().unwrap_or(Path::new(".")).to_string_lossy()),
        ps_quote(&format!("{},0", target.display())), ps_quote(desc),
    );
    let ps = crate::winsys::system_dir().join(r"WindowsPowerShell\v1.0\powershell.exe");
    let out = Command::new(ps).args(["-NoProfile", "-NonInteractive", "-Command", &script])
        .creation_flags(CREATE_NO_WINDOW).output().map_err(|e| format!("PowerShell не запустился: {e}"))?;
    if !out.status.success() { return Err(format!("ярлык не создался: {}", String::from_utf8_lossy(&out.stderr).trim())); }
    Ok(())
}

fn shortcuts(p: &Paths) -> Result<(), String> {
    std::fs::create_dir_all(&p.folder).map_err(|e| format!("{}: {e}", p.folder.display()))?;
    // удаляем и создаём заново: перезапись того же .lnk «Пуск» может не заметить
    let _ = std::fs::remove_file(&p.lnk);
    let _ = std::fs::remove_file(&p.uninstall_lnk);
    shortcut(&p.lnk, &p.exe, "", "RCF — Rusty Cert Fixer")?;
    shortcut(&p.uninstall_lnk, &p.exe, UNINSTALL_ARG, "Удалить RCF")
}

fn set_sz(k: &crate::winsys::Key, name: &str, val: &str) -> u32 {
    let (n, v) = (wide(name), wide(val));
    // SAFETY: строки с NUL живут до конца вызова, размер — в байтах вместе с NUL
    unsafe { RegSetValueExW(k.0, n.as_ptr(), 0, REG_SZ, v.as_ptr().cast(), (v.len() * 2) as u32) }
}

fn set_dword(k: &crate::winsys::Key, name: &str, val: u32) -> u32 {
    let n = wide(name);
    // SAFETY: DWORD по указателю, 4 байта
    unsafe { RegSetValueExW(k.0, n.as_ptr(), 0, REG_DWORD, (&val as *const u32).cast(), 4) }
}

/// Запись в «Параметры → Приложения» (и «Удалить» в меню ярлыка в «Пуске»).
fn register(p: &Paths) -> Result<(), String> {
    let k = reg_create(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, KEY_SET_VALUE).map_err(|e| format!("запись в «Приложения» не создана: код {e}"))?;
    let exe = p.exe.to_string_lossy();
    let size = std::fs::metadata(&p.exe).map_or(0, |m| (m.len() / 1024) as u32);
    let rc = [
        set_sz(&k, "DisplayName", "RCF — Rusty Cert Fixer"),
        set_sz(&k, "DisplayVersion", VERSION),
        set_sz(&k, "Publisher", "Rusty Inc"),
        set_sz(&k, "DisplayIcon", &format!("{exe},0")),
        set_sz(&k, "InstallLocation", &p.dir.to_string_lossy()),
        set_sz(&k, "UninstallString", &uninstall_command(&p.exe)),
        set_sz(&k, "URLInfoAbout", env!("CARGO_PKG_REPOSITORY")),
        set_dword(&k, "NoModify", 1),
        set_dword(&k, "NoRepair", 1),
        set_dword(&k, "EstimatedSize", size),
    ];
    match rc.iter().find(|&&r| r != 0) { Some(r) => Err(format!("запись в «Приложения» не заполнена: код {r}")), None => Ok(()) }
}

/// После самообновления: новая версия — в «Приложения». Только для установленной копии и только если запись уже есть.
pub fn set_registered_version(exe: &Path, version: &str) {
    let Ok(p) = Paths::system() else { return };
    if !same_file(exe, &p.exe) { return; }
    if let Ok(k) = reg_open(HKEY_LOCAL_MACHINE, UNINSTALL_KEY, KEY_SET_VALUE) { set_sz(&k, "DisplayVersion", version); }
}

/// Рабочая папка — папка exe: унаследованная держала бы чужую папку.
fn launch(exe: &Path) -> std::io::Result<()> {
    let mut c = Command::new(exe);
    if let Some(dir) = exe.parent() { c.current_dir(dir); }
    c.spawn().map(drop)
}

/// Удалить папку после выхода всех копий (свой exe, пока работает, не удалить).
fn remove_dir_later(dir: &Path) {
    let d = dir.display();
    let _ = Command::new(crate::winsys::system_dir().join("cmd.exe"))
        .raw_arg(format!("/c for /l %i in (1,1,30) do @(ping -n 2 127.0.0.1 >nul & if exist \"{d}\" rmdir /s /q \"{d}\")"))
        .current_dir(std::env::temp_dir()).creation_flags(CREATE_NO_WINDOW).spawn();
}

/// `rcf.exe --uninstall`: авторежим выключить, задачи, ярлыки, запись и Program Files\RCF убрать.
/// ProgramData\RCF (настройки, журнал) и копии на K остаются; K, хранилища и ключи не трогаем.
pub fn uninstall() {
    if message("Удалить RCF?\n\nАвторежим выключится, ключи и сертификаты останутся как есть.", MB_YESNO | MB_ICONQUESTION) != IDYES { return; }
    let p = match Paths::system() {
        Ok(p) => p,
        Err(e) => { message(&format!("RCF не удалена: {e}"), MB_OK | MB_ICONERROR); return; }
    };
    let mut problems = Vec::new();
    if let Err(e) = crate::task::task_set(false) { problems.push(e); }
    // иначе после переустановки окно показало бы авторежим включённым без задачи
    let mut s = crate::settings::Settings::load();
    if s.auto { s.auto = false; if let Err(e) = s.save() { problems.push(format!("настройки: {e}")); } }
    let _ = std::fs::remove_file(&p.lnk);
    let _ = std::fs::remove_file(&p.uninstall_lnk);
    let _ = std::fs::remove_dir(&p.folder); // только если там больше нет программ Rusty Inc
    let k = wide(UNINSTALL_KEY);
    // SAFETY: строка с NUL
    unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, k.as_ptr()) };
    remove_dir_later(&p.dir);
    crate::applog::log("RCF удалена");
    let extra = if problems.is_empty() { String::new() } else { format!("\n\nНе получилось: {}", problems.join("; ")) };
    message(&format!("RCF удалена.\n\nНастройки и журнал оставлены в C:\\ProgramData\\RCF, копии ключей — в K:\\_RCF\\backup.{extra}"),
            MB_OK | MB_ICONINFORMATION);
}
