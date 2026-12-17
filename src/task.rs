//! Задачи Планировщика авторежима: "RCF auto" (ежедневно 03:00, `--auto`) и
//! "RCF logon" (вход любого пользователя, `--auto-logon`), обе от SYSTEM, без окна.
use std::os::windows::process::CommandExt;

pub const DAILY: &str = "RCF auto";
pub const LOGON: &str = "RCF logon";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

fn esc(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;") }

fn xml(trigger: &str, extra_settings: &str, exe: &str, args: &str) -> String {
    format!(r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>RCF: порядок в ключах ЭЦП на диске K</Description></RegistrationInfo>
  <Triggers>
    {trigger}
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>S-1-5-18</UserId>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>{extra_settings}
    <Hidden>true</Hidden>
    <ExecutionTimeLimit>PT2H</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>"{}"</Command>
      <Arguments>{args}</Arguments>
    </Exec>
  </Actions>
</Task>
"#, esc(exe))
}

pub fn daily_xml(exe: &str) -> String {
    xml("<CalendarTrigger>\n      <StartBoundary>2026-01-01T03:00:00</StartBoundary>\n      <Enabled>true</Enabled>\n      \
         <ScheduleByDay><DaysInterval>1</DaysInterval></ScheduleByDay>\n    </CalendarTrigger>",
        "\n    <StartWhenAvailable>true</StartWhenAvailable>", exe, "--auto")
}

pub fn logon_xml(exe: &str) -> String {
    xml("<LogonTrigger>\n      <Enabled>true</Enabled>\n      <Delay>PT1M</Delay>\n    </LogonTrigger>", "", exe, "--auto-logon")
}

fn schtasks(args: &[&str]) -> Result<(), String> {
    let o = std::process::Command::new(crate::winsys::system_dir().join("schtasks.exe"))
        .args(args).creation_flags(CREATE_NO_WINDOW).output().map_err(|e| format!("schtasks не запустился: {e}"))?;
    // shortcut: вывод schtasks в OEM-кодировке, lossy искажает кириллицу; текст нужен лишь для журнала
    if o.status.success() { Ok(()) } else { Err(String::from_utf8_lossy(&o.stderr).trim().to_string()) }
}

fn create(name: &str, xml: &str) -> Result<(), String> {
    let file = std::env::temp_dir().join(format!("rcf-task-{}.xml", std::process::id()));
    let mut bytes = vec![0xFF, 0xFE]; // UTF-16LE с BOM
    bytes.extend(xml.encode_utf16().flat_map(u16::to_le_bytes));
    std::fs::write(&file, bytes).map_err(|e| format!("XML задачи не записан: {e}"))?;
    let r = schtasks(&["/Create", "/TN", name, "/XML", &file.to_string_lossy(), "/F"]);
    let _ = std::fs::remove_file(&file);
    r.map_err(|e| format!("задача «{name}» не создана: {e}"))
}

/// Задача зарегистрирована: её файл есть в `%System32%\Tasks` (не зависит от языка сообщений schtasks).
fn exists(name: &str) -> bool { crate::winsys::system_dir().join("Tasks").join(name).exists() }

fn delete(name: &str) -> Result<(), String> {
    match schtasks(&["/Delete", "/TN", name, "/F"]) {
        Ok(()) => Ok(()),
        Err(_) if !exists(name) => Ok(()), // задачи и так не было
        Err(e) => Err(format!("задача «{name}» не удалена: {e}")),
    }
}

/// true — создать (заменить) обе задачи с путём текущего exe; false — удалить обе.
/// Если вторая не создалась, первая удаляется: авторежим не остаётся включённым наполовину.
pub fn task_set(enabled: bool) -> Result<(), String> {
    if !enabled {
        let (a, b) = (delete(DAILY), delete(LOGON));
        return a.and(b);
    }
    let exe = std::env::current_exe().map_err(|e| format!("путь к программе не определён: {e}"))?;
    if let Some(dir) = exe.parent() {
        crate::update::exe_dir_safe(dir).map_err(|e| format!("Перенесите RCF в C:\\Program Files\\RCF — из этой папки автоматический режим небезопасен ({e})"))?;
    }
    let exe = exe.to_string_lossy();
    create(DAILY, &daily_xml(&exe))?;
    create(LOGON, &logon_xml(&exe)).map_err(|e| match delete(DAILY) {
        Ok(()) => e,
        Err(d) => format!("{e}; откат не удался: {d}"),
    })
}
