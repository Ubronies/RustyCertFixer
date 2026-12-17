use rcf::task::{daily_xml, logon_xml};

const EXE: &str = r"C:\Program Files\R&D\rcf.exe";

#[test]
fn task_xml_contains_triggers() {
    let d = daily_xml(EXE);
    for s in ["<CalendarTrigger>", "T03:00:00</StartBoundary>", "<DaysInterval>1</DaysInterval>", "<UserId>S-1-5-18</UserId>",
        "<RunLevel>HighestAvailable</RunLevel>", "<Hidden>true</Hidden>", "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "<ExecutionTimeLimit>PT2H</ExecutionTimeLimit>", "<StartWhenAvailable>true</StartWhenAvailable>",
        r#"<Command>"C:\Program Files\R&amp;D\rcf.exe"</Command>"#, "<Arguments>--auto</Arguments>"] {
        assert!(d.contains(s), "нет {s} в\n{d}");
    }
    assert!(!d.contains("LogonTrigger"));
    let l = logon_xml(EXE);
    for s in ["<LogonTrigger>", "<Delay>PT1M</Delay>", "<UserId>S-1-5-18</UserId>", "<RunLevel>HighestAvailable</RunLevel>",
        "<Hidden>true</Hidden>", "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        r#"<Command>"C:\Program Files\R&amp;D\rcf.exe"</Command>"#, "<Arguments>--auto-logon</Arguments>"] {
        assert!(l.contains(s), "нет {s} в\n{l}");
    }
    assert!(!l.contains("CalendarTrigger"));
}
