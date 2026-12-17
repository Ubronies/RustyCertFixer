use rcf::task::daily_xml;

const EXE: &str = r"C:\Program Files\R&D\rcf.exe";

#[test]
fn daily_task_xml() {
    let d = daily_xml(EXE);
    for s in ["<CalendarTrigger>", "T03:00:00</StartBoundary>", "<DaysInterval>1</DaysInterval>", "<UserId>S-1-5-18</UserId>",
        "<RunLevel>HighestAvailable</RunLevel>", "<Hidden>true</Hidden>", "<MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>",
        "<ExecutionTimeLimit>PT2H</ExecutionTimeLimit>", "<StartWhenAvailable>true</StartWhenAvailable>",
        r#"<Command>"C:\Program Files\R&amp;D\rcf.exe"</Command>"#, "<Arguments>--auto</Arguments>"] {
        assert!(d.contains(s), "нет {s} в\n{d}");
    }
    assert!(!d.contains("LogonTrigger"));
}
