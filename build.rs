fn main() {
    slint_build::compile_with_config("ui/app.slint", slint_build::CompilerConfiguration::new().with_edition((1, 19))).unwrap();
    #[cfg(windows)]
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows") {
        embed_resources();
    }
}

// Иконка и манифест requireAdministrator — только в бинарь rcf. winresource.compile() линкует ресурс
// во все артефакты, и тестовые exe не запускаются без повышения (os error 740), поэтому собираем .res сами.
#[cfg(windows)]
fn embed_resources() {
    use std::{path::PathBuf, process::Command};
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let rc_file = out.join("rcf.rc");
    let mut res = winresource::WindowsResource::new();
    res.set_icon("ui/assets/icon.ico").set_manifest_file("app.manifest");
    res.write_resource_file(&rc_file).unwrap();
    let kits = PathBuf::from(r"C:\Program Files (x86)\Windows Kits\10\bin");
    let mut vers: Vec<_> = std::fs::read_dir(&kits).into_iter().flatten().flatten().map(|e| e.path()).collect();
    vers.sort();
    let rc = std::env::var_os("RC").map(PathBuf::from)
        .or_else(|| vers.iter().rev().map(|v| v.join("x64").join("rc.exe")).find(|p| p.exists()))
        .unwrap_or_else(|| PathBuf::from("rc.exe"));
    let res_file = out.join("rcf.res");
    let st = Command::new(rc).arg("/nologo").arg("/fo").arg(&res_file).arg(&rc_file).status().expect("rc.exe не найден: задайте RC=путь\\к\\rc.exe");
    assert!(st.success(), "rc.exe завершился с ошибкой");
    println!("cargo:rerun-if-env-changed=RC");
    println!("cargo:rustc-link-arg-bins={}", res_file.display());
    for f in ["app.manifest", "ui/assets/icon.ico"] { println!("cargo:rerun-if-changed={f}"); }
}
