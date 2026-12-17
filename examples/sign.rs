//! Ключ и подпись выпусков (только для сборки релиза, в программу не входит).
//!   sign keygen <файл-ключа>      — новый закрытый ключ (hex), печатает открытый для `PUBKEY`
//!   sign sign <файл-ключа> <exe>  — пишет <exe>.sig (64 байта)
//!   sign verify <exe> <sig>       — проверка встроенным `PUBKEY`
use ed25519_dalek::{Signer, SigningKey};

fn hex(b: &[u8]) -> String { b.iter().map(|x| format!("{x:02x}")).collect() }

fn load_key(path: &str) -> Result<SigningKey, String> {
    let t = std::fs::read_to_string(path).map_err(|e| format!("{path}: {e}"))?;
    let t = t.trim();
    if t.len() != 64 { return Err("ключ: ожидается 64 hex-символа".into()); }
    let mut seed = [0u8; 32];
    for (i, b) in seed.iter_mut().enumerate() {
        *b = u8::from_str_radix(&t[2 * i..2 * i + 2], 16).map_err(|e| format!("ключ: {e}"))?;
    }
    Ok(SigningKey::from_bytes(&seed))
}

fn run(args: &[String]) -> Result<(), String> {
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["keygen", path] => {
            if std::path::Path::new(path).exists() { return Err(format!("{path} уже есть, не перезаписываю")); }
            let mut seed = [0u8; 32];
            getrandom::getrandom(&mut seed).map_err(|e| e.to_string())?;
            if let Some(dir) = std::path::Path::new(path).parent() { let _ = std::fs::create_dir_all(dir); }
            std::fs::write(path, hex(&seed)).map_err(|e| format!("{path}: {e}"))?;
            let p = SigningKey::from_bytes(&seed).verifying_key().to_bytes();
            println!("открытый ключ (PUBKEY): [{}]", p.iter().map(|b| format!("0x{b:02x}")).collect::<Vec<_>>().join(", "));
            Ok(())
        }
        ["sign", key, exe] => {
            let data = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
            let sig = load_key(key)?.sign(&data).to_bytes();
            std::fs::write(format!("{exe}.sig"), sig).map_err(|e| e.to_string())
        }
        ["verify", exe, sig] => {
            let data = std::fs::read(exe).map_err(|e| format!("{exe}: {e}"))?;
            let s = std::fs::read(sig).map_err(|e| format!("{sig}: {e}"))?;
            rcf::update::verify_sig(&data, &s)
        }
        _ => Err("использование: sign keygen <ключ> | sign sign <ключ> <exe> | sign verify <exe> <sig>".into()),
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if let Err(e) = run(&args) {
        eprintln!("{e}");
        std::process::exit(1);
    }
}
