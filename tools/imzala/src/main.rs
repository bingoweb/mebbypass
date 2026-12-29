//! mebbypass güncelleme imza aracı (Ed25519).
//!
//! Kullanım:
//!   imzala uret <anahtar-dosyasi>          yeni özel anahtar üretir, açık anahtarı yazar
//!   imzala imzala <anahtar> <dosya> <imza> dosyayı imzalar (base64 imza dosyası)
//!   imzala dogrula <acik-anahtar-hex> <dosya> <imza>

use std::fs;
use std::io::Write;

use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;

fn usage() -> ! {
    eprintln!("Kullanım: imzala uret <anahtar> | imzala <anahtar> <dosya> <imza> | dogrula <acik-hex> <dosya> <imza>");
    std::process::exit(2);
}

fn parse_key_hex(s: &str) -> Result<[u8; 32], String> {
    let t = s.trim();
    if t.len() != 64 || !t.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("anahtar 64 haneli onaltılık olmalı".into());
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&t[i * 2..i * 2 + 2], 16).map_err(|e| e.to_string())?;
    }
    Ok(out)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(|s| s.as_str()) {
        Some("uret") => {
            let Some(path) = args.get(1) else { usage() };
            let key = SigningKey::generate(&mut OsRng);
            let secret_hex: String = key.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            let pub_hex: String = key.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
            if let Some(parent) = std::path::Path::new(path).parent() {
                let _ = fs::create_dir_all(parent);
            }
            if let Ok(mut f) = fs::OpenOptions::new().create_new(true).write(true).open(path) {
                let _ = writeln!(f, "{secret_hex}");
            } else {
                eprintln!("anahtar dosyası oluşturulamadı (varsa üzerine yazılmaz): {path}");
                std::process::exit(1);
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            }
            println!("acik-anahtar-hex: {pub_hex}");
            let bytes: Vec<String> = key.verifying_key().to_bytes().iter().map(|b| format!("0x{b:02x}")).collect();
            println!("pub const UPDATE_PUBKEY: [u8; 32] = [{}];", bytes.join(", "));
        }
        Some("imzala") => {
            let (Some(key_path), Some(file), Some(sig_out)) = (args.get(1), args.get(2), args.get(3)) else { usage() };
            let key_hex = fs::read_to_string(key_path).unwrap_or_else(|e| { eprintln!("anahtar okunamadı: {e}"); std::process::exit(1) });
            let key = SigningKey::from_bytes(&parse_key_hex(&key_hex).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1) }));
            let data = fs::read(file).unwrap_or_else(|e| { eprintln!("dosya okunamadı: {e}"); std::process::exit(1) });
            let sig = key.sign(&data);
            fs::write(sig_out, base64::engine::general_purpose::STANDARD.encode(sig.to_bytes()) + "\n")
                .unwrap_or_else(|e| { eprintln!("imza yazılamadı: {e}"); std::process::exit(1) });
            println!("imza yazıldı: {sig_out}");
        }
        Some("dogrula") => {
            let (Some(pub_hex), Some(file), Some(sig_path)) = (args.get(1), args.get(2), args.get(3)) else { usage() };
            let vk = VerifyingKey::from_bytes(&parse_key_hex(pub_hex).unwrap_or_else(|e| { eprintln!("{e}"); std::process::exit(1) }))
                .unwrap_or_else(|e| { eprintln!("açık anahtar: {e}"); std::process::exit(1) });
            let data = fs::read(file).unwrap_or_else(|e| { eprintln!("dosya okunamadı: {e}"); std::process::exit(1) });
            let sig_text = fs::read_to_string(sig_path).unwrap_or_else(|e| { eprintln!("imza okunamadı: {e}"); std::process::exit(1) });
            let raw = base64::engine::general_purpose::STANDARD.decode(sig_text.trim()).unwrap_or_else(|e| { eprintln!("imza base64: {e}"); std::process::exit(1) });
            let Ok(arr): Result<[u8; 64], _> = raw.try_into() else { eprintln!("imza uzunluğu yanlış"); std::process::exit(1) };
            let sig = Signature::from_bytes(&arr);
            match vk.verify_strict(&data, &sig) {
                Ok(()) => println!("imza geçerli"),
                Err(e) => { eprintln!("imza geçersiz: {e}"); std::process::exit(1); }
            }
        }
        _ => usage(),
    }
}
