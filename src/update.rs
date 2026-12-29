//! GitHub sürümlerinden otomatik güncelleme.
//!
//! Kök systemd servisi (`mebbypass-guncelle --guncelle-bekci`) GitHub'ın son sürüm
//! akışını ETag koşullu istekle yoklar. Ağ istekleri root olarak değil,
//! `mebbypass-update` sistem kullanıcısıyla çalışan `--indir` yardımcısı
//! üzerinden yapılır; güvenlik duvarı yalnız bu kullanıcıya (ve işaretli
//! tünel soketine) 443/TCP izni verir. İndirilen .deb'in SHA-256 özeti ve
//! Ed25519 imzası zorunlu olarak doğrulanır; ancak ondan sonra `dpkg -i` çalışır.

use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use base64::Engine;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::tls;
use crate::util;
use crate::VERSION as VERSION_STR;

const API_URL: &str = "https://api.github.com/repos/bingoweb/mebbypass/releases/latest";
/// Sürüm yoklaması API kotasından (paylaşılan okul IP'sinde 60/saat) etkilenmeyen
/// Atom akışıyla yapılır; koşullu istekte ETag değişmediyse 304 döner.
const FEED_URL: &str = "https://github.com/bingoweb/mebbypass/releases.atom";
const STATE_DIR: &str = "/var/lib/mebbypass-update";
const LOG_FILE: &str = "/var/log/mebbypass-guncelle.log";
const ETAG_FILE: &str = "/var/lib/mebbypass-update/etag-atom";
const KNOWN_TAG_FILE: &str = "/var/lib/mebbypass-update/last-tag";
const POLL_OK_SECS: u64 = 240;
const POLL_ERR_SECS: u64 = 60;
const POLL_RATE_LIMIT_SECS: u64 = 600;
const HELPER_BIN: &str = "/usr/bin/mebbypass-guncelle";
const UPDATE_USER: &str = "mebbypass-update";

/// Güncelleme paketlerini imzalayan Ed25519 açık anahtarı.
/// Özel anahtar depo dışında tutulur (`tools/imzala` ile imzalanır).
pub const UPDATE_PUBKEY: [u8; 32] = [
    0x66, 0x85, 0x8b, 0xbf, 0x55, 0x75, 0xc9, 0x45, 0xeb, 0xb6, 0x56, 0x3d, 0x77, 0xe6, 0xc5, 0xc9,
    0xc1, 0xbe, 0xb5, 0x4b, 0xbe, 0xe7, 0xa1, 0xcc, 0x1d, 0xa0, 0xb3, 0xb5, 0xef, 0x23, 0xfa, 0x62,
];

fn ulog(msg: &str) {
    let line = format!(
        "{} guncelle: {msg}",
        chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z")
    );
    println!("{line}");
    if let Ok(meta) = fs::metadata(LOG_FILE) {
        if meta.len() > 1_048_576 {
            let old = format!("{LOG_FILE}.1");
            let _ = fs::remove_file(&old);
            let _ = fs::rename(LOG_FILE, &old);
        }
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(LOG_FILE) {
        let _ = writeln!(f, "{line}");
    }
}

fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

fn ensure_state_dir() {
    let _ = fs::create_dir_all(STATE_DIR);
}

fn read_etag() -> Option<String> {
    fs::read_to_string(ETAG_FILE).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn write_etag(etag: &str) {
    ensure_state_dir();
    let _ = fs::write(ETAG_FILE, etag);
}

fn read_known_tag() -> Option<String> {
    fs::read_to_string(KNOWN_TAG_FILE).ok().map(|s| s.trim().to_string()).filter(|s| !s.is_empty())
}

fn write_known_tag(tag: &str) {
    ensure_state_dir();
    let _ = fs::write(KNOWN_TAG_FILE, tag);
}

// ------------------------------------------------------------ adres ve alan adı kuralları

/// Yalnız GitHub'a ait alan adlarına HTTPS isteği yapılır (SSRF ve yönlendirme
/// zinciri ile dış sunucuya veri sızmasını önler).
fn host_allowed(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    h == "api.github.com"
        || h == "github.com"
        || (h.ends_with(".githubusercontent.com") && h.len() > ".githubusercontent.com".len())
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-')
        && !host.starts_with('.')
        && !host.starts_with('-')
}

fn validate_url(url: &str) -> Result<(String, u16, String), String> {
    let (host, port, path, secure) = util::split_url(url).ok_or("adres geçersiz")?;
    if !secure {
        return Err("yalnız HTTPS destekleniyor".into());
    }
    if !valid_host(&host) || !host_allowed(&host) {
        return Err(format!("izin verilmeyen alan adı: {host}"));
    }
    if !path.starts_with('/') || path.bytes().any(|b| b < 0x21 || b == 0x7f) {
        return Err("adres yolu geçersiz".into());
    }
    if port != 443 {
        return Err("yalnız 443 kapısı".into());
    }
    Ok((host, port, path))
}

fn valid_etag(etag: &str) -> bool {
    !etag.is_empty() && etag.len() <= 200 && !etag.bytes().any(|b| b < 0x20 || b == 0x7f)
}

// ------------------------------------------------------------ HTTP istemcisi

#[derive(Debug)]
struct HttpResult {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResult {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

async fn request_over<S>(
    mut stream: S,
    host: &str,
    path: &str,
    etag: Option<&str>,
    max_bytes: usize,
    timeout: Duration,
) -> Result<HttpResult, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: mebbypass-guncelle/{VERSION_STR}\r\nAccept: application/vnd.github+json, */*\r\nConnection: close\r\n"
    );
    if let Some(e) = etag {
        if !valid_etag(e) {
            return Err("ETag değeri geçersiz".into());
        }
        req.push_str(&format!("If-None-Match: {e}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).await.map_err(|e| format!("yazma: {e}"))?;
    stream.flush().await.map_err(|e| format!("flush: {e}"))?;

    let mut out: Vec<u8> = Vec::new();
    let mut buf = [0u8; 16384];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            if out.is_empty() {
                return Err("yanıt zaman aşımı".into());
            }
            break;
        }
        match tokio::time::timeout(remain, stream.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() >= max_bytes + 65536 {
                    break;
                }
                if tls::response_complete(&out) {
                    break;
                }
            }
            Ok(Err(e)) => {
                if out.is_empty() {
                    return Err(format!("okuma: {e}"));
                }
                break;
            }
            Err(_) => {
                if out.is_empty() {
                    return Err("yanıt zaman aşımı".into());
                }
                break;
            }
        }
    }
    let r = util::parse_raw_response(&out);
    if r.body.len() > max_bytes {
        return Err("yanıt beklenenden büyük".into());
    }
    Ok(HttpResult { status: r.status, headers: r.headers, body: r.body })
}

async fn http_get_direct(url: &str, etag: Option<&str>, max_bytes: usize) -> Result<HttpResult, String> {
    let (host, port, path) = validate_url(url)?;
    let ips = tls::resolve_system(&host).await;
    if ips.is_empty() {
        return Err(format!("{host} çözümlenemedi"));
    }
    let mut last = String::from("bağlanılamadı");
    for ip in ips.into_iter().take(3) {
        if tls::is_forbidden_ip(ip) {
            last = "hedef adres özel/ayrılmış ağda".to_string();
            continue;
        }
        match tls::tls_connect(ip, port, &host, 0, 0, Duration::from_secs(15), true, &["http/1.1"]).await {
            Ok(stream) => {
                return request_over(stream, &host, &path, etag, max_bytes, Duration::from_secs(120)).await;
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

/// Ağ isteklerini `mebbypass-update` kullanıcısıyla çalışan yardımcı ikiliye
/// devreder; root süreçte doğrudan ağ erişimi (ve kullanıcı proxy'si) kullanılmaz.
fn helper_available() -> bool {
    Path::new(HELPER_BIN).is_file()
        && Command::new("runuser").arg("--help").stdout(Stdio::null()).stderr(Stdio::null()).status().is_ok()
        && passwd_name(UPDATE_USER).is_some()
}

fn passwd_name(name: &str) -> Option<u32> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 7 && f[0] == name {
            return f[2].parse::<u32>().ok();
        }
    }
    None
}

fn http_get_via_helper(url: &str, etag: Option<&str>, max_bytes: usize) -> Result<HttpResult, String> {
    // Adres istemci tarafında da doğrulanır; yardımcı aynı kuralları uygular.
    let _ = validate_url(url)?;
    if let Some(e) = etag {
        if !valid_etag(e) {
            return Err("ETag değeri geçersiz".into());
        }
    }
    let mut cmd = Command::new("runuser");
    cmd.arg("-u").arg(UPDATE_USER).arg("--")
        .arg("env").arg("-i")
        .arg("PATH=/usr/sbin:/usr/bin:/sbin:/bin")
        .arg("HOME=/nonexistent")
        .arg(HELPER_BIN)
        .arg("--indir").arg(url)
        .arg("--azami").arg(max_bytes.to_string());
    if let Some(e) = etag {
        cmd.arg("--etag").arg(e);
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd.spawn().map_err(|e| format!("güncelleme yardımcısı başlatılamadı: {e}"))?;
    let mut out_pipe = child.stdout.take().ok_or("yardımcı çıktısı yok")?;
    let mut err_pipe = child.stderr.take().ok_or("yardımcı hata kanalı yok")?;
    let out_reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = std::io::Read::read_to_end(&mut out_pipe, &mut v);
        v
    });
    let err_reader = std::thread::spawn(move || {
        let mut v = Vec::new();
        let _ = std::io::Read::read_to_end(&mut err_pipe, &mut v);
        v
    });
    let deadline = std::time::Instant::now() + Duration::from_secs(180);
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("güncelleme yardımcısı zaman aşımı".into());
                }
                std::thread::sleep(Duration::from_millis(50));
            }
            Err(e) => return Err(format!("yardımcı beklenemedi: {e}")),
        }
    };
    let raw = out_reader.join().unwrap_or_default();
    let err = String::from_utf8_lossy(&err_reader.join().unwrap_or_default()).trim().to_string();
    if !status.success() {
        return Err(if err.is_empty() { format!("güncelleme yardımcısı çıkış {}", status.code().unwrap_or(-1)) } else { err });
    }
    parse_helper_output(&raw)
}

fn parse_helper_output(raw: &[u8]) -> Result<HttpResult, String> {
    let sep = util::find_sub(raw, b"\n\n").ok_or("yardımcı yanıtı bozuk")?;
    let head = String::from_utf8_lossy(&raw[..sep]);
    let mut status = 0u16;
    let mut etag: Option<String> = None;
    let mut location: Option<String> = None;
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("STATUS ") {
            status = v.trim().parse::<u16>().map_err(|_| "yardımcı durum kodu bozuk")?;
        } else if let Some(v) = line.strip_prefix("ETAG ") {
            if !v.trim().is_empty() {
                etag = Some(v.trim().to_string());
            }
        } else if let Some(v) = line.strip_prefix("LOCATION ") {
            if !v.trim().is_empty() {
                location = Some(v.trim().to_string());
            }
        }
    }
    let mut headers = Vec::new();
    if let Some(e) = etag {
        headers.push(("etag".to_string(), e));
    }
    if let Some(l) = location {
        headers.push(("location".to_string(), l));
    }
    Ok(HttpResult { status, headers, body: raw[sep + 2..].to_vec() })
}

/// `mebbypass-guncelle --indir` yardımcı kipi: yalnız HTTPS GET yapar,
/// yanıt durumunu/başlıklarını ve gövdeyi standart çıktıya yazar.
pub fn run_fetch_helper(url: &str, etag: Option<&str>, max_bytes: usize) -> i32 {
    if is_root() {
        eprintln!("güncelleme yardımcısı root olarak çalıştırılamaz");
        return 3;
    }
    let rt = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("çalışma zamanı: {e}");
            return 1;
        }
    };
    match rt.block_on(http_get_direct(url, etag, max_bytes)) {
        Ok(r) => {
            let etag = r.header("etag").unwrap_or("");
            let loc = r.header("location").unwrap_or("");
            let mut head = format!("STATUS {}\nETAG {}\nLOCATION {}\n\n", r.status, etag, loc);
            let _ = std::io::stdout().write_all(head.as_bytes());
            let _ = std::io::stdout().write_all(&r.body);
            let _ = std::io::stdout().flush();
            head.clear();
            0
        }
        Err(e) => {
            eprintln!("{e}");
            1
        }
    }
}

async fn http_get(url: &str, etag: Option<&str>, max_bytes: usize) -> Result<HttpResult, String> {
    if is_root() {
        if !helper_available() {
            return Err("güncelleme ağ yardımcısı kurulu değil (mebbypass-update / mebbypass-guncelle)".into());
        }
        let url2 = url.to_string();
        let etag2 = etag.map(|s| s.to_string());
        tokio::task::spawn_blocking(move || http_get_via_helper(&url2, etag2.as_deref(), max_bytes))
            .await
            .map_err(|e| format!("yardımcı görevi: {e}"))?
    } else {
        http_get_direct(url, etag, max_bytes).await
    }
}

/// Yönlendirmeleri izleyen indirme; her adım HTTPS, izinli alan adı ve doğrulanmış yol olmalı.
async fn download_follow(url: &str, max_bytes: usize) -> Result<HttpResult, String> {
    let mut cur = url.to_string();
    for _ in 0..6 {
        validate_url(&cur)?;
        let r = http_get(&cur, None, max_bytes).await?;
        if matches!(r.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = r.header("location") {
                let loc = loc.trim();
                if loc.bytes().any(|b| b < 0x21 || b == 0x7f) {
                    return Err("yönlendirme adresi geçersiz".into());
                }
                if let Some(rest) = loc.strip_prefix("https://") {
                    cur = format!("https://{rest}");
                } else if loc.starts_with('/') {
                    let (host, _, _, _) = util::split_url(&cur).ok_or("adres geçersiz")?;
                    cur = format!("https://{host}{loc}");
                } else {
                    return Err(format!("izin verilmeyen yönlendirme: {loc}"));
                }
                validate_url(&cur)?;
                continue;
            }
        }
        return Ok(r);
    }
    Err("çok fazla yönlendirme".into())
}

// ------------------------------------------------------------ sürüm denetimi

fn parse_version(v: &str) -> Option<(u64, u64, u64)> {
    let s = v.trim().trim_start_matches(['v', 'V']);
    let core = s.split(['-', '+']).next()?;
    let mut it = core.split('.');
    let a = it.next()?.parse().ok()?;
    let b = it.next().unwrap_or("0").parse().unwrap_or(0);
    let c = it.next().unwrap_or("0").parse().unwrap_or(0);
    Some((a, b, c))
}

/// Kararlı sürüm etiketi: yalnız `X.Y.Z` (ön sürüm ekleri `-`, `+` kabul edilmez).
fn stable_version(tag: &str) -> Option<String> {
    let t = tag.trim().trim_start_matches(['v', 'V']);
    let parts: Vec<&str> = t.split('.').collect();
    if parts.len() != 3 {
        return None;
    }
    if parts.iter().all(|p| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit())) {
        Some(t.to_string())
    } else {
        None
    }
}

struct AssetInfo {
    url: String,
    digest: Option<String>,
}

struct ReleaseInfo {
    version_raw: String,
    asset: AssetInfo,
}

fn parse_release(v: &serde_json::Value) -> Result<ReleaseInfo, String> {
    if v.get("draft").and_then(|x| x.as_bool()).unwrap_or(false)
        || v.get("prerelease").and_then(|x| x.as_bool()).unwrap_or(false)
    {
        return Err("ön sürüm yok sayıldı".into());
    }
    let tag = v.get("tag_name").and_then(|t| t.as_str()).ok_or("tag_name yok")?;
    let raw = stable_version(tag).ok_or("sürüm etiketi kararlı biçimde değil")?;
    let assets = v.get("assets").and_then(|a| a.as_array()).ok_or("assets yok")?;
    let mut found: Option<AssetInfo> = None;
    for a in assets {
        let name = a.get("name").and_then(|n| n.as_str()).unwrap_or("");
        if !name.ends_with(".deb") || !name.contains("amd64") {
            continue;
        }
        let url = a.get("browser_download_url").and_then(|u| u.as_str()).unwrap_or("");
        if url.is_empty() {
            continue;
        }
        found = Some(AssetInfo {
            url: url.to_string(),
            digest: a.get("digest").and_then(|d| d.as_str()).map(|s| s.to_string()),
        });
        break;
    }
    let asset = found.ok_or("amd64 .deb varlığı bulunamadı")?;
    Ok(ReleaseInfo { version_raw: raw, asset })
}

pub struct UpdateCheck {
    pub new_version: Option<String>,
    pub installed: bool,
}

/// Atom akışındaki ilk kararlı sürüm etiketini okur (API kotası kullanmaz).
/// Ön sürüm etiketleri (`-rc1` vb.) atlanır.
async fn latest_tag_feed() -> Result<Option<String>, String> {
    let etag = read_etag();
    let res = http_get(FEED_URL, etag.as_deref(), 1 << 20).await?;
    if let Some(e) = res.header("etag") {
        if valid_etag(e) && etag.as_deref() != Some(e) {
            write_etag(e);
        }
    }
    if res.status == 304 {
        // Akış değişmedi; son görülen kararlı sürüm etiketi hâlâ geçerli.
        return Ok(read_known_tag());
    }
    if res.status != 200 {
        return Err(format!("GitHub akışı HTTP {}", res.status));
    }
    let text = String::from_utf8_lossy(&res.body);
    let mut pos = 0usize;
    while let Some(i) = text[pos..].find("<entry>") {
        let entry_start = pos + i;
        let entry_end = text[entry_start..].find("</entry>").map(|e| entry_start + e).unwrap_or(text.len());
        let entry = &text[entry_start..entry_end];
        if let Some(j) = entry.find("/releases/tag/") {
            let rest = &entry[j + "/releases/tag/".len()..];
            let tag: String = rest
                .chars()
                .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
                .collect();
            if let Some(v) = stable_version(&tag) {
                write_known_tag(&v);
                return Ok(Some(v));
            }
        }
        pos = entry_end.max(entry_start + 1);
    }
    Err("Atom akışında kararlı sürüm etiketi bulunamadı".into())
}

/// Yeni sürüm bulununca API'den varlık adresi/özetini almayı dener; API
/// kotası dolmuşsa None döner (adres ve yan dosyalarla devam edilir).
async fn try_api_asset(version: &str) -> Option<AssetInfo> {
    let res = http_get(API_URL, None, 1 << 20).await.ok()?;
    if res.status != 200 {
        return None;
    }
    let json: serde_json::Value = serde_json::from_slice(&res.body).ok()?;
    let rel = parse_release(&json).ok()?;
    if rel.version_raw != version {
        return None;
    }
    Some(rel.asset)
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

fn verify_ed25519(data: &[u8], sig_b64: &str) -> Result<(), String> {
    let raw = base64::engine::general_purpose::STANDARD
        .decode(sig_b64.trim())
        .map_err(|_| "imza base64 çözülemedi".to_string())?;
    let arr: [u8; 64] = raw.try_into().map_err(|_| "imza uzunluğu yanlış".to_string())?;
    let sig = Signature::from_bytes(&arr);
    let vk = VerifyingKey::from_bytes(&UPDATE_PUBKEY).map_err(|e| format!("açık anahtar: {e}"))?;
    vk.verify_strict(data, &sig).map_err(|_| "Ed25519 imzası geçersiz".to_string())
}

/// Bir kez denetler; `install` ve root ise indirip kurar. İndirme ve kurulum
/// yalnız SHA-256 + Ed25519 imzası doğrulandıktan sonra yapılır.
pub async fn check_once(install: bool) -> Result<UpdateCheck, String> {
    ensure_state_dir();
    let Some(feed_ver) = latest_tag_feed().await? else {
        return Ok(UpdateCheck { new_version: None, installed: false });
    };
    let remote = parse_version(&feed_ver).ok_or("uzak sürüm biçimi geçersiz")?;
    let current = parse_version(VERSION_STR).ok_or("yerel sürüm biçimi geçersiz")?;
    if remote <= current {
        return Ok(UpdateCheck { new_version: None, installed: false });
    }
    ulog(&format!(
        "yeni sürüm bulundu: v{feed_ver} (kurulu {VERSION_STR})"
    ));
    if !install || !is_root() {
        ulog(&format!("güncelleme mevcut: v{feed_ver} (kurulum için root gerekli)"));
        return Ok(UpdateCheck { new_version: Some(feed_ver), installed: false });
    }
    let rel = match try_api_asset(&feed_ver).await {
        Some(asset) => ReleaseInfo { version_raw: feed_ver.clone(), asset },
        None => ReleaseInfo {
            version_raw: feed_ver.clone(),
            asset: AssetInfo {
                url: format!(
                    "https://github.com/bingoweb/mebbypass/releases/download/v{feed_ver}/mebbypass_{feed_ver}-1_amd64.deb"
                ),
                digest: None,
            },
        },
    };
    validate_url(&rel.asset.url)?;
    if !rel.asset.url.ends_with(".deb") {
        return Err("paket adresi .deb ile bitmiyor".into());
    }

    // SHA-256 yan dosyası zorunlu.
    let sha_url = format!("{}.sha256", rel.asset.url);
    let sha_res = download_follow(&sha_url, 4096).await.map_err(|e| format!("SHA-256 yan dosyası indirilemedi: {e}"))?;
    if sha_res.status != 200 {
        return Err(format!("SHA-256 yan dosyası yok: HTTP {}", sha_res.status));
    }
    let sha_text = String::from_utf8_lossy(&sha_res.body);
    let sidecar_digest = sha_text
        .split_whitespace()
        .next()
        .filter(|t| t.len() == 64 && t.bytes().all(|c| c.is_ascii_hexdigit()))
        .map(|t| t.to_ascii_lowercase())
        .ok_or("SHA-256 yan dosyası biçimi geçersiz")?;
    if let Some(ref api_digest) = rel.asset.digest {
        if let Some(expected) = api_digest.strip_prefix("sha256:") {
            if !sidecar_digest.eq_ignore_ascii_case(expected) {
                return Err("SHA-256 yan dosyası GitHub özetiyle uyuşmuyor".into());
            }
        }
    }

    // Ed25519 imza yan dosyası zorunlu.
    let sig_url = format!("{}.sig", rel.asset.url);
    let sig_res = download_follow(&sig_url, 4096).await.map_err(|e| format!("imza yan dosyası indirilemedi: {e}"))?;
    if sig_res.status != 200 {
        return Err(format!("imza yan dosyası yok: HTTP {}", sig_res.status));
    }
    let sig_b64 = String::from_utf8_lossy(&sig_res.body).to_string();

    // İndir (GitHub varlık adresleri objects/release-assets'e yönlendirir).
    let dl = download_follow(&rel.asset.url, 64 << 20).await?;
    if dl.status != 200 {
        return Err(format!("paket indirilemedi: HTTP {}", dl.status));
    }
    let got = sha256_hex(&dl.body);
    if !got.eq_ignore_ascii_case(&sidecar_digest) {
        return Err(format!("SHA-256 uyuşmuyor: beklenen {sidecar_digest}, gelen {got}"));
    }
    ulog("paket SHA-256 özeti doğrulandı");
    verify_ed25519(&dl.body, &sig_b64)?;
    ulog("paket Ed25519 imzası doğrulandı");

    let tmp_path = Path::new(STATE_DIR).join(".yeni.deb");
    fs::write(&tmp_path, &dl.body).map_err(|e| format!("geçici paket yazılamadı: {e}"))?;

    // Paket içi sürüm uzak sürümle uyuşuyor mu?
    match Command::new("dpkg-deb").args(["-f"]).arg(&tmp_path).arg("Version").output() {
        Ok(o) if o.status.success() => {
            let pv = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if !pv.starts_with(&format!("{}-", rel.version_raw)) {
                let _ = fs::remove_file(&tmp_path);
                return Err(format!(
                    "paket sürümü uyuşmuyor: paket {pv}, duyuru {}",
                    rel.version_raw
                ));
            }
        }
        Ok(o) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("dpkg-deb okunamadı: {}", String::from_utf8_lossy(&o.stderr).trim()));
        }
        Err(e) => {
            let _ = fs::remove_file(&tmp_path);
            return Err(format!("dpkg-deb çalıştırılamadı: {e}"));
        }
    }

    ulog(&format!("kuruluyor: v{}", rel.version_raw));
    let out = Command::new("dpkg").arg("-i").arg(&tmp_path).output().map_err(|e| format!("dpkg çalıştırılamadı: {e}"))?;
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    if !out.status.success() {
        for l in stderr.lines().rev().take(6).collect::<Vec<_>>().into_iter().rev() {
            ulog(&format!("dpkg: {l}"));
        }
        let _ = fs::remove_file(&tmp_path);
        return Err(format!("dpkg -i başarısız (çıkış {})", out.status));
    }
    let _ = fs::remove_file(&tmp_path);
    if let Some(last) = stdout.lines().rev().find(|l| l.contains("Setting up")) {
        ulog(last.trim());
    }

    restart_running_proxy();
    ulog(&format!("güncelleme tamamlandı: v{}", rel.version_raw));
    Ok(UpdateCheck { new_version: Some(rel.version_raw), installed: true })
}

// ------------------------------------------------------------ proxy yeniden başlatma

struct ProxyProc {
    pid: i32,
    uid: u32,
    user: String,
    group: String,
    home: String,
}

fn valid_user_name(s: &str) -> bool {
    let mut it = s.chars();
    match it.next() {
        Some(c) if c.is_ascii_lowercase() || c == '_' => {}
        _ => return false,
    }
    s.len() <= 32 && it.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
}

fn valid_home(s: &str) -> bool {
    s.starts_with('/')
        && s.len() <= 256
        && s.bytes().all(|b| b >= 0x20 && b != 0x7f)
        && !s.split('/').any(|p| p == "..")
        && !s.contains('\\')
}

fn passwd_info(uid: u32) -> Option<(String, String, String)> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() >= 7 && f[2].parse::<u32>().ok() == Some(uid) {
            let name = f[0].to_string();
            let gid = f[3].to_string();
            let home = f[5].to_string();
            let group = fs::read_to_string("/etc/group")
                .ok()
                .and_then(|g| {
                    g.lines().find_map(|l| {
                        let gf: Vec<&str> = l.split(':').collect();
                        if gf.len() >= 3 && gf[2] == gid {
                            Some(gf[0].to_string())
                        } else {
                            None
                        }
                    })
                })?;
            if !valid_user_name(&name) || !valid_user_name(&group) || !valid_home(&home) {
                return None;
            }
            return Some((name, group, home));
        }
    }
    None
}

fn find_running_proxy() -> Option<ProxyProc> {
    let rd = fs::read_dir("/proc").ok()?;
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(cmd_bytes) = fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let args: Vec<String> = cmd_bytes
            .split(|&b| b == 0)
            .filter(|p| !p.is_empty())
            .map(|p| String::from_utf8_lossy(p).to_string())
            .collect();
        let Some(argv0) = args.first() else { continue };
        let base = argv0.rsplit('/').next().unwrap_or("");
        if base != "mebbypass" {
            continue;
        }
        if !args.iter().skip(1).any(|a| a == "--sistem") {
            continue;
        }
        if args.iter().skip(1).any(|a| a == "--bekci" || a.starts_with("--guncelle") || a == "--gui") {
            continue;
        }
        // Çalıştırılabilir dosya /usr/bin/mebbypass ise (silinmişse eski inode) kabul et.
        if let Ok(exe) = fs::read_link(format!("/proc/{pid}/exe")) {
            if let Some(name) = exe.file_name().and_then(|s| s.to_str()) {
                if name != "mebbypass" {
                    continue;
                }
            }
        }
        let uid = match fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()) {
            Ok(u) if u != 0 => u,
            _ => continue,
        };
        let (user, group, home) = passwd_info(uid)?;
        return Some(ProxyProc { pid, uid, user, group, home });
    }
    None
}

/// Kullanıcının otomatik başlatması varsa onun bilgilerini bulur.
fn find_autostart_user() -> Option<ProxyProc> {
    let rd = fs::read_dir("/home").ok()?;
    for e in rd.flatten() {
        let autostart = e
            .path()
            .join(".config/autostart/mebbypass-autostart.desktop");
        if !autostart.is_file() {
            continue;
        }
        let uid = match fs::metadata(e.path()).map(|m| m.uid()) {
            Ok(u) if u != 0 => u,
            _ => continue,
        };
        let (user, group, home) = passwd_info(uid)?;
        return Some(ProxyProc { pid: 0, uid, user, group, home });
    }
    None
}

/// Proxy'yi kullanıcı oturumunda başlatır: varsa kullanıcı birimi
/// `mebbypass.service`, yoksa kullanıcıya özel `systemd-run` birimi
/// (sistem geneli birimle çakışmaz).
fn start_proxy_process(p: &ProxyProc) -> bool {
    let xdg = format!("/run/user/{}", p.uid);
    let dbus = format!("unix:path=/run/user/{}/bus", p.uid);
    let user_unit = PathBuf::from(&p.home).join(".config/systemd/user/mebbypass.service");
    let res = if user_unit.is_file() {
        Command::new("runuser")
            .arg("-u").arg(&p.user).arg("--")
            .arg("env")
            .arg(format!("HOME={}", p.home))
            .arg(format!("USER={}", p.user))
            .arg(format!("XDG_RUNTIME_DIR={xdg}"))
            .arg(format!("DBUS_SESSION_BUS_ADDRESS={dbus}"))
            .arg("systemctl").arg("--user").arg("restart").arg("mebbypass.service")
            .output()
    } else {
        let unit = format!("mebbypass-proxy-{}", p.uid);
        let _ = Command::new("systemctl").args(["stop", &format!("{unit}.service")]).output();
        let _ = Command::new("systemctl").args(["reset-failed", &format!("{unit}.service")]).output();
        let mut cmd = Command::new("systemd-run");
        cmd.args(["--quiet", "--collect", &format!("--unit={unit}")])
            .arg(format!("--uid={}", p.user))
            .arg(format!("--gid={}", p.group));
        for kv in [
            format!("Environment=HOME={}", p.home),
            format!("Environment=USER={}", p.user),
            format!("Environment=XDG_RUNTIME_DIR={xdg}"),
            format!("Environment=DBUS_SESSION_BUS_ADDRESS={dbus}"),
            format!("WorkingDirectory={}", p.home),
        ] {
            cmd.arg("-p").arg(kv);
        }
        cmd.arg("/usr/bin/mebbypass").arg("--sistem").output()
    };
    match res {
        Ok(o) if o.status.success() => {
            let port_file = PathBuf::from(&p.home).join(".mebbypass/port");
            let deadline = std::time::Instant::now() + Duration::from_secs(12);
            let mut up = false;
            while std::time::Instant::now() < deadline {
                if let Ok(pid_s) = fs::read_to_string(format!("{}/.mebbypass/mebbypass.pid", p.home)) {
                    if let Ok(new_pid) = pid_s.trim().parse::<i32>() {
                        if util::pid_alive(new_pid) && port_file.exists() && new_pid != p.pid {
                            up = true;
                            break;
                        }
                    }
                }
                std::thread::sleep(Duration::from_millis(250));
            }
            if up {
                ulog("proxy yeni sürümle yeniden başlatıldı");
            } else {
                ulog("uyarı: proxy yeniden başlatma doğrulanamadı; günlüğe bakın");
            }
            up
        }
        Ok(o) => {
            ulog(&format!(
                "uyarı: proxy yeniden başlatılamadı ({}); proxy bir sonraki açılışta yeni sürümle başlar",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
            false
        }
        Err(e) => {
            ulog(&format!(
                "uyarı: proxy başlatma komutu çalıştırılamadı ({e}); proxy bir sonraki açılışta yeni sürümle başlar"
            ));
            false
        }
    }
}

fn restart_running_proxy() {
    let Some(p) = find_running_proxy() else {
        ulog("çalışan proxy yok; yeni sürüm bir sonraki başlatmada etkin olacak");
        return;
    };
    ulog(&format!("çalışan proxy yeniden başlatılıyor (PID {}, kullanıcı {})", p.pid, p.user));
    unsafe {
        libc::kill(p.pid, libc::SIGTERM);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(6);
    while util::pid_alive(p.pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(150));
    }
    if util::pid_alive(p.pid) {
        unsafe {
            libc::kill(p.pid, libc::SIGKILL);
        }
        std::thread::sleep(Duration::from_millis(300));
    }
    start_proxy_process(&p);
}

/// Bir önceki sürümün güncelleyicisi proxy'yi yeniden başlatamadan çıktıysa
/// (postinst'in bıraktığı `just-updated` işaretiyle) yeni sürüm proxy'yi açar.
fn heal_proxy_after_update() {
    let marker = Path::new(STATE_DIR).join("just-updated");
    if !marker.exists() {
        return;
    }
    if find_running_proxy().is_none() {
        if let Some(p) = find_autostart_user() {
            ulog(&format!(
                "güncelleme sonrası proxy kapalı; {} kullanıcısı için başlatılıyor",
                p.user
            ));
            if !start_proxy_process(&p) {
                ulog("uyarı: güncelleme sonrası proxy başlatılamadı");
            }
        }
    }
    let _ = fs::remove_file(&marker);
}

// ------------------------------------------------------------ döngü

/// systemd servisi olarak çalışan güncelleme nöbetçisi.
pub async fn run_watcher() {
    ulog(&format!("güncelleme nöbetçisi başladı (kurulu {VERSION_STR})"));
    heal_proxy_after_update();
    loop {
        match check_once(true).await {
            Ok(u) if u.installed => {
                ulog("güncelleme kuruldu; yeni sürümle yeniden başlıyor");
                tokio::time::sleep(Duration::from_millis(500)).await;
                std::process::exit(0);
            }
            Ok(_) => {
                let jitter = {
                    let secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .map(|d| d.as_secs())
                        .unwrap_or(0);
                    (secs.wrapping_add(std::process::id() as u64 * 7)) % 61
                };
                tokio::time::sleep(Duration::from_secs(POLL_OK_SECS + jitter)).await;
            }
            Err(e) => {
                let secs = if e.contains("429") || e.contains("HTTP 403") {
                    POLL_RATE_LIMIT_SECS
                } else {
                    POLL_ERR_SECS
                };
                // Öksüz kalan geçici paketi temizle.
                let _ = fs::remove_file(Path::new(STATE_DIR).join(".yeni.deb"));
                ulog(&format!("denetim hatası: {e} ({secs} sn sonra yeniden)"));
                tokio::time::sleep(Duration::from_secs(secs)).await;
            }
        }
    }
}

/// `mebbypass-guncelle --guncelle` için tek seferlik denetim.
pub async fn run_cli() -> i32 {
    match check_once(true).await {
        Ok(u) => match u.new_version {
            Some(v) if u.installed => {
                println!("mebbypass v{v} güncellendi.");
                0
            }
            Some(v) => {
                println!("Yeni sürüm var: v{v}. Kurmak için: sudo mebbypass-guncelle --guncelle");
                0
            }
            None => {
                println!("mebbypass güncel (v{VERSION_STR}).");
                0
            }
        },
        Err(e) => {
            eprintln!("Güncelleme denetlenemedi: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_version_only_accepts_xyz() {
        assert_eq!(stable_version("v0.11.7"), Some("0.11.7".into()));
        assert_eq!(stable_version("0.12.0"), Some("0.12.0".into()));
        assert_eq!(stable_version("v0.12.0-rc1"), None);
        assert_eq!(stable_version("v0.12.0+build2"), None);
        assert_eq!(stable_version("sürüm"), None);
    }

    #[test]
    fn host_allowlist_blocks_others() {
        assert!(host_allowed("api.github.com"));
        assert!(host_allowed("github.com"));
        assert!(host_allowed("objects.githubusercontent.com"));
        assert!(host_allowed("release-assets.githubusercontent.com"));
        assert!(!host_allowed("evilgithub.com"));
        assert!(!host_allowed("github.com.evil.net"));
        assert!(!host_allowed("localhost"));
        assert!(!host_allowed(".githubusercontent.com"));
        assert!(!valid_host("user@host"));
        assert!(!valid_host("host:443"));
    }

    #[test]
    fn validate_url_rejects_plain_http_and_other_hosts() {
        assert!(validate_url("http://github.com/x").is_err());
        assert!(validate_url("https://example.com/x").is_err());
        assert!(validate_url("https://github.com:8443/x").is_err());
        assert!(validate_url("https://github.com/bingoweb/mebbypass/releases.atom").is_ok());
    }

    #[test]
    fn helper_output_parsing() {
        let raw = b"STATUS 302\nETAG -\nLOCATION https://objects.githubusercontent.com/a\n\nbody";
        let raw2 = "STATUS 302\nETAG \nLOCATION https://objects.githubusercontent.com/a\n\nbody".as_bytes();
        let r = parse_helper_output(raw2).unwrap();
        assert_eq!(r.status, 302);
        assert_eq!(r.header("location"), Some("https://objects.githubusercontent.com/a"));
        assert_eq!(r.body, b"body");
        assert!(parse_helper_output(raw).is_ok());
    }
}
