//! GitHub sürümlerinden otomatik güncelleme.
//!
//! Kök systemd servisi (`mebbypass --guncelle-bekci`) GitHub'ın son sürüm
//! API'sini ETag koşullu istekle yoklar; yeni sürüm çıkınca .deb'i indirir,
//! SHA-256 özetini ve paket sürümünü doğrular, `dpkg -i` ile kurar ve
//! çalışan proxy'yi yeni ikiliyle yeniden başlatır.

use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::Duration;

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
const POLL_OK_SECS: u64 = 15;
const POLL_ERR_SECS: u64 = 60;
const POLL_RATE_LIMIT_SECS: u64 = 600;

fn ulog(msg: &str) {
    let line = format!(
        "{} guncelle: {msg}",
        chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z")
    );
    println!("{line}");
    if let Ok(meta) = fs::metadata(LOG_FILE) {
        if meta.len() > 1_048_576 {
            if let Ok(text) = fs::read_to_string(LOG_FILE) {
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(2000);
                let _ = fs::write(LOG_FILE, lines[start..].join("\n") + "\n");
            }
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

// ------------------------------------------------------------ HTTP istemcisi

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
    let (host, port, path, secure) = util::split_url(url).ok_or("adres geçersiz")?;
    if !secure {
        return Err("yalnız HTTPS destekleniyor".into());
    }
    let ips = tls::resolve_system(&host).await;
    if ips.is_empty() {
        return Err(format!("{host} çözümlenemedi"));
    }
    let mut last = String::from("bağlanılamadı");
    for ip in ips.into_iter().take(3) {
        match tls::tls_connect(ip, port, &host, 0, 0, Duration::from_secs(15), true, &["http/1.1"]).await {
            Ok(stream) => {
                return request_over(stream, &host, &path, etag, max_bytes, Duration::from_secs(120)).await;
            }
            Err(e) => last = e,
        }
    }
    Err(last)
}

fn find_proxy_port() -> Option<u16> {
    let rd = fs::read_dir("/home").ok()?;
    for e in rd.flatten() {
        let dir = e.path().join(".mebbypass");
        let Some(port) = fs::read_to_string(dir.join("port")).ok().and_then(|s| s.trim().parse::<u16>().ok()) else {
            continue;
        };
        let pid = fs::read_to_string(dir.join("mebbypass.pid"))
            .ok()
            .and_then(|s| s.trim().parse::<i32>().ok())
            .unwrap_or(0);
        if port > 0 && util::pid_alive(pid) {
            return Some(port);
        }
    }
    None
}

async fn http_get_via_proxy(
    url: &str,
    etag: Option<&str>,
    max_bytes: usize,
    proxy_port: u16,
) -> Result<HttpResult, String> {
    let (host, port, path, secure) = util::split_url(url).ok_or("adres geçersiz")?;
    let tcp = tokio::time::timeout(
        Duration::from_secs(10),
        tokio::net::TcpStream::connect(("127.0.0.1", proxy_port)),
    )
    .await
    .map_err(|_| "proxy bağlantısı zaman aşımı".to_string())?
    .map_err(|e| format!("proxy: {e}"))?;
    let mut tcp = tcp;
    let creq = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}\r\n\r\n");
    tcp.write_all(creq.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    while util::find_sub(&resp, b"\r\n\r\n").is_none() && resp.len() < 8192 {
        let n = tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut buf))
            .await
            .map_err(|_| "CONNECT zaman aşımı".to_string())?
            .map_err(|e| e.to_string())?;
        if n == 0 {
            return Err("proxy bağlantıyı kapattı".into());
        }
        resp.extend_from_slice(&buf[..n]);
    }
    let first = String::from_utf8_lossy(resp.split(|&b| b == b'\n').next().unwrap_or(b"")).to_string();
    if !first.contains(" 200") {
        return Err(format!("CONNECT yanıtı: {first:?}"));
    }
    if secure {
        let tls_s = tls::tls_on_stream(tcp, &host, true, &["http/1.1"], Duration::from_secs(15)).await?;
        request_over(tls_s, &host, &path, etag, max_bytes, Duration::from_secs(180)).await
    } else {
        request_over(tcp, &host, &path, etag, max_bytes, Duration::from_secs(120)).await
    }
}

/// Önce doğrudan dener; MEB gibi ağlarda engellenirse yerel mebbypass
/// proxy'si (şifreli tünel) üzerinden dener.
async fn http_get(url: &str, etag: Option<&str>, max_bytes: usize) -> Result<HttpResult, String> {
    let direct = http_get_direct(url, etag, max_bytes).await;
    let need_fallback = match &direct {
        Ok(r) => matches!(r.status, 403 | 451 | 503 | 0),
        Err(_) => true,
    };
    if need_fallback {
        if let Some(pp) = find_proxy_port() {
            match http_get_via_proxy(url, etag, max_bytes, pp).await {
                Ok(r) => return Ok(r),
                Err(e) => {
                    return match direct {
                        Ok(r) => Ok(r),
                        Err(d) => Err(format!("{d}; proxy: {e}")),
                    };
                }
            }
        }
    }
    direct
}

/// Yönlendirmeleri izleyen indirme (GitHub varlıkları objects'e 302 verir).
async fn download_follow(url: &str, max_bytes: usize) -> Result<HttpResult, String> {
    let mut cur = url.to_string();
    for _ in 0..6 {
        let r = http_get(&cur, None, max_bytes).await?;
        if matches!(r.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = r.header("location") {
                let loc = loc.trim();
                if loc.starts_with("http://") || loc.starts_with("https://") {
                    cur = loc.to_string();
                } else if let Some((host, _, _, _)) = util::split_url(&cur) {
                    cur = format!("https://{host}{loc}");
                } else {
                    break;
                }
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

struct AssetInfo {
    name: String,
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
    let raw = tag.trim().trim_start_matches(['v', 'V']).to_string();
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
            name: name.to_string(),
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

/// Atom akışından en son sürüm etiketini okur (API kotası kullanmaz).
async fn latest_tag_feed() -> Result<Option<String>, String> {
    let etag = read_etag();
    let res = http_get(FEED_URL, etag.as_deref(), 1 << 20).await?;
    if let Some(e) = res.header("etag") {
        if etag.as_deref() != Some(e) {
            write_etag(e);
        }
    }
    if res.status == 304 {
        // Akış değişmedi; son görülen sürüm etiketi hâlâ geçerli. Kurulum
        // önceki denemede başarısız olduysa (ör. paket henüz yüklenmemişti)
        // aynı sürüm yeniden denenir.
        return Ok(read_known_tag());
    }
    if res.status != 200 {
        return Err(format!("GitHub akışı HTTP {}", res.status));
    }
    let text = String::from_utf8_lossy(&res.body);
    let start = text.find("<entry>").unwrap_or(0);
    let sub = &text[start..];
    if let Some(i) = sub.find("/releases/tag/") {
        let rest = &sub[i + "/releases/tag/".len()..];
        let tag: String = rest
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-' || *c == '_')
            .collect();
        let tag = tag.trim_start_matches(['v', 'V']).trim().to_string();
        if !tag.is_empty() {
            write_known_tag(&tag);
            return Ok(Some(tag));
        }
    }
    Err("Atom akışında sürüm etiketi bulunamadı".into())
}

/// Yeni sürüm bulununca API'den varlık adresi/özetini almayı dener; API
/// kotası dolmuşsa None döner (adres ve .sha256 yan dosyasıyla devam edilir).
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

/// Bir kez denetler; `install` ve root ise indirip kurar.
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
    let rel = match try_api_asset(&feed_ver).await {
        Some(asset) => ReleaseInfo { version_raw: feed_ver.clone(), asset },
        None => ReleaseInfo {
            version_raw: feed_ver.clone(),
            asset: AssetInfo {
                name: format!("mebbypass_{feed_ver}-1_amd64.deb"),
                url: format!(
                    "https://github.com/bingoweb/mebbypass/releases/download/v{feed_ver}/mebbypass_{feed_ver}-1_amd64.deb"
                ),
                digest: None,
            },
        },
    };
    let mut sidecar_digest: Option<String> = None;
    if rel.asset.digest.is_none() {
        // Yayınla birlikte yüklenen .sha256 yan dosyası (API kotası gerekmez).
        let sha_url = format!("{}.sha256", rel.asset.url);
        if let Ok(r) = download_follow(&sha_url, 4096).await {
            if r.status == 200 {
                let txt = String::from_utf8_lossy(&r.body);
                if let Some(tok) = txt.split_whitespace().next() {
                    if tok.len() == 64 && tok.chars().all(|c| c.is_ascii_hexdigit()) {
                        sidecar_digest = Some(format!("sha256:{}", tok.to_ascii_lowercase()));
                    }
                }
            }
        }
    }
    let asset_digest = rel.asset.digest.clone().or(sidecar_digest);

    // İndir (GitHub varlık adresleri objects.githubusercontent.com'a yönlendirir).
    let dl = download_follow(&rel.asset.url, 64 << 20).await?;
    if dl.status != 200 {
        return Err(format!("paket indirilemedi: HTTP {}", dl.status));
    }
    if let Some(ref digest) = asset_digest {
        if let Some(expected) = digest.strip_prefix("sha256:") {
            let mut h = Sha256::new();
            h.update(&dl.body);
            let got: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
            if !got.eq_ignore_ascii_case(expected) {
                return Err(format!("SHA-256 uyuşmuyor: beklenen {expected}, gelen {got}"));
            }
            ulog("paket SHA-256 özeti doğrulandı");
        }
    } else {
        ulog("uyarı: GitHub varlık özeti yok; yalnız HTTPS + paket sürümü denetimi");
    }

    if !install || !is_root() {
        ulog(&format!(
            "güncelleme mevcut: v{} (kurulum için root gerekli)",
            rel.version_raw
        ));
        return Ok(UpdateCheck { new_version: Some(rel.version_raw), installed: false });
    }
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

    if !install {
        ulog(&format!(
            "güncelleme mevcut: v{} (kurulum için root gerekli)",
            rel.version_raw
        ));
        let _ = fs::remove_file(&tmp_path);
        return Ok(UpdateCheck { new_version: Some(rel.version_raw), installed: false });
    }
    if !is_root() {
        ulog("güncelleme bulundu ama kurulum için root yetkisi yok");
        let _ = fs::remove_file(&tmp_path);
        return Ok(UpdateCheck { new_version: Some(rel.version_raw), installed: false });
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
                })
                .unwrap_or(gid);
            return Some((name, group, home));
        }
    }
    None
}

fn read_environ(pid: i32) -> HashMap<String, String> {
    let mut out = HashMap::new();
    if let Ok(bytes) = fs::read(format!("/proc/{pid}/environ")) {
        for part in bytes.split(|&b| b == 0) {
            if let Ok(s) = std::str::from_utf8(part) {
                if let Some((k, v)) = s.split_once('=') {
                    out.insert(k.to_string(), v.to_string());
                }
            }
        }
    }
    out
}

fn find_running_proxy() -> Option<ProxyProc> {
    let rd = fs::read_dir("/proc").ok()?;
    for e in rd.flatten() {
        let Some(pid) = e.file_name().to_str().and_then(|s| s.parse::<i32>().ok()) else { continue };
        let Ok(cmd_bytes) = fs::read(format!("/proc/{pid}/cmdline")) else { continue };
        let cmd = String::from_utf8_lossy(&cmd_bytes).replace('\0', " ");
        if !cmd.contains("/usr/bin/mebbypass") || !cmd.contains("--sistem") {
            continue;
        }
        if cmd.contains("--bekci") || cmd.contains("guncelle") || cmd.contains("--gui") {
            continue;
        }
        let uid = match fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()) {
            Ok(u) => u,
            Err(_) => continue,
        };
        let env = read_environ(pid);
        let (pname, pgroup, phome) = passwd_info(uid).unwrap_or_else(|| {
            (format!("{uid}"), format!("{uid}"), format!("/home/{uid}"))
        });
        let user = env.get("USER").cloned().unwrap_or(pname);
        let home = env.get("HOME").cloned().unwrap_or(phome);
        let group = if pgroup == uid.to_string() { uid.to_string() } else { pgroup };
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
            Ok(u) => u,
            Err(_) => continue,
        };
        let (user, group, home) = passwd_info(uid)?;
        return Some(ProxyProc { pid: 0, uid, user, group, home });
    }
    None
}

/// systemd-run ile proxy'yi kullanıcı oturumunda ayrı bir birim olarak başlatır.
fn start_proxy_process(p: &ProxyProc) -> bool {
    let _ = Command::new("systemctl").args(["stop", "mebbypass-proxy.service"]).output();
    let _ = Command::new("systemctl").args(["reset-failed", "mebbypass-proxy.service"]).output();
    let xdg = format!("/run/user/{}", p.uid);
    let dbus = format!("unix:path=/run/user/{}/bus", p.uid);
    let mut cmd = Command::new("systemd-run");
    cmd.args(["--quiet", "--collect", "--unit=mebbypass-proxy"])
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
    let res = cmd.arg("/usr/bin/mebbypass").arg("--sistem").output();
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
                "uyarı: systemd-run başarısız ({}); proxy bir sonraki açılışta yeni sürümle başlar",
                String::from_utf8_lossy(&o.stderr).trim()
            ));
            false
        }
        Err(e) => {
            ulog(&format!(
                "uyarı: systemd-run çalıştırılamadı ({e}); proxy bir sonraki açılışta yeni sürümle başlar"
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
                tokio::time::sleep(Duration::from_secs(POLL_OK_SECS)).await;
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

/// `mebbypass --guncelle` için tek seferlik denetim.
pub async fn run_cli() -> i32 {
    match check_once(true).await {
        Ok(u) => match u.new_version {
            Some(v) if u.installed => {
                println!("mebbypass v{v} güncellendi.");
                0
            }
            Some(v) => {
                println!("Yeni sürüm var: v{v}. Kurmak için: sudo mebbypass --guncelle");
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
