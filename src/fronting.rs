//! Alan adı önleme (fronting) + yerel sertifika otoritesi + Cloudflare
//! engelli siteler için Worker fetch kipi (yerel TLS sonlandırma, HTTP/1.1).

use std::collections::HashMap;
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::Command;
use std::sync::{Arc, LazyLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::ServerConfig;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::server::TlsStream;
use tokio_rustls::TlsAcceptor;

use crate::tls;
use crate::tunnel;
use crate::util::{self, find_sub, is_domain_blocked_page, TtlMap, BUF_SIZE};

pub const PROBE_TIMEOUT: Duration = Duration::from_secs(5);
pub const DECIDE_TTL: Duration = Duration::from_secs(600);
pub const DIRECT_TTL: Duration = Duration::from_secs(300);
pub const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const HEAD_TIMEOUT: Duration = Duration::from_secs(30);
const SEND_TIMEOUT: Duration = Duration::from_secs(60);

/// Ağ geçidinin TLS incelemesinden muaf tuttuğu bilinen SNI'lar.
pub const FRONT_SNIS: &[&str] = &["api.whatsapp.net", "whatsapp.com", "wa.me"];

#[derive(Clone, Debug)]
pub struct Decision {
    pub mode: &'static str, // "direct" | "front"
    pub sni: String,
    pub ip: Option<IpAddr>,
    pub blocked: bool,
}

impl Default for Decision {
    fn default() -> Self {
        Self { mode: "direct", sni: String::new(), ip: None, blocked: false }
    }
}

static DECISIONS: TtlMap<Decision> = TtlMap::new();
static CTX_CACHE: LazyLock<std::sync::Mutex<HashMap<String, Arc<ServerConfig>>>> =
    LazyLock::new(|| std::sync::Mutex::new(HashMap::new()));
static CA_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
static LEAF_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

// ------------------------------------------------------------ sertifikalar

pub fn ca_dir() -> PathBuf {
    util::state_dir().join("ca")
}
pub fn ca_key_path() -> PathBuf {
    ca_dir().join("ca.key")
}
pub fn ca_crt_path() -> PathBuf {
    ca_dir().join("ca.crt")
}
fn leaf_dir() -> PathBuf {
    ca_dir().join("certs")
}

pub fn ensure_ca() -> Result<(), String> {
    let _g = CA_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    ensure_ca_inner()
}

fn ensure_ca_inner() -> Result<(), String> {
    ensure_ca_at(&ca_dir(), None)
}

fn chown_path(path: &Path, uid: u32, gid: u32) {
    if let Ok(c) = std::ffi::CString::new(path.to_string_lossy().as_bytes()) {
        unsafe {
            libc::chown(c.as_ptr(), uid, gid);
        }
    }
}

/// Belirtilen dizinde CA yoksa üretir; `owner` verilmişse (root çağrısı)
/// oluşturulan dizin ve dosyaların sahibi o kullanıcıya verilir.
fn ensure_ca_at(dir: &Path, owner: Option<(u32, u32)>) -> Result<(), String> {
    let key_p = dir.join("ca.key");
    let crt_p = dir.join("ca.crt");
    if key_p.exists() && crt_p.exists() {
        return Ok(());
    }
    fs::create_dir_all(dir).map_err(|e| format!("CA dizini: {e}"))?;
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
    let key = rcgen::KeyPair::generate().map_err(|e| format!("CA anahtarı: {e}"))?;
    let mut params = rcgen::CertificateParams::new(Vec::new()).map_err(|e| e.to_string())?;
    params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Constrained(0));
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::KeyCertSign,
        rcgen::KeyUsagePurpose::CrlSign,
    ];
    params
        .distinguished_name
        .push(rcgen::DnType::OrganizationName, "mebbypass");
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, "mebbypass Yerel Sertifika Otoritesi");
    params.not_before = rcgen::date_time_ymd(2024, 1, 1);
    params.not_after = rcgen::date_time_ymd(2035, 1, 1);
    let cert = params.self_signed(&key).map_err(|e| format!("CA sertifikası: {e}"))?;
    let tmp_key = key_p.with_extension("key.tmp");
    let tmp_crt = crt_p.with_extension("crt.tmp");
    util::write_secret(&tmp_key, key.serialize_pem().as_bytes()).map_err(|e| e.to_string())?;
    fs::write(&tmp_crt, cert.pem()).map_err(|e| e.to_string())?;
    let _ = fs::set_permissions(&tmp_crt, fs::Permissions::from_mode(0o644));
    fs::rename(&tmp_key, &key_p).map_err(|e| e.to_string())?;
    fs::rename(&tmp_crt, &crt_p).map_err(|e| e.to_string())?;
    if let Some((uid, gid)) = owner {
        if let Some(state) = dir.parent() {
            chown_path(state, uid, gid);
        }
        chown_path(dir, uid, gid);
        chown_path(&key_p, uid, gid);
        chown_path(&crt_p, uid, gid);
    }
    util::log(&format!("yerel sertifika otoritesi oluşturuldu: {}", crt_p.display()));
    Ok(())
}

struct PasswdUser {
    name: String,
    uid: u32,
    gid: u32,
    home: PathBuf,
}

fn real_home_users() -> Vec<PasswdUser> {
    let mut out = Vec::new();
    let Ok(text) = fs::read_to_string("/etc/passwd") else { return out };
    for line in text.lines() {
        let f: Vec<&str> = line.split(':').collect();
        if f.len() < 7 {
            continue;
        }
        let (Ok(uid), Ok(gid)) = (f[2].parse::<u32>(), f[3].parse::<u32>()) else { continue };
        if uid < 1000 || uid == 65534 {
            continue;
        }
        let name = f[0].to_string();
        let home = PathBuf::from(f[5]);
        if !home.starts_with("/home") || !home.is_dir() {
            continue;
        }
        if !name.chars().enumerate().all(|(i, c)| {
            (i == 0 && (c.is_ascii_lowercase() || c == '_'))
                || c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || c == '_'
                || c == '-'
        }) {
            continue;
        }
        // Ev dizini sembolik bağlantıysa dokunma.
        if fs::symlink_metadata(&home).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
            continue;
        }
        out.push(PasswdUser { name, uid, gid, home });
    }
    out
}

fn ca_for_user(u: &PasswdUser) -> Result<PathBuf, String> {
    let dir = u.home.join(".mebbypass/ca");
    ensure_ca_at(&dir, Some((u.uid, u.gid)))?;
    Ok(dir.join("ca.crt"))
}

/// Yerel CA'yı her kullanıcı için üretip sistem, Firefox ve NSS güvenine ekler.
pub fn install_trust_all_users() -> bool {
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let users = real_home_users();
    let certs_dir = Path::new("/usr/local/share/ca-certificates");
    let _ = fs::create_dir_all(certs_dir);
    let mut installed: Vec<String> = Vec::new();
    let mut per_user: Vec<(PasswdUser, PathBuf)> = Vec::new();
    for u in users {
        match ca_for_user(&u) {
            Ok(ca) => {
                let dst = certs_dir.join(format!("mebbypass-ca-{}.crt", u.name));
                if let Ok(data) = fs::read(&ca) {
                    if fs::write(&dst, data).is_ok() {
                        use std::os::unix::fs::PermissionsExt;
                        let _ = fs::set_permissions(&dst, fs::Permissions::from_mode(0o644));
                        installed.push(dst.to_string_lossy().to_string());
                    }
                }
                per_user.push((u, ca));
            }
            Err(e) => util::log(&format!("CA üretilemedi ({}): {e}", u.name)),
        }
    }
    if !installed.is_empty() {
        let _ = Command::new("update-ca-certificates").output();
    }
    // Firefox politikası: bilinen tüm mebbypass CA'ları + sıfır sızıntı tercihleri.
    let mut ca_list: Vec<String> = fs::read_dir(certs_dir)
        .ok()
        .into_iter()
        .flatten()
        .flatten()
        .filter_map(|e| {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("mebbypass-ca-") && n.ends_with(".crt") {
                Some(format!("{}/{}", certs_dir.display(), n))
            } else {
                None
            }
        })
        .collect();
    ca_list.sort();
    if ca_list.is_empty() {
        // Kurulu CA yoksa mevcut kullanıcının CA'sını listele.
        let ca = ca_crt_path();
        if ca.exists() {
            ca_list.push(ca.to_string_lossy().to_string());
        }
    }
    let policy = serde_json::json!({
        "policies": {
            "Certificates": { "Install": ca_list },
            "DNSOverHTTPS": { "Enabled": false },
            "Preferences": {
                "media.peerconnection.enabled": false,
                "media.peerconnection.turn.disable": true,
                "media.peerconnection.ice.proxy_only": true,
                "network.proxy.failover_direct": false,
                "network.http.http3.enable": false,
                "network.trr.mode": 5,
                "network.dns.disablePrefetch": true,
                "network.dns.disablePrefetchFromHTTPS": true,
                "network.prefetch-next": false,
                "network.predictor.enabled": false,
                "network.http.speculative-parallel-limit": 0,
                "browser.urlbar.speculativeConnect.enabled": false,
                "network.captive-portal-service.enabled": false,
                "network.connectivity-service.enabled": false
            }
        }
    })
    .to_string()
        + "\n";
    for d in ["/etc/firefox-esr/policies", "/etc/firefox/policies"] {
        let _ = fs::create_dir_all(d);
        let _ = fs::write(format!("{d}/policies.json"), &policy);
    }
    for (u, ca) in per_user {
        let db = u.home.join(".pki/nssdb");
        if db.is_dir() {
            let db_s = db.to_string_lossy().to_string();
            let _ = Command::new("certutil")
                .args(["-d", &format!("sql:{db_s}"), "-A", "-t", "C,,", "-n", "mebbypass", "-i"])
                .arg(&ca)
                .output();
            chown_db(&db_s);
        }
    }
    true
}

/// CA özel anahtarını yükler; eski SEC1 (EC PRIVATE KEY) biçimindeyse
/// openssl ile PKCS#8'e çevirir (rcgen PKCS#8 bekler).
fn load_ca_key() -> Result<rcgen::KeyPair, String> {
    let pem = fs::read_to_string(ca_key_path()).map_err(|e| e.to_string())?;
    if let Ok(k) = rcgen::KeyPair::from_pem(&pem) {
        return Ok(k);
    }
    let tmp = ca_dir().join("ca.key.pk8.tmp");
    let out = Command::new("openssl")
        .args(["pkey", "-in"])
        .arg(ca_key_path())
        .arg("-out")
        .arg(&tmp)
        .output();
    if let Ok(o) = out {
        if o.status.success() && tmp.exists() {
            if let Ok(p2) = fs::read_to_string(&tmp) {
                if let Ok(k) = rcgen::KeyPair::from_pem(&p2) {
                    let _ = fs::rename(&tmp, ca_key_path());
                    use std::os::unix::fs::PermissionsExt;
                    let _ = fs::set_permissions(ca_key_path(), fs::Permissions::from_mode(0o600));
                    util::log("CA anahtarı PKCS#8 biçimine çevrildi");
                    return Ok(k);
                }
            }
        }
    }
    let _ = fs::remove_file(&tmp);
    Err("CA anahtarı okunamadı (SEC1 biçimi çevrilemedi)".into())
}

fn safe_host(host: &str) -> String {
    if !host.is_empty() && host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-') {
        host.to_string()
    } else {
        "localhost".to_string()
    }
}

/// host için CA ile imzalı yaprak sertifika: (crt, key) yolları.
/// Sertifika üretimi (anahtar oluşturma, imzalama) engelleyici iş parçacığında yapılır.
pub async fn leaf_for(host: &str) -> Result<(PathBuf, PathBuf), String> {
    let host_owned = host.to_string();
    tokio::task::spawn_blocking(move || leaf_for_sync(&host_owned))
        .await
        .map_err(|e| format!("sertifika görevi: {e}"))?
}

fn leaf_for_sync(host: &str) -> Result<(PathBuf, PathBuf), String> {
    let base = hex_sha256_short(host.as_bytes());
    let crt_path = leaf_dir().join(format!("{base}.crt"));
    let key_path = leaf_dir().join(format!("{base}.key"));
    let _g = LEAF_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let key_pem_ok = fs::read_to_string(&key_path)
        .map(|k| k.starts_with("-----BEGIN PRIVATE KEY-----"))
        .unwrap_or(false);
    let fresh = crt_path.exists()
        && key_path.exists()
        && key_pem_ok
        && fs::metadata(&crt_path).and_then(|m| m.modified()).ok()
            >= fs::metadata(ca_crt_path()).and_then(|m| m.modified()).ok();
    if fresh {
        return Ok((crt_path, key_path));
    }
    ensure_ca_inner()?;
    fs::create_dir_all(leaf_dir()).map_err(|e| e.to_string())?;
    let ca_pem = fs::read_to_string(ca_crt_path()).map_err(|e| e.to_string())?;
    let ca_key = load_ca_key()?;
    let issuer = rcgen::Issuer::from_ca_cert_pem(&ca_pem, ca_key)
        .map_err(|e| format!("CA sertifikası okunamadı: {e}"))?;
    let sh = safe_host(host);
    let leaf_key = rcgen::KeyPair::generate().map_err(|e| format!("yaprak anahtar: {e}"))?;
    let mut params = rcgen::CertificateParams::new(vec![sh.clone()]).map_err(|e| e.to_string())?;
    params.distinguished_name.push(rcgen::DnType::CommonName, sh);
    params.is_ca = rcgen::IsCa::NoCa;
    params.key_usages = vec![
        rcgen::KeyUsagePurpose::DigitalSignature,
        rcgen::KeyUsagePurpose::KeyEncipherment,
    ];
    params.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    use chrono::Datelike;
    let nb = chrono::Utc::now() - chrono::Duration::days(1);
    let na = chrono::Utc::now() + chrono::Duration::days(397);
    params.not_before = rcgen::date_time_ymd(nb.year(), nb.month() as u8, nb.day() as u8);
    params.not_after = rcgen::date_time_ymd(na.year(), na.month() as u8, na.day() as u8);
    let cert = params
        .signed_by(&leaf_key, &issuer)
        .map_err(|e| format!("yaprak sertifika ({host}): {e}"))?;
    util::write_secret(&key_path, leaf_key.serialize_pem().as_bytes()).map_err(|e| e.to_string())?;
    fs::write(&crt_path, cert.pem()).map_err(|e| e.to_string())?;
    Ok((crt_path, key_path))
}

fn hex_sha256_short(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    let full: String = h.finalize().iter().map(|b| format!("{b:02x}")).collect();
    full[..32].to_string()
}

pub async fn server_context(host: &str) -> Result<Arc<ServerConfig>, String> {
    {
        let g = CTX_CACHE.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(c) = g.get(host) {
            return Ok(c.clone());
        }
    }
    let (crt, key) = leaf_for(host).await?;
    tls::ensure_provider();
    let certs: Vec<CertificateDer<'static>> = rustls_pemfile::certs(&mut std::io::BufReader::new(
        fs::File::open(&crt).map_err(|e| e.to_string())?,
    ))
    .collect::<Result<_, _>>()
    .map_err(|e| e.to_string())?;
    let key_der: PrivateKeyDer<'static> = rustls_pemfile::private_key(&mut std::io::BufReader::new(
        fs::File::open(&key).map_err(|e| e.to_string())?,
    ))
    .map_err(|e| e.to_string())?
    .ok_or("yaprak anahtar okunamadı")?;
    let mut cfg = ServerConfig::builder_with_provider(tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("sunucu TLS: {e}"))?
        .with_no_client_auth()
        .with_single_cert(certs, key_der)
        .map_err(|e| format!("sunucu TLS: {e}"))?;
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let arc = Arc::new(cfg);
    let mut g = CTX_CACHE.lock().unwrap_or_else(|e| e.into_inner());
    if g.len() >= 512 && !g.contains_key(host) {
        g.clear();
    }
    g.insert(host.to_string(), arc.clone());
    Ok(arc)
}

// ------------------------------------------------------------ güven kayıtları

fn chown_db(db: &str) {
    let parts: Vec<&str> = db.split('/').collect();
    if parts.len() < 4 || parts[1] != "home" {
        return;
    }
    let user = parts[2];
    if !user
        .chars()
        .enumerate()
        .all(|(i, c)| (i == 0 && (c.is_ascii_lowercase() || c == '_')) || c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_' || c == '-')
    {
        return;
    }
    // Sembolik bağlantılar reddedilir; -hR bağlantıların kendisine dokunur, hedefine değil.
    let db_path = Path::new(db);
    let Ok(md) = fs::symlink_metadata(db_path) else { return };
    if !md.is_dir() || md.file_type().is_symlink() {
        return;
    }
    if let Some(parent) = db_path.parent() {
        match fs::symlink_metadata(parent) {
            Ok(m) if m.is_dir() && !m.file_type().is_symlink() => {}
            _ => return,
        }
    }
    let _ = Command::new("chown")
        .args(["-hR", &format!("{user}:{user}"), db])
        .output();
}

pub fn install_trust_if_root() -> bool {
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    install_trust_all_users()
}

pub fn uninstall_trust_if_root() -> bool {
    if unsafe { libc::geteuid() } != 0 {
        return false;
    }
    let mut removed = false;
    let certs_dir = Path::new("/usr/local/share/ca-certificates");
    if let Ok(rd) = fs::read_dir(certs_dir) {
        for e in rd.flatten() {
            let n = e.file_name().to_string_lossy().to_string();
            if n.starts_with("mebbypass-ca") && n.ends_with(".crt") {
                if fs::remove_file(e.path()).is_ok() {
                    removed = true;
                }
            }
        }
    }
    if removed {
        let _ = Command::new("update-ca-certificates").output();
    }
    for d in ["/etc/firefox-esr/policies", "/etc/firefox/policies"] {
        let p = format!("{d}/policies.json");
        if let Ok(txt) = fs::read_to_string(&p) {
            if txt.contains("mebbypass-ca") {
                let _ = fs::remove_file(&p);
                removed = true;
            }
        }
    }
    for u in real_home_users() {
        let db = u.home.join(".pki/nssdb");
        if db.is_dir() {
            let db_s = db.to_string_lossy().to_string();
            let _ = Command::new("certutil")
                .args(["-d", &format!("sql:{db_s}"), "-D", "-n", "mebbypass"])
                .output();
            chown_db(&db_s);
        }
    }
    removed
}

/// Bu süreç için CA'yı hazırlar (kullanıcı başına; postinst da çağırır).
pub fn ensure_ca_for_current_user() -> Result<(), String> {
    ensure_ca()
}

// ------------------------------------------------------------- karar

async fn direct_blocked(ip: IpAddr, host: &str) -> bool {
    match tls::probe_http(ip, host, host, PROBE_TIMEOUT).await {
        Ok((status, body, _, _)) => is_domain_blocked_page(status, &body),
        Err(_) => false,
    }
}

async fn front_works(ip: IpAddr, host: &str, sni: &str) -> bool {
    match tls::probe_http(ip, sni, host, PROBE_TIMEOUT).await {
        Ok((status, body, issuer, _)) => {
            if issuer.to_uppercase().contains("MEB") {
                return false; // MEB araya girdi: bu SNI muaf değil
            }
            if status == 0 || status == 421 {
                return false;
            }
            !is_domain_blocked_page(status, &body)
        }
        Err(_) => false,
    }
}

/// host için yol kararı. Önbellekli; hata durumunda her zaman direct.
pub async fn decide(host: &str, ips: &[IpAddr]) -> Decision {
    if host.is_empty() || ips.is_empty() {
        return Decision::default();
    }
    let hl = host.to_ascii_lowercase();
    if hl == "localhost" || hl.ends_with(".local") || hl.ends_with(".lan") {
        return Decision::default();
    }
    if hl.chars().all(|c| c.is_ascii_digit() || c == '.' || c == ':') {
        return Decision::default();
    }
    if let Some(hit) = DECISIONS.get(host) {
        return hit;
    }
    let mut res = Decision::default();
    let mut ttl = DIRECT_TTL;
    let probe_ips = &ips[..ips.len().min(3)];
    let mut blocked = false;
    for ip in probe_ips {
        if direct_blocked(*ip, host).await {
            blocked = true;
            break;
        }
    }
    if blocked {
        ttl = DECIDE_TTL;
        let mut found = false;
        'outer: for sni in FRONT_SNIS {
            for ip in probe_ips {
                if front_works(*ip, host, sni).await {
                    res = Decision { mode: "front", sni: sni.to_string(), ip: Some(*ip), blocked: false };
                    found = true;
                    util::log(&format!(
                        "alan adı önleme: {host} engelli -> SNI {sni}, IP {ip}"
                    ));
                    break 'outer;
                }
            }
        }
        if !found {
            ttl = Duration::from_secs(120);
            res = Decision { mode: "direct", sni: String::new(), ip: None, blocked: true };
            util::log(&format!("alan adı önleme: {host} engelli, uygun ön yüz SNI yok"));
        }
    }
    DECISIONS.set(host, res.clone(), ttl);
    res
}

// ------------------------------------------------------------- HTTP bağlantısı

pub struct HttpConn<S> {
    pub stream: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + AsyncWrite + Unpin> HttpConn<S> {
    pub fn new(stream: S) -> Self {
        Self { stream, buf: Vec::new() }
    }
    pub async fn send(&mut self, data: &[u8]) -> Result<(), String> {
        tokio::time::timeout(SEND_TIMEOUT, async {
            self.stream.write_all(data).await.map_err(|e| format!("yazma: {e}"))?;
            self.stream.flush().await.map_err(|e| format!("flush: {e}"))
        })
        .await
        .map_err(|_| "yazma zaman aşımı".to_string())?
    }
    pub async fn read_until(&mut self, marker: &[u8], limit: usize) -> Result<Vec<u8>, String> {
        tokio::time::timeout(HEAD_TIMEOUT, async {
            loop {
                if let Some(i) = find_sub(&self.buf, marker) {
                    let end = i + marker.len();
                    return Ok(self.buf.drain(..end).collect());
                }
                if self.buf.len() > limit {
                    return Err("başlık çok büyük".into());
                }
                let mut tmp = [0u8; BUF_SIZE];
                let n = self.stream.read(&mut tmp).await.map_err(|e| e.to_string())?;
                if n == 0 {
                    return Err("EOF".into());
                }
                self.buf.extend_from_slice(&tmp[..n]);
            }
        })
        .await
        .map_err(|_| "başlık okuma zaman aşımı".to_string())?
    }
    pub async fn read_some(&mut self, n: usize) -> Result<Vec<u8>, String> {
        if !self.buf.is_empty() {
            let take = n.min(self.buf.len());
            return Ok(self.buf.drain(..take).collect());
        }
        let mut tmp = vec![0u8; n.min(BUF_SIZE).max(1)];
        let k = tokio::time::timeout(IDLE_TIMEOUT, self.stream.read(&mut tmp))
            .await
            .map_err(|_| "okuma zaman aşımı".to_string())?
            .map_err(|e| e.to_string())?;
        if k == 0 {
            return Err("EOF".into());
        }
        tmp.truncate(k);
        Ok(tmp)
    }
    pub fn take_buffered(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

async fn open_upstream(ips: &[IpAddr], sni: &str) -> Result<HttpConn<tokio_rustls::client::TlsStream<tls::FragStream<TcpStream>>>, String> {
    let mut last = String::from("ön yüz bağlantısı kurulamadı");
    for ip in ips {
        if tls::is_forbidden_ip(*ip) {
            last = "hedef adres özel/ayrılmış ağda".to_string();
            continue;
        }
        match tls::tls_connect(*ip, 443, sni, 0, 0, Duration::from_secs(10), true, &["http/1.1"]).await {
            Ok(t) => return Ok(HttpConn::new(t)),
            Err(e) => last = e,
        }
    }
    Err(format!("ön yüz bağlantısı kurulamadı: {last}"))
}

fn parse_header_lines(lines: &[&[u8]]) -> Vec<(Vec<u8>, Vec<u8>)> {
    let mut out = Vec::new();
    for line in lines {
        if let Some(i) = line.iter().position(|&b| b == b':') {
            let k = line[..i].trim_ascii().to_ascii_lowercase();
            let v = line[i + 1..].trim_ascii().to_vec();
            out.push((k, v));
        }
    }
    out
}

fn header_get<'a>(hdrs: &'a [(Vec<u8>, Vec<u8>)], name: &[u8]) -> Option<&'a [u8]> {
    hdrs.iter().find(|(k, _)| k.as_slice() == name).map(|(_, v)| v.as_slice())
}

fn strip_proxy_headers<'a>(lines: &[&'a [u8]]) -> Vec<&'a [u8]> {
    lines
        .iter()
        .filter(|l| {
            let low = l.to_ascii_lowercase();
            !low.starts_with(b"proxy-connection:") && !low.starts_with(b"proxy-authorization:")
        })
        .copied()
        .collect()
}

async fn forward_chunked<R, W>(reader: &mut HttpConn<R>, writer: &mut HttpConn<W>) -> Result<(), String>
where
    R: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    loop {
        let line = reader.read_until(b"\r\n", 8192).await?;
        writer.send(&line).await?;
        let size_txt = line.split(|&b| b == b';').next().unwrap_or(b"");
        let s = std::str::from_utf8(size_txt).map_err(|_| "bozuk chunk boyu")?.trim();
        let size = usize::from_str_radix(s, 16).map_err(|_| "bozuk chunk boyu".to_string())?;
        if size == 0 {
            loop {
                let tr = reader.read_until(b"\r\n", 8192).await?;
                writer.send(&tr).await?;
                if tr == b"\r\n" {
                    return Ok(());
                }
            }
        }
        let mut remaining = size.checked_add(2).ok_or("chunk boyu çok büyük")?;
        while remaining > 0 {
            let part = reader.read_some(remaining.min(BUF_SIZE)).await?;
            writer.send(&part).await?;
            remaining -= part.len();
        }
    }
}

async fn relay_body_from_client<R, W>(
    reader: &mut HttpConn<R>,
    up: &mut HttpConn<W>,
    chunked: bool,
    clen: usize,
) -> Result<(), String>
where
    R: AsyncRead + AsyncWrite + Unpin,
    W: AsyncRead + AsyncWrite + Unpin,
{
    if chunked {
        forward_chunked(reader, up).await
    } else if clen > 0 {
        let mut remaining = clen;
        while remaining > 0 {
            let part = reader.read_some(remaining.min(BUF_SIZE)).await?;
            up.send(&part).await?;
            remaining -= part.len();
        }
        Ok(())
    } else {
        Ok(())
    }
}

async fn raw_bridge<A, B>(a: &mut HttpConn<A>, abuf: Vec<u8>, b: &mut HttpConn<B>, bbuf: Vec<u8>)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    if !abuf.is_empty() {
        if b.send(&abuf).await.is_err() {
            return;
        }
    }
    if !bbuf.is_empty() {
        if a.send(&bbuf).await.is_err() {
            return;
        }
    }
    let _ = tokio::io::copy_bidirectional(&mut a.stream, &mut b.stream).await;
}

async fn accept_client<S>(client: S, host: &str) -> Option<HttpConn<TlsStream<S>>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let ctx = match server_context(host).await {
        Ok(c) => c,
        Err(e) => {
            util::log(&format!("alan adı önleme: sertifika sorunu ({host}): {e}"));
            return None;
        }
    };
    let acceptor = TlsAcceptor::from(ctx);
    match tokio::time::timeout(Duration::from_secs(20), acceptor.accept(client)).await {
        Ok(Ok(t)) => Some(HttpConn::new(t)),
        Ok(Err(e)) => {
            util::log(&format!("alan adı önleme: tarayıcı TLS'i kurulamadı ({host}): {e}"));
            None
        }
        Err(_) => {
            util::log(&format!("alan adı önleme: tarayıcı TLS'i zaman aşımı ({host})"));
            None
        }
    }
}

struct ReqHead {
    method: Vec<u8>,
    target: Vec<u8>,
    version: Vec<u8>,
    lines: Vec<Vec<u8>>,
}

fn parse_req_head(head: &[u8]) -> Option<ReqHead> {
    let text = head.strip_suffix(b"\r\n\r\n")?;
    let lines: Vec<Vec<u8>> = text
        .split(|&b| b == b'\n')
        .map(|l| l.strip_suffix(b"\r").unwrap_or(l).to_vec())
        .collect();
    if lines.is_empty() || lines[0].is_empty() || lines.len() > 256 {
        return None;
    }
    let first = &lines[0];
    if first.len() > 8192 {
        return None;
    }
    let mut parts = first.splitn(3, |&b| b == b' ');
    let method = parts.next()?.to_vec();
    let target = parts.next()?.to_vec();
    let version = parts.next()?.to_vec();
    if method.is_empty()
        || target.is_empty()
        || target.len() > 8192
        || !method.iter().all(|b| b.is_ascii_uppercase() || *b == b'-')
        || !matches!(version.as_slice(), b"HTTP/1.1" | b"HTTP/1.0")
        || target.iter().any(|b| *b < 0x20 || *b == 0x7f)
    {
        return None;
    }
    for l in &lines[1..] {
        if l.starts_with(b" ") || l.starts_with(b"\t") {
            return None;
        }
    }
    Some(ReqHead { method, target, version, lines })
}

/// İstek başlıklarında TE + CL birleşimi ya da çelişkili Content-Length
/// değerleri istek kaçakçılığına yol açar; reddedilir.
fn request_smuggling(hdrs: &[(Vec<u8>, Vec<u8>)]) -> bool {
    let te = hdrs.iter().any(|(k, _)| k.as_slice() == b"transfer-encoding");
    let cls: Vec<&[u8]> = hdrs
        .iter()
        .filter(|(k, _)| k.as_slice() == b"content-length")
        .map(|(_, v)| v.as_slice())
        .collect();
    if te && !cls.is_empty() {
        return true;
    }
    if cls.len() > 1 && cls.iter().any(|v| *v != cls[0]) {
        return true;
    }
    if let Some(v) = cls.first() {
        if !v.iter().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

/// Yanıt başlığı satırlarındaki kontrol karakterlerini (CR/LF) temizler.
fn header_sanitized(k: &str, v: &str) -> Option<String> {
    if k.is_empty()
        || k.len() > 256
        || v.len() > 8192
        || !k.bytes().all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
        || k.bytes().chain(v.bytes()).any(|b| b < 0x20 && b != b'\t' || b == 0x7f)
    {
        return None;
    }
    Some(format!("{k}: {v}\r\n"))
}

/// CONNECT 200 döndükten sonra: tarayıcı TLS'ini yerel sertifikayla sonlandır,
/// HTTP/1.1 isteklerini ön yüz SNI'sıyla (fronting) aktar.
pub async fn serve_fronted(client: TcpStream, host: &str, ips: &[IpAddr], sni_name: &str) {
    let Some(mut ctls) = accept_client(client, host).await else { return };
    let mut up: Option<HttpConn<tokio_rustls::client::TlsStream<tls::FragStream<TcpStream>>>> = None;
    loop {
        let head = match ctls.read_until(b"\r\n\r\n", 65536).await {
            Ok(h) => h,
            Err(_) => break,
        };
        let Some(req) = parse_req_head(&head) else { break };
        let lines = &req.lines;
        let hdr_slices: Vec<&[u8]> = lines[1..].iter().map(|l| l.as_slice()).collect();
        let hdrs = parse_header_lines(&hdr_slices);
        if request_smuggling(&hdrs) {
            let _ = ctls
                .send(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            break;
        }
        let keep_lines = strip_proxy_headers(&hdr_slices);
        let conn_txt = header_get(&hdrs, b"connection").map(|v| v.to_ascii_lowercase()).unwrap_or_default();
        let mut client_close = String::from_utf8_lossy(&conn_txt).contains("close")
            || (req.version == b"HTTP/1.0" && !String::from_utf8_lossy(&conn_txt).contains("keep-alive"));
        let te = header_get(&hdrs, b"transfer-encoding").map(|v| v.to_ascii_lowercase()).unwrap_or_default();
        let req_chunked = String::from_utf8_lossy(&te).contains("chunked");
        let clen = header_get(&hdrs, b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        let expect_cont = header_get(&hdrs, b"expect")
            .map(|v| String::from_utf8_lossy(v).to_ascii_lowercase().contains("100-continue"))
            .unwrap_or(false);
        let has_body = req_chunked || clen > 0;

        if up.is_none() {
            match open_upstream(ips, sni_name).await {
                Ok(u) => up = Some(u),
                Err(e) => {
                    util::log(&format!("alan adı önleme: üst bağlantı yok ({host}): {e}"));
                    let _ = ctls
                        .send(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                        .await;
                    break;
                }
            }
        }
        let upc = up.as_mut().unwrap();
        let mut req_head = Vec::new();
        req_head.extend_from_slice(&lines[0]);
        for l in &keep_lines {
            req_head.extend_from_slice(b"\r\n");
            req_head.extend_from_slice(l);
        }
        req_head.extend_from_slice(b"\r\n\r\n");

        // Expect: 100-continue'da üst sunucu 100 yerine doğrudan nihai yanıt
        // döndürürse o yanıt burada tüketilir; aşağıdaki başlık okuması onu
        // ikinci kez beklemeden kullanır.
        let mut preloaded: Option<Vec<u8>> = None;
        let send_res: Result<(), String> = async {
            if expect_cont {
                upc.send(&req_head).await?;
                let ih = upc.read_until(b"\r\n\r\n", 65536).await?;
                let first = ih.split(|&b| b == b'\n').next().unwrap_or(b"");
                let code = String::from_utf8_lossy(first)
                    .split_whitespace()
                    .nth(1)
                    .and_then(|s| s.parse::<u16>().ok())
                    .unwrap_or(0);
                ctls.send(&ih).await?;
                if code == 100 {
                    // Üst sunucu gövdeyi bekliyor: 100'den sonra gönder.
                    if has_body {
                        relay_body_from_client(&mut ctls, upc, req_chunked, clen).await?;
                    }
                } else {
                    // Üst sunucu 100 yerine nihai yanıt verdi: gövde gönderilmez.
                    preloaded = Some(ih);
                }
                Ok(())
            } else if has_body {
                upc.send(&req_head).await?;
                relay_body_from_client(&mut ctls, upc, req_chunked, clen).await
            } else {
                upc.send(&req_head).await
            }
        }
        .await;
        if send_res.is_err() {
            break;
        }

        // Yanıt başlıkları (1xx ara yanıtları atlanarak).
        #[allow(unused_assignments)]
        let mut status: u16 = 0;
        let mut resp_hdrs: Vec<(Vec<u8>, Vec<u8>)> = Vec::new();
        loop {
            let (rhead, already_sent) = match preloaded.take() {
                Some(h) => (h, true),
                None => match upc.read_until(b"\r\n\r\n", 65536).await {
                    Ok(h) => (h, false),
                    Err(_) => {
                        status = 0;
                        break;
                    }
                },
            };
            let rtext = rhead.strip_suffix(b"\r\n\r\n").unwrap_or(&rhead);
            let rlines: Vec<&[u8]> = rtext.split(|&b| b == b'\n').map(|l| l.strip_suffix(b"\r").unwrap_or(l)).collect();
            let first = rlines[0];
            status = String::from_utf8_lossy(first)
                .split_whitespace()
                .nth(1)
                .and_then(|s| s.parse::<u16>().ok())
                .unwrap_or(0);
            if (100..200).contains(&status) && status != 101 {
                if !already_sent && ctls.send(&rhead).await.is_err() {
                    break;
                }
                continue;
            }
            if !already_sent && ctls.send(&rhead).await.is_err() {
                status = 0;
                break;
            }
            resp_hdrs = parse_header_lines(&rlines[1..]);
            break;
        }
        if status == 0 {
            break;
        }
        if status == 101 {
            let cbuf = ctls.take_buffered();
            let ubuf = upc.take_buffered();
            raw_bridge(&mut ctls, cbuf, upc, ubuf).await;
            return;
        }

        let r_conn = header_get(&resp_hdrs, b"connection").map(|v| v.to_ascii_lowercase()).unwrap_or_default();
        let r_te = header_get(&resp_hdrs, b"transfer-encoding").map(|v| v.to_ascii_lowercase()).unwrap_or_default();
        let r_chunked = String::from_utf8_lossy(&r_te).contains("chunked");
        let r_clen: Option<usize> = header_get(&resp_hdrs, b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.trim().parse::<usize>().ok());
        let no_body = req.method == b"HEAD" || status == 204 || status == 304 || (100..200).contains(&status);
        let mut upstream_reusable = true;
        let body_res: Result<(), String> = async {
            if no_body {
                Ok(())
            } else if r_chunked {
                forward_chunked(upc, &mut ctls).await
            } else if let Some(mut remaining) = r_clen {
                while remaining > 0 {
                    let part = upc.read_some(remaining.min(BUF_SIZE)).await?;
                    ctls.send(&part).await?;
                    remaining -= part.len();
                }
                Ok(())
            } else {
                upstream_reusable = false;
                loop {
                    match upc.read_some(BUF_SIZE).await {
                        Ok(part) => {
                            if ctls.send(&part).await.is_err() {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
                client_close = true;
                Ok(())
            }
        }
        .await;
        if body_res.is_err() {
            upstream_reusable = false;
            client_close = true;
        }
        if String::from_utf8_lossy(&r_conn).contains("close") || (!no_body && !r_chunked && r_clen.is_none()) {
            upstream_reusable = false;
        }
        if !upstream_reusable {
            up = None;
        }
        if client_close {
            break;
        }
    }
}

// --------------------------------------------------- Worker fetch kipi (CF siteleri)

const FETCH_DROP_RESP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "transfer-encoding",
    "content-length",
    "content-encoding",
    "proxy-connection",
    "upgrade",
    "alt-svc",
];

const FETCH_DROP_REQ_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "proxy-connection",
    "proxy-authorization",
    "transfer-encoding",
    "content-length",
    "accept-encoding",
    "upgrade",
    "te",
];

/// Cloudflare'de barındırılan engelli siteler için: tarayıcı TLS'ini yerel
/// sertifikayla sonlandırır, isteği şifreli tünelden Worker'ın fetch() kipine
/// iletir (Worker "cloudflare:sockets" ile Cloudflare IP'lerine bağlanamaz).
/// Başına önceden okunmuş baytlar eklenmiş akış (tünel denemesi başarısız
/// olunca tarayıcının ClientHello'su kaybolmadan yerel TLS'e verilir).
pub struct PrefixedStream<S> {
    prefix: Vec<u8>,
    pos: usize,
    inner: S,
}

impl<S> PrefixedStream<S> {
    pub fn new(prefix: Vec<u8>, inner: S) -> Self {
        Self { prefix, pos: 0, inner }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for PrefixedStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let remain = self.prefix.len() - self.pos;
            let n = remain.min(buf.remaining());
            let start = self.pos;
            let data = self.prefix[start..start + n].to_vec();
            buf.put_slice(&data);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for PrefixedStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// fetch kipinde toplanacak istek gövdesinin üst sınırı (Worker da 16 MB kabul eder).
const MAX_FETCH_REQ: usize = 16 * 1024 * 1024;

pub async fn serve_fetch<S>(client: S, host: &str)
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let Some(mut ctls) = accept_client(client, host).await else { return };
    loop {
        let head = match ctls.read_until(b"\r\n\r\n", 65536).await {
            Ok(h) => h,
            Err(_) => break,
        };
        let Some(req) = parse_req_head(&head) else { break };
        let hdr_slices: Vec<&[u8]> = req.lines[1..].iter().map(|l| l.as_slice()).collect();
        let hdrs = parse_header_lines(&hdr_slices);
        if request_smuggling(&hdrs) {
            let _ = ctls
                .send(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            break;
        }
        let conn_txt = header_get(&hdrs, b"connection").map(|v| v.to_ascii_lowercase()).unwrap_or_default();
        let client_close = String::from_utf8_lossy(&conn_txt).contains("close")
            || (req.version == b"HTTP/1.0" && !String::from_utf8_lossy(&conn_txt).contains("keep-alive"));
        let upgrade = header_get(&hdrs, b"upgrade").is_some();
        let te = header_get(&hdrs, b"transfer-encoding").map(|v| v.to_ascii_lowercase()).unwrap_or_default();
        let req_chunked = String::from_utf8_lossy(&te).contains("chunked");
        let clen = header_get(&hdrs, b"content-length")
            .and_then(|v| std::str::from_utf8(v).ok())
            .and_then(|s| s.trim().parse::<usize>().ok())
            .unwrap_or(0);
        // İstek gövdesini topla (fetch kipi gövdeyi Worker'a toplu gönderir).
        let mut body: Vec<u8> = Vec::new();
        let mut too_big = false;
        if req_chunked {
            loop {
                let line = match ctls.read_until(b"\r\n", 8192).await {
                    Ok(l) => l,
                    Err(_) => break,
                };
                let size_txt = line.split(|&b| b == b';').next().unwrap_or(b"");
                let size = std::str::from_utf8(size_txt)
                    .ok()
                    .and_then(|s| usize::from_str_radix(s.trim(), 16).ok())
                    .unwrap_or(0);
                if size == 0 {
                    loop {
                        match ctls.read_until(b"\r\n", 8192).await {
                            Ok(tr) if tr == b"\r\n" => break,
                            Ok(_) => continue,
                            Err(_) => break,
                        }
                    }
                    break;
                }
                if body.len().saturating_add(size) > MAX_FETCH_REQ {
                    too_big = true;
                    break;
                }
                let mut got = 0usize;
                while got < size {
                    match ctls.read_some(size - got).await {
                        Ok(part) => {
                            got += part.len();
                            body.extend_from_slice(&part);
                        }
                        Err(_) => break,
                    }
                }
                let _ = ctls.read_until(b"\r\n", 8192).await;
            }
        } else if clen > 0 {
            if clen > MAX_FETCH_REQ {
                too_big = true;
            } else {
                let mut remaining = clen;
                while remaining > 0 {
                    match ctls.read_some(remaining.min(BUF_SIZE)).await {
                        Ok(p) => {
                            remaining -= p.len();
                            body.extend_from_slice(&p);
                        }
                        Err(_) => break,
                    }
                }
            }
        }
        if too_big {
            let _ = ctls
                .send(b"HTTP/1.1 413 Payload Too Large\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            break;
        }
        if upgrade {
            let _ = ctls
                .send(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            break;
        }
        let target = String::from_utf8_lossy(&req.target).to_string();
        let url = if target.starts_with("http://") || target.starts_with("https://") {
            target.clone()
        } else {
            format!("https://{host}{target}")
        };
        let method = String::from_utf8_lossy(&req.method).to_string();
        let mut fwd_headers: Vec<(String, String)> = Vec::new();
        for (k, v) in &hdrs {
            let ks = String::from_utf8_lossy(k).to_ascii_lowercase();
            if FETCH_DROP_REQ_HEADERS.contains(&ks.as_str()) {
                continue;
            }
            if v.iter().any(|b| *b < 0x20 && *b != b'\t' || *b == 0x7f) {
                continue;
            }
            fwd_headers.push((ks, String::from_utf8_lossy(v).to_string()));
        }
        fwd_headers.push(("accept-encoding".into(), "identity".into()));

        match tunnel::fetch_request(&method, &url, &fwd_headers, &body, Duration::from_secs(25)).await {
            Ok(mut resp) => {
                let status = resp.status;
                let mut out = Vec::new();
                let reason = status_text(status);
                out.extend_from_slice(format!("HTTP/1.1 {status} {reason}\r\n").as_bytes());
                let no_body = method == "HEAD" || status == 204 || status == 304 || (100..200).contains(&status);
                let keep_clen = method == "HEAD" || status == 304;
                let mut has_clen = false;
                for (k, v) in &resp.headers {
                    let kl = k.to_ascii_lowercase();
                    if kl == "content-length" && keep_clen {
                        if let Some(line) = header_sanitized(&kl, v) {
                            if line[..line.len() - 2].split_once(": ").map(|(_, val)| val.trim().bytes().all(|b| b.is_ascii_digit())).unwrap_or(false) {
                                has_clen = true;
                                out.extend_from_slice(line.as_bytes());
                            }
                        }
                        continue;
                    }
                    if FETCH_DROP_RESP_HEADERS.contains(&kl.as_str()) {
                        continue;
                    }
                    if let Some(line) = header_sanitized(&kl, v) {
                        out.extend_from_slice(line.as_bytes());
                    }
                }
                if no_body {
                    // 204 ve 1xx yanıtlarda Content-Length bulunmamalı; HEAD'de
                    // üst sunucunun uzunluğu korunur, yoksa 0 yazılır.
                    if method == "HEAD" && !has_clen {
                        out.extend_from_slice(b"Content-Length: 0\r\n");
                    }
                    if client_close {
                        out.extend_from_slice(b"Connection: close\r\n");
                    }
                    out.extend_from_slice(b"\r\n");
                    if ctls.send(&out).await.is_err() || client_close {
                        break;
                    }
                    continue;
                }
                let use_chunked = req.version == b"HTTP/1.1";
                if use_chunked {
                    out.extend_from_slice(b"Transfer-Encoding: chunked\r\n");
                } else {
                    out.extend_from_slice(b"Connection: close\r\n");
                }
                out.extend_from_slice(b"\r\n");
                if ctls.send(&out).await.is_err() {
                    break;
                }
                let mut bad = false;
                loop {
                    match resp.next_chunk(Some(IDLE_TIMEOUT)).await {
                        Ok(chunk) if chunk.is_empty() => break,
                        Ok(chunk) => {
                            if use_chunked {
                                let hdr = format!("{:x}\r\n", chunk.len());
                                if ctls.send(hdr.as_bytes()).await.is_err()
                                    || ctls.send(&chunk).await.is_err()
                                    || ctls.send(b"\r\n").await.is_err()
                                {
                                    bad = true;
                                    break;
                                }
                            } else if ctls.send(&chunk).await.is_err() {
                                bad = true;
                                break;
                            }
                        }
                        Err(_) => {
                            bad = true;
                            break;
                        }
                    }
                }
                if bad {
                    break;
                }
                if use_chunked {
                    if ctls.send(b"0\r\n\r\n").await.is_err() {
                        break;
                    }
                }
                if client_close {
                    break;
                }
            }
            Err(e) => {
                util::log(&format!("fetch kipi hatası ({host}): {e}"));
                let _ = ctls
                    .send(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
                break;
            }
        }
    }
}

fn status_text(code: u16) -> &'static str {
    match code {
        200 => "OK",
        201 => "Created",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "",
    }
}
