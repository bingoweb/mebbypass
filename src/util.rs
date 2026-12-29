//! Ortak sabitler, günlük dosyası, sayaçlar ve küçük yardımcılar.

use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};
use std::time::{Duration, Instant};

pub const LISTEN_HOST: &str = "127.0.0.1";
pub const DEFAULT_PORT: u16 = 8080;
pub const PORT_CANDIDATES: &[u16] = &[8080, 8081, 8888, 9090, 3128, 8443, 1080];
pub const BUF_SIZE: usize = 65536;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const CLIENT_FIRST_TIMEOUT: Duration = Duration::from_secs(30);
pub const LOG_MAX_BYTES: u64 = 2 * 1024 * 1024;

pub const ALLOWED_SNIS: &[&str] = &[
    "api.whatsapp.net",
    "www.whatsapp.com",
    "whatsapp.com",
    "www.google.com",
    "google.com",
    "www.youtube.com",
    "live.static.cloudflare.com",
    "www.gstatic.com",
    "api.telegram.org",
    "telegram.org",
    "ebit.meb.gov.tr",
    "ebel.meb.gov.tr",
    "meb.gov.tr",
    "ebe.gov.tr",
    "eba.gov.tr",
];

/// MEB engel sayfası imzaları (küçük harf).
pub const BLOCK_SIGNATURES: &[&str] = &[
    "erişim engellendi",
    "erişim engellenmiştir",
    "erişimi engellenmiştir",
    "erişim engeli",
    "erişimi engellenmis",
    "erişim engellenmistir",
];

pub fn home_dir() -> PathBuf {
    PathBuf::from(std::env::var("HOME").unwrap_or_else(|_| "/root".into()))
}

pub fn state_dir() -> PathBuf {
    home_dir().join(".mebbypass")
}

pub fn log_file() -> PathBuf {
    state_dir().join("log.txt")
}

pub fn pid_file() -> PathBuf {
    state_dir().join("mebbypass.pid")
}

pub fn lock_file() -> PathBuf {
    state_dir().join("mebbypass.lock")
}

pub fn port_file() -> PathBuf {
    state_dir().join("port")
}

pub fn gs_backup_file() -> PathBuf {
    state_dir().join("gsettings-yedek.json")
}

pub fn user_stop_file() -> PathBuf {
    state_dir().join("kullanici-durdu")
}

pub fn log(msg: &str) {
    static LOG_LOCK: Mutex<()> = Mutex::new(());
    let ts = chrono::Local::now().format("%H:%M:%S");
    let line = format!("[{ts}] {msg}");
    println!("{line}");
    let _g = LOG_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let dir = state_dir();
    let _ = fs::create_dir_all(&dir);
    let file = log_file();
    if let Ok(md) = fs::metadata(&file) {
        if md.len() > LOG_MAX_BYTES {
            let _ = fs::rename(&file, dir.join("log.txt.1"));
        }
    }
    if let Ok(mut f) = OpenOptions::new().create(true).append(true).open(&file) {
        let _ = writeln!(f, "{line}");
    }
}

pub fn read_trim(path: &Path) -> Option<String> {
    fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

pub fn write_secret(path: &Path, data: &[u8]) -> std::io::Result<()> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        let _ = fs::set_permissions(parent, fs::Permissions::from_mode(0o700));
    }
    let mut f = OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    let _ = f.set_permissions(fs::Permissions::from_mode(0o600));
    f.write_all(data)?;
    f.flush()?;
    Ok(())
}

pub fn pid_alive(pid: i32) -> bool {
    if pid <= 0 {
        return false;
    }
    unsafe { libc::kill(pid, 0) == 0 }
}

pub fn read_pid_file() -> i32 {
    read_trim(&pid_file()).and_then(|s| s.parse().ok()).unwrap_or(0)
}

pub fn read_lock_pid() -> i32 {
    read_trim(&lock_file()).and_then(|s| s.parse().ok()).unwrap_or(0)
}

// ------------------------------------------------------------------ sayaçlar

pub static DOH_OK: AtomicU64 = AtomicU64::new(0);
pub static DOH_FAIL: AtomicU64 = AtomicU64::new(0);
pub static KAMUFLE: AtomicU64 = AtomicU64::new(0);
pub static BASARISIZ: AtomicU64 = AtomicU64::new(0);

pub fn stats() -> HashMap<&'static str, u64> {
    let mut m = HashMap::new();
    m.insert("doh_ok", DOH_OK.load(Ordering::Relaxed));
    m.insert("doh_fail", DOH_FAIL.load(Ordering::Relaxed));
    m.insert("kamufle", KAMUFLE.load(Ordering::Relaxed));
    m.insert("basarisiz", BASARISIZ.load(Ordering::Relaxed));
    m
}

// ------------------------------------------------------------ adres çözümleme

/// Basit URL ayrıştırma (ws/wss/http/https): (host, port, path, secure).
pub fn split_url(url: &str) -> Option<(String, u16, String, bool)> {
    let (scheme, rest) = url.split_once("://")?;
    let secure = match scheme {
        "wss" | "https" => true,
        "ws" | "http" => false,
        _ => return None,
    };
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = (&rest[..end], &rest[end..]);
    // Sorgu parçası (`?k=...`) yol adına eklenmez.
    let path = match tail.find(['?', '#']) {
        Some(i) if tail.starts_with('/') => &tail[..i],
        Some(_) => "",
        None => tail,
    };
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let (h, rest2) = stripped.split_once(']')?;
        let p = rest2.strip_prefix(':').and_then(|p| p.parse().ok());
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        if let Ok(pn) = p.parse::<u16>() {
            (h.to_string(), Some(pn))
        } else {
            (authority.to_string(), None)
        }
    } else {
        (authority.to_string(), None)
    };
    let port = port.unwrap_or(if secure { 443 } else { 80 });
    let path = if path.is_empty() { "/".to_string() } else { path.to_string() };
    Some((host, port, path, secure))
}

// --------------------------------------------------------- bellek içi önbellek

/// Zaman aşımlı, anahtar-değer önbelleği (küçük; kilitli).
pub struct TtlMap<V: Clone> {
    inner: LazyLock<Mutex<HashMap<String, (V, Instant)>>>,
}

impl<V: Clone> TtlMap<V> {
    pub const fn new() -> Self {
        Self { inner: LazyLock::new(|| Mutex::new(HashMap::new())) }
    }
    pub fn get(&self, key: &str) -> Option<V> {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.get(key).filter(|(_, exp)| *exp > Instant::now()).map(|(v, _)| v.clone())
    }
    pub fn set(&self, key: &str, val: V, ttl: Duration) {
        const CAP: usize = 4096;
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if g.len() >= CAP && !g.contains_key(key) {
            g.retain(|_, (_, exp)| *exp > now);
            if g.len() >= CAP {
                if let Some(oldest) = g.iter().min_by_key(|(_, (_, exp))| *exp).map(|(k, _)| k.clone()) {
                    g.remove(&oldest);
                }
            }
        }
        g.insert(key.to_string(), (val, now + ttl));
    }
    pub fn remove(&self, key: &str) {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.remove(key);
    }
}

// ------------------------------------------------------------ HTTP ayrıştırma

/// `Transfer-Encoding: chunked` gövdesini birleştirir.
pub fn dechunk(mut data: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while !data.is_empty() {
        let Some(pos) = data.windows(2).position(|w| w == b"\r\n") else { break };
        let head = &data[..pos];
        let size_txt = head.split(|&b| b == b';').next().unwrap_or(b"");
        let Ok(s) = std::str::from_utf8(size_txt) else { break };
        let Ok(size) = usize::from_str_radix(s.trim(), 16) else { break };
        data = &data[pos + 2..];
        if size == 0 {
            break;
        }
        let take = size.min(data.len());
        out.extend_from_slice(&data[..take]);
        data = &data[take..];
        if data.starts_with(b"\r\n") {
            data = &data[2..];
        }
    }
    out
}

/// Ham HTTP yanıtının durum kodu, başlıkları ve gövdesi.
pub struct RawResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl RawResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

pub fn parse_raw_response(raw: &[u8]) -> RawResponse {
    let (head, body) = match find_sub(raw, b"\r\n\r\n") {
        Some(i) => (&raw[..i], &raw[i + 4..]),
        None => (raw, &b""[..]),
    };
    let text = String::from_utf8_lossy(head);
    let mut lines = text.split("\r\n");
    let status = lines
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse().ok())
        .unwrap_or(0);
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_string(), v.trim().to_string()));
        }
    }
    let mut out = RawResponse { status, headers, body: body.to_vec() };
    let chunked = out
        .header("transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let clen = out.header("content-length").and_then(|v| v.parse::<usize>().ok());
    if chunked {
        out.body = dechunk(&out.body);
    } else if let Some(n) = clen {
        out.body.truncate(n);
    }
    out
}

pub fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || hay.len() < needle.len() {
        return None;
    }
    hay.windows(needle.len()).position(|w| w == needle)
}

pub fn is_domain_blocked_page(status: u16, body: &[u8]) -> bool {
    if status != 503 {
        return false;
    }
    let low = String::from_utf8_lossy(&body[..body.len().min(8192)]).to_lowercase();
    let low_tr = low.replace("i\u{307}", "i"); // Türkçe büyük İ küçülünce i + nokta
    BLOCK_SIGNATURES.iter().any(|m| low.contains(m) || low_tr.contains(m))
}

// ------------------------------------------------------ soket işareti (SO_MARK)

/// İşaretli soketler güvenlik duvarında yalnız tünel/DoH uçlarına çıkabilir.
pub fn mark_fd(fd: std::os::fd::RawFd) -> bool {
    let mark: u32 = 1;
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            libc::SO_MARK,
            &mark as *const _ as *const libc::c_void,
            std::mem::size_of::<u32>() as libc::socklen_t,
        )
    };
    if rc != 0 {
        static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
        if !WARNED.swap(true, Ordering::Relaxed) {
            log(&format!(
                "uyarı: SO_MARK ayarlanamadı (errno {}); tünel soketi işaretsiz",
                std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
            ));
        }
        return false;
    }
    true
}

/// `addr` (host:port) adresine işaretli bir TCP soketiyle bağlanır.
pub async fn connect_marked(addr: &str) -> std::io::Result<tokio::net::TcpStream> {
    let addrs: Vec<std::net::SocketAddr> = tokio::net::lookup_host(addr).await?.collect();
    let mut last = std::io::Error::new(std::io::ErrorKind::NotFound, "adres çözülemedi");
    for a in addrs {
        let sock = if a.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        mark_fd(std::os::fd::AsRawFd::as_raw_fd(&sock));
        match sock.connect(a).await {
            Ok(s) => return Ok(s),
            Err(e) => last = e,
        }
    }
    Err(last)
}
