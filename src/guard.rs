//! Koruma nöbetçisi ve geri alma (eski guard.sh + rollback.sh).
//!
//! İnternet kesilirse ya da proxy çalışmazsa kısa süre içinde eski hale
//! (proxy'siz, ayarsız sistem) döner. Root systemd servisiyle çalışır.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::tls;
use crate::util::{self, find_sub, split_url};

#[derive(Clone, Debug)]
pub struct Conf {
    pub target_user: String,
    pub target_home: String,
    pub target_uid: u32,
    pub port_file: String,
    pub pid_file: String,
    pub state_dir: String,
    pub log: String,
    pub probe_urls: Vec<String>,
    pub proxy_probe_url: String,
    pub probe_timeout: u64,
    pub interval: u64,
    pub net_fail_seconds: u64,
    pub proxy_fail_seconds: u64,
    pub boot_grace: u64,
}

impl Default for Conf {
    fn default() -> Self {
        Self {
            target_user: "etapadmin".into(),
            target_home: "/home/etapadmin".into(),
            target_uid: 1000,
            port_file: "/home/etapadmin/.mebbypass/port".into(),
            pid_file: "/home/etapadmin/.mebbypass/mebbypass.pid".into(),
            state_dir: "/var/lib/mebbypass-guard".into(),
            log: "/var/log/mebbypass-guard.log".into(),
            probe_urls: vec![
                "https://tahtapilot.taylansoylu.tech/healthz".into(),
                "https://www.youtube.com/".into(),
                "https://www.google.com/".into(),
            ],
            proxy_probe_url: "https://tahtapilot-edge.taylansoylu.workers.dev/healthz".into(),
            probe_timeout: 4,
            interval: 8,
            net_fail_seconds: 90,
            proxy_fail_seconds: 80,
            boot_grace: 180,
        }
    }
}

impl Conf {
    pub fn load() -> Self {
        let path = std::env::var("MEBBYPASS_GUARD_CONF").unwrap_or_else(|_| "/etc/mebbypass-guard.conf".into());
        let mut c = Self::default();
        let Ok(text) = fs::read_to_string(&path) else { return c };
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else { continue };
            let v = v.trim().trim_matches('"').trim_matches('\'').to_string();
            match k.trim() {
                "TARGET_USER" => c.target_user = v,
                "TARGET_HOME" => c.target_home = v,
                "TARGET_UID" => c.target_uid = v.parse().unwrap_or(c.target_uid),
                "PORT_FILE" => c.port_file = v,
                "PID_FILE" => c.pid_file = v,
                "STATE_DIR" => c.state_dir = v,
                "LOG" => c.log = v,
                "PROBE_URLS" => c.probe_urls = v.split_whitespace().map(|s| s.to_string()).collect(),
                "PROXY_PROBE_URL" => c.proxy_probe_url = v,
                "PROBE_TIMEOUT" => c.probe_timeout = v.parse().unwrap_or(c.probe_timeout),
                "INTERVAL" => c.interval = v.parse().unwrap_or(c.interval),
                "NET_FAIL_SECONDS" => c.net_fail_seconds = v.parse().unwrap_or(c.net_fail_seconds),
                "PROXY_FAIL_SECONDS" => c.proxy_fail_seconds = v.parse().unwrap_or(c.proxy_fail_seconds),
                "BOOT_GRACE" => c.boot_grace = v.parse().unwrap_or(c.boot_grace),
                _ => {}
            }
        }
        c
    }
}

fn guard_log(c: &Conf, msg: &str) {
    let line = format!("{} guard: {msg}", chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z"));
    println!("{line}");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&c.log) {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
    if let Ok(md) = fs::metadata(&c.log) {
        if md.len() > 1_048_576 {
            if let Ok(text) = fs::read_to_string(&c.log) {
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(2000);
                let _ = fs::write(&c.log, lines[start..].join("\n") + "\n");
            }
        }
    }
}

fn rollback_log(c: &Conf, reason: &str, msg: &str) {
    let line = format!(
        "{} rollback[{reason}]: {msg}",
        chrono::Local::now().format("%Y-%m-%dT%H:%M:%S%:z")
    );
    println!("{line}");
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(&c.log) {
        use std::io::Write;
        let _ = writeln!(f, "{line}");
    }
}

async fn http_status_over_tls<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(tls_stream: &mut S, host: &str, path: &str) -> Option<u16> {
    let req = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    tls_stream.write_all(req.as_bytes()).await.ok()?;
    tls_stream.flush().await.ok()?;
    let mut buf = [0u8; 1024];
    let n = tls_stream.read(&mut buf).await.ok()?;
    if n == 0 {
        return Some(0);
    }
    let line = String::from_utf8_lossy(&buf[..n]);
    let code = line.split_whitespace().nth(1)?.parse().ok()?;
    Some(code)
}

/// Doğrudan (proxy'siz) URL'ye HTTPS isteği; HTTP yanıt kodu dönerse internet var.
async fn direct_ok(c: &Conf) -> bool {
    let timeout = Duration::from_secs(c.probe_timeout);
    for url in &c.probe_urls {
        let Some((host, port, path, secure)) = split_url(url) else { continue };
        if !secure {
            continue;
        }
        let Ok(Ok(mut addrs)) = tokio::time::timeout(
            timeout,
            tokio::net::lookup_host(format!("{host}:{port}")),
        )
        .await
        else {
            continue;
        };
        for addr in addrs.by_ref() {
            let ip = addr.ip();
            if !ip.is_ipv4() {
                continue;
            }
            if let Ok(mut tls_s) =
                tls::tls_connect(ip, port, &host, 0, 0, timeout, true, &["http/1.1"]).await
            {
                if let Ok(Some(code)) =
                    tokio::time::timeout(timeout, http_status_over_tls(&mut tls_s, &host, &path)).await
                {
                    if (100..600).contains(&code) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Proxy üzerinden PROXY_PROBE_URL'e HTTPS isteği; yanıt kodu dönerse sağlıklı.
async fn proxy_ok(c: &Conf) -> bool {
    let Ok(port_s) = fs::read_to_string(&c.port_file) else { return false };
    let Ok(port) = port_s.trim().parse::<u16>() else { return false };
    let timeout = Duration::from_secs(c.probe_timeout);
    let Some((host, _, path, _)) = split_url(&c.proxy_probe_url) else { return false };
    let Ok(Ok(mut tcp)) = tokio::time::timeout(
        timeout,
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    else {
        return false;
    };
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n");
    if tcp.write_all(req.as_bytes()).await.is_err() {
        return false;
    }
    let mut resp = Vec::new();
    let mut buf = [0u8; 1024];
    while find_sub(&resp, b"\r\n\r\n").is_none() && resp.len() < 8192 {
        match tokio::time::timeout(timeout, tcp.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => return false,
            Ok(Ok(n)) => resp.extend_from_slice(&buf[..n]),
        }
    }
    let first = String::from_utf8_lossy(resp.split(|&b| b == b'\n').next().unwrap_or(b"")).to_string();
    if !first.contains(" 200") {
        return false;
    }
    let Ok(mut tls_s) = tls::tls_on_stream(tcp, &host, true, &["http/1.1"], timeout).await else {
        return false;
    };
    match tokio::time::timeout(timeout, http_status_over_tls(&mut tls_s, &host, &path)).await {
        Ok(Some(code)) => (100..600).contains(&code),
        _ => false,
    }
}

fn proxy_expected(c: &Conf) -> bool {
    // Kullanıcı arayüzden proxy'yi elle durdurduysa kapalı olması beklenen durumdur.
    if Path::new(&format!("{}/.mebbypass/kullanici-durdu", c.target_home)).exists() {
        return false;
    }
    if !Path::new(&format!("/run/user/{}/bus", c.target_uid)).exists() {
        return false;
    }
    if Path::new(&format!(
        "{}/.config/autostart/mebbypass-autostart.desktop",
        c.target_home
    ))
    .exists()
    {
        return true;
    }
    if let Ok(pid_s) = fs::read_to_string(&c.pid_file) {
        if let Ok(pid) = pid_s.trim().parse::<i32>() {
            if util::pid_alive(pid) {
                return true;
            }
        }
    }
    false
}

fn uptime_seconds() -> Option<u64> {
    let text = fs::read_to_string("/proc/uptime").ok()?;
    let first = text.split_whitespace().next()?;
    first.split('.').next()?.parse().ok()
}

pub async fn run_guard() {
    let c = Conf::load();
    let _ = fs::create_dir_all(&c.state_dir);
    if Path::new(&format!("{}/rolled-back", c.state_dir)).exists() {
        guard_log(&c, "daha önce geri alınmış, çıkılıyor");
        return;
    }
    guard_log(
        &c,
        &format!(
            "başladı (internet sınırı {}sn, proxy sınırı {}sn)",
            c.net_fail_seconds, c.proxy_fail_seconds
        ),
    );
    let mut net_since: Option<Instant> = None;
    let mut proxy_since: Option<Instant> = None;
    loop {
        if let Some(up) = uptime_seconds() {
            if up < c.boot_grace {
                tokio::time::sleep(Duration::from_secs(c.interval)).await;
                continue;
            }
        }
        if direct_ok(&c).await {
            if net_since.is_some() {
                guard_log(&c, "internet geri geldi");
                net_since = None;
            }
            if proxy_expected(&c) {
                if proxy_ok(&c).await {
                    if proxy_since.is_some() {
                        guard_log(&c, "proxy yeniden sağlıklı");
                        proxy_since = None;
                    }
                } else {
                    let since = *proxy_since.get_or_insert_with(|| {
                        guard_log(&c, "proxy yanıt vermiyor, sayım başladı");
                        Instant::now()
                    });
                    if since.elapsed().as_secs() >= c.proxy_fail_seconds {
                        log_start_rollback(&c, "proxy-calismiyor");
                        rollback(&c, "proxy-calismiyor");
                        return;
                    }
                }
            } else {
                proxy_since = None;
            }
        } else {
            let since = *net_since.get_or_insert_with(|| {
                guard_log(&c, "internet erişilemiyor, sayım başladı");
                Instant::now()
            });
            if since.elapsed().as_secs() >= c.net_fail_seconds {
                log_start_rollback(&c, "internet-kesildi");
                rollback(&c, "internet-kesildi");
                return;
            }
        }
        tokio::time::sleep(Duration::from_secs(c.interval)).await;
    }
}

fn log_start_rollback(c: &Conf, reason: &str) {
    rollback_log(c, reason, "geri alma başladı");
}

fn run_as_user(c: &Conf, program: &str, args: &[&str]) -> std::io::Result<std::process::Output> {
    Command::new("runuser")
        .arg("-u")
        .arg(&c.target_user)
        .arg("--")
        .arg("env")
        .arg(format!("HOME={}", c.target_home))
        .arg(format!("USER={}", c.target_user))
        .arg(format!("XDG_RUNTIME_DIR=/run/user/{}", c.target_uid))
        .arg(format!("DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/{}/bus", c.target_uid))
        .arg(program)
        .args(args)
        .output()
}

/// Yalnızca hedef kullanıcıya ait `mebbypass` süreçlerini PID dosyalarından
/// bulup sonlandırır (`pkill -f mebbypass` başka süreçleri de vurabilir).
fn stop_user_proxy(c: &Conf, log: &dyn Fn(&str)) {
    let mut pids: Vec<i32> = Vec::new();
    for f in [&c.pid_file, &format!("{}/.mebbypass/mebbypass.lock", c.target_home)] {
        if let Ok(s) = fs::read_to_string(f) {
            if let Ok(pid) = s.trim().parse::<i32>() {
                if pid > 1 && util::pid_alive(pid) && !pids.contains(&pid) {
                    pids.push(pid);
                }
            }
        }
    }
    let mut killed = false;
    for pid in &pids {
        let cmd = fs::read(format!("/proc/{pid}/cmdline"))
            .map(|b| String::from_utf8_lossy(&b).replace('\0', " "))
            .unwrap_or_default();
        use std::os::unix::fs::MetadataExt;
        let uid = fs::metadata(format!("/proc/{pid}")).map(|m| m.uid()).unwrap_or(u32::MAX);
        if !cmd.contains("/mebbypass") || uid != c.target_uid {
            continue;
        }
        unsafe {
            libc::kill(*pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        while util::pid_alive(*pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(150));
        }
        if util::pid_alive(*pid) {
            unsafe {
                libc::kill(*pid, libc::SIGKILL);
            }
        }
        killed = true;
    }
    let _ = run_as_user(c, "systemctl", &["--user", "stop", "mebbypass.service"]);
    if killed {
        log("proxy süreçleri durduruldu");
    }
}

/// `.profile` / `.bashrc` üzerinde yalnızca gerçek, kullanıcıya ait dosyada
/// ve symlink'i izlemeden düzenleme yapar.
fn safe_edit_owned(path: &Path, uid: u32, edit: impl FnOnce(&str) -> Option<String>) -> bool {
    use std::os::unix::fs::MetadataExt;
    let Ok(md) = fs::symlink_metadata(path) else { return false };
    if !md.file_type().is_file() || md.uid() != uid || md.len() > 2 * 1024 * 1024 {
        return false;
    }
    let Ok(content) = fs::read_to_string(path) else { return false };
    let Some(new_content) = edit(&content) else { return false };
    if new_content == content {
        return false;
    }
    let tmp = path.with_extension("mebbypass.tmp");
    if fs::write(&tmp, &new_content).is_err() {
        return false;
    }
    use std::os::unix::fs::PermissionsExt;
    let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(md.mode() & 0o7777));
    unsafe {
        let c = std::ffi::CString::new(tmp.to_string_lossy().as_bytes()).ok();
        if let Some(c) = c {
            libc::chown(c.as_ptr(), uid, md.gid());
        }
    }
    // Hedef bu arada symlink'e çevrilmiş olabilir: rename atomik olsa da
    // hedefin hâlâ symlink olmadığını son kez doğrula.
    if fs::symlink_metadata(path).map(|m| m.file_type().is_symlink()).unwrap_or(true) {
        let _ = fs::remove_file(&tmp);
        return false;
    }
    fs::rename(&tmp, path).is_ok()
}

/// Kullanıcı NSS veritabanında mebbypass sertifikasını kaldırır; symlink
/// hedeflerine dokunmaz, sahipliği `chown -hR` ile düzeltir.
fn clean_nss_db(home: &Path, uid: u32, log: &dyn Fn(&str)) {
    use std::os::unix::fs::MetadataExt;
    let pki = home.join(".pki");
    let db = pki.join("nssdb");
    for p in [&pki, &db] {
        match fs::symlink_metadata(p) {
            Ok(md) if md.file_type().is_dir() && !md.file_type().is_symlink() => {}
            _ => return,
        }
    }
    let db_s = db.to_string_lossy().to_string();
    let _ = Command::new("certutil")
        .args(["-d", &format!("sql:{db_s}"), "-D", "-n", "mebbypass"])
        .output();
    let ok_owner = fs::symlink_metadata(&db).map(|m| m.uid() == uid).unwrap_or(false);
    if !ok_owner {
        if let Some(user) = passwd_name(uid) {
            let _ = Command::new("chown")
                .args(["-hR", &format!("{user}:{user}"), &db_s])
                .output();
            log("tarayıcı sertifika deposu sahipliği düzeltildi");
        }
    }
}

fn passwd_name(uid: u32) -> Option<String> {
    let text = fs::read_to_string("/etc/passwd").ok()?;
    text.lines().find_map(|l| {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 3 && f[2].parse::<u32>().ok() == Some(uid) && f[0] != "root" {
            Some(f[0].to_string())
        } else {
            None
        }
    })
}

/// Güvenli geri alma: proxy'yi durdurur, sistem ayarlarını ve duvarı kaldırır;
/// paketi silmez, makinede kalıcı bir yıkım yapmaz. Durum `rolled-back`
/// işaretiyle kalıcı olur ve nöbetçi yeniden denemez.
fn rollback(c: &Conf, reason: &str) {
    let log = |msg: &str| rollback_log(c, reason, msg);

    // 1) Proxy'yi nazikçe durdur (yalnızca PID dosyasındaki kullanıcı süreci).
    stop_user_proxy(c, &log);
    let _ = Command::new("systemctl").args(["stop", "mebbypass-proxy.service"]).output();

    // 2) Sistem proxy ayarları ve kabuk dosyaları.
    let exe = "/usr/bin/mebbypass";
    if Path::new(exe).exists() {
        if let Ok(o) = run_as_user(c, exe, &["--geri-al"]) {
            log(&format!("mebbypass --geri-al çıktısı: {}", String::from_utf8_lossy(&o.stdout).trim()));
        }
    }
    if Path::new("/usr/bin/gsettings").exists() {
        let mode = run_as_user(c, "gsettings", &["get", "org.gnome.system.proxy", "mode"])
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().trim_matches('\'').to_string())
            .unwrap_or_default();
        let host = run_as_user(c, "gsettings", &["get", "org.gnome.system.proxy.http", "host"])
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().trim_matches('\'').to_string())
            .unwrap_or_default();
        if mode == "manual" && (host == "127.0.0.1" || host == "localhost") {
            let _ = run_as_user(c, "gsettings", &["set", "org.gnome.system.proxy", "mode", "none"]);
            log("gsettings proxy mode elle none yapıldı");
        }
    }
    for fname in [".profile", ".bashrc"] {
        let p = PathBuf::from(&c.target_home).join(fname);
        let changed = safe_edit_owned(&p, c.target_uid, |content| {
            if !content.contains("# >>> mebbypass") {
                return None;
            }
            let mut out: Vec<&str> = Vec::new();
            let mut skipping = false;
            for line in content.lines() {
                if line.contains("# >>> mebbypass") {
                    skipping = true;
                    continue;
                }
                if line.contains("# <<< mebbypass") {
                    skipping = false;
                    continue;
                }
                if !skipping {
                    out.push(line);
                }
            }
            Some(out.join("\n") + "\n")
        });
        if changed {
            log(&format!("{} içindeki mebbypass satırları silindi", p.display()));
        }
    }

    // 3) Otomatik başlatmayı kaldır.
    let _ = run_as_user(c, "systemctl", &["--user", "disable", "--now", "mebbypass.service"]);
    for rel in [
        ".config/autostart/mebbypass-autostart.desktop",
        ".config/autostart/mebbypass.desktop",
        ".config/systemd/user/mebbypass.service",
    ] {
        let p = PathBuf::from(&c.target_home).join(rel);
        if fs::symlink_metadata(&p).map(|m| m.file_type().is_file()).unwrap_or(false) {
            let _ = fs::remove_file(&p);
        }
    }

    // 4) Sertifika güven kayıtları ve tarayıcı politikaları (yalnızca bizimkiler).
    let ca_dst = "/usr/local/share/ca-certificates/mebbypass-ca.crt";
    if Path::new(ca_dst).exists() {
        let _ = fs::remove_file(ca_dst);
        if Path::new("/usr/sbin/update-ca-certificates").exists() || Path::new("/usr/bin/update-ca-certificates").exists() {
            let _ = Command::new("update-ca-certificates").output();
        }
    }
    for p in ["/etc/firefox-esr/policies/policies.json", "/etc/firefox/policies/policies.json"] {
        if let Ok(t) = fs::read_to_string(p) {
            if t.contains("mebbypass-ca.crt") {
                let _ = fs::remove_file(p);
            }
        }
    }
    if let Ok(rd) = fs::read_dir("/home") {
        for e in rd.flatten() {
            let Ok(meta) = fs::symlink_metadata(e.path()) else { continue };
            if !meta.file_type().is_dir() {
                continue;
            }
            use std::os::unix::fs::MetadataExt;
            let uid = meta.uid();
            if uid == 0 || passwd_name(uid).is_none() {
                continue;
            }
            clean_nss_db(&e.path(), uid, &log);
        }
    }
    for p in [
        "/etc/opt/chrome/policies/managed/mebbypass.json",
        "/etc/chromium/policies/managed/mebbypass.json",
    ] {
        let _ = fs::remove_file(p);
    }
    // 5) Sıfır sızıntı duvarı kapatılır ki makinede internet geri gelsin.
    let _ = Command::new("systemctl").args(["stop", "mebbypass-firewall.service"]).output();
    let _ = Command::new("nft").args(["delete", "table", "inet", "mebbypass"]).output();
    log("yerel sertifika güven kayıtları kaldırıldı, sıfır sızıntı duvarı durduruldu");

    // 6) Paket kurulu kalır; yalnızca kullanıcı durum klasörü ve işaret temizlenir.
    let _ = fs::remove_dir_all(PathBuf::from(&c.target_home).join(".mebbypass"));
    let _ = fs::create_dir_all(&c.state_dir);
    let _ = fs::write(Path::new(&c.state_dir).join("rolled-back"), reason);
    log("geri alma tamamlandı; proxy ve duvar devre dışı, paket kurulu kaldı");
    std::process::exit(0);
}

/// CLI `--korumaci-geri-al <sebep>` için doğrudan geri alma.
pub fn rollback_cli(reason: &str) {
    let c = Conf::load();
    let _ = fs::create_dir_all(&c.state_dir);
    log_start_rollback(&c, reason);
    rollback(&c, reason);
}

#[allow(dead_code)]
fn unused_stdio() {
    let _ = Stdio::null();
}
