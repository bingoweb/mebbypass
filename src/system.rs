//! Sistem entegrasyonu: gsettings/Firefox proxy, kabuk ortam dosyaları,
//! otomatik başlatma, tek örnek kilidi ve arka plan süreci.

use std::collections::BTreeMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use crate::fronting;
use crate::util;

const GS_PROXY: &str = "org.gnome.system.proxy";
const IGNORE_HOSTS: &str = "['localhost', '127.0.0.0/8', '::1', '169.254.0.0/16']";

const GS_KEYS: &[(&str, &str)] = &[
    (GS_PROXY, "mode"),
    (GS_PROXY, "autoconfig-url"),
    (GS_PROXY, "ignore-hosts"),
    (GS_PROXY, "use-same-proxy"),
    ("org.gnome.system.proxy.http", "host"),
    ("org.gnome.system.proxy.http", "port"),
    ("org.gnome.system.proxy.https", "host"),
    ("org.gnome.system.proxy.https", "port"),
    ("org.gnome.system.proxy.ftp", "host"),
    ("org.gnome.system.proxy.ftp", "port"),
    ("org.gnome.system.proxy.socks", "host"),
    ("org.gnome.system.proxy.socks", "port"),
];

fn gs(args: &[&str]) -> (bool, String) {
    match Command::new("gsettings").args(args).output() {
        Ok(o) if o.status.success() => (true, String::from_utf8_lossy(&o.stdout).trim().to_string()),
        Ok(o) => (false, String::from_utf8_lossy(&o.stderr).trim().to_string()),
        Err(e) => (false, e.to_string()),
    }
}

fn which(name: &str) -> Option<PathBuf> {
    let path = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path) {
        let p = dir.join(name);
        if p.is_file() {
            return Some(p);
        }
    }
    None
}

fn gsettings_backup() {
    let path = util::gs_backup_file();
    if path.exists() {
        return;
    }
    let mut values: BTreeMap<String, String> = BTreeMap::new();
    for (schema, key) in GS_KEYS {
        let (ok, out) = gs(&["get", schema, key]);
        if ok {
            values.insert(format!("{schema} {key}"), out);
        }
    }
    if values.is_empty() {
        return;
    }
    if let Ok(text) = serde_json::to_string_pretty(&values) {
        let _ = fs::create_dir_all(util::state_dir());
        let tmp = path.with_extension("tmp");
        if fs::write(&tmp, text).is_ok() {
            let _ = fs::rename(&tmp, &path);
            util::log(&format!("gsettings proxy ayarları yedeklendi: {}", path.display()));
        }
    }
}

fn gsettings_restore() -> bool {
    let path = util::gs_backup_file();
    if !path.exists() {
        gs(&["set", GS_PROXY, "mode", "none"]);
        return false;
    }
    if let Ok(text) = fs::read_to_string(&path) {
        if let Ok(map) = serde_json::from_str::<BTreeMap<String, String>>(&text) {
            for (full, value) in map {
                if let Some((schema, key)) = full.split_once(' ') {
                    gs(&["set", schema, key, &value]);
                }
            }
        }
    }
    let _ = fs::remove_file(&path);
    true
}

pub fn set_firefox_proxy(port: u16, on: bool) {
    if which("gsettings").is_none() {
        util::log("gsettings bulunamadı: tarayıcı proxy'sini elle ayarlayın");
        return;
    }
    if !on {
        if gsettings_restore() {
            util::log("Firefox/gsettings proxy: önceki ayarlara dönüldü");
        } else {
            util::log("Firefox/gsettings proxy: kapatıldı");
        }
        return;
    }
    gsettings_backup();
    gs(&["set", GS_PROXY, "mode", "manual"]);
    let port_s = port.to_string();
    for proto in ["http", "https", "ftp"] {
        let schema = format!("org.gnome.system.proxy.{proto}");
        gs(&["set", &schema, "host", "127.0.0.1"]);
        gs(&["set", &schema, "port", &port_s]);
    }
    gs(&["set", GS_PROXY, "use-same-proxy", "false"]);
    gs(&["set", GS_PROXY, "ignore-hosts", IGNORE_HOSTS]);
    util::log(&format!("Firefox/gsettings proxy: 127.0.0.1:{port} (http+https+ftp)"));
}

pub fn write_env_files(port: u16, on: bool) {
    let proxy_lines = [
        format!("export http_proxy=http://127.0.0.1:{port}"),
        format!("export https_proxy=http://127.0.0.1:{port}"),
        format!("export HTTP_PROXY=http://127.0.0.1:{port}"),
        format!("export HTTPS_PROXY=http://127.0.0.1:{port}"),
        "export no_proxy=localhost,127.0.0.1,::1".to_string(),
        "export NO_PROXY=localhost,127.0.0.1,::1".to_string(),
    ];
    let marker_a = "# >>> mebbypass";
    let marker_b = "# <<< mebbypass";
    let home = util::home_dir();
    for fn_name in ["profile", "bashrc"] {
        let path = home.join(format!(".{fn_name}"));
        let exists = path.exists();
        if !exists && !on {
            continue;
        }
        let content = if exists {
            fs::read_to_string(&path).unwrap_or_default()
        } else {
            String::new()
        };
        let mut new = content.clone();
        if on {
            if !new.contains(marker_a) {
                let mut block = String::new();
                block.push_str(marker_a);
                block.push('\n');
                for l in &proxy_lines {
                    block.push_str(l);
                    block.push('\n');
                }
                block.push_str(marker_b);
                block.push('\n');
                let trimmed = new.trim_end_matches('\n').to_string();
                new = format!("{trimmed}\n\n{block}");
            }
        } else {
            let mut out: Vec<&str> = Vec::new();
            let mut skipping = false;
            for line in new.lines() {
                let t = line.trim();
                if t == marker_a {
                    skipping = true;
                    continue;
                }
                if t == marker_b {
                    skipping = false;
                    continue;
                }
                if !skipping {
                    out.push(line);
                }
            }
            new = format!("{}\n", out.join("\n"));
        }
        if new != content {
            match fs::write(&path, &new) {
                Ok(_) => util::log(&format!(
                    "~/.{fn_name}: proxy env {}",
                    if on { "yazıldı" } else { "temizlendi" }
                )),
                Err(e) => util::log(&format!("~/.{fn_name} yazılamadı: {e}")),
            }
        }
    }
}

pub fn mark_user_stop(on: bool) {
    let path = util::user_stop_file();
    let _ = fs::create_dir_all(util::state_dir());
    if on {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = fs::write(&path, now.to_string());
    } else if path.exists() {
        let _ = fs::remove_file(&path);
    }
}

pub fn set_system(port: u16, on: bool) {
    set_firefox_proxy(port, on);
    write_env_files(port, on);
    mark_user_stop(!on);
    if !on {
        fronting::uninstall_trust_if_root();
        if is_root() {
            let _ = Command::new("systemctl")
                .args(["stop", "mebbypass-firewall.service"])
                .output();
        }
    }
}

// ------------------------------------------------------------- tek örnek kilidi

#[derive(Debug)]
pub struct AlreadyRunning(pub i32);

pub fn acquire_instance_lock() -> Result<(), String> {
    let _ = fs::create_dir_all(util::state_dir());
    let lock = util::lock_file();
    for attempt in 0..2 {
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o644)
            .open(&lock)
        {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let other = util::read_lock_pid();
                if other != 0 && other != std::process::id() as i32 && util::pid_alive(other) {
                    return Err(format!("zaten çalışıyor:{other}"));
                }
                let _ = fs::remove_file(&lock);
                if attempt == 1 {
                    return Err("kilit dosyası oluşturulamadı".into());
                }
            }
            Err(e) => return Err(format!("kilit dosyası oluşturulamadı: {e}")),
        }
    }
    Err("kilit dosyası oluşturulamadı".into())
}

pub fn write_pid_files() {
    let _ = fs::create_dir_all(util::state_dir());
    let me = std::process::id().to_string();
    for p in [util::pid_file(), util::lock_file()] {
        let _ = fs::write(p, &me);
    }
}

pub fn remove_own_pid_files() {
    let me = std::process::id().to_string();
    for p in [util::pid_file(), util::lock_file()] {
        if util::read_trim(&p).as_deref() == Some(me.as_str()) {
            let _ = fs::remove_file(p);
        }
    }
}

pub fn port_in_use(port: u16) -> bool {
    std::net::TcpListener::bind((util::LISTEN_HOST, port)).is_err()
}

// ------------------------------------------------------------- otomatik başlatma

pub fn autostart_enabled() -> bool {
    let home = util::home_dir();
    home.join(".config/systemd/user/mebbypass.service").exists()
        || home.join(".config/autostart/mebbypass-autostart.desktop").exists()
}

pub fn set_autostart(enable: bool) {
    let home = util::home_dir();
    let unit_dir = home.join(".config/systemd/user");
    let unit = unit_dir.join("mebbypass.service");
    if which("systemctl").is_some() {
        if enable {
            let _ = fs::create_dir_all(&unit_dir);
            let exe = which("mebbypass")
                .map(|p| p.to_string_lossy().to_string())
                .unwrap_or_else(|| "/usr/bin/mebbypass".into());
            let content = format!(
                "[Unit]\nDescription=mebbypass proxy\nAfter=network-online.target\n\n[Service]\nExecStart={exe} --sistem\nRestart=on-failure\nRestartSec=5\nRestartPreventExitStatus=3\n\n[Install]\nWantedBy=default.target\n"
            );
            if fs::write(&unit, content).is_ok() {
                let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
                let _ = Command::new("systemctl").args(["--user", "enable", "mebbypass"]).output();
                return;
            }
        } else {
            let _ = Command::new("systemctl").args(["--user", "disable", "mebbypass"]).output();
            let _ = fs::remove_file(&unit);
            let _ = Command::new("systemctl").args(["--user", "daemon-reload"]).output();
            return;
        }
    }
    let d = home.join(".config/autostart");
    let xdg = d.join("mebbypass-autostart.desktop");
    if enable {
        let _ = fs::create_dir_all(&d);
        let content = "[Desktop Entry]\nType=Application\nName=mebbypass\nDescription=MEB bypass proxy\nExec=mebbypass --sistem\nTerminal=false\nX-GNOME-Autostart-enabled=true\n";
        let _ = fs::write(&xdg, content);
    } else {
        let _ = fs::remove_file(&xdg);
    }
}

// ------------------------------------------------------------- arka plan süreci

pub fn spawn_background(port: u16, chunk: usize, sistem: bool) -> Result<i32, String> {
    let exe = std::env::current_exe().map_err(|e| format!("çalıştırılabilir yol: {e}"))?;
    let mut cmd = Command::new(exe);
    cmd.args(["-p", &port.to_string(), "--chunk", &chunk.to_string()]);
    if sistem {
        cmd.arg("--sistem");
    }
    cmd.stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    let child = cmd.spawn().map_err(|e| format!("arka plan süreci açılamadı: {e}"))?;
    let pid = child.id() as i32;
    let _ = fs::create_dir_all(util::state_dir());
    let _ = fs::write(util::pid_file(), pid.to_string());
    let deadline = Instant::now() + Duration::from_secs(6);
    while Instant::now() < deadline {
        if let Some(p) = util::read_trim(&util::port_file()) {
            if p == port.to_string() {
                return Ok(pid);
            }
        }
        // Süreç hemen öldüyse hata bildir.
        if unsafe { libc::kill(pid, 0) } != 0 {
            return Err(format!(
                "arka plan süreci başlatılamadı; log: {}",
                util::log_file().display()
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err(format!(
        "arka plan süreci {port} portunu açamadı; log: {}",
        util::log_file().display()
    ))
}

// ------------------------------------------------------------- GUI kilidi

pub fn gui_lock_path() -> PathBuf {
    util::state_dir().join("gui.pid")
}

pub fn acquire_gui_lock() -> bool {
    let path = gui_lock_path();
    let _ = fs::create_dir_all(util::state_dir());
    let other = util::read_trim(&path).and_then(|s| s.parse::<i32>().ok()).unwrap_or(0);
    if other != 0 && other != std::process::id() as i32 && util::pid_alive(other) {
        return false;
    }
    fs::write(&path, std::process::id().to_string()).is_ok()
}

pub fn release_gui_lock() {
    let path = gui_lock_path();
    if util::read_trim(&path).and_then(|s| s.parse::<i32>().ok()) == Some(std::process::id() as i32) {
        let _ = fs::remove_file(&path);
    }
}

pub fn is_root() -> bool {
    unsafe { libc::geteuid() == 0 }
}

pub fn exists_in_path(name: &str) -> Option<PathBuf> {
    which(name)
}

pub fn path_contains(dir: &Path, name: &str) -> bool {
    dir.join(name).exists()
}
