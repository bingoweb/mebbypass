//! Otomatik teşhis: tüm katmanları sınar, masaüstüne Markdown rapor yazar.

use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::process::Command;
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::client::TlsStream;

use crate::dns;
use crate::proxy::Server;
use crate::sni;
use crate::system;
use crate::tls;
use crate::util::{self, ALLOWED_SNIS};

const PROBE_TARGETS: &[&str] = &[
    "www.youtube.com",
    "www.instagram.com",
    "www.facebook.com",
    "x.com",
    "chat.openai.com",
];

struct Row {
    bolum: &'static str,
    ad: String,
    ok: bool,
    uyari: bool,
    sure: f64,
    ayrinti: String,
}

pub fn desktop_dir() -> PathBuf {
    let home = util::home_dir();
    if let Ok(text) = std::fs::read_to_string(home.join(".config/user-dirs.dirs")) {
        for line in text.lines() {
            if let Some(rest) = line.strip_prefix("XDG_DESKTOP_DIR=") {
                let p = rest.trim().trim_matches('"').replace("$HOME", &home.to_string_lossy());
                let pb = PathBuf::from(p);
                if pb.is_dir() {
                    return pb;
                }
            }
        }
    }
    for name in ["Masaüstü", "Desktop"] {
        let p = home.join(name);
        if p.is_dir() {
            return p;
        }
    }
    home
}

fn os_name() -> String {
    if let Ok(text) = std::fs::read_to_string("/etc/os-release") {
        for line in text.lines() {
            if let Some(v) = line.strip_prefix("PRETTY_NAME=") {
                return v.trim().trim_matches('"').to_string();
            }
        }
    }
    format!("{} {}", std::env::consts::OS, std::env::consts::ARCH)
}

fn which(name: &str) -> String {
    system::exists_in_path(name)
        .map(|p| p.to_string_lossy().to_string())
        .unwrap_or_else(|| "bulunamadı".into())
}

fn gsettings_get(schema: &str, key: &str) -> String {
    if system::exists_in_path("gsettings").is_none() {
        return "gsettings yok".into();
    }
    match Command::new("gsettings").args(["get", schema, key]).output() {
        Ok(o) => {
            let s = String::from_utf8_lossy(&o.stdout).trim().to_string();
            if s.is_empty() { "(boş)".into() } else { s }
        }
        Err(e) => format!("hata: {e}"),
    }
}

async fn proxy_connect(port: u16, host: &str) -> Result<TcpStream, String> {
    let mut s = tokio::time::timeout(
        Duration::from_secs(20),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    .map_err(|_| "proxy'ye bağlanılamadı: zaman aşımı".to_string())?
    .map_err(|e| format!("proxy'ye bağlanılamadı: {e}"))?;
    let req = format!("CONNECT {host}:443 HTTP/1.1\r\nHost: {host}\r\n\r\n");
    s.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
    let mut resp = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while util::find_sub(&resp, b"\r\n\r\n").is_none() {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        let Ok(r) = tokio::time::timeout(remain, s.read(&mut buf)).await else {
            return Err("CONNECT yanıtı zaman aşımı".into());
        };
        let n = r.map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        resp.extend_from_slice(&buf[..n]);
        if resp.len() > 65536 {
            break;
        }
    }
    let first = String::from_utf8_lossy(resp.split(|&b| b == b'\n').next().unwrap_or(b"")).to_string();
    if !first.contains(" 200") {
        return Err(format!("CONNECT yanıtı: {first:?}"));
    }
    Ok(s)
}

async fn proxy_tls(port: u16, host: &str, verify: bool) -> Result<TlsStream<TcpStream>, String> {
    let s = proxy_connect(port, host).await?;
    tls::tls_on_stream(s, host, verify, &["http/1.1"], Duration::from_secs(20)).await
}

async fn connect_tls_test(port: u16, host: &str) -> (bool, String) {
    let (mut tls_stream, cert_note) = match proxy_tls(port, host, true).await {
        Ok(t) => (t, "sertifika doğrulandı".to_string()),
        Err(e) => {
            let first = e.clone();
            match proxy_tls(port, host, false).await {
                Ok(t) => (t, format!("sertifika DOĞRULANAMADI ({first})")),
                Err(e2) => {
                    return (
                        false,
                        format!("TLS el sıkışması başarısız: {first} / {e2}"),
                    );
                }
            }
        }
    };
    let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
    if let Err(e) = tls_stream.write_all(req.as_bytes()).await {
        return (false, format!("tünel hatası: {e}"));
    }
    let _ = tls_stream.flush().await;
    let mut data = [0u8; 1024];
    let line = match tokio::time::timeout(Duration::from_secs(20), tls_stream.read(&mut data)).await {
        Ok(Ok(n)) if n > 0 => String::from_utf8_lossy(&data[..n]).lines().next().unwrap_or("").to_string(),
        _ => "(yanıt yok)".to_string(),
    };
    let code = line.split_whitespace().nth(1).unwrap_or("?").to_string();
    let ok = line.contains(" 200") || line.contains(" 301") || line.contains(" 302");
    (ok, format!("site yanıtı: HTTP {code} ({cert_note})"))
}

async fn plain_http_test(port: u16, host: &str) -> (bool, String) {
    let mut s = match tokio::time::timeout(
        Duration::from_secs(20),
        TcpStream::connect(("127.0.0.1", port)),
    )
    .await
    {
        Ok(Ok(s)) => s,
        _ => return (false, "proxy'ye bağlanılamadı".into()),
    };
    let req = format!(
        "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n"
    );
    if tokio::time::timeout(Duration::from_secs(20), s.write_all(req.as_bytes())).await.map(|r| r.is_err()).unwrap_or(true) {
        return (false, "bağlantı hatası".into());
    }
    let mut data = Vec::new();
    let mut buf = [0u8; 4096];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            break;
        }
        match tokio::time::timeout(remain, s.read(&mut buf)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => {
                data.extend_from_slice(&buf[..n]);
                if data.len() > 131072 {
                    break;
                }
            }
        }
    }
    let line = String::from_utf8_lossy(data.split(|&b| b == b'\n').next().unwrap_or(b"")).to_string();
    let code = line.split_whitespace().nth(1).unwrap_or("?").to_string();
    let low = String::from_utf8_lossy(&data).to_lowercase();
    let blocked = util::BLOCK_SIGNATURES.iter().any(|m| low.contains(m));
    let detail = format!(
        "yanıt: HTTP {code}{}",
        if blocked { " — MEB BLOK SAYFASI imzası bulundu!" } else { "" }
    );
    let ok = !blocked && matches!(code.as_str(), "200" | "301" | "302" | "303");
    (ok, detail)
}

fn dns_a_query(name: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let rnd: u16 = rand::random();
    out.extend_from_slice(&rnd.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for part in name.split('.') {
        out.push(part.len() as u8);
        out.extend_from_slice(part.as_bytes());
    }
    out.push(0);
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);
    out
}

async fn udp53_test() -> (bool, String) {
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return (false, format!("hata: {e}")),
    };
    if sock.send_to(&dns_a_query("example.com"), "8.8.8.8:53").await.is_err() {
        return (false, "gönderilemedi".into());
    }
    let mut buf = [0u8; 4096];
    match tokio::time::timeout(Duration::from_secs(6), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => {
            let an = if n >= 10 { u16::from_be_bytes([buf[6], buf[7]]) } else { 0 };
            (
                an > 0,
                format!("UDP 53 yanıt verdi ({n} bayt, {an} cevap) — dış DNS'e doğrudan erişim var"),
            )
        }
        Ok(Err(e)) => (false, format!("hata: {e}")),
        Err(_) => (false, "yanıt yok — UDP 53 dışarı engelli".into()),
    }
}

async fn dot_test() -> (bool, String) {
    let res: Result<(bool, String), String> = async {
        let tcp = tokio::time::timeout(
            Duration::from_secs(10),
            TcpStream::connect("1.1.1.1:853"),
        )
        .await
        .map_err(|_| "zaman aşımı".to_string())?
        .map_err(|e| e.to_string())?;
        let mut tls_s = tls::tls_on_stream(
            tcp,
            "cloudflare-dns.com",
            true,
            &["dot"],
            Duration::from_secs(10),
        )
        .await?;
        let q = dns_a_query("example.com");
        let mut framed = Vec::new();
        framed.extend_from_slice(&(q.len() as u16).to_be_bytes());
        framed.extend_from_slice(&q);
        tls_s.write_all(&framed).await.map_err(|e| e.to_string())?;
        let mut hdr = [0u8; 2];
        tls_s.read_exact(&mut hdr).await.map_err(|e| e.to_string())?;
        let ln = u16::from_be_bytes(hdr) as usize;
        let mut data = vec![0u8; ln];
        tls_s.read_exact(&mut data).await.map_err(|e| e.to_string())?;
        let an = if data.len() >= 10 { u16::from_be_bytes([data[6], data[7]]) } else { 0 };
        Ok((an > 0, format!("DoT çalışıyor (1.1.1.1:853, {an} cevap) — ek DNS yolu")))
    }
    .await;
    match res {
        Ok(v) => v,
        Err(e) => (false, format!("DoT yok/hata: {e}")),
    }
}

async fn quic_probe(ip: &str) -> (bool, String) {
    let sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(e) => return (false, format!("hata: {e}")),
    };
    let mut payload = vec![0x80, 0, 0, 0, 0, 0x08];
    let rnd: [u8; 8] = rand::random();
    payload.extend_from_slice(&rnd);
    payload.push(0);
    if sock.send_to(&payload, format!("{ip}:443")).await.is_err() {
        return (false, "gönderilemedi".into());
    }
    let mut buf = [0u8; 2048];
    match tokio::time::timeout(Duration::from_secs(6), sock.recv_from(&mut buf)).await {
        Ok(Ok((n, _))) => (
            true,
            format!("UDP 443 AÇIK ({ip}: {n} bayt VN yanıtı) — tarayıcı HTTP/3'e açılırsa TCP-SNI filtresi devre dışı kalır"),
        ),
        Ok(Err(e)) => (false, format!("hata: {e}")),
        Err(_) => (false, format!("yanıt yok — UDP 443 filtreli olabilir ({ip})")),
    }
}

async fn diagnostic_port_free(port: u16) -> bool {
    !system::port_in_use(port)
}

/// Tüm testleri koşar, raporu masaüstüne yazar; rapor yolunu döndürür.
pub async fn run_diagnosis<F: Fn(String)>(progress: F) -> String {
    let mut rows: Vec<Row> = Vec::new();
    let t_all = Instant::now();
    macro_rules! record {
        ($bolum:expr, $ad:expr, $ok:expr, $ayr:expr, $sure:expr) => {
            rows.push(Row { bolum: $bolum, ad: $ad, ok: $ok, uyari: false, sure: $sure, ayrinti: $ayr });
        };
        ($bolum:expr, $ad:expr, $ok:expr, $ayr:expr, $sure:expr, $uyari:expr) => {
            rows.push(Row { bolum: $bolum, ad: $ad, ok: $ok, uyari: $uyari, sure: $sure, ayrinti: $ayr });
        };
    }

    progress("Ortam bilgileri toplanıyor…".into());
    let port8080_free = diagnostic_port_free(util::DEFAULT_PORT).await;
    record!("Ortam", "mebbypass sürümü".into(), true, crate::VERSION.into(), 0.0);
    record!("Ortam", "Dil / derleyici".into(), true, "Rust (yerel ikili)".into(), 0.0);
    record!("Ortam", "İşletim sistemi".into(), true, os_name(), 0.0);
    let hostname = std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default();
    let user = std::env::var("USER").unwrap_or_default();
    record!(
        "Ortam",
        "Bilgisayar / kullanıcı adı".into(),
        true,
        format!("{} / {}", hostname.trim(), user),
        0.0
    );
    record!(
        "Ortam",
        "8080 portu boş mu?".into(),
        port8080_free,
        if port8080_free { "boş".into() } else { "DOLU — mebbypass zaten çalışıyor veya başka program kullanıyor".into() },
        0.0
    );
    let ports_state = util::PORT_CANDIDATES
        .iter()
        .map(|p| format!("{p}={}", if !system::port_in_use(*p) { "boş" } else { "dolu" }))
        .collect::<Vec<_>>()
        .join(", ");
    record!("Ortam", "Yedek port adayları (8080 doluysa otomatik seçim)".into(), true, ports_state, 0.0);
    record!("Ortam", "gsettings".into(), which("gsettings") != "bulunamadı", which("gsettings"), 0.0);
    record!("Ortam", "firefox".into(), which("firefox") != "bulunamadı", which("firefox"), 0.0);

    progress("DNS katmanı test ediliyor…".into());
    let t0 = Instant::now();
    let sys_ips = tls::resolve_system("example.com").await;
    record!(
        "DNS",
        "Sistem DNS'i (example.com)".into(),
        !sys_ips.is_empty(),
        if sys_ips.is_empty() { "cevap yok".into() } else { sys_ips.iter().take(3).map(|i| i.to_string()).collect::<Vec<_>>().join(", ") },
        t0.elapsed().as_secs_f64()
    );
    let mut doh_ok_any = false;
    for (url, ip, sni_name) in dns::DOH_PROVIDERS {
        let t0 = Instant::now();
        let v = dns::doh_raw_force(url, ip, sni_name, "example.com", 1).await;
        let mut ips = Vec::new();
        if let Some(ans) = v.get("Answer").and_then(|a| a.as_array()) {
            for a in ans {
                if a.get("type").and_then(|t| t.as_u64()) == Some(1) {
                    if let Some(d) = a.get("data").and_then(|d| d.as_str()) {
                        ips.push(d.to_string());
                    }
                }
            }
        }
        let ok = !ips.is_empty();
        doh_ok_any = doh_ok_any || ok;
        record!(
            "DNS",
            format!("DoH: {url} ({ip}, SNI {sni_name})"),
            ok,
            format!("çözümlenen: {}", if ips.is_empty() { "—".into() } else { ips.iter().take(3).cloned().collect::<Vec<_>>().join(", ") }),
            t0.elapsed().as_secs_f64()
        );
    }

    progress("SNI havuzu taranıyor (birkaç dakika sürebilir)…".into());
    let mut sni_ok: Vec<&str> = Vec::new();
    let mut sni_fail: Vec<&str> = Vec::new();
    let mut sni_unres: Vec<&str> = Vec::new();
    for sni_name in ALLOWED_SNIS {
        let t0 = Instant::now();
        let ips = dns::resolve(sni_name).await;
        let Some(ip) = ips.first().copied() else {
            record!("SNI havuzu", sni_name.to_string(), false, "çözülemedi (DoH + sistem DNS)".into(), t0.elapsed().as_secs_f64(), true);
            sni_unres.push(sni_name);
            continue;
        };
        if sni::try_handshake(ip, 443, sni_name, 8, sni::BLOCK_PROBE_TIMEOUT).await {
            record!("SNI havuzu", sni_name.to_string(), true, format!("ip {ip} — el sıkışma OK (chunk=8)"), t0.elapsed().as_secs_f64());
            sni_ok.push(sni_name);
        } else if sni::try_handshake(ip, 443, sni_name, 0, sni::BLOCK_PROBE_TIMEOUT).await {
            record!("SNI havuzu", sni_name.to_string(), true, format!("ip {ip} — chunk=8 BAŞARISIZ ama chunk=0 OK (parçalama sorunu!)"), t0.elapsed().as_secs_f64(), true);
            sni_ok.push(sni_name);
        } else {
            record!("SNI havuzu", sni_name.to_string(), false, format!("ip {ip} — el sıkışma başarısız (SNI filtreleniyor olabilir)"), t0.elapsed().as_secs_f64());
            sni_fail.push(sni_name);
        }
    }
    for target in PROBE_TARGETS {
        let t0 = Instant::now();
        let ips = dns::resolve(target).await;
        let Some(ip) = ips.first().copied() else {
            record!("Kamufle keşfi", target.to_string(), false, "çözülemedi".into(), t0.elapsed().as_secs_f64(), true);
            continue;
        };
        if sni::try_handshake(ip, 443, target, 8, sni::BLOCK_PROBE_TIMEOUT).await {
            record!("Kamufle keşfi", target.to_string(), true, format!("gerçek SNI ile açık (kamufle gerekmedi), ip {ip}"), t0.elapsed().as_secs_f64());
            continue;
        }
        let mut found = None;
        for alt in ALLOWED_SNIS {
            if alt == target {
                continue;
            }
            if sni::try_handshake(ip, 443, alt, 8, sni::BLOCK_PROBE_TIMEOUT).await {
                found = Some(alt);
                break;
            }
        }
        if let Some(f) = found {
            record!("Kamufle keşfi", target.to_string(), true, format!("SNI {f} ile açıldı, ip {ip}"), t0.elapsed().as_secs_f64());
        } else {
            record!("Kamufle keşfi", target.to_string(), false, format!("havuzdaki hiçbir SNI bu hedefte işe yaramadı, ip {ip}"), t0.elapsed().as_secs_f64());
        }
    }

    progress("Deneysel teknikler sınanıyor…".into());
    let mut sni_bos_ok = None;
    let udp53_ok;
    let dot_ok;
    let quic_ok;
    let quic2_ok;
    let mut ech_hosts: Vec<String> = Vec::new();
    let mut ipv6_ok = None;

    let t0 = Instant::now();
    let yt_ips = dns::resolve("www.youtube.com").await;
    if let Some(ip) = yt_ips.first().copied() {
        let ok = sni::try_handshake(ip, 443, "", 8, sni::BLOCK_PROBE_TIMEOUT).await;
        sni_bos_ok = Some(ok);
        record!(
            "Deneysel teknikler",
            "Boş SNI (SNI uzantısı yok)".into(),
            ok,
            format!("ip {ip} — {}", if ok { "SNI'siz el sıkışma GEÇTİ" } else { "SNI'siz bağlantı reddedildi" }),
            t0.elapsed().as_secs_f64()
        );
        for (variant, vname) in [("WWW.youtube.com", "büyük/küçük harf"), ("www.youtube.com.", "sondaki nokta")] {
            let t0 = Instant::now();
            let ok = sni::try_handshake(ip, 443, variant, 8, sni::BLOCK_PROBE_TIMEOUT).await;
            record!(
                "Deneysel teknikler",
                format!("SNI varyantı: {variant} ({vname})"),
                ok,
                format!("{}, ip {ip}", if ok { "geçti" } else { "geçmedi" }),
                t0.elapsed().as_secs_f64()
            );
        }
    } else {
        record!("Deneysel teknikler", "Boş SNI (SNI uzantısı yok)".into(), false, "hedef çözülemedi".into(), 0.0, true);
    }
    let t0 = Instant::now();
    let (ok, det) = udp53_test().await;
    udp53_ok = ok;
    record!("Deneysel teknikler", "Do53: UDP 53 → 8.8.8.8".into(), ok, det, t0.elapsed().as_secs_f64());
    let t0 = Instant::now();
    let (ok, det) = dot_test().await;
    dot_ok = ok;
    record!("Deneysel teknikler", "DoT: TCP 853 → 1.1.1.1".into(), ok, det, t0.elapsed().as_secs_f64());
    let t0 = Instant::now();
    let (ok, det) = quic_probe("1.1.1.1").await;
    quic_ok = ok;
    record!("Deneysel teknikler", "QUIC: UDP 443 → 1.1.1.1".into(), ok, det, t0.elapsed().as_secs_f64());
    let t0 = Instant::now();
    let (ok, det) = quic_probe("8.8.8.8").await;
    quic2_ok = ok;
    record!("Deneysel teknikler", "QUIC: UDP 443 → 8.8.8.8".into(), ok, det, t0.elapsed().as_secs_f64());
    let t0 = Instant::now();
    let aaaa = dns::doh_answers("www.google.com", 28).await;
    if let Some(a) = aaaa.first() {
        if let Ok(ip) = a.parse::<IpAddr>() {
            let ok = sni::try_handshake(ip, 443, "www.google.com", 8, sni::BLOCK_PROBE_TIMEOUT).await;
            ipv6_ok = Some(ok);
            record!(
                "Deneysel teknikler",
                format!("IPv6 yolu (AAAA {a})"),
                ok,
                if ok { "IPv6 üzerinde el sıkışma GEÇTİ — filtrelenmeyen yedek yol!".into() } else { "IPv6 bağlantısı geçmedi".into() },
                t0.elapsed().as_secs_f64()
            );
        }
    } else {
        record!("Deneysel teknikler", "IPv6 yolu".into(), false, "AAAA kaydı çözülemedi (bu ağ IPv6 vermiyor olabilir)".into(), t0.elapsed().as_secs_f64(), true);
    }
    for ech_host in ["www.youtube.com", "www.instagram.com", "chat.openai.com"] {
        let t0 = Instant::now();
        let recs = dns::doh_answers(ech_host, 65).await;
        let has = recs.iter().any(|d| d.contains("ech="));
        if has {
            ech_hosts.push(ech_host.to_string());
        }
        record!(
            "Deneysel teknikler",
            format!("ECH kaydı: {ech_host}"),
            has,
            if has { "HTTPS RR içinde ech= VAR — tarayıcı SNI'yi tamamen gizleyebilir".into() } else { "ech= kaydı yok".into() },
            t0.elapsed().as_secs_f64()
        );
    }
    let raw_fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, libc::IPPROTO_TCP) };
    let raw_ok = raw_fd >= 0;
    if raw_fd >= 0 {
        unsafe { libc::close(raw_fd) };
    }
    record!(
        "Deneysel teknikler",
        "IP parçalama izni (raw socket)".into(),
        raw_ok,
        if raw_ok { "raw socket açıldı — IP düzeyinde parçalama mümkün".into() } else { "raw socket izni yok".into() },
        0.0
    );

    progress("Proxy uçtan uca test ediliyor…".into());
    let mut server = Server::new(0, 8, false, false);
    match server.start().await {
        Ok(()) => {
            let port = server.port;
            let t0 = Instant::now();
            let (ok, detail) = connect_tls_test(port, "www.youtube.com").await;
            record!(
                "Proxy",
                "CONNECT + TLS döngüsü (www.youtube.com)".into(),
                ok,
                format!("{detail} — proxy portu {port}"),
                t0.elapsed().as_secs_f64()
            );
            let t0 = Instant::now();
            let (ok, detail) = plain_http_test(port, "example.com").await;
            record!("Proxy", "Düz HTTP (example.com)".into(), ok, detail, t0.elapsed().as_secs_f64());
            server.stop().await;
        }
        Err(e) => {
            record!("Proxy", "Dinleyici başlatma".into(), false, format!("hata: {e:?}"), 0.0);
        }
    }

    progress("Sistem entegrasyonu kontrol ediliyor…".into());
    let mode = gsettings_get("org.gnome.system.proxy", "mode");
    if mode.starts_with("gsettings yok") || mode.starts_with("hata") {
        record!("Sistem", "gsettings proxy modu".into(), false, mode, 0.0, true);
    } else {
        record!("Sistem", "gsettings proxy modu".into(), true, format!("mevcut değer: {mode}"), 0.0);
    }
    let log_exists = util::log_file().exists();
    record!(
        "Sistem",
        "Log dosyası".into(),
        log_exists,
        if log_exists { util::log_file().display().to_string() } else { "henüz yok".into() },
        0.0,
        !log_exists
    );
    let pid = util::read_pid_file();
    let running_pid = if util::pid_alive(pid) { Some(pid) } else { None };
    record!(
        "Sistem",
        "Çalışan mebbypass süreci".into(),
        running_pid.is_some(),
        if let Some(p) = running_pid { format!("PID {p} çalışıyor") } else { "çalışmıyor (bu normal olabilir)".into() },
        0.0
    );
    let st = util::stats();
    record!(
        "Sistem",
        "Bu oturumdaki sayaçlar".into(),
        true,
        format!(
            "DoH başarılı {} / başarısız {} · SNI kamufle {} · SNI bulunamadı {}",
            st["doh_ok"], st["doh_fail"], st["kamufle"], st["basarisiz"]
        ),
        0.0
    );

    progress("Rapor masaüstüne yazılıyor…".into());
    let total = t_all.elapsed().as_secs_f64();
    let mut lines: Vec<String> = Vec::new();
    let mut ap = |s: String| lines.push(s);
    ap("# mebbypass otomatik teşhis raporu".into());
    ap(String::new());
    ap(format!("* **Tarih:** {}", chrono::Local::now().format("%d.%m.%Y %H:%M")));
    ap(format!("* **mebbypass sürümü:** {}", crate::VERSION));
    ap(format!("* **Toplam test süresi:** {total:.1} saniye"));
    ap(format!("* **Sistem:** {}", os_name()));
    ap(String::new());
    ap("## Özet".into());
    ap(String::new());
    ap("| # | Test | Sonuç | Süre | Açıklama |".into());
    ap("|---|------|-------|------|----------|".into());
    for (i, r) in rows.iter().enumerate() {
        let icon = if r.uyari { "⚠️" } else if r.ok { "✅" } else { "❌" };
        ap(format!(
            "| {} | {} | {} | {:.1}s | {} |",
            i + 1,
            r.ad.replace('|', "\\|"),
            icon,
            r.sure,
            r.ayrinti.replace('|', "\\|")
        ));
    }
    ap(String::new());
    let mut current = "";
    for (i, r) in rows.iter().enumerate() {
        if r.bolum != current {
            current = r.bolum;
            ap(format!("## {current}"));
            ap(String::new());
        }
        let icon = if r.uyari { "⚠️" } else if r.ok { "✅" } else { "❌" };
        ap(format!("{}. **{}** — {} ({:.1}s)", i + 1, r.ad, icon, r.sure));
        if !r.ayrinti.is_empty() {
            ap(format!("   - {}", r.ayrinti));
        }
    }
    ap(String::new());
    ap("## Otomatik öneriler".into());
    ap(String::new());
    let mut recs: Vec<String> = Vec::new();
    if !doh_ok_any {
        recs.push("DoH sağlayıcılarının hiçbiri yanıt vermedi: okul ağı 443 üzerinden dış DNS'e izin vermiyor olabilir.".into());
    }
    if !sni_ok.is_empty() && sni_fail.is_empty() {
        recs.push("SNI havuzunun tamamı el sıkışmayı geçti: bu ağda SNI filtresi gevşek görünüyor.".into());
    } else if !sni_ok.is_empty() {
        recs.push(format!("Çalışan SNI'ler: {}", sni_ok.iter().take(6).cloned().collect::<Vec<_>>().join(", ")));
        recs.push(format!("Başarısız SNI'ler: {}", if sni_fail.is_empty() { "—".into() } else { sni_fail.join(", ") }));
    } else if !sni_unres.is_empty() {
        recs.push("SNI adlarının hiçbiri çözümlenemedi: DNS katmanı tamamen tıkık olabilir.".into());
    } else {
        recs.push("SNI havuzundaki hiçbir domain el sıkışmayı geçemedi: okulun izin listesi farklı olabilir.".into());
    }
    if !port8080_free {
        recs.push("8080 portu kullanımda: mebbypass otomatik yedek porta düşer (8081, 8888, 9090, 3128, 8443, 1080).".into());
    }
    if udp53_ok {
        recs.push("UDP 53 dışarı açık: dış DNS yedek yol olarak kullanılabilir.".into());
    }
    if dot_ok {
        recs.push("TCP 853 açık: DoT ek bir DNS yolu.".into());
    }
    if quic_ok || quic2_ok {
        recs.push("UDP 443 açık (QUIC): tarayıcı HTTP/3'e açılırsa trafik TCP-SNI filtresini görmez.".into());
    }
    if sni_bos_ok == Some(true) {
        recs.push("Boş SNI geçti: SNI'siz ClientHello filtresi aşıyor.".into());
    }
    if !ech_hosts.is_empty() {
        recs.push(format!("ECH kaydı bulunan hostlar: {}", ech_hosts.join(", ")));
    }
    if ipv6_ok == Some(true) {
        recs.push("IPv6 yolu çalışıyor: yedek yol olarak kullanılabilir.".into());
    }
    recs.push("Bu raporu hata bildirirken sohbete geri gönderin.".into());
    for r in recs {
        ap(format!("- {r}"));
    }
    ap(String::new());
    ap("## Log son satırları".into());
    ap(String::new());
    ap("```".into());
    ap(tail(&util::log_file(), 20));
    ap("```".into());
    ap(String::new());

    let dir = desktop_dir();
    let name = format!("mebbypass-teşhis-{}.md", chrono::Local::now().format("%Y-%m-%d_%H%M"));
    let path = dir.join(&name);
    let content = lines.join("\n");
    if std::fs::write(&path, &content).is_err() {
        let fallback = util::home_dir().join(&name);
        let _ = std::fs::write(&fallback, &content);
        return fallback.to_string_lossy().to_string();
    }
    path.to_string_lossy().to_string()
}

fn tail(path: &std::path::Path, n: usize) -> String {
    match std::fs::read_to_string(path) {
        Ok(text) => {
            let lines: Vec<&str> = text.lines().collect();
            if lines.is_empty() {
                "(boş dosya)".into()
            } else {
                lines[lines.len().saturating_sub(n)..].join("\n")
            }
        }
        Err(_) => format!("(dosya yok: {})", path.display()),
    }
}

pub fn unused_addr_marker(_a: SocketAddr) {}
