//! Yerel HTTP proxy sunucusu: CONNECT + düz HTTP, DoH, SNI kamufle,
//! fronting, şifreli tünel ve Cloudflare fetch kipi yönlendirmesi.

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

use crate::dns;
use crate::fronting;
use crate::sni;
use crate::system;
use crate::tls;
use crate::tunnel;
use crate::util::{self, LISTEN_HOST};

pub const TUNNEL_IDLE_TIMEOUT: Duration = Duration::from_secs(600);

#[derive(Debug)]
pub enum StartError {
    AlreadyRunning(i32),
    Io(String),
}

pub struct Server {
    pub port: u16,
    pub chunk: usize,
    auto: bool,
    guard: bool,
    running: Arc<AtomicBool>,
    cancel: Option<oneshot::Sender<()>>,
    handle: Option<JoinHandle<()>>,
}

impl Server {
    pub fn new(port: u16, chunk: usize, auto: bool, guard: bool) -> Self {
        Self {
            port,
            chunk,
            auto,
            guard,
            running: Arc::new(AtomicBool::new(false)),
            cancel: None,
            handle: None,
        }
    }

    pub fn running(&self) -> bool {
        self.running.load(Ordering::Relaxed)
    }

    pub async fn start(&mut self) -> Result<(), StartError> {
        if self.running() {
            return Ok(());
        }
        let mut locked = false;
        if self.guard {
            match system::acquire_instance_lock() {
                Ok(()) => locked = true,
                Err(e) => {
                    if let Some(pid_s) = e.strip_prefix("zaten çalışıyor:") {
                        let pid = pid_s.parse().unwrap_or(0);
                        return Err(StartError::AlreadyRunning(pid));
                    }
                    return Err(StartError::Io(e));
                }
            }
        }
        let mut ports = vec![self.port];
        if self.auto {
            for p in util::PORT_CANDIDATES {
                if *p != self.port {
                    ports.push(*p);
                }
            }
            ports.push(0);
        }
        let mut listener: Option<TcpListener> = None;
        let mut last_err = String::new();
        for p in ports {
            let res: Result<TcpListener, std::io::Error> = (|| {
                let sock = TcpSocket::new_v4()?;
                sock.set_reuseaddr(true)?;
                sock.bind(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), p))?;
                sock.listen(64)
            })();
            match res {
                Ok(l) => {
                    let real_port = l.local_addr().map(|a| a.port()).unwrap_or(p);
                    self.port = real_port;
                    listener = Some(l);
                    break;
                }
                Err(e) => last_err = e.to_string(),
            }
        }
        let Some(listener) = listener else {
            if locked {
                system::remove_own_pid_files();
            }
            return Err(StartError::Io(format!("tüm port adayları dolu ({last_err})")));
        };
        if locked {
            system::write_pid_files();
            system::mark_user_stop(false);
        }
        if self.guard {
            let _ = std::fs::create_dir_all(util::state_dir());
            let _ = std::fs::write(util::port_file(), self.port.to_string());
        }
        self.running.store(true, Ordering::Relaxed);
        let (tx, mut rx) = oneshot::channel::<()>();
        self.cancel = Some(tx);
        let running = self.running.clone();
        let chunk = self.chunk;
        let handle = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = &mut rx => break,
                    res = listener.accept() => {
                        match res {
                            Ok((client, _addr)) => {
                                let _ = client.set_nodelay(true);
                                tokio::spawn(async move {
                                    handle_client(client, chunk).await;
                                });
                            }
                            Err(_) => {
                                tokio::time::sleep(Duration::from_millis(50)).await;
                            }
                        }
                    }
                }
            }
            running.store(false, Ordering::Relaxed);
        });
        self.handle = Some(handle);
        Ok(())
    }

    pub async fn stop(&mut self) {
        self.running.store(false, Ordering::Relaxed);
        if let Some(tx) = self.cancel.take() {
            let _ = tx.send(());
        }
        if let Some(h) = self.handle.take() {
            let _ = tokio::time::timeout(Duration::from_secs(2), h).await;
        }
        if let Some(p) = util::read_trim(&util::port_file()) {
            if p == self.port.to_string() {
                let _ = std::fs::remove_file(util::port_file());
            }
        }
        if self.guard {
            system::remove_own_pid_files();
        }
    }
}

// --------------------------------------------------------------- istemci akışı

pub async fn handle_client(mut client: TcpStream, chunk: usize) {
    // İstek satırı TCP'ye parça parça gelebilir; "\r\n" görülene dek oku ki
    // CONNECT hedefi yarım kalmasın.
    let mut first = vec![0u8; util::BUF_SIZE];
    let mut n = 0usize;
    let read_ok = tokio::time::timeout(util::CLIENT_FIRST_TIMEOUT, async {
        loop {
            match client.read(&mut first[n..]).await {
                Ok(0) | Err(_) => return false,
                Ok(k) => {
                    n += k;
                    if util::find_sub(&first[..n], b"\r\n").is_some() || n >= util::BUF_SIZE {
                        return true;
                    }
                }
            }
        }
    })
    .await;
    if !matches!(read_ok, Ok(true)) || n == 0 {
        return;
    }
    first.truncate(n);
    if first.starts_with(b"CONNECT ") {
        let target = first
            .split(|&b| b == b' ')
            .nth(1)
            .map(|t| String::from_utf8_lossy(t).to_string())
            .unwrap_or_default();
        handle_connect(client, target, chunk).await;
    } else {
        let method = first.split(|&b| b == b' ').next().unwrap_or(b"");
        let known: &[&[u8]] = &[
            b"GET", b"POST", b"PUT", b"DELETE", b"HEAD", b"OPTIONS", b"PATCH",
        ];
        if known.iter().any(|m| *m == method) {
            handle_plain_http(client, first, chunk).await;
        }
    }
}

/// Tarayıcının ilk TLS kaydını (ClientHello) 5 sn içinde okur.
async fn read_first_tls_record(client: &mut TcpStream) -> Vec<u8> {
    let mut first_flight: Vec<u8> = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = vec![0u8; util::BUF_SIZE];
        loop {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    first_flight.extend_from_slice(&buf[..n]);
                    if first_flight.len() >= 5 && first_flight[0] == 0x16 {
                        let rec_len = u16::from_be_bytes([first_flight[3], first_flight[4]]) as usize;
                        if first_flight.len() >= 5 + rec_len {
                            break;
                        }
                    }
                }
            }
        }
    })
    .await;
    first_flight
}

async fn write_and_close(client: &mut TcpStream, resp: &[u8]) {
    let _ = client.write_all(resp).await;
    let _ = client.shutdown().await;
}

async fn handle_connect(mut client: TcpStream, target: String, chunk: usize) {
    let (host, port) = match target.rsplit_once(':') {
        Some((h, p)) if !h.is_empty() => match p.parse::<u16>() {
            Ok(p) if p > 0 => (h.to_string(), p),
            _ => {
                write_and_close(&mut client, b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
                return;
            }
        },
        _ => {
            write_and_close(&mut client, b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
            return;
        }
    };

    let ips = dns::resolve(&host).await;
    if ips.is_empty() {
        util::log(&format!("Çözünemedi: {host}"));
        write_and_close(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    }

    // Gizlilik kipi: tüm HTTPS şifreli tünelden geçer. Cloudflare adresleri
    // doğrudan fetch kipine gider; diğerlerinde ham tünel denenir, Worker
    // hedefe bağlanamazsa (OpenFail ya da ilk veri gelmezse) otomatik olarak
    // fetch kipine geçilir. Site başına liste tutulmaz.
    if port == 443 && tunnel::available() && tunnel::all_enabled() {
        let is_cf = ips.iter().any(|ip| tunnel::is_cloudflare_ip(*ip));
        if is_cf && tunnel::relay_available() {
            match tunnel::open_tunnel_relay(&host, port).await {
                Ok(mut handle) => {
                    util::log(&format!("relay: {host}:{port} VPS üzerinden aktarılıyor"));
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_err()
                    {
                        return;
                    }
                    let first_flight = read_first_tls_record(&mut client).await;
                    if first_flight.is_empty() {
                        return;
                    }
                    if handle.send(&first_flight).await.is_err() {
                        util::log(&format!(
                            "relay hedefe yazılamadı ({host}); fetch kipine geçiliyor"
                        ));
                        fronting::serve_fetch(
                            fronting::PrefixedStream::new(first_flight, client),
                            &host,
                        )
                        .await;
                        return;
                    }
                    match handle.recv(Some(Duration::from_secs(8))).await {
                        Ok(data) if !data.is_empty() => {
                            tunnel::bridge_with_first(client, handle, &data).await;
                        }
                        _ => {
                            util::log(&format!(
                                "relay hedefe ulaşamadı ({host}); fetch kipine geçiliyor"
                            ));
                            fronting::serve_fetch(
                                fronting::PrefixedStream::new(first_flight, client),
                                &host,
                            )
                            .await;
                        }
                    }
                    return;
                }
                Err(e) => {
                    util::log(&format!(
                        "relay açılamadı ({host}:{port}: {e}); Worker tüneline geçiliyor"
                    ));
                }
            }
        }
        if is_cf {
            util::log(&format!(
                "fetch kipi: {host}:{port} Cloudflare adresinde; Worker fetch() üzerinden aktarılıyor"
            ));
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_ok()
            {
                fronting::serve_fetch(client, &host).await;
            }
            return;
        }
        match tunnel::open_tunnel(&host, port).await {
            Ok(mut handle) => {
                util::log(&format!("tünel: {host}:{port} işçi üzerinden aktarılıyor"));
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let first_flight = read_first_tls_record(&mut client).await;
                if first_flight.is_empty() {
                    return;
                }
                if handle.send(&first_flight).await.is_err() {
                    util::log(&format!(
                        "tünel hedefe yazılamadı ({host}); otomatik fetch kipine geçiliyor"
                    ));
                    fronting::serve_fetch(fronting::PrefixedStream::new(first_flight, client), &host)
                        .await;
                    return;
                }
                match handle.recv(Some(Duration::from_secs(8))).await {
                    Ok(data) if !data.is_empty() => {
                        tunnel::bridge_with_first(client, handle, &data).await;
                    }
                    _ => {
                        util::log(&format!(
                            "tünel hedefe ulaşamadı ({host}); otomatik fetch kipine geçiliyor"
                        ));
                        fronting::serve_fetch(
                            fronting::PrefixedStream::new(first_flight, client),
                            &host,
                        )
                        .await;
                    }
                }
                return;
            }
            Err(tunnel::OpenError::Rejected(e)) => {
                util::log(&format!(
                    "Worker hedefe bağlanamadı ({host}:{port}: {e}); otomatik fetch kipine geçiliyor"
                ));
                if client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_ok()
                {
                    fronting::serve_fetch(client, &host).await;
                }
                return;
            }
            Err(tunnel::OpenError::Tunnel(e)) => {
                util::log(&format!("tünel açılamadı ({host}:{port}): {e}"));
                // Worker tüneli bu süreç için kapalıysa (güvenlik duvarı vb.)
                // trafiği VPS relay üzerinden aktarmayı dene; başarısızsa
                // aşağıdaki doğrudan yol da güvenlik duvarınca kapalıdır.
                if tunnel::relay_available() {
                    if let Ok(mut handle) = tunnel::open_tunnel_relay(&host, port).await {
                        util::log(&format!(
                            "relay: {host}:{port} VPS üzerinden aktarılıyor (Worker tüneli yok)"
                        ));
                        if client
                            .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                        let first_flight = read_first_tls_record(&mut client).await;
                        if first_flight.is_empty() {
                            return;
                        }
                        if handle.send(&first_flight).await.is_err() {
                            fronting::serve_fetch(
                                fronting::PrefixedStream::new(first_flight, client),
                                &host,
                            )
                            .await;
                            return;
                        }
                        match handle.recv(Some(Duration::from_secs(8))).await {
                            Ok(data) if !data.is_empty() => {
                                tunnel::bridge_with_first(client, handle, &data).await;
                            }
                            _ => {
                                fronting::serve_fetch(
                                    fronting::PrefixedStream::new(first_flight, client),
                                    &host,
                                )
                                .await;
                            }
                        }
                        return;
                    }
                }
            }
        }
    }

    if port == 443 {
        let karar = fronting::decide(&host, &ips).await;
        if karar.mode == "front" {
            if client
                .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                .await
                .is_ok()
            {
                fronting::serve_fronted(client, &host, &ips, &karar.sni).await;
            }
            return;
        }
        if karar.blocked && tunnel::available() {
            match tunnel::open_tunnel(&host, port).await {
                Ok(h) => {
                    util::log(&format!("tünel: {host}:{port} (ön yüz SNI yok) aktarılıyor"));
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_ok()
                    {
                        tunnel::bridge(client, h).await;
                    }
                    return;
                }
                Err(tunnel::OpenError::Rejected(e)) => {
                    util::log(&format!(
                        "Worker hedefe bağlanamadı ({host}:{port}: {e}); otomatik fetch kipine geçiliyor"
                    ));
                    if client
                        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                        .await
                        .is_ok()
                    {
                        fronting::serve_fetch(client, &host).await;
                    }
                    return;
                }
                Err(e) => util::log(&format!("tünel açılamadı ({host}:{port}): {e}")),
            }
        }
    }

    let mut upstream: Option<TcpStream> = None;
    let mut used_ip: Option<IpAddr> = None;
    for ip in &ips {
        match tokio::time::timeout(
            util::CONNECT_TIMEOUT,
            TcpStream::connect(SocketAddr::new(*ip, port)),
        )
        .await
        {
            Ok(Ok(s)) => {
                upstream = Some(s);
                used_ip = Some(*ip);
                break;
            }
            _ => continue,
        }
    }
    let Some(mut upstream) = upstream else {
        util::log(&format!(
            "CONNECT {host}:{port} -> tüm IP'ler ulaşılamadı ({})",
            ips.len()
        ));
        write_and_close(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    let ip = used_ip.unwrap();
    util::log(&format!("CONNECT {host}:{port} -> ip {ip}"));
    if client
        .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        .await
        .is_err()
    {
        return;
    }

    // SNI keşfi tarayıcıya 200 döndükten sonra yapılır.
    let sni_name = sni::pick_sni(&host, &ips, chunk).await;

    // İlk uçuş: tarayıcının ClientHello'su.
    let mut first_flight: Vec<u8> = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(5), async {
        let mut buf = vec![0u8; util::BUF_SIZE];
        loop {
            match client.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    first_flight.extend_from_slice(&buf[..n]);
                    if first_flight.len() >= 5 && first_flight[0] == 0x16 {
                        let rec_len =
                            u16::from_be_bytes([first_flight[3], first_flight[4]]) as usize;
                        if first_flight.len() >= 5 + rec_len {
                            break;
                        }
                    }
                }
            }
        }
    })
    .await;

    let mut sent_first = false;
    if sni_name != host
        && first_flight.first() == Some(&0x16)
        && sni::cert_safe_sni(ip, &sni_name, &host).await
    {
        if let Some(rewritten) = sni::rewrite_client_hello_sni(&first_flight, &sni_name) {
            send_fragmented(&mut upstream, &rewritten, chunk).await;
            sent_first = true;
            util::log(&format!(
                "SNI yeniden yazıldı: {host} -> {sni_name} (sertifika uyumlu, DPI'ya kamufle SNI gidiyor)"
            ));
        }
    }
    if !first_flight.is_empty() && !sent_first {
        send_fragmented(&mut upstream, &first_flight, chunk).await;
    }

    pump_both(client, upstream).await;
}

async fn pump_both(client: TcpStream, upstream: TcpStream) {
    let (mut cr, mut cw) = client.into_split();
    let (mut ur, mut uw) = upstream.into_split();
    let c2u = async {
        let mut buf = vec![0u8; util::BUF_SIZE];
        loop {
            match tokio::time::timeout(TUNNEL_IDLE_TIMEOUT, cr.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    if uw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = uw.shutdown().await;
    };
    let u2c = async {
        let mut buf = vec![0u8; util::BUF_SIZE];
        loop {
            match tokio::time::timeout(TUNNEL_IDLE_TIMEOUT, ur.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
                Ok(Ok(n)) => {
                    if cw.write_all(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(c2u, u2c);
}

/// TLS kayıt sınırlarına saygılı küçük parçalama (DPI kararsızlığı).
pub async fn send_fragmented(stream: &mut TcpStream, data: &[u8], chunk: usize) {
    if chunk == 0 {
        let _ = stream.write_all(data).await;
        return;
    }
    let mut off = 0usize;
    while off < data.len() {
        let rec_len = if data.len() - off >= 5 {
            5 + u16::from_be_bytes([data[off + 3], data[off + 4]]) as usize
        } else {
            data.len() - off
        };
        let rec_len = rec_len.min(data.len() - off);
        let record = &data[off..off + rec_len];
        off += rec_len;
        for part in record.chunks(chunk) {
            if stream.write_all(part).await.is_err() {
                return;
            }
        }
    }
}

async fn handle_plain_http(mut client: TcpStream, first: Vec<u8>, chunk: usize) {
    let mut headers = first;
    while util::find_sub(&headers, b"\r\n\r\n").is_none() {
        let mut buf = vec![0u8; util::BUF_SIZE];
        match client.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => headers.extend_from_slice(&buf[..n]),
        }
        if headers.len() > (1 << 20) {
            break;
        }
    }
    let sep = match util::find_sub(&headers, b"\r\n\r\n") {
        Some(i) => i + 4,
        None => {
            let _ = client.shutdown().await;
            return;
        }
    };
    let head_txt = String::from_utf8_lossy(&headers[..sep - 4]).to_string();
    let mut lines: Vec<String> = head_txt.split("\r\n").map(|s| s.to_string()).collect();
    if lines.is_empty() {
        return;
    }
    let mut first_parts = lines[0].splitn(3, ' ');
    let (Some(method), Some(url), Some(version)) = (first_parts.next(), first_parts.next(), first_parts.next()) else {
        return;
    };
    let method = method.to_string();
    let url = url.to_string();
    let version = version.to_string();
    let mut host = String::new();
    for line in &lines[1..] {
        if line.to_ascii_lowercase().starts_with("host:") {
            host = line.split_once(':').map(|(_, v)| v.trim()).unwrap_or("").to_string();
            break;
        }
    }
    if host.is_empty() {
        write_and_close(&mut client, b"HTTP/1.1 400 Bad Request\r\n\r\n").await;
        return;
    }
    let path = if url.starts_with("http://") || url.starts_with("https://") {
        util::split_url(&url).map(|(_, _, p, _)| p).unwrap_or_else(|| "/".into())
    } else {
        url.clone()
    };
    lines[0] = format!("{method} {path} {version}");
    // Proxy'ye özel başlıklar hedefe sızmasın (parmak izi/iz bırakmaz).
    lines = std::iter::once(lines.remove(0))
        .chain(lines.into_iter().filter(|l| {
            let low = l.to_ascii_lowercase();
            !low.starts_with("proxy-connection:") && !low.starts_with("proxy-authorization:")
        }))
        .collect();
    let mut rewritten = lines.join("\r\n").into_bytes();
    rewritten.extend_from_slice(b"\r\n\r\n");
    if headers.len() > sep {
        rewritten.extend_from_slice(&headers[sep..]);
    }

    if tunnel::available() && tunnel::all_enabled() && !host.ends_with(".workers.dev") {
        let code = if method == "GET" || method == "HEAD" {
            "301 Moved Permanently"
        } else {
            "308 Permanent Redirect"
        };
        let loc = format!("https://{host}{path}");
        let resp = format!(
            "HTTP/1.1 {code}\r\nLocation: {loc}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        );
        let _ = client.write_all(resp.as_bytes()).await;
        util::log(&format!(
            "HTTP {method} {host}{path} -> HTTPS'e yönlendirildi (gizlilik kipi)"
        ));
        let _ = client.shutdown().await;
        return;
    }

    let mut upstream: Option<TcpStream> = None;
    let mut used_ip: Option<IpAddr> = None;
    for addr in dns::resolve(&host).await {
        if let Ok(Ok(s)) = tokio::time::timeout(
            util::CONNECT_TIMEOUT,
            TcpStream::connect(SocketAddr::new(addr, 80)),
        )
        .await
        {
            upstream = Some(s);
            used_ip = Some(addr);
            break;
        }
    }
    let Some(mut upstream) = upstream else {
        write_and_close(&mut client, b"HTTP/1.1 502 Bad Gateway\r\n\r\n").await;
        return;
    };
    let ip = used_ip.unwrap();
    let _ = upstream.set_nodelay(true);
    // Düz HTTP'de parçalama anlamsız: yalnız TLS için.
    send_fragmented(&mut upstream, &rewritten, 0).await;
    let _ = chunk;
    util::log(&format!("HTTP {method} {host}{path} (ip {ip})"));
    pump_both(client, upstream).await;
}

// --------------------------------------------------------------- kendini test

pub async fn run_self_test(chunk: usize) -> i32 {
    println!("\n=== mebbypass kendini testi ===\n");
    let mut ok = true;
    let ips = dns::doh_resolve("example.com").await;
    if let Some(ip) = ips.first() {
        println!("[OK] DoH çözümleme: example.com -> {ip}");
    } else {
        println!("[X]  DoH çözümleme başarısız (fakat sistem DNS'i denenecek)");
        ok = false;
    }
    for sni_name in util::ALLOWED_SNIS.iter().take(4) {
        let ips = tls::resolve_system(sni_name).await;
        let Some(ip) = ips.first() else { continue };
        if sni::try_handshake(*ip, 443, sni_name, chunk, sni::BLOCK_PROBE_TIMEOUT).await {
            println!("[OK] TLS el sıkışması: {sni_name} (ip {ip})");
        } else {
            println!("[--] {sni_name}: el sıkışma başarısız (engelli olabilir)");
        }
    }
    let target = "www.youtube.com";
    let ips = dns::resolve(target).await;
    if let Some(ip) = ips.first() {
        let picked = sni::pick_sni(target, &ips, chunk).await;
        if picked != target {
            println!("[OK] Kamufle: {target} -> SNI {picked}");
        } else if sni::try_handshake(*ip, 443, target, chunk, sni::BLOCK_PROBE_TIMEOUT).await {
            println!("[OK] {target} zaten açık (kamufle gerekmedi)");
        } else {
            println!("[X]  {target}: açılmadı (bu ağda tüm SNI'ler engelli mi?)");
            ok = false;
        }
    } else {
        println!("[--] {target}: çözülemedi");
    }
    println!();
    if ok { 0 } else { 1 }
}

pub fn listen_host() -> &'static str {
    LISTEN_HOST
}
