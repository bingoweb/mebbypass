//! mebbypass-relay: Cloudflare worker tünel protokolünün (v6) ham TCP
//! aktarımını yapan, Cloudflare dışı bir IP'den çalışan küçük relay.
//!
//! Cloudflare WAF korumalı sitelerde Worker fetch() 403 verdiği için
//! istemci bu sitelerin trafiğini bu relay'e açar; TLS tarayıcı ile hedef
//! arasında uçtan uca kalır, Cloudflare kontrolünü tarayıcı normal çözer.
//!
//! Protokol v6: el sıkışma `[b"MBP6"][8B rastgele önek]`; her yön ayrı
//! AES-256-GCM anahtarı (SHA-256("mebbypass-tunnel-v6:" + yön + ":" + token))
//! ve sayaçlı nonce (önek + sayaç) kullanır. Çerçeve:
//! `[dolgu boyu 2B][rastgele dolgu][şifreli metin + 16B etiket]`, AAD = dolgu başlığı.
//! İçerik paket dizisi: `[tür 1B][sid 2B][uzunluk 4B][yük]`.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use bytes::Bytes;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;

const T_OPEN: u8 = 1;
const T_DATA: u8 = 2;
const T_CLOSE: u8 = 3;
const T_OPENOK: u8 = 7;
const T_OPENFAIL: u8 = 8;
const MAX_STREAMS: usize = 256;
/// Eşzamanlı WebSocket oturumu üst sınırı (kaynak tükenmesine karşı).
const MAX_CONNS: usize = 2048;
const MAX_PACKET: usize = 16 << 20;
const MAX_RXBUF: usize = MAX_PACKET + 64 * 1024;
const PROTO_MAGIC: &[u8; 4] = b"MBP6";
const OUT_QUEUE: usize = 1024;
const STREAM_QUEUE: usize = 256;
static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);

/// Oturum sayacı: görev iptal edilse ya da paniklese bile düşer.
struct ConnGuard;
impl Drop for ConnGuard {
    fn drop(&mut self) {
        ACTIVE_CONNS.fetch_sub(1, Ordering::SeqCst);
    }
}

pub fn tunnel_keys(token: &str) -> ([u8; 32], [u8; 32]) {
    let derive = |label: &[u8]| -> [u8; 32] {
        let mut h = Sha256::new();
        h.update(b"mebbypass-tunnel-v6:");
        h.update(label);
        h.update(b":");
        h.update(token.as_bytes());
        h.finalize().into()
    };
    (derive(b"c2s"), derive(b"s2c"))
}

struct AeadStream {
    cipher: Aes256Gcm,
    prefix: [u8; 8],
    counter: u32,
}

impl AeadStream {
    fn new(key: &[u8; 32], prefix: [u8; 8]) -> Self {
        Self { cipher: Aes256Gcm::new(key.into()), prefix, counter: 0 }
    }
    fn next_nonce(&mut self) -> Result<[u8; 12], String> {
        let c = self.counter;
        self.counter = self.counter.checked_add(1).ok_or("tünel çerçeve sayacı tükendi")?;
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&self.prefix);
        n[8..].copy_from_slice(&c.to_be_bytes());
        Ok(n)
    }
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = self.next_nonce()?;
        self.cipher
            .encrypt(Nonce::from_slice(&nonce), Payload { msg: plaintext, aad })
            .map_err(|_| "tünel şifreleme hatası".to_string())
    }
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = self.next_nonce()?;
        self.cipher
            .decrypt(Nonce::from_slice(&nonce), Payload { msg: ciphertext, aad })
            .map_err(|_| "tünel kimlik doğrulaması başarısız".to_string())
    }
}

pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(v4);
            }
            let seg = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || (seg[0] & 0xffc0) == 0xfe80
                || (seg[0] & 0xfe00) == 0xfc00
                || (seg[0] & 0xff00) == 0xff00
                || v6 == Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0)
        }
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    let u = u32::from(ip);
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_unspecified()
        || o[0] == 0
        || (u & 0xffff_0000) == 0xc000_0000 // 192.0.0.0/24
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64.0.0/10
        || o[0] >= 240
}

struct PrefixedStream {
    prefix: Vec<u8>,
    pos: usize,
    inner: TcpStream,
}

impl AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.pos < self.prefix.len() {
            let n = (self.prefix.len() - self.pos).min(buf.remaining());
            let data = self.prefix[self.pos..self.pos + n].to_vec();
            buf.put_slice(&data);
            self.pos += n;
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for PrefixedStream {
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

struct Conn {
    enc: Mutex<AeadStream>,
    out: mpsc::Sender<Message>,
    closed: AtomicBool,
}

impl Conn {
    async fn send_packet(&self, ptype: u8, sid: u16, payload: &[u8]) {
        if self.closed.load(Ordering::Relaxed) || payload.len() > MAX_PACKET {
            return;
        }
        let mut packet = Vec::with_capacity(7 + payload.len());
        packet.push(ptype);
        packet.extend_from_slice(&sid.to_be_bytes());
        packet.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        packet.extend_from_slice(payload);

        let pad_len = 1 + (rand::random::<u8>() as usize % 255);
        let mut header = vec![0u8; 2 + pad_len];
        header[..2].copy_from_slice(&(pad_len as u16).to_be_bytes());
        rand::thread_rng().fill_bytes(&mut header[2..]);

        let mut g = self.enc.lock().await;
        let Ok(ct) = g.seal(&header, &packet) else {
            self.closed.store(true, Ordering::SeqCst);
            return;
        };
        let mut frame = header;
        frame.extend_from_slice(&ct);
        drop(g);
        if self.out.try_send(Message::Binary(Bytes::from(frame))).is_err() {
            // Kuyruk doldu ya da yazıcı kapandı: oturumu kapat.
            self.closed.store(true, Ordering::SeqCst);
        }
    }

    async fn fail_open(&self, sid: u16, why: &str) {
        self.send_packet(T_OPENFAIL, sid, why.as_bytes()).await;
        self.send_packet(T_CLOSE, sid, &[]).await;
    }
}

struct StreamEntry {
    tx: mpsc::Sender<Vec<u8>>,
    task: tokio::task::JoinHandle<()>,
    id: u64,
}

/// Yalnızca bu akışa ait kaydı siler; aynı sid bu arada yeniden açıldıysa
/// yeni akışın kaydına dokunmaz.
fn cleanup_stream(streams: &StdMutex<HashMap<u16, StreamEntry>>, sid: u16, id: u64) {
    let mut g = streams.lock().unwrap_or_else(|e| e.into_inner());
    if g.get(&sid).map(|e| e.id == id).unwrap_or(false) {
        g.remove(&sid);
    }
}

fn valid_host(host: &str) -> bool {
    !host.is_empty()
        && host.len() <= 253
        && host
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_' || c == ':')
}

/// Hedefi DNS'ten çözer, özel/ayrılmış adresleri reddeder ve bağlantıyı
/// doğrulanmış IP'ye kurar (DNS yeniden bağlama koruması).
async fn resolve_target(host: &str, port: u16) -> Result<Vec<SocketAddr>, String> {
    let h = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(ip) = h.parse::<IpAddr>() {
        if is_forbidden_ip(ip) {
            return Err("hedef adres yasak".into());
        }
        return Ok(vec![SocketAddr::new(ip, port)]);
    }
    let addrs = tokio::time::timeout(Duration::from_secs(5), tokio::net::lookup_host((h, port)))
        .await
        .map_err(|_| "DNS zaman aşımı".to_string())?
        .map_err(|e| format!("DNS: {e}"))?;
    let good: Vec<SocketAddr> = addrs.filter(|a| !is_forbidden_ip(a.ip())).collect();
    if good.is_empty() {
        return Err("hedef adres yasak".into());
    }
    Ok(good)
}

async fn open_and_pump(
    conn: Arc<Conn>,
    streams: Arc<StdMutex<HashMap<u16, StreamEntry>>>,
    sid: u16,
    id: u64,
    host: String,
    port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let addrs = match resolve_target(&host, port).await {
        Ok(a) => a,
        Err(e) => {
            cleanup_stream(&streams, sid, id);
            conn.fail_open(sid, &e).await;
            return;
        }
    };
    let mut socket_res: Result<TcpStream, String> = Err("bağlanılamadı".into());
    for addr in addrs.into_iter().take(4) {
        match tokio::time::timeout(Duration::from_secs(10), TcpStream::connect(addr)).await {
            Ok(Ok(s)) => {
                socket_res = Ok(s);
                break;
            }
            Ok(Err(e)) => socket_res = Err(format!("baglanti hatasi: {e}")),
            Err(_) => socket_res = Err("baglanti zaman asimi".into()),
        }
    }
    let socket = match socket_res {
        Ok(s) => s,
        Err(e) => {
            cleanup_stream(&streams, sid, id);
            conn.fail_open(sid, &e).await;
            return;
        }
    };
    let _ = socket.set_nodelay(true);
    let (mut rd, mut wr) = socket.into_split();
    let writer = tokio::spawn(async move {
        while let Some(data) = rx.recv().await {
            if wr.write_all(&data).await.is_err() {
                break;
            }
        }
        let _ = wr.shutdown().await;
    });
    conn.send_packet(T_OPENOK, sid, &[]).await;
    let mut buf = vec![0u8; 32768];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => conn.send_packet(T_DATA, sid, &buf[..n]).await,
        }
        if conn.closed.load(Ordering::Relaxed) {
            break;
        }
    }
    writer.abort();
    cleanup_stream(&streams, sid, id);
    conn.send_packet(T_CLOSE, sid, &[]).await;
}

async fn run_ws<S>(ws: tokio_tungstenite::WebSocketStream<S>, key_c2s: [u8; 32], key_s2c: [u8; 32])
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut read) = ws.split();
    let (out_tx, mut out_rx) = mpsc::channel::<Message>(OUT_QUEUE);
    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    // İlk çerçeve: 12 baytlık el sıkışma `[MBP6][8B önek]`.
    let handshake = loop {
        match read.next().await {
            Some(Ok(Message::Binary(b))) if b.len() == 12 => break b,
            Some(Ok(Message::Ping(p))) => {
                let _ = out_tx.try_send(Message::Pong(p));
            }
            Some(Ok(Message::Close(_))) | None => {
                writer.abort();
                return;
            }
            Some(Ok(_)) => continue,
            Some(Err(_)) => {
                writer.abort();
                return;
            }
        }
    };
    if &handshake[..4] != PROTO_MAGIC {
        writer.abort();
        return;
    }
    let mut prefix = [0u8; 8];
    prefix.copy_from_slice(&handshake[4..12]);
    let mut dec = AeadStream::new(&key_c2s, prefix);
    let enc = AeadStream::new(&key_s2c, prefix);
    let conn = Arc::new(Conn { enc: Mutex::new(enc), out: out_tx.clone(), closed: AtomicBool::new(false) });
    let streams: Arc<StdMutex<HashMap<u16, StreamEntry>>> = Arc::new(StdMutex::new(HashMap::new()));
    let mut rxbuf: Vec<u8> = Vec::new();
    let mut next_id: u64 = 0;
    // Ölü istemcileri ve Fly/Cloudflare ara proxy'lerinin boşta kapatmasını önler.
    let mut hb = tokio::time::interval(Duration::from_secs(25));
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    hb.tick().await;
    let mut last_rx = tokio::time::Instant::now();

    'outer: loop {
        if conn.closed.load(Ordering::Relaxed) {
            break;
        }
        let msg = tokio::select! {
            _ = hb.tick() => {
                if last_rx.elapsed() > Duration::from_secs(180) {
                    break;
                }
                let _ = conn.out.try_send(Message::Ping(Bytes::new()));
                continue;
            }
            m = read.next() => match m {
                Some(Ok(m)) => m,
                _ => break,
            },
        };
        last_rx = tokio::time::Instant::now();
        match msg {
            Message::Binary(data) => {
                if data.len() < 2 {
                    break;
                }
                let pad_len = u16::from_be_bytes([data[0], data[1]]) as usize;
                if 2 + pad_len > data.len() {
                    break;
                }
                let aad = &data[..2 + pad_len];
                let ct = &data[2 + pad_len..];
                let plain = match dec.open(aad, ct) {
                    Ok(p) => p,
                    Err(_) => break,
                };
                if rxbuf.len() + plain.len() > MAX_RXBUF {
                    break;
                }
                rxbuf.extend_from_slice(&plain);
                loop {
                    if rxbuf.len() < 7 {
                        break;
                    }
                    let ptype = rxbuf[0];
                    let sid = u16::from_be_bytes([rxbuf[1], rxbuf[2]]);
                    let len = u32::from_be_bytes([rxbuf[3], rxbuf[4], rxbuf[5], rxbuf[6]]) as usize;
                    if len > MAX_PACKET {
                        break 'outer;
                    }
                    if rxbuf.len() < 7 + len {
                        break;
                    }
                    let payload = rxbuf[7..7 + len].to_vec();
                    rxbuf.drain(..7 + len);
                    match ptype {
                        T_OPEN => {
                            let ok = serde_json::from_slice::<serde_json::Value>(&payload).ok().and_then(|v| {
                                let host = v.get("host").and_then(|h| h.as_str()).unwrap_or("").trim().to_string();
                                let port = v.get("port").and_then(|p| p.as_u64()).unwrap_or(0);
                                if (1..=65535).contains(&port) && valid_host(&host) {
                                    Some((host, port as u16))
                                } else {
                                    None
                                }
                            });
                            let Some((host, port)) = ok else {
                                conn.fail_open(sid, "OPEN gecersiz").await;
                                continue;
                            };
                            // Kayıt, OPENOK gönderilmeden önce (awaitsiz) eklenir; istemci
                            // yanıtı alır almaz DATA gönderebilir. Kilit spawn sonrası
                            // bırakılır; görev bu arada çalışamaz, yarış oluşmaz.
                            let reject: Option<&'static str> = {
                                let mut g = streams.lock().unwrap_or_else(|e| e.into_inner());
                                if g.contains_key(&sid) {
                                    Some("sid kullanimda")
                                } else if g.len() >= MAX_STREAMS {
                                    Some("cok fazla akis")
                                } else {
                                    let (tx, rx) = mpsc::channel::<Vec<u8>>(STREAM_QUEUE);
                                    next_id += 1;
                                    let id = next_id;
                                    let task = tokio::spawn(open_and_pump(
                                        conn.clone(),
                                        streams.clone(),
                                        sid,
                                        id,
                                        host,
                                        port,
                                        rx,
                                    ));
                                    g.insert(sid, StreamEntry { tx, task, id });
                                    None
                                }
                            };
                            if let Some(why) = reject {
                                conn.fail_open(sid, why).await;
                            }
                        }
                        T_DATA => {
                            let tx = {
                                let g = streams.lock().unwrap_or_else(|e| e.into_inner());
                                g.get(&sid).map(|e| e.tx.clone())
                            };
                            if let Some(tx) = tx {
                                if !payload.is_empty() && tx.try_send(payload).is_err() {
                                    // Akış yavaş tüketti veya kapandı: akışı kapat.
                                    let entry = {
                                        let mut g = streams.lock().unwrap_or_else(|e| e.into_inner());
                                        g.remove(&sid)
                                    };
                                    if let Some(e) = entry {
                                        e.task.abort();
                                    }
                                    conn.send_packet(T_CLOSE, sid, &[]).await;
                                }
                            }
                        }
                        T_CLOSE => {
                            let entry = {
                                let mut g = streams.lock().unwrap_or_else(|e| e.into_inner());
                                g.remove(&sid)
                            };
                            if let Some(e) = entry {
                                e.task.abort();
                            }
                        }
                        _ => {}
                    }
                }
            }
            Message::Ping(p) => {
                let _ = conn.out.try_send(Message::Pong(p));
            }
            Message::Close(_) => break,
            _ => {}
        }
    }
    conn.closed.store(true, Ordering::SeqCst);
    let drained: Vec<StreamEntry> = {
        let mut g = streams.lock().unwrap_or_else(|e| e.into_inner());
        g.drain().map(|(_, e)| e).collect()
    };
    for e in drained {
        e.task.abort();
    }
    drop(conn);
    let _ = out_tx;
    writer.abort();
}

async fn handle_conn(mut tcp: TcpStream, key_c2s: [u8; 32], key_s2c: [u8; 32]) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 4096];
    loop {
        match tokio::time::timeout(Duration::from_secs(10), tcp.read(&mut tmp)).await {
            Ok(Ok(n)) if n > 0 => {
                buf.extend_from_slice(&tmp[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 16384 {
                    break;
                }
            }
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&buf).to_ascii_lowercase();
    let first = head.lines().next().unwrap_or("");
    if first.starts_with("get /healthz") || first.starts_with("get / ") {
        let _ = tcp
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
            .await;
        return;
    }
    if !head.contains("upgrade: websocket") {
        // Yol kapalı bir dosya gibi görünsün; 426 tünel ipucu vermez.
        let _ = tcp
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Type: text/plain\r\nContent-Length: 9\r\nConnection: close\r\n\r\nnot found")
            .await;
        return;
    }
    let mut cfg = tokio_tungstenite::tungstenite::protocol::WebSocketConfig::default();
    cfg.max_message_size = Some(20 << 20);
    cfg.max_frame_size = Some(20 << 20);
    cfg.max_write_buffer_size = 4 << 20;
    let stream = PrefixedStream { prefix: buf, pos: 0, inner: tcp };
    match tokio_tungstenite::accept_async_with_config(stream, Some(cfg)).await {
        Ok(ws) => run_ws(ws, key_c2s, key_s2c).await,
        Err(e) => eprintln!("ws el sikismasi: {e}"),
    }
}

#[tokio::main]
async fn main() {
    let token = std::env::var("TUNNEL_TOKEN").unwrap_or_default();
    if token.trim().is_empty() {
        eprintln!("TUNNEL_TOKEN bos; relay baslatilmadi");
        std::process::exit(1);
    }
    let (key_c2s, key_s2c) = tunnel_keys(&token);
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0".into());
    let listener = TcpListener::bind((bind_addr.as_str(), port)).await.expect("dinlenemedi");
    eprintln!("mebbypass-relay dinleniyor: {bind_addr}:{port} (protokol v6)");
    loop {
        match listener.accept().await {
            Ok((tcp, _)) => {
                let _ = tcp.set_nodelay(true);
                if ACTIVE_CONNS.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                    ACTIVE_CONNS.fetch_sub(1, Ordering::SeqCst);
                    drop(tcp);
                    continue;
                }
                let guard = ConnGuard;
                tokio::spawn(async move {
                    let _guard = guard;
                    handle_conn(tcp, key_c2s, key_s2c).await;
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forbidden_addresses() {
        assert!(is_forbidden_ip("127.0.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("10.0.0.5".parse().unwrap()));
        assert!(is_forbidden_ip("192.168.1.1".parse().unwrap()));
        assert!(is_forbidden_ip("172.16.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("169.254.1.1".parse().unwrap()));
        assert!(is_forbidden_ip("100.64.0.1".parse().unwrap()));
        assert!(is_forbidden_ip("0.0.0.0".parse().unwrap()));
        assert!(is_forbidden_ip("::1".parse().unwrap()));
        assert!(is_forbidden_ip("fe80::1".parse().unwrap()));
        assert!(is_forbidden_ip("fd00::1".parse().unwrap()));
        assert!(is_forbidden_ip("::ffff:127.0.0.1".parse().unwrap()));
        assert!(!is_forbidden_ip("1.1.1.1".parse().unwrap()));
        assert!(!is_forbidden_ip("2606:4700:4700::1111".parse().unwrap()));
    }

    #[test]
    fn aead_roundtrip_and_tamper() {
        let (c2s, s2c) = tunnel_keys("gizli-token");
        let prefix = [1, 2, 3, 4, 5, 6, 7, 8];
        let mut enc = AeadStream::new(&c2s, prefix);
        let mut dec = AeadStream::new(&c2s, prefix);
        let aad = [0u8, 4];
        let ct = enc.seal(&aad, b"merhaba").unwrap();
        assert_eq!(dec.open(&aad, &ct).unwrap(), b"merhaba");
        let mut dec2 = AeadStream::new(&c2s, prefix);
        assert!(dec2.open(&aad, &ct[..ct.len() - 1]).is_err());
        assert!(AeadStream::new(&s2c, prefix).open(&aad, &ct).is_err());
    }
}
