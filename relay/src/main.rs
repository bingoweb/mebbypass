//! mebbypass-relay: Cloudflare worker tünel protokolünün (v5) ham TCP
//! aktarımını yapan, Cloudflare dışı bir IP'den çalışan küçük relay.
//!
//! Cloudflare WAF korumalı sitelerde Worker fetch() 403 verdiği için
//! istemci bu sitelerin trafiğini bu relay'e açar; TLS tarayıcı ile hedef
//! arasında uçtan uca kalır, Cloudflare kontrolünü tarayıcı normal çözer.

use std::collections::HashMap;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex as StdMutex};
use std::task::{Context, Poll};
use std::time::Duration;

use bytes::Bytes;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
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
static ACTIVE_CONNS: AtomicUsize = AtomicUsize::new(0);

fn tunnel_key(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"mebbypass-tunnel-v2:");
    h.update(token.as_bytes());
    h.finalize().into()
}

struct ChaCha20Stream {
    cipher: ChaCha20,
}

impl ChaCha20Stream {
    fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        Self { cipher: ChaCha20::new(key.into(), nonce.into()) }
    }
    fn xor(&mut self, data: &mut [u8]) {
        self.cipher.apply_keystream(data);
    }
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
    enc: Mutex<ChaCha20Stream>,
    out: mpsc::UnboundedSender<Message>,
    closed: AtomicBool,
}

impl Conn {
    async fn send_packet(&self, ptype: u8, sid: u16, payload: &[u8]) {
        if self.closed.load(Ordering::Relaxed) {
            return;
        }
        let mut packet = Vec::with_capacity(7 + payload.len());
        packet.push(ptype);
        packet.extend_from_slice(&sid.to_be_bytes());
        packet.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        packet.extend_from_slice(payload);

        let pad_len = 1 + (rand::random::<u8>() % 255) as usize;
        let mut pad = vec![0u8; pad_len];
        rand::thread_rng().fill_bytes(&mut pad);
        let mut frame = Vec::with_capacity(2 + pad_len + packet.len());
        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
        frame.extend_from_slice(&pad);
        frame.resize(2 + pad_len + packet.len(), 0);
        frame[2 + pad_len..].copy_from_slice(&packet);

        let mut g = self.enc.lock().await;
        g.xor(&mut frame[2 + pad_len..]);
        let _ = self.out.send(Message::Binary(Bytes::from(frame)));
    }

    async fn fail_open(&self, sid: u16, why: &str) {
        self.send_packet(T_OPENFAIL, sid, why.as_bytes()).await;
        self.send_packet(T_CLOSE, sid, &[]).await;
    }
}

struct StreamEntry {
    tx: mpsc::UnboundedSender<Vec<u8>>,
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

async fn open_and_pump(
    conn: Arc<Conn>,
    streams: Arc<StdMutex<HashMap<u16, StreamEntry>>>,
    sid: u16,
    id: u64,
    host: String,
    port: u16,
    mut rx: mpsc::UnboundedReceiver<Vec<u8>>,
) {
    let res = tokio::time::timeout(Duration::from_secs(10), TcpStream::connect((host.as_str(), port))).await;
    let socket = match res {
        Ok(Ok(s)) => s,
        Ok(Err(e)) => {
            cleanup_stream(&streams, sid, id);
            conn.fail_open(sid, &format!("baglanti hatasi: {e}")).await;
            return;
        }
        Err(_) => {
            cleanup_stream(&streams, sid, id);
            conn.fail_open(sid, "baglanti zaman asimi").await;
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
    let mut buf = [0u8; 32768];
    loop {
        match rd.read(&mut buf).await {
            Ok(0) | Err(_) => break,
            Ok(n) => conn.send_packet(T_DATA, sid, &buf[..n]).await,
        }
    }
    writer.abort();
    cleanup_stream(&streams, sid, id);
    conn.send_packet(T_CLOSE, sid, &[]).await;
}

async fn run_ws<S>(ws: tokio_tungstenite::WebSocketStream<S>, key: [u8; 32])
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let (mut sink, mut read) = ws.split();
    let (out_tx, mut out_rx) = mpsc::unbounded_channel::<Message>();
    let writer = tokio::spawn(async move {
        while let Some(msg) = out_rx.recv().await {
            if sink.send(msg).await.is_err() {
                break;
            }
        }
    });

    // İlk çerçeve: ham 12 baytlık nonce.
    let nonce = loop {
        match read.next().await {
            Some(Ok(Message::Binary(b))) if b.len() == 12 => break b,
            Some(Ok(Message::Ping(p))) => {
                let _ = out_tx.send(Message::Pong(p));
            }
            Some(Ok(_)) => continue,
            _ => {
                writer.abort();
                return;
            }
        }
    };
    let mut nonce_arr = [0u8; 12];
    nonce_arr.copy_from_slice(&nonce);
    let mut dec = ChaCha20Stream::new(&key, &nonce_arr);
    let mut snonce = nonce_arr;
    snonce[11] ^= 0xFF;
    let enc = ChaCha20Stream::new(&key, &snonce);
    let conn = Arc::new(Conn { enc: Mutex::new(enc), out: out_tx.clone(), closed: AtomicBool::new(false) });
    let streams: Arc<StdMutex<HashMap<u16, StreamEntry>>> = Arc::new(StdMutex::new(HashMap::new()));
    let mut rxbuf: Vec<u8> = Vec::new();
    let mut next_id: u64 = 0;
    // Ölü istemcileri ve Fly/Cloudflare ara proxy'lerinin boşta kapatmasını önler.
    let mut hb = tokio::time::interval(Duration::from_secs(25));
    hb.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    hb.tick().await;
    let mut last_rx = tokio::time::Instant::now();
    const MAX_PACKET: usize = 16 << 20;

    loop {
        let msg = tokio::select! {
            _ = hb.tick() => {
                if last_rx.elapsed() > Duration::from_secs(180) {
                    break;
                }
                let _ = conn.out.send(Message::Ping(Bytes::new()));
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
                let mut ct = data[2 + pad_len..].to_vec();
                if !ct.is_empty() {
                    dec.xor(&mut ct);
                    rxbuf.extend_from_slice(&ct);
                }
                loop {
                    if rxbuf.len() < 7 {
                        break;
                    }
                    let ptype = rxbuf[0];
                    let sid = u16::from_be_bytes([rxbuf[1], rxbuf[2]]);
                    let len = u32::from_be_bytes([rxbuf[3], rxbuf[4], rxbuf[5], rxbuf[6]]) as usize;
                    if len > MAX_PACKET {
                        break;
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
                                    let (tx, rx) = mpsc::unbounded_channel::<Vec<u8>>();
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
                                if !payload.is_empty() {
                                    let _ = tx.send(payload);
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
                let _ = conn.out.send(Message::Pong(p));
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

async fn handle_conn(mut tcp: TcpStream, key: [u8; 32]) {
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
    cfg.max_message_size = Some(2 << 20);
    cfg.max_frame_size = Some(2 << 20);
    cfg.max_write_buffer_size = 4 << 20;
    let stream = PrefixedStream { prefix: buf, pos: 0, inner: tcp };
    match tokio_tungstenite::accept_async_with_config(stream, Some(cfg)).await {
        Ok(ws) => run_ws(ws, key).await,
        Err(e) => eprintln!("ws el sikismasi: {e}"),
    }
}

#[tokio::main]
async fn main() {
    let token = std::env::var("TUNNEL_TOKEN").unwrap_or_default();
    let key = tunnel_key(&token);
    let port: u16 = std::env::var("PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let bind_addr = std::env::var("BIND_ADDR").unwrap_or_else(|_| "0.0.0.0".into());
    let listener = TcpListener::bind((bind_addr.as_str(), port)).await.expect("dinlenemedi");
    eprintln!("mebbypass-relay dinleniyor: {bind_addr}:{port}");
    loop {
        match listener.accept().await {
            Ok((tcp, _)) => {
                let _ = tcp.set_nodelay(true);
                if ACTIVE_CONNS.fetch_add(1, Ordering::SeqCst) >= MAX_CONNS {
                    ACTIVE_CONNS.fetch_sub(1, Ordering::SeqCst);
                    drop(tcp);
                    continue;
                }
                let key = key;
                tokio::spawn(async move {
                    handle_conn(tcp, key).await;
                    ACTIVE_CONNS.fetch_sub(1, Ordering::SeqCst);
                });
            }
            Err(_) => tokio::time::sleep(Duration::from_millis(50)).await,
        }
    }
}
