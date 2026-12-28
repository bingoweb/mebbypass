//! Şifreli çoklu akışlı tünel istemcisi (protokol v4, v3 uyumlu).
//!
//! WebSocket kanalı üzerinden ChaCha20 akış şifreli, dolgulu ve parçalı
//! çerçevelerle çok sayıda TCP akışı (ve yeni HTTP-fetch akışları) taşır.
//! Şifreli akış paketleri: [tür 1B][sid 2B][uzunluk 4B][yük]
//!   1 OPEN, 2 DATA, 3 CLOSE, 4 FETCH (HTTP meta), 5 ENDREQ, 6 RESPHEAD

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use bytes::Bytes;
use chacha20::cipher::{KeyIvInit, StreamCipher};
use chacha20::ChaCha20;
use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;

use crate::tls::{self, FragStream};
use crate::util::{self, split_url};

pub const BUF_SIZE: usize = 65536;
pub const STREAM_CHUNK: usize = 32768;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_CHANNELS: usize = 4;
pub const MAX_STREAMS_PER_CHANNEL: usize = 96;
const MAX_FETCH_BODY: usize = 16 * 1024 * 1024;

pub const T_OPEN: u8 = 1;
pub const T_DATA: u8 = 2;
pub const T_CLOSE: u8 = 3;
pub const T_FETCH: u8 = 4;
pub const T_ENDREQ: u8 = 5;
pub const T_RESPHEAD: u8 = 6;
/// v5: Worker hedefe TCP bağlantısının kurulup kurulamadığını bildirir.
pub const T_OPENOK: u8 = 7;
pub const T_OPENFAIL: u8 = 8;
/// Tek Worker çağrısında (WebSocket oturumunda) ücretsiz planda en çok 50
/// alt istek yapılabilir; ham `connect()` ile fetch() aynı kotayı paylaşır.
/// Kanal bu sayıya yaklaşınca emekliye ayrılıp yeni oturum açılır.
const SUBREQ_LIMIT_PER_CHANNEL: u32 = 40;

pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncStream for T {}
type BoxStream = Box<dyn AsyncStream>;

// ------------------------------------------------------------------ yapılandırma

#[derive(Clone, Debug)]
pub struct Endpoint {
    pub host: String,
    pub port: u16,
    pub path: String,
    pub secure: bool,
}

#[derive(Clone, Debug)]
pub struct Conf {
    pub endpoints: Vec<Endpoint>,
    pub token: String,
    pub all: bool,
    /// Uçtan uca TLS ile bağlanan Cloudflare dışı relay uçları (sırayla denenir).
    pub relays: Vec<Endpoint>,
}

fn env_relays(token: &str) -> Vec<Endpoint> {
    let mut out = Vec::new();
    if let Ok(u) = std::env::var("MEBBYPASS_RELAY_URL") {
        if !u.trim().is_empty() {
            if let Ok(ep) = parse_endpoint(&u, token) {
                out.push(ep);
            }
        }
    }
    out
}

pub fn parse_conf() -> Result<Conf, String> {
    if let Ok(env_url) = std::env::var("MEBBYPASS_TUNNEL_URL") {
        if !env_url.trim().is_empty() {
            let ep = parse_endpoint(&env_url, "")?;
            return Ok(Conf { endpoints: vec![ep], token: String::new(), all: true, relays: env_relays("") });
        }
    }
    let path = util::state_dir().join("tunnel.json");
    let text = std::fs::read_to_string(&path).map_err(|_| "tünel yapılandırılmamış".to_string())?;
    let v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("tunnel.json: {e}"))?;
    let token = v.get("token").and_then(|t| t.as_str()).unwrap_or("").to_string();
    let all = v.get("all").and_then(|a| a.as_bool()).unwrap_or(true);
    let mut urls: Vec<String> = Vec::new();
    if let Some(arr) = v.get("urls").and_then(|u| u.as_array()) {
        for u in arr {
            if let Some(s) = u.as_str() {
                if !s.trim().is_empty() {
                    urls.push(s.to_string());
                }
            }
        }
    }
    if let Some(u) = v.get("url").and_then(|u| u.as_str()) {
        if !u.trim().is_empty() {
            urls.push(u.to_string());
        }
    }
    if urls.is_empty() {
        return Err("tünel adresi yok".into());
    }
    let mut endpoints = Vec::new();
    for u in urls {
        if let Ok(ep) = parse_endpoint(&u, &token) {
            endpoints.push(ep);
        }
    }
    if endpoints.is_empty() {
        return Err("tünel adresi geçersiz".into());
    }
    let mut relays = env_relays(&token);
    let mut add_relay = |s: &str| {
        if !s.trim().is_empty() {
            if let Ok(ep) = parse_endpoint(s, &token) {
                if !relays.iter().any(|r| r.host == ep.host && r.port == ep.port && r.path == ep.path) {
                    relays.push(ep);
                }
            }
        }
    };
    if let Some(r) = v.get("relay").and_then(|r| r.as_str()) {
        add_relay(r);
    }
    if let Some(arr) = v.get("relays").and_then(|r| r.as_array()) {
        for r in arr {
            if let Some(s) = r.as_str() {
                add_relay(s);
            }
        }
    }
    Ok(Conf { endpoints, token, all, relays })
}

static RELAY_DOWN_UNTIL: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
const RELAY_COOLDOWN: Duration = Duration::from_secs(30);

/// Son denemede açılamayan relay kısa süre atlanır; her istekte zaman
/// kaybetmeden Worker yoluna düşülür.
fn relay_cooling() -> bool {
    let mut g = RELAY_DOWN_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    match *g {
        Some(t) if t > std::time::Instant::now() => true,
        Some(_) => {
            *g = None;
            false
        }
        None => false,
    }
}

pub fn mark_relay_down() {
    let mut g = RELAY_DOWN_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    *g = Some(std::time::Instant::now() + RELAY_COOLDOWN);
}

pub fn clear_relay_down() {
    let mut g = RELAY_DOWN_UNTIL.lock().unwrap_or_else(|e| e.into_inner());
    *g = None;
}

/// Cloudflare dışı relay yapılandırılmış ve erişilebilir mi?
pub fn relay_available() -> bool {
    !relay_cooling() && parse_conf().map(|c| !c.relays.is_empty()).unwrap_or(false)
}

fn parse_endpoint(url: &str, top_token: &str) -> Result<Endpoint, String> {
    let (host, port, path, secure) = split_url(url).ok_or("tünel adresi geçersiz")?;
    let mut token = top_token.to_string();
    if token.is_empty() {
        if let Some(q) = path.split_once('?').map(|(_, q)| q) {
            for kv in q.split('&') {
                if let Some(k) = kv.strip_prefix("k=") {
                    token = url_decode(k);
                }
            }
        }
    }
    // Token'ı yol sorgusundan çıkar (URL'de kalsın ama zararsız); PATH'i olduğu gibi kullan.
    Ok(Endpoint { host, port, path, secure })
}

fn url_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

pub fn available() -> bool {
    parse_conf().is_ok()
}

pub fn all_enabled() -> bool {
    parse_conf().map(|c| c.all).unwrap_or(false)
}

// ------------------------------------------------------------ ChaCha20 (RFC 8439)

pub fn tunnel_key(token: &str) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"mebbypass-tunnel-v2:");
    h.update(token.as_bytes());
    h.finalize().into()
}

pub fn direction_nonce(nonce: &[u8; 12], server_to_client: bool) -> [u8; 12] {
    let mut n = *nonce;
    if server_to_client {
        n[11] ^= 0xFF;
    }
    n
}

pub struct ChaCha20Stream {
    cipher: ChaCha20,
}

impl ChaCha20Stream {
    pub fn new(key: &[u8; 32], nonce: &[u8; 12]) -> Self {
        Self { cipher: ChaCha20::new(key.into(), nonce.into()) }
    }
    pub fn xor(&mut self, data: &mut [u8]) {
        self.cipher.apply_keystream(data);
    }
}

// ------------------------------------------------------------------ akış olayları

#[derive(Debug)]
pub enum StreamEvent {
    Data(Vec<u8>),
    Head(Vec<u8>),
    OpenOk,
    OpenFail(String),
    Closed,
}

/// Tünel açma hatası: hedefe Worker'dan ulaşılamadı mı (fetch kipine
/// düşülür) yoksa tünel kanalının kendisi mi kurulamadı?
#[derive(Debug)]
pub enum OpenError {
    Rejected(String),
    Tunnel(String),
}

impl std::fmt::Display for OpenError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            OpenError::Rejected(e) => write!(f, "hedef reddedildi: {e}"),
            OpenError::Tunnel(e) => write!(f, "{e}"),
        }
    }
}

#[derive(Clone)]
pub struct HandleSender {
    channel: Arc<Channel>,
    pub sid: u16,
    closed: Arc<AtomicBool>,
}

impl HandleSender {
    pub async fn send(&self, data: &[u8]) -> Result<(), String> {
        if self.closed.load(Ordering::Relaxed) || data.is_empty() {
            return Ok(());
        }
        for part in data.chunks(STREAM_CHUNK) {
            self.channel.send_packet(T_DATA, self.sid, part).await?;
        }
        Ok(())
    }
    pub async fn send_packet(&self, ptype: u8, payload: &[u8]) -> Result<(), String> {
        self.channel.send_packet(ptype, self.sid, payload).await
    }
    pub async fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        let _ = self.channel.send_packet(T_CLOSE, self.sid, &[]).await;
        self.channel.remove(self.sid);
    }
}

pub struct HandleReceiver {
    rx: mpsc::UnboundedReceiver<StreamEvent>,
    sender: HandleSender,
}

impl HandleReceiver {
    /// Sonraki veri parçası; kanal kapandıysa boş vektör.
    pub async fn recv(&mut self, timeout: Option<Duration>) -> Result<Vec<u8>, String> {
        let fut = async {
            loop {
                match self.rx.recv().await {
                    Some(StreamEvent::Data(p)) => return Ok(p),
                    Some(StreamEvent::Head(_)) | Some(StreamEvent::OpenOk) | Some(StreamEvent::OpenFail(_)) => continue,
                    Some(StreamEvent::Closed) | None => return Ok(Vec::new()),
                }
            }
        };
        match timeout {
            Some(t) => tokio::time::timeout(t, fut).await.map_err(|_| "tünel akışı zaman aşımı".to_string())?,
            None => fut.await,
        }
    }

    /// Worker'dan OPEN yanıtını bekler. Yeni işçi hedef bağlantısı kurulunca
    /// OpenOk, kurulamayınca OpenFail gönderir; eski işçi hiçbirini göndermez
    /// (kısa bekleme sonrası uyumluluk için başarılı sayılır).
    pub async fn wait_open(&mut self, timeout: Duration) -> Result<(), String> {
        let fut = async {
            loop {
                match self.rx.recv().await {
                    Some(StreamEvent::OpenOk) => return Ok(()),
                    Some(StreamEvent::OpenFail(msg)) => {
                        return Err(if msg.is_empty() {
                            "hedef bağlantısı kurulamadı".to_string()
                        } else {
                            msg
                        })
                    }
                    Some(StreamEvent::Closed) | None => {
                        return Err("hedef bağlantısı kurulamadı".to_string())
                    }
                    Some(StreamEvent::Data(_)) | Some(StreamEvent::Head(_)) => return Ok(()),
                }
            }
        };
        match tokio::time::timeout(timeout, fut).await {
            Ok(r) => r,
            Err(_) => Ok(()),
        }
    }
    pub fn close(&self) {
        self.sender.close_now();
    }
}

/// Akış yarı yolda bırakılsa bile (erken dönüş, zaman aşımı, hata) sunucu
/// tarafındaki akışın kapanmasını sağlar; aksi hâlde tünel akışı ve hedef
/// bağlantı kanal kapanana dek açık kalır.
impl Drop for HandleReceiver {
    fn drop(&mut self) {
        self.sender.close_now();
    }
}

impl HandleSender {
    pub fn close_now(&self) {
        if !self.closed.swap(true, Ordering::SeqCst) {
            // Eşzamansız paket gönderimi için arka plana at.
            let ch = self.channel.clone();
            let sid = self.sid;
            tokio::spawn(async move {
                let _ = ch.send_packet(T_CLOSE, sid, &[]).await;
                ch.remove(sid);
            });
        }
    }
}

pub struct Handle {
    pub sender: HandleSender,
    pub receiver: HandleReceiver,
}

impl Handle {
    pub fn split(self) -> (HandleSender, HandleReceiver) {
        (self.sender, self.receiver)
    }
    pub async fn send(&self, data: &[u8]) -> Result<(), String> {
        self.sender.send(data).await
    }
    pub async fn recv(&mut self, timeout: Option<Duration>) -> Result<Vec<u8>, String> {
        self.receiver.recv(timeout).await
    }
    pub async fn close(&self) {
        self.sender.close().await;
    }
}

// ------------------------------------------------------------------ kanal

struct SendHalf {
    enc: ChaCha20Stream,
    sink: futures_util::stream::SplitSink<WebSocketStream<BoxStream>, Message>,
}

pub struct Channel {
    send: tokio::sync::Mutex<SendHalf>,
    streams: std::sync::Mutex<HashMap<u16, mpsc::UnboundedSender<StreamEvent>>>,
    next_sid: AtomicU16,
    dead: AtomicBool,
    fetch_count: AtomicU32,
    fetch_retired: AtomicBool,
}

impl Channel {
    /// Kanalı nazikçe kapat (WebSocket Close çerçevesi gönderir, okuyucu biter).
    pub fn shutdown(self: &Arc<Self>) {
        if self.dead.swap(true, Ordering::SeqCst) {
            return;
        }
        let ch = self.clone();
        tokio::spawn(async move {
            let mut g = ch.send.lock().await;
            let _ = g.sink.send(Message::Close(None)).await;
            let _ = g.sink.close().await;
        });
    }
}

impl Channel {
    fn count(&self) -> usize {
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub async fn send_packet(&self, ptype: u8, sid: u16, payload: &[u8]) -> Result<(), String> {
        if self.dead.load(Ordering::Relaxed) {
            return Err("tünel kanalı kapalı".into());
        }
        let mut packet = Vec::with_capacity(7 + payload.len());
        packet.push(ptype);
        packet.extend_from_slice(&sid.to_be_bytes());
        packet.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        packet.extend_from_slice(payload);

        let mut pad_len = 1 + (rand::random::<u8>() % 255) as usize;
        if pad_len == 0 {
            pad_len = 1;
        }
        let mut pad = vec![0u8; pad_len];
        rand::thread_rng().fill_bytes(&mut pad);
        let mut frame = Vec::with_capacity(2 + pad_len + packet.len());
        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
        frame.extend_from_slice(&pad);
        frame.resize(2 + pad_len + packet.len(), 0);
        frame[2 + pad_len..].copy_from_slice(&packet);

        let mut g = self.send.lock().await;
        g.enc.xor(&mut frame[2 + pad_len..]);
        if g.sink.send(Message::Binary(Bytes::from(frame))).await.is_err() {
            self.dead.store(true, Ordering::Relaxed);
            return Err("tünel gönderim hatası".into());
        }
        Ok(())
    }

    fn register(&self) -> (u16, mpsc::UnboundedReceiver<StreamEvent>) {
        let (tx, rx) = mpsc::unbounded_channel();
        let sid = self.next_sid.fetch_add(1, Ordering::Relaxed);
        let sid = if sid == 0 { self.next_sid.fetch_add(1, Ordering::Relaxed) } else { sid };
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).insert(sid, tx);
        (sid, rx)
    }

    pub fn remove(&self, sid: u16) {
        self.streams.lock().unwrap_or_else(|e| e.into_inner()).remove(&sid);
    }

    fn make_handle(self: &Arc<Self>, sid: u16, rx: mpsc::UnboundedReceiver<StreamEvent>) -> Handle {
        let sender = HandleSender {
            channel: self.clone(),
            sid,
            closed: Arc::new(AtomicBool::new(false)),
        };
        Handle { sender: sender.clone(), receiver: HandleReceiver { rx, sender } }
    }

    fn fail_all(&self) {
        self.dead.store(true, Ordering::Relaxed);
        let drained: Vec<_> = self
            .streams
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .drain()
            .map(|(_, tx)| tx)
            .collect();
        for tx in drained {
            let _ = tx.send(StreamEvent::Closed);
        }
    }
}

async fn ws_connect_ep(ep: &Endpoint, token: &str) -> Result<Arc<Channel>, String> {
    let host_for_url = if ep.host.contains(':') && !ep.host.starts_with('[') {
        format!("[{}]", ep.host)
    } else {
        ep.host.clone()
    };
    let addr = format!("{}:{}", host_for_url, ep.port);
    let tcp = match tokio::time::timeout(CONNECT_TIMEOUT, util::connect_marked(&addr)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Err(format!("tünel TCP: {e}")),
        Err(_) => return Err("tünel TCP zaman aşımı".into()),
    };
    let stream: BoxStream = if ep.secure {
        // Dış TLS ClientHello'su parçalı gitsin diye Nagle açık bırakılır;
        // el sıkışma bitince hız için TCP_NODELAY açılır.
        let fs = FragStream::new(tcp, 8, 4096);
        let tls_s = tls::tls_on_stream(fs, &ep.host, true, &["http/1.1"], CONNECT_TIMEOUT).await?;
        let _ = tls_s.get_ref().0.get_ref().set_nodelay(true);
        Box::new(tls_s)
    } else {
        let _ = tcp.set_nodelay(true);
        Box::new(tcp)
    };
    let url = format!("ws://{}:{}{}", host_for_url, ep.port, ep.path);
    let ws = match tokio::time::timeout(CONNECT_TIMEOUT, tokio_tungstenite::client_async(url, stream)).await {
        Ok(Ok((ws, _resp))) => ws,
        Ok(Err(e)) => return Err(format!("tünel el sıkışması: {e}")),
        Err(_) => return Err("tünel el sıkışması zaman aşımı".into()),
    };
    let (mut sink, mut read) = ws.split();
    let mut nonce = [0u8; 12];
    rand::thread_rng().fill_bytes(&mut nonce);
    sink.send(Message::Binary(Bytes::copy_from_slice(&nonce)))
        .await
        .map_err(|e| format!("tünel nonce: {e}"))?;
    let key = tunnel_key(token);
    let enc = ChaCha20Stream::new(&key, &direction_nonce(&nonce, false));
    let dec = ChaCha20Stream::new(&key, &direction_nonce(&nonce, true));

    let channel = Arc::new(Channel {
        send: tokio::sync::Mutex::new(SendHalf { enc, sink }),
        streams: std::sync::Mutex::new(HashMap::new()),
        next_sid: AtomicU16::new(1),
        dead: AtomicBool::new(false),
        fetch_count: AtomicU32::new(0),
        fetch_retired: AtomicBool::new(false),
    });

    // Okuyucu görevi
    let ch_reader = channel.clone();
    tokio::spawn(async move {
        let mut dec = dec;
        let mut rxbuf: Vec<u8> = Vec::new();
        loop {
            let msg = match read.next().await {
                Some(Ok(m)) => m,
                _ => break,
            };
            let data = match msg {
                Message::Binary(b) => b,
                Message::Close(_) => break,
                _ => continue,
            };
            if data.len() < 2 {
                continue;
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
                if rxbuf.len() < 7 + len {
                    break;
                }
                let payload = rxbuf[7..7 + len].to_vec();
                rxbuf.drain(..7 + len);
                let event = match ptype {
                    T_DATA => Some(StreamEvent::Data(payload)),
                    T_CLOSE => Some(StreamEvent::Closed),
                    T_RESPHEAD => Some(StreamEvent::Head(payload)),
                    T_OPENOK => Some(StreamEvent::OpenOk),
                    T_OPENFAIL => Some(StreamEvent::OpenFail(
                        String::from_utf8_lossy(&payload).to_string(),
                    )),
                    _ => None,
                };
                if let Some(ev) = event {
                    let tx = ch_reader
                        .streams
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .get(&sid)
                        .cloned();
                    if let Some(tx) = tx {
                        if matches!(ev, StreamEvent::Closed) {
                            ch_reader
                                .streams
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .remove(&sid);
                        }
                        let _ = tx.send(ev);
                    }
                }
            }
        }
        ch_reader.fail_all();
    });

    Ok(channel)
}

async fn new_channel(use_relay: bool) -> Result<Arc<Channel>, String> {
    let conf = parse_conf()?;
    let endpoints: Vec<Endpoint> = if use_relay {
        if conf.relays.is_empty() {
            return Err("relay yapılandırılmamış".into());
        }
        conf.relays.clone()
    } else {
        conf.endpoints.clone()
    };
    let mut last = String::from("tünel açılamadı");
    for ep in &endpoints {
        match ws_connect_ep(ep, &conf.token).await {
            Ok(ch) => return Ok(ch),
            Err(e) => {
                util::log(&format!("tünel uç hatası ({}): {e}", ep.host));
                last = e;
            }
        }
    }
    Err(format!("tünel açılamadı: {last}"))
}

static POOL: LazyLock<tokio::sync::Mutex<Vec<Arc<Channel>>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(Vec::new()));
static RELAY_POOL: LazyLock<tokio::sync::Mutex<Vec<Arc<Channel>>>> =
    LazyLock::new(|| tokio::sync::Mutex::new(Vec::new()));

fn pool_for(use_relay: bool) -> &'static tokio::sync::Mutex<Vec<Arc<Channel>>> {
    if use_relay {
        &RELAY_POOL
    } else {
        &POOL
    }
}

/// Havuzdaki ölü ve boşalmış emekli kanalları ayıklar; kapatılacakları döndürür.
fn prune_pool(pool: &mut Vec<Arc<Channel>>) -> Vec<Arc<Channel>> {
    let mut close = Vec::new();
    pool.retain(|c| {
        let dead = c.dead.load(Ordering::Relaxed);
        let retired_empty = c.fetch_retired.load(Ordering::Relaxed)
            && c.count() == 0
            && c.fetch_count.load(Ordering::Relaxed) > 0;
        if retired_empty && !dead {
            close.push(c.clone());
        }
        !dead && !retired_empty
    });
    close
}

/// Tüm akışlar (ham TCP OPEN ve fetch) için kanal seçer; alt istek kotası
/// dolan kanalı emekliye ayırıp yeni bir WebSocket oturumu (yeni Worker
/// çağrısı, taze 50 alt istek hakkı) açar. Akış kilit altında kaydedilir.
async fn pick_channel_slot(use_relay: bool) -> Result<(Arc<Channel>, u16, mpsc::UnboundedReceiver<StreamEvent>), String> {
    let pool_mutex = pool_for(use_relay);
    let mut pool = pool_mutex.lock().await;
    let to_close = prune_pool(&mut pool);
    if let Some(c) = pool.iter().find(|c| {
        !c.fetch_retired.load(Ordering::Relaxed)
            && c.fetch_count.load(Ordering::Relaxed) < SUBREQ_LIMIT_PER_CHANNEL
            && c.count() < MAX_STREAMS_PER_CHANNEL
    }) {
        let n = c.fetch_count.fetch_add(1, Ordering::SeqCst) + 1;
        if n >= SUBREQ_LIMIT_PER_CHANNEL {
            c.fetch_retired.store(true, Ordering::SeqCst);
        }
        // Akışı kilit altında kaydet: emekli kanalın boş görünüp erken
        // kapatılması yarışını önler.
        let (sid, rx) = c.register();
        let out = c.clone();
        drop(pool);
        for old in to_close {
            old.shutdown();
        }
        return Ok((out, sid, rx));
    }
    drop(pool);
    let ch = new_channel(use_relay).await?;
    ch.fetch_count.store(1, Ordering::SeqCst);
    if SUBREQ_LIMIT_PER_CHANNEL <= 1 {
        ch.fetch_retired.store(true, Ordering::SeqCst);
    }
    let (sid, rx) = ch.register();
    let mut pool = pool_mutex.lock().await;
    pool.push(ch.clone());
    drop(pool);
    for old in to_close {
        old.shutdown();
    }
    Ok((ch, sid, rx))
}

/// Hedef için ham TCP tünel akışı açar; Worker hedefe bağlanamazsa
/// OpenError::Rejected döner (çağıran otomatik fetch kipine geçer).
async fn open_tunnel_on(host: &str, port: u16, use_relay: bool) -> Result<Handle, OpenError> {
    let mut last = String::from("tünel açılamadı");
    let payload = serde_json::json!({"host": host, "port": port}).to_string();
    for _ in 0..2 {
        match pick_channel_slot(use_relay).await {
            Ok((ch, sid, rx)) => {
                if let Err(e) = ch.send_packet(T_OPEN, sid, payload.as_bytes()).await {
                    ch.remove(sid);
                    last = e;
                    continue;
                }
                let mut h = ch.make_handle(sid, rx);
                match h.receiver.wait_open(Duration::from_millis(3000)).await {
                    Ok(()) => return Ok(h),
                    Err(e) => {
                        h.sender.close_now();
                        return Err(OpenError::Rejected(e));
                    }
                }
            }
            Err(e) => last = e,
        }
    }
    Err(OpenError::Tunnel(last))
}

/// Hedef için ham TCP tünel akışı açar (Worker uçları).
pub async fn open_tunnel(host: &str, port: u16) -> Result<Handle, OpenError> {
    open_tunnel_on(host, port, false).await
}

/// Cloudflare adreslerine relay üzerinden ham TCP akışı açar.
pub async fn open_tunnel_relay(host: &str, port: u16) -> Result<Handle, OpenError> {
    match open_tunnel_on(host, port, true).await {
        Ok(h) => {
            clear_relay_down();
            Ok(h)
        }
        Err(e) => {
            // Hedef reddi (OpenFail) relay'in kendisinin sağlıklı olduğunu
            // gösterir; yalnız tünel/kanal hatasında relay'i dinlenmeye al.
            if matches!(e, OpenError::Tunnel(_)) {
                mark_relay_down();
            }
            Err(e)
        }
    }
}

/// Relay üzerinden ip:443'e TLS ile istek atıp yanıtı döndürür (DoH vb.).
pub async fn https_request_relay(ip: &str, sni: &str, request: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let handle = open_tunnel_relay(ip, 443).await.map_err(|e| e.to_string())?;
    let duplex = spawn_duplex_bridge(handle);
    let mut tls = tls::tls_on_stream(duplex, sni, true, &["http/1.1"], timeout).await?;
    let fut = async {
        tls.write_all(request).await.map_err(|e| format!("relay TLS yazma: {e}"))?;
        tls.flush().await.map_err(|e| format!("relay TLS flush: {e}"))?;
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > (1 << 20) {
                        break;
                    }
                }
                Err(e) => {
                    if out.is_empty() {
                        return Err(format!("relay TLS okuma: {e}"));
                    }
                    break;
                }
            }
        }
        Ok(out)
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => Err("relay TLS zaman aşımı".to_string()),
    }
}

// ------------------------------------------------------- tünel üzerinden TLS

/// Tünel akışını AsyncRead+AsyncWrite çiftine bağlar (https_request vb.).
fn spawn_duplex_bridge(handle: Handle) -> tokio::io::DuplexStream {
    let (local, remote) = tokio::io::duplex(256 * 1024);
    let (sender, mut receiver) = handle.split();
    let (mut rr, mut rw) = tokio::io::split(remote);
    let t1 = async move {
        let mut buf = vec![0u8; BUF_SIZE];
        loop {
            match rr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sender.send(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        sender.close().await;
    };
    let t2 = async move {
        loop {
            match receiver.recv(None).await {
                Ok(v) if v.is_empty() => break,
                Ok(v) => {
                    if rw.write_all(&v).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = rw.shutdown().await;
    };
    tokio::spawn(async move {
        tokio::join!(t1, t2);
    });
    local
}

/// Tünel üzerinden ip:443'e TLS ile istek atıp yanıtı döndürür (DoH vb.).
pub async fn https_request(ip: &str, sni: &str, request: &[u8], timeout: Duration) -> Result<Vec<u8>, String> {
    let handle = open_tunnel(ip, 443).await.map_err(|e| e.to_string())?;
    let duplex = spawn_duplex_bridge(handle);
    let mut tls = tls::tls_on_stream(duplex, sni, true, &["http/1.1"], timeout).await?;
    let fut = async {
        tls.write_all(request).await.map_err(|e| format!("tünel TLS yazma: {e}"))?;
        tls.flush().await.map_err(|e| format!("tünel TLS flush: {e}"))?;
        let mut out = Vec::new();
        let mut buf = [0u8; 16384];
        loop {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    out.extend_from_slice(&buf[..n]);
                    if out.len() > (1 << 20) {
                        break;
                    }
                }
                Err(e) => {
                    if out.is_empty() {
                        return Err(format!("tünel TLS okuma: {e}"));
                    }
                    break;
                }
            }
        }
        Ok(out)
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => Err("tünel TLS zaman aşımı".into()),
    }
}

// ------------------------------------------------------- HTTP-fetch akışı (v4)

pub struct FetchResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub receiver: HandleReceiver,
}

impl FetchResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
    pub async fn next_chunk(&mut self, timeout: Option<Duration>) -> Result<Vec<u8>, String> {
        let fut = async {
            loop {
                match self.receiver.rx.recv().await {
                    Some(StreamEvent::Data(p)) => return Ok(p),
                    Some(StreamEvent::Head(_)) | Some(StreamEvent::OpenOk) | Some(StreamEvent::OpenFail(_)) => continue,
                    Some(StreamEvent::Closed) | None => return Ok(Vec::new()),
                }
            }
        };
        match timeout {
            Some(t) => tokio::time::timeout(t, fut).await.map_err(|_| "fetch akışı zaman aşımı".to_string())?,
            None => fut.await,
        }
    }
    pub async fn read_all(&mut self, max: usize) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            match self.next_chunk(None).await {
                Ok(v) if v.is_empty() => break,
                Ok(v) => {
                    out.extend_from_slice(&v);
                    if out.len() >= max {
                        out.truncate(max);
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        out
    }
}

/// Worker'ın fetch() yeteneğiyle HTTP isteği yapar (Cloudflare'de barındırılan
/// engelli siteler için ham TCP bağlantısı kurulamaz; fetch bu sınırı aşar).
pub async fn fetch_request(
    method: &str,
    url: &str,
    headers: &[(String, String)],
    body: &[u8],
    timeout: Duration,
) -> Result<FetchResponse, String> {
    if body.len() > MAX_FETCH_BODY {
        return Err("istek gövdesi çok büyük".into());
    }
    let (ch, sid, mut rx) = pick_channel_slot(false).await?;
    let sender = HandleSender { channel: ch.clone(), sid, closed: Arc::new(AtomicBool::new(false)) };
    let meta = serde_json::json!({
        "method": method,
        "url": url,
        "headers": headers,
    });
    let res = async {
        sender.send_packet(T_FETCH, meta.to_string().as_bytes()).await?;
        if !body.is_empty() {
            sender.send(body).await?;
        }
        sender.send_packet(T_ENDREQ, &[]).await?;
        // Yanıt başlığını bekle
        loop {
            match rx.recv().await {
                Some(StreamEvent::Head(h)) => {
                    let v: serde_json::Value = serde_json::from_slice(&h).map_err(|e| format!("fetch başlığı: {e}"))?;
                    let status = v.get("status").and_then(|s| s.as_u64()).unwrap_or(502) as u16;
                    let mut hs = Vec::new();
                    if let Some(arr) = v.get("headers").and_then(|a| a.as_array()) {
                        for pair in arr {
                            if let Some(p) = pair.as_array() {
                                if p.len() == 2 {
                                    if let (Some(k), Some(val)) = (p[0].as_str(), p[1].as_str()) {
                                        hs.push((k.to_string(), val.to_string()));
                                    }
                                }
                            }
                        }
                    }
                    let receiver = HandleReceiver { rx, sender: sender.clone() };
                    return Ok(FetchResponse { status, headers: hs, receiver });
                }
                Some(StreamEvent::Closed) | None => return Err("fetch hedefi yanıt vermedi".into()),
                Some(StreamEvent::Data(_)) | Some(StreamEvent::OpenOk) | Some(StreamEvent::OpenFail(_)) => continue,
            }
        }
    };
    let out = match tokio::time::timeout(timeout, res).await {
        Ok(r) => r,
        Err(_) => Err("fetch yanıtı zaman aşımı".into()),
    };
    if out.is_err() {
        sender.close_now();
    }
    out
}

// ------------------------------------------------------- tarayıcı köprüsü

async fn bridge_parts(
    cr: tokio::net::tcp::OwnedReadHalf,
    mut cw: tokio::net::tcp::OwnedWriteHalf,
    sender: HandleSender,
    mut receiver: HandleReceiver,
    first_server_data: &[u8],
) {
    if !first_server_data.is_empty() && cw.write_all(first_server_data).await.is_err() {
        return;
    }
    let to_ws = async {
        let mut cr = cr;
        let mut buf = vec![0u8; BUF_SIZE];
        loop {
            match cr.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if sender.send(&buf[..n]).await.is_err() {
                        break;
                    }
                }
            }
        }
        sender.close().await;
    };
    let to_client = async {
        loop {
            match receiver.recv(None).await {
                Ok(v) if v.is_empty() => break,
                Ok(v) => {
                    if cw.write_all(&v).await.is_err() {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        let _ = cw.shutdown().await;
    };
    tokio::join!(to_ws, to_client);
}

/// Tarayıcı TCP soketi ile tünel akışı arasında çift yönlü aktarım.
pub async fn bridge(client: TcpStream, handle: Handle) {
    let (cr, cw) = client.into_split();
    let (sender, receiver) = handle.split();
    bridge_parts(cr, cw, sender, receiver, &[]).await;
}

/// İlk sunucu verisi önceden okunmuşken kalan aktarımı sürdürür.
pub async fn bridge_with_first(client: TcpStream, handle: Handle, first: &[u8]) {
    let (cr, cw) = client.into_split();
    let (sender, receiver) = handle.split();
    bridge_parts(cr, cw, sender, receiver, first).await;
}

/// İlk veriyi tünel akışına yazar, sonra çift yönlü köprüler.
pub async fn bridge_with_initial(client: TcpStream, handle: Handle, initial: &[u8]) {
    if !initial.is_empty() {
        if handle.send(initial).await.is_err() {
            return;
        }
    }
    bridge(client, handle).await;
}

/// Cloudflare'in yayınladığı IP aralıklarında mı? (fetch kipi için)
pub fn is_cloudflare_ip(ip: std::net::IpAddr) -> bool {
    let std::net::IpAddr::V4(v4) = ip else { return false };
    let n = u32::from(v4);
    let ranges: &[(&str, u8)] = &[
        ("103.21.244.0", 22),
        ("103.22.200.0", 22),
        ("103.31.4.0", 22),
        ("104.16.0.0", 13),
        ("104.24.0.0", 14),
        ("108.162.192.0", 18),
        ("131.0.72.0", 22),
        ("141.101.64.0", 18),
        ("162.158.0.0", 15),
        ("172.64.0.0", 13),
        ("173.245.48.0", 20),
        ("188.114.96.0", 20),
        ("190.93.240.0", 20),
        ("197.234.240.0", 22),
        ("198.41.128.0", 17),
    ];
    for (base, bits) in ranges {
        if let Ok(b) = base.parse::<std::net::Ipv4Addr>() {
            let base_n = u32::from(b);
            let mask = if *bits == 0 { 0 } else { !0u32 << (32 - *bits) };
            if n & mask == base_n & mask {
                return true;
            }
        }
    }
    false
}

// ------------------------------------------------------------ arayüz ayarları

pub struct UiConf {
    pub all: bool,
    pub relays: Vec<String>,
    pub url: String,
    pub has_token: bool,
}

/// Arayüz için tunnel.json özeti (token değeri döndürülmez).
pub fn ui_conf() -> Option<UiConf> {
    let path = util::state_dir().join("tunnel.json");
    let text = std::fs::read_to_string(&path).ok()?;
    let v: serde_json::Value = serde_json::from_str(&text).ok()?;
    let all = v.get("all").and_then(|a| a.as_bool()).unwrap_or(true);
    let mut relays = Vec::new();
    if let Some(arr) = v.get("relays").and_then(|r| r.as_array()) {
        for r in arr {
            if let Some(s) = r.as_str() {
                if !s.trim().is_empty() {
                    relays.push(s.to_string());
                }
            }
        }
    }
    if let Some(r) = v.get("relay").and_then(|r| r.as_str()) {
        if !r.trim().is_empty() && !relays.iter().any(|x| x == r) {
            relays.insert(0, r.to_string());
        }
    }
    let mut url = v.get("url").and_then(|u| u.as_str()).unwrap_or("").to_string();
    if url.is_empty() {
        if let Some(arr) = v.get("urls").and_then(|u| u.as_array()) {
            if let Some(first) = arr.first().and_then(|u| u.as_str()) {
                url = first.to_string();
            }
        }
    }
    let has_token = v.get("token").and_then(|t| t.as_str()).map(|t| !t.is_empty()).unwrap_or(false);
    Some(UiConf { all, relays, url, has_token })
}

/// Arayüzden gizlilik kipi ve relay listesini tunnel.json'a yazar; token ve
/// Worker adresi korunur. Değişiklikler yeni bağlantılarda hemen geçerlidir.
pub fn ui_save(all: bool, relays: &[String]) -> Result<(), String> {
    let path = util::state_dir().join("tunnel.json");
    let text = std::fs::read_to_string(&path).map_err(|_| "tunnel.json bulunamadı".to_string())?;
    let mut v: serde_json::Value = serde_json::from_str(&text).map_err(|e| format!("tunnel.json: {e}"))?;
    let obj = v.as_object_mut().ok_or("tunnel.json biçimi geçersiz")?;
    obj.insert("all".into(), serde_json::Value::Bool(all));
    let clean: Vec<serde_json::Value> = relays
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .map(serde_json::Value::String)
        .collect();
    obj.remove("relay");
    if clean.is_empty() {
        obj.remove("relays");
    } else {
        obj.insert("relays".into(), serde_json::Value::Array(clean));
    }
    let tmp = util::state_dir().join("tunnel.json.tmp");
    util::write_secret(&tmp, serde_json::to_string(&v).unwrap_or_default().as_bytes())
        .map_err(|e| e.to_string())?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    Ok(())
}
