//! TLS yardımcıları: kök sertifikalar, ClientHello parçalama sarmalayıcısı,
//! rustls bağlantıları ve ham HTTP sınamaları.

use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex, OnceLock};
use std::task::{Context, Poll};
use std::time::Duration;

use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, Error as TlsError, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Tek paylaşılan kripto sağlayıcısı; her TLS bağlantısında yeniden üretilmez.
#[allow(deprecated)]
pub fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    static PROVIDER: LazyLock<Arc<rustls::crypto::CryptoProvider>> = LazyLock::new(|| {
        ensure_provider();
        Arc::new(rustls::crypto::ring::default_provider())
    });
    PROVIDER.clone()
}

#[allow(deprecated)]
pub fn ensure_provider() {
    static ONCE: OnceLock<()> = OnceLock::new();
    ONCE.get_or_init(|| {
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
}

pub fn root_store() -> Arc<RootCertStore> {
    static STORE: OnceLock<Arc<RootCertStore>> = OnceLock::new();
    STORE
        .get_or_init(|| {
            let mut store = RootCertStore::empty();
            let native = rustls_native_certs::load_native_certs();
            for cert in native.certs {
                let _ = store.add(cert);
            }
            if store.is_empty() {
                store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            Arc::new(store)
        })
        .clone()
}

/// Hedef IP yerel ağ, döngü geri besleme, bağlantı yerel ya da ayrılmış bir
/// adres mi? SSRF ve bağlantı halkası saldırılarına karşı reddedilir.
pub fn is_forbidden_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_forbidden_v4(v4),
        IpAddr::V6(v6) => {
            if v6.is_loopback() || v6.is_unspecified() || (v6.segments()[0] & 0xffc0) == 0xfe80 {
                return true;
            }
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_forbidden_v4(v4);
            }
            let s = v6.segments();
            (s[0] & 0xfe00) == 0xfc00
        }
    }
}

fn is_forbidden_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // 100.64/10 CGNAT
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || o[0] >= 240
}

#[derive(Debug)]
struct NoVerify(Arc<rustls::crypto::CryptoProvider>);

impl ServerCertVerifier for NoVerify {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, TlsError> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, TlsError> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

fn client_config(verify: bool, alpn: &[&str]) -> Arc<ClientConfig> {
    static CACHE: LazyLock<Mutex<HashMap<(bool, String), Arc<ClientConfig>>>> =
        LazyLock::new(|| Mutex::new(HashMap::new()));
    let key = (verify, alpn.join(","));
    if let Some(cfg) = CACHE.lock().unwrap_or_else(|e| e.into_inner()).get(&key) {
        return cfg.clone();
    }
    let alpn_vec: Vec<Vec<u8>> = alpn.iter().map(|s| s.as_bytes().to_vec()).collect();
    let builder = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .expect("TLS protokol sürümleri");
    let cfg = if verify {
        let mut c = builder.with_root_certificates(root_store()).with_no_client_auth();
        c.alpn_protocols = alpn_vec;
        c
    } else {
        let mut c = builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(NoVerify(provider())))
            .with_no_client_auth();
        c.alpn_protocols = alpn_vec;
        c
    };
    let arc = Arc::new(cfg);
    CACHE.lock().unwrap_or_else(|e| e.into_inner()).insert(key, arc.clone());
    arc
}

// ------------------------------------------------------- parçalayan sarmalayıcı

/// Alt soketi saran AsyncRead/AsyncWrite: ilk `frag_bytes` baytı `chunk`
/// baytlık küçük TCP parçaları olarak yazar. Yalnızca ilk TLS kaydı
/// (ClientHello) parçalanır; sonraki uygulama verisi doğrudan akar.
pub struct FragStream<S> {
    inner: S,
    chunk: usize,
    remaining: usize,
    first_record: bool,
    started: bool,
}

impl<S> FragStream<S> {
    pub fn new(inner: S, chunk: usize, frag_bytes: usize) -> Self {
        Self {
            inner,
            chunk,
            remaining: if chunk > 0 { frag_bytes } else { 0 },
            first_record: false,
            started: false,
        }
    }
    /// İlk yazılan TLS kaydının uzunluğu kendisi belirlenene dek parçalar
    /// (ClientHello), sonrasında doğrudan yazar.
    pub fn new_first_record(inner: S, chunk: usize) -> Self {
        Self {
            inner,
            chunk,
            remaining: 0,
            first_record: chunk > 0,
            started: false,
        }
    }
    pub fn into_inner(self) -> S {
        self.inner
    }
    pub fn get_ref(&self) -> &S {
        &self.inner
    }
}

impl<S: AsyncWrite + Unpin> FragStream<S> {
    /// İlk TLS kaydı başladıysa parça kalanını kayıt uzunluğuna göre belirler.
    fn arm_first_record(&mut self, buf: &[u8]) {
        if self.first_record && !self.started {
            self.started = true;
            if buf.len() >= 5 && buf[2] == 3 {
                let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
                self.remaining = (5 + rec_len).min(buf.len());
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for FragStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for FragStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        if self.first_record && !self.started && !buf.is_empty() {
            self.arm_first_record(buf);
        }
        if self.remaining > 0 && !buf.is_empty() {
            let n = self.chunk.min(self.remaining).min(buf.len());
            match Pin::new(&mut self.inner).poll_write(cx, &buf[..n]) {
                Poll::Ready(Ok(k)) => {
                    self.remaining = self.remaining.saturating_sub(k);
                    Poll::Ready(Ok(k))
                }
                other => other,
            }
        } else {
            Pin::new(&mut self.inner).poll_write(cx, buf)
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

// ------------------------------------------------------------ TLS bağlantısı

/// Verilen akış üzerinde TLS kurar (ServerName = sni).
pub async fn tls_on_stream<S>(
    stream: S,
    sni: &str,
    verify: bool,
    alpn: &[&str],
    timeout: Duration,
) -> Result<TlsStream<S>, String>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let name = ServerName::try_from(sni.to_string()).map_err(|e| format!("SNI geçersiz: {e}"))?;
    let connector = TlsConnector::from(client_config(verify, alpn));
    match tokio::time::timeout(timeout, connector.connect(name, stream)).await {
        Ok(Ok(t)) => Ok(t),
        Ok(Err(e)) => Err(format!("TLS: {e}")),
        Err(_) => Err("TLS el sıkışma zaman aşımı".into()),
    }
}

/// IP:port'a bağlanıp (isteğe bağlı parçalı ClientHello ile) TLS kurar.
pub async fn tls_connect(
    ip: IpAddr,
    port: u16,
    sni: &str,
    chunk: usize,
    frag_bytes: usize,
    timeout: Duration,
    verify: bool,
    alpn: &[&str],
) -> Result<TlsStream<FragStream<TcpStream>>, String> {
    let addr = SocketAddr::new(ip, port);
    let sock = match if ip.is_ipv4() { tokio::net::TcpSocket::new_v4() } else { tokio::net::TcpSocket::new_v6() } {
        Ok(s) => s,
        Err(e) => return Err(format!("TCP {addr}: {e}")),
    };
    crate::util::mark_fd(std::os::fd::AsRawFd::as_raw_fd(&sock));
    let tcp = match tokio::time::timeout(timeout, sock.connect(addr)).await {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => return Err(format!("TCP {addr}: {e}")),
        Err(_) => return Err(format!("TCP {addr}: zaman aşımı")),
    };
    let _ = tcp.set_nodelay(true);
    let fs = FragStream::new(tcp, chunk, frag_bytes);
    tls_on_stream(fs, sni, verify, alpn, timeout).await
}

/// Sistem DNS'ini kullanarak host'u çözer.
pub async fn resolve_system(host: &str) -> Vec<IpAddr> {
    let target = format!("{host}:443");
    match tokio::net::lookup_host(target).await {
        Ok(it) => {
            let mut v: Vec<IpAddr> = Vec::new();
            for a in it {
                if !v.contains(&a.ip()) {
                    v.push(a.ip());
                }
            }
            v.into_iter().filter(|ip| ip.is_ipv4()).collect()
        }
        Err(_) => Vec::new(),
    }
}

/// TLS üzerinden HTTP isteği atıp bağlantı kapanana dek (en çok `max_bytes`)
/// yanıtı döndürür. DoH, teşhis ve koruma nöbetçisi kullanır.
pub async fn https_request(
    ip: IpAddr,
    port: u16,
    sni: &str,
    request: &[u8],
    chunk: usize,
    frag_bytes: usize,
    timeout: Duration,
    max_bytes: usize,
) -> Result<Vec<u8>, String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tls = tls_connect(ip, port, sni, chunk, frag_bytes, timeout, true, &["http/1.1"]).await?;
    tls.write_all(request).await.map_err(|e| format!("yazma: {e}"))?;
    tls.flush().await.map_err(|e| format!("flush: {e}"))?;
    let mut out = Vec::new();
    let mut buf = [0u8; 16384];
    let deadline = tokio::time::Instant::now() + timeout;
    loop {
        let remain = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remain.is_zero() {
            return if out.is_empty() {
                Err("yanıt zaman aşımı".into())
            } else {
                Ok(out)
            };
        }
        match tokio::time::timeout(remain, tls.read(&mut buf)).await {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => {
                out.extend_from_slice(&buf[..n]);
                if out.len() >= max_bytes {
                    out.truncate(max_bytes);
                    break;
                }
                if response_complete(&out) {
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
                return if out.is_empty() {
                    Err("yanıt zaman aşımı".into())
                } else {
                    Ok(out)
                };
            }
        }
    }
    Ok(out)
}

/// Ham HTTP yanıtı başlık + gövde çerçevesine göre tamamlandı mı?
pub fn response_complete(out: &[u8]) -> bool {
    let Some(i) = crate::util::find_sub(out, b"\r\n\r\n") else { return false };
    let head = String::from_utf8_lossy(&out[..i]).to_ascii_lowercase();
    let body = &out[i + 4..];
    if head.contains("transfer-encoding:") && head.contains("chunked") {
        return body.ends_with(b"0\r\n\r\n");
    }
    for line in head.lines() {
        if let Some(v) = line.strip_prefix("content-length:") {
            if let Ok(cl) = v.trim().parse::<usize>() {
                return body.len() >= cl;
            }
        }
    }
    false
}

/// Doğrulamasız TLS ile `ip:443`'e bağlanıp `Host: host` ile GET / atar.
/// Dönüş: (durum, gövde, sertifika veren (issuer), SAN DNS adları).
pub async fn probe_http(
    ip: IpAddr,
    sni: &str,
    host: &str,
    timeout: Duration,
) -> Result<(u16, Vec<u8>, String, Vec<String>), String> {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut tls = tls_connect(ip, 443, sni, 0, 0, timeout, false, &["http/1.1"]).await?;
    let cert_der = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|c| c.first().cloned());
    let req = format!(
        "GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Mozilla/5.0 (X11; Linux x86_64) mebbypass\r\nAccept: */*\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n"
    );
    let fut = async {
        tls.write_all(req.as_bytes()).await.map_err(|e| e.to_string())?;
        let _ = tls.flush().await;
        let mut data = Vec::new();
        let mut buf = [0u8; 4096];
        while data.len() < 8192 {
            match tls.read(&mut buf).await {
                Ok(0) => break,
                Ok(n) => {
                    data.extend_from_slice(&buf[..n]);
                    if crate::util::find_sub(&data, b"\r\n\r\n").is_some() && data.len() >= 2048 {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        Ok::<Vec<u8>, String>(data)
    };
    let data = tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| "zaman aşımı".to_string())?
        .map_err(|e| format!("okuma: {e}"))?;
    let (status, body) = match crate::util::find_sub(&data, b"\r\n\r\n") {
        Some(i) => {
            let head = String::from_utf8_lossy(&data[..i]);
            let st = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);
            (st, data[i + 4..].to_vec())
        }
        None => (0, data),
    };
    let (issuer, sans) = match cert_der {
        Some(der) => cert_info(&der),
        None => (String::new(), Vec::new()),
    };
    Ok((status, body, issuer, sans))
}

fn cert_info(der: &CertificateDer<'_>) -> (String, Vec<String>) {
    let mut issuer = String::new();
    let mut sans = Vec::new();
    if let Ok((_, cert)) = x509_parser::parse_x509_certificate(der.as_ref()) {
        issuer = cert.issuer().to_string();
        if let Ok(Some(ext)) = cert.subject_alternative_name() {
            for gn in &ext.value.general_names {
                if let x509_parser::extensions::GeneralName::DNSName(name) = gn {
                    sans.push(name.to_string());
                }
            }
        }
    }
    (issuer, sans)
}
