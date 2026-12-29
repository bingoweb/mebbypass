//! SNI kamufle: özel ClientHello üretimi, el sıkışma sınaması, SNI seçimi,
//! sertifika uyum denetimi ve ClientHello SNI yeniden yazımı.

use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::time::{Duration, Instant};

use rand::RngCore;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::util::{self, TtlMap, ALLOWED_SNIS};

pub const BLOCK_PROBE_TIMEOUT: Duration = Duration::from_secs(6);
pub const PROBE_BUDGET: Duration = Duration::from_secs(8);
pub const SNI_CACHE_TTL: Duration = Duration::from_secs(600);
pub const SNI_FAIL_TTL: Duration = Duration::from_secs(120);
pub const CERT_CACHE_TTL: Duration = Duration::from_secs(900);

static CAMOUFLES: TtlMap<String> = TtlMap::new();
static CERTS: TtlMap<bool> = TtlMap::new();

fn tls_ext(ext_type: u16, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(&ext_type.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// Geçerli bir TLS 1.2 ClientHello üretir (boş SNI dâhil her SNI sınanabilir).
pub fn build_client_hello(host: &str) -> Vec<u8> {
    let sni_name = host.as_bytes();
    let mut sni = Vec::new();
    sni.extend_from_slice(&((sni_name.len() + 3) as u16).to_be_bytes());
    sni.push(0);
    sni.extend_from_slice(&(sni_name.len() as u16).to_be_bytes());
    sni.extend_from_slice(sni_name);

    let mut groups = Vec::new();
    for g in [0x0017u16, 0x001d, 0x0018] {
        groups.extend_from_slice(&g.to_be_bytes());
    }
    let mut groups_ext = Vec::new();
    groups_ext.extend_from_slice(&(groups.len() as u16).to_be_bytes());
    groups_ext.extend_from_slice(&groups);

    let mut sig_algs = Vec::new();
    for a in [
        0x0403u16, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0807, 0x0808, 0x0201, 0x0301, 0x0203,
        0x0303, 0x0202, 0x0302, 0x0204, 0x0205,
    ] {
        sig_algs.extend_from_slice(&a.to_be_bytes());
    }
    let mut sig_algs_ext = Vec::new();
    sig_algs_ext.extend_from_slice(&(sig_algs.len() as u16).to_be_bytes());
    sig_algs_ext.extend_from_slice(&sig_algs);

    let mut exts = Vec::new();
    if !host.is_empty() {
        exts.extend_from_slice(&tls_ext(0x0000, &sni));
    }
    exts.extend_from_slice(&tls_ext(0x000A, &groups_ext));
    exts.extend_from_slice(&tls_ext(0x000B, &[0x01, 0x00]));
    // supported_versions: TLS 1.3 ve 1.2 sunulur (TLS 1.3 zorunlu sunucular yanıt versin).
    exts.extend_from_slice(&tls_ext(0x002B, &[0x04, 0x03, 0x04, 0x03, 0x03]));
    exts.extend_from_slice(&tls_ext(0x000D, &sig_algs_ext));
    exts.extend_from_slice(&tls_ext(0x0017, &[]));
    exts.extend_from_slice(&tls_ext(0xFF01, &[0x00]));

    let mut suites = Vec::new();
    for c in [0x1301u16, 0x1302, 0x1303, 0xC02F, 0xC02C, 0xC030, 0xC02D, 0x009F, 0x009E] {
        suites.extend_from_slice(&c.to_be_bytes());
    }
    let mut random = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut random);

    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&random);
    body.push(0);
    body.extend_from_slice(&(suites.len() as u16).to_be_bytes());
    body.extend_from_slice(&suites);
    body.extend_from_slice(&[0x01, 0x00]);
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    let mut handshake = Vec::with_capacity(4 + body.len());
    handshake.push(0x01);
    let blen = body.len() as u32;
    handshake.extend_from_slice(&blen.to_be_bytes()[1..]);
    handshake.extend_from_slice(&body);

    let mut record = Vec::with_capacity(5 + handshake.len());
    record.extend_from_slice(&[0x16, 0x03, 0x01]);
    record.extend_from_slice(&(handshake.len() as u16).to_be_bytes());
    record.extend_from_slice(&handshake);
    record
}

/// Bir SNI ile TLS el sıkışma dener (parçalı gönderim). Sunucu TLS
/// handshake kaydıyla yanıt verirse true.
pub async fn try_handshake(ip: IpAddr, port: u16, sni: &str, chunk: usize, timeout: Duration) -> bool {
    let addr = std::net::SocketAddr::new(ip, port);
    let tcp = match tokio::time::timeout(timeout, TcpStream::connect(addr)).await {
        Ok(Ok(t)) => t,
        _ => return false,
    };
    let _ = tcp.set_nodelay(true);
    let mut s = tcp;
    let hello = build_client_hello(sni);
    let fut = async {
        if chunk > 0 {
            for part in hello.chunks(chunk) {
                if s.write_all(part).await.is_err() {
                    return false;
                }
                tokio::time::sleep(Duration::from_micros(400)).await;
            }
        } else if s.write_all(&hello).await.is_err() {
            return false;
        }
        let mut buf = [0u8; 16];
        match s.read(&mut buf).await {
            Ok(n) if n > 0 => buf[0] == 0x16,
            _ => false,
        }
    };
    match tokio::time::timeout(timeout, fut).await {
        Ok(r) => r,
        Err(_) => false,
    }
}

/// Bu hedef için en iyi SNI'yi seç (önce gerçek SNI, sonra izinli havuz).
pub async fn pick_sni(host: &str, ips: &[IpAddr], chunk: usize) -> String {
    if let Some(hit) = CAMOUFLES.get(host) {
        return hit;
    }
    let Some(&ip) = ips.first() else {
        return host.to_string();
    };
    let deadline = Instant::now() + PROBE_BUDGET;

    if try_handshake(ip, 443, host, chunk, BLOCK_PROBE_TIMEOUT).await {
        CAMOUFLES.set(host, host.to_string(), SNI_CACHE_TTL);
        return host.to_string();
    }
    for alt in ALLOWED_SNIS {
        if *alt == host {
            continue;
        }
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain < Duration::from_millis(400) {
            break;
        }
        if try_handshake(ip, 443, alt, chunk, remain.min(BLOCK_PROBE_TIMEOUT)).await {
            util::log(&format!("SNI kamuflesi: {host} -> SNI {alt}"));
            util::KAMUFLE.fetch_add(1, Ordering::Relaxed);
            CAMOUFLES.set(host, alt.to_string(), SNI_CACHE_TTL);
            return alt.to_string();
        }
    }
    util::BASARISIZ.fetch_add(1, Ordering::Relaxed);
    CAMOUFLES.set(host, host.to_string(), SNI_FAIL_TTL);
    util::log(&format!("{host} için uygun SNI bulunamadı (bütçe doldu)"));
    host.to_string()
}

fn host_matches_san(host: &str, san: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    let san = san.to_ascii_lowercase();
    let san = san.trim_end_matches('.');
    if san == host {
        return true;
    }
    if let Some(base) = san.strip_prefix("*.") {
        if let Some(prefix) = host.strip_suffix(&format!(".{base}")) {
            return !prefix.contains('.');
        }
    }
    false
}

/// SNI=alt ile TLS kurup sunucunun sunduğu sertifikanın SAN listesinin
/// host'u kapsayıp kapsamadığına bakar (önbellekli).
pub async fn cert_safe_sni(ip: IpAddr, alt: &str, host: &str) -> bool {
    let key = format!("{host}\n{alt}");
    if let Some(hit) = CERTS.get(&key) {
        return hit;
    }
    let ok = match crate::tls::probe_http(ip, alt, host, BLOCK_PROBE_TIMEOUT).await {
        Ok((_, _, issuer, sans)) => {
            let iss = issuer.to_uppercase();
            !issuer.is_empty()
                && !iss.contains("MEB")
                && !iss.contains("M.E.B")
                && sans.iter().any(|s| host_matches_san(host, s))
        }
        Err(_) => false,
    };
    CERTS.set(&key, ok, CERT_CACHE_TTL);
    ok
}

/// Tarayıcının ClientHello kaydındaki SNI uzantısını `new_sni` ile değiştirir;
/// uzunluk alanlarını yeniden hesaplar. Uygun değilse None.
pub fn rewrite_client_hello_sni(hello: &[u8], new_sni: &str) -> Option<Vec<u8>> {
    if hello.len() < 5 || hello[0] != 0x16 {
        return None;
    }
    let rec_len = u16::from_be_bytes([hello[3], hello[4]]) as usize;
    if hello.len() < 5 + rec_len {
        return None;
    }
    let hs = &hello[5..5 + rec_len];
    if hs.len() < 4 || hs[0] != 0x01 {
        return None;
    }
    let hs_len = ((hs[1] as usize) << 16) | ((hs[2] as usize) << 8) | hs[3] as usize;
    if hs_len + 4 != hs.len() {
        return None;
    }
    let body = &hs[4..];
    let mut pos = 2 + 32;
    if body.len() <= pos {
        return None;
    }
    let sid_len = body[pos] as usize;
    pos += 1 + sid_len;
    if body.len() < pos + 2 {
        return None;
    }
    let cs_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if body.len() <= pos {
        return None;
    }
    let comp_len = body[pos] as usize;
    pos += 1 + comp_len;
    let exts_pos = pos;
    if body.len() < pos + 2 {
        return None;
    }
    let exts_len = u16::from_be_bytes([body[pos], body[pos + 1]]) as usize;
    pos += 2;
    let exts = body.get(pos..pos + exts_len)?;
    if pos + exts_len != body.len() {
        return None;
    }
    let name = new_sni.as_bytes();
    let mut new_exts = Vec::new();
    let mut q = 0usize;
    let mut sni_found = false;
    while q + 4 <= exts.len() {
        let etype = u16::from_be_bytes([exts[q], exts[q + 1]]);
        let elen = u16::from_be_bytes([exts[q + 2], exts[q + 3]]) as usize;
        let data = exts.get(q + 4..q + 4 + elen)?;
        q += 4 + elen;
        // TLS 1.3 oturum devamı (pre_shared_key): binder MAC ClientHello'nun
        // tamamı üzerinden hesaplandığından SNI değişikliği el sıkışmayı bozar.
        if etype == 0x0029 {
            return None;
        }
        if etype == 0x0000 && !sni_found {
            let mut nd = Vec::new();
            nd.extend_from_slice(&((name.len() + 3) as u16).to_be_bytes());
            nd.push(0);
            nd.extend_from_slice(&(name.len() as u16).to_be_bytes());
            nd.extend_from_slice(name);
            new_exts.extend_from_slice(&etype.to_be_bytes());
            new_exts.extend_from_slice(&(nd.len() as u16).to_be_bytes());
            new_exts.extend_from_slice(&nd);
            sni_found = true;
        } else {
            new_exts.extend_from_slice(&etype.to_be_bytes());
            new_exts.extend_from_slice(&(elen as u16).to_be_bytes());
            new_exts.extend_from_slice(data);
        }
    }
    if !sni_found {
        return None;
    }
    let mut new_body = Vec::new();
    new_body.extend_from_slice(&body[..exts_pos]);
    new_body.extend_from_slice(&(new_exts.len() as u16).to_be_bytes());
    new_body.extend_from_slice(&new_exts);
    let mut new_hs = Vec::with_capacity(4 + new_body.len());
    new_hs.push(0x01);
    let blen = new_body.len() as u32;
    new_hs.extend_from_slice(&blen.to_be_bytes()[1..]);
    new_hs.extend_from_slice(&new_body);
    let mut out = Vec::with_capacity(5 + new_hs.len() + hello.len() - 5 - rec_len);
    out.extend_from_slice(&[0x16, 0x03, 0x01]);
    out.extend_from_slice(&(new_hs.len() as u16).to_be_bytes());
    out.extend_from_slice(&new_hs);
    out.extend_from_slice(&hello[5 + rec_len..]);
    Some(out)
}
