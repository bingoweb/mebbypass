//! DNS-over-HTTPS çözümleyici (JSON API) ve sistem DNS yedeği.

use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use crate::tls;
use crate::tunnel;
use crate::util::{self, TtlMap};

pub const DOH_TIMEOUT: Duration = Duration::from_secs(6);
pub const DOH_BUDGET: Duration = Duration::from_secs(12);
pub const DOH_CHUNK: usize = 8;

/// (url, doğrudan IP, SNI)
pub const DOH_PROVIDERS: &[(&str, &str, &str)] = &[
    ("https://dns.google/resolve", "8.8.8.8", "dns.google"),
    ("https://dns.google/resolve", "8.4.4.4", "dns.google"),
    ("https://1.1.1.1/dns-query", "1.1.1.1", "cloudflare-dns.com"),
];

pub fn type_name(qtype: u16) -> &'static str {
    match qtype {
        1 => "A",
        28 => "AAAA",
        65 => "HTTPS",
        _ => "A",
    }
}

static CACHE: TtlMap<Vec<IpAddr>> = TtlMap::new();
static NEG: TtlMap<bool> = TtlMap::new();
static PROVIDER_IDX: AtomicUsize = AtomicUsize::new(0);

async fn do_answer(url: &str, ip: &str, sni: &str, name: &str, qtype: u16, timeout: Duration) -> Result<serde_json::Value, String> {
    let (_, _, mut path, _) = util::split_url(url).ok_or("DoH adresi geçersiz")?;
    // split_url yolun sorgusunu da korur ("/?name=..." gibi); sağlayıcı yolu sade tutulur.
    if let Some(i) = path.find('?') {
        path.truncate(i);
    }
    let host_only = url
        .split("://")
        .nth(1)
        .and_then(|r| r.split('/').next())
        .unwrap_or(sni);
    let req = format!(
        "GET {path}?name={}&type={} HTTP/1.1\r\nHost: {host_only}\r\nAccept: application/dns-json\r\nConnection: close\r\n\r\n",
        urlencode(name),
        type_name(qtype)
    );
    let ip_addr: IpAddr = ip.parse().map_err(|_| "DoH IP geçersiz")?;
    let ipc = ip.to_string();
    let ok200 = |raw: &[u8]| -> bool {
        let r = util::parse_raw_response(raw);
        r.status == 200
    };

    let mut rawdata: Vec<u8> = Vec::new();
    if tunnel::relay_available() {
        // Gizlilik: DoH sorgusu önce VPS relay üzerinden şifreli gitsin.
        rawdata = tunnel::https_request_relay(&ipc, sni, req.as_bytes(), timeout)
            .await
            .unwrap_or_default();
    }
    if !ok200(&rawdata) && tunnel::available() {
        // Gizlilik: DoH sorgusu tünelden şifreli gitsin.
        rawdata = tunnel::https_request(&ipc, sni, req.as_bytes(), timeout)
            .await
            .unwrap_or_default();
    }
    if !ok200(&rawdata) {
        let mut direct_err = String::new();
        rawdata = match tls::https_request(
            ip_addr,
            443,
            sni,
            req.as_bytes(),
            DOH_CHUNK,
            4096,
            timeout,
            65536,
        )
        .await
        {
            Ok(v) => v,
            Err(e) => {
                direct_err = e;
                Vec::new()
            }
        };
        if !ok200(&rawdata) {
            util::log(&format!(
                "DoH doğrudan deneme ({ip}): hata={direct_err:?} uzunluk={} durum={}",
                rawdata.len(),
                util::parse_raw_response(&rawdata).status
            ));
        }
        if !ok200(&rawdata) && tunnel::available() {
            rawdata = tunnel::https_request(&ipc, sni, req.as_bytes(), timeout)
                .await
                .unwrap_or_default();
        } else if rawdata.is_empty() {
            return Err("DoH bağlantısı kurulamadı".into());
        }
    }
    let resp = util::parse_raw_response(&rawdata);
    if resp.status != 200 {
        return Err(format!("DoH HTTP {}", resp.status));
    }
    let text = String::from_utf8_lossy(&resp.body);
    match serde_json::from_str::<serde_json::Value>(&text) {
        Ok(v) => Ok(v),
        Err(e) => {
            // Çerçeve kalıntısına karşı toleranslı ayıklama.
            if let (Some(i), Some(j)) = (text.find('{'), text.rfind('}')) {
                if j > i {
                    if let Ok(v) = serde_json::from_str::<serde_json::Value>(&text[i..=j]) {
                        return Ok(v);
                    }
                }
            }
            Err(format!("DoH JSON: {e}"))
        }
    }
}

fn urlencode(s: &str) -> String {
    let mut out = String::new();
    for b in s.bytes() {
        match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => out.push(b as char),
            _ => out.push_str(&format!("%{b:02X}")),
        }
    }
    out
}

/// Ad için A kayıtlarını DoH'tan çözer (önbellekli; hata → boş).
pub async fn doh_resolve(name: &str) -> Vec<IpAddr> {
    if let Some(hit) = CACHE.get(name) {
        return hit;
    }
    if NEG.get(name).is_some() {
        return Vec::new();
    }
    let now = Instant::now();
    let deadline = now + DOH_BUDGET;
    let n = DOH_PROVIDERS.len();
    let start = PROVIDER_IDX.load(Ordering::Relaxed);
    let mut last_err = String::from("bilinmeyen hata");
    for attempt in 0..n {
        let idx = (start + attempt) % n;
        let (url, ip, sni) = DOH_PROVIDERS[idx];
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain < Duration::from_millis(500) {
            break;
        }
        match do_answer(url, ip, sni, name, 1, remain.min(DOH_TIMEOUT)).await {
            Ok(v) => {
                let mut ips = Vec::new();
                if let Some(ans) = v.get("Answer").and_then(|a| a.as_array()) {
                    for a in ans {
                        if a.get("type").and_then(|t| t.as_u64()) == Some(1) {
                            if let Some(s) = a.get("data").and_then(|d| d.as_str()) {
                                if let Ok(ipa) = s.parse::<IpAddr>() {
                                    if !ips.contains(&ipa) {
                                        ips.push(ipa);
                                    }
                                }
                            }
                        }
                    }
                }
                if !ips.is_empty() {
                    PROVIDER_IDX.store(idx, Ordering::Relaxed);
                    CACHE.set(name, ips.clone(), Duration::from_secs(300));
                    NEG.remove(name);
                    util::DOH_OK.fetch_add(1, Ordering::Relaxed);
                    return ips;
                }
                last_err = format!("DoH cevabında A kaydı yok: {name}");
            }
            Err(e) => last_err = e,
        }
    }
    NEG.set(name, true, Duration::from_secs(30));
    util::DOH_FAIL.fetch_add(1, Ordering::Relaxed);
    util::log(&format!("DoH hatası ({name}): {last_err}"));
    Vec::new()
}

/// Ham DoH yanıtı (teşhis: AAAA / HTTPS RR).
pub async fn doh_raw(name: &str, qtype: u16) -> serde_json::Value {
    let deadline = Instant::now() + DOH_BUDGET;
    let n = DOH_PROVIDERS.len();
    let start = PROVIDER_IDX.load(Ordering::Relaxed);
    for attempt in 0..n {
        let idx = (start + attempt) % n;
        let (url, ip, sni) = DOH_PROVIDERS[idx];
        let remain = deadline.saturating_duration_since(Instant::now());
        if remain < Duration::from_millis(500) {
            break;
        }
        if let Ok(v) = do_answer(url, ip, sni, name, qtype, remain.min(DOH_TIMEOUT)).await {
            return v;
        }
    }
    serde_json::Value::Null
}

pub async fn doh_answers(name: &str, qtype: u16) -> Vec<String> {
    let v = doh_raw(name, qtype).await;
    let mut out = Vec::new();
    if let Some(ans) = v.get("Answer").and_then(|a| a.as_array()) {
        for a in ans {
            if a.get("type").and_then(|t| t.as_u64()) == Some(qtype as u64) {
                if let Some(s) = a.get("data").and_then(|d| d.as_str()) {
                    out.push(s.to_string());
                }
            }
        }
    }
    out
}

/// DoH öncelikli, sistem DNS'i yedekli çözümleme.
pub async fn resolve(name: &str) -> Vec<IpAddr> {
    let ips = doh_resolve(name).await;
    if !ips.is_empty() {
        return ips;
    }
    tls::resolve_system(name).await
}

/// Belirli bir sağlayıcı üzerinden zorla ham DoH yanıtı (teşhis kullanır).
pub async fn doh_raw_force(url: &str, ip: &str, sni: &str, name: &str, qtype: u16) -> serde_json::Value {
    match do_answer(url, ip, sni, name, qtype, DOH_TIMEOUT).await {
        Ok(v) => v,
        Err(_) => serde_json::Value::Null,
    }
}
