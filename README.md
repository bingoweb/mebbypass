<div align="center">

# 🛰️ mebbypass

[![sürüm](https://img.shields.io/badge/s%C3%BCr%C3%BCm-0.6.0-blue)](#)
[![rust](https://img.shields.io/badge/Rust-1.80%2B-informational?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![platform](https://img.shields.io/badge/platform-Pardus%20ETAP%2023%20%7C%20Debian%2012-green)](#)
[![arayüz](https://img.shields.io/badge/aray%C3%BCz-GTK3-purple)](#)
[![lisans](https://img.shields.io/badge/lisans-MIT-yellow)](LICENSE)

**MEB/f@tih okul ağı filtrelerini sunucusuz aşan, yerel HTTP proxy.**
Akıllı tahtada (Pardus ETAP 23) doğrudan çalışır; Rust ile yazılmış tek bir
yerel ikilidir. Python ya da ayrı bir çalışma zamanı gerekmez.

</div>

---

## ⚠️ Önemli: Kullanım Koşulları

> **Bu araç kesinlikle eğitim amaçlıdır.** Okul ağının internet filtrelerini
> aşmak; öğrenme, araştırma ve eğitsel içeriğe erişim için tasarlanmıştır.
> **Kötü niyetli kullanım yasaktır**: ağ tarama, bant genişliği sömürüsü,
> engelli içeriklere erişim veya ağın kurallarını ihlal eden her türlü
> davranış bu aracın kapsamı dışındadır.
> **Olası kötü niyetli kullanımdan doğacak her sonucun sorumluluğu aracı
> kullanan kişiye aittir.** Ağınızın okul yönetmeliğini kontrol edin; araç,
> yönetmelik ihlallerinden hukuki bir koruma sağlamaz.

---

## ✨ Ne yapar?

| Katman | Teknik | Ne işe yarar? |
|:---:|---|---|
| 🧭 | **DoH DNS** | Ad çözümleme okulun (filtreli) DNS'ine sorulmadan Google/Cloudflare DoH ile yapılır; DoH bağlantısı da parçalı ClientHello kullanır |
| 🎭 | **SNI kamufle** | Bağlantı gerçek IP'ye kurulur; TLS ClientHello'daki SNI, MEB'de izinli bir domain olarak gönderilir. CDN'ler uyumsuz SNI'yı kabul ettiği için sertifika yüklemeye gerek yoktur |
| ✂️ | **ClientHello parçalama** | DPI'yi şaşırtmak için TLS el sıkışması küçük TCP parçalarına bölünür (TLS kayıt sınırlarına saygılı; istenirse kapatılır) |
| 🪪 | **Alan adı önleme (fronting)** | Ağ geçidi TLS'yi çözüp `Host` başlığına göre engelliyorsa (MEB "Erişim Engeli" 503) engelli alan adı, incelemeden muaf bir SNI (ör. `api.whatsapp.net`) ve yerel sertifika otoritesiyle aktarılır |
| 🛰️ | **Şifreli uç tüneli (gizlilik kipi)** | Tüm HTTPS/HTTP trafiği, ChaCha20 + dolgulu, çoklu akışlı şifreli WebSocket tüneliyle izinli `workers.dev` ucundaki `mebbypass-edge` işçisinden geçer; ağ geçidi yalnızca opak bir bağlantı görür |
| ☁️ | **Worker fetch kipi** | Cloudflare'de barındırılan engelli sitelerde (Cloudflare IP aralıklarına ham TCP bağlantısı yapılamaz) istekler tünel içindeki Worker `fetch()` özelliğiyle aktarılır; yerel sertifikayla tarayıcıya sorunsuz görünür |

Ek olarak: **çok uçlu tünel yedeği** (`tunnel.json` içindeki `urls` listesi
sırayla denenir), **Cloudflare IP aralığı tespiti** (fetch kipine otomatik
geçiş), **uTLS benzeri gerçekçi TLS parmak izi** (probe ve DoH bağlantıları
rustls ile gerçek bir tarayıcı ClientHello'su üretir), **TCP segment
parçalama** (`TCP_NODELAY` + kısa aralıklar), **tek örnek koruması**,
**otomatik yedek port**, **koruma nöbetçisi** (internet kesilir ya da proxy
çalışmazsa 3 dakika içinde eski hale döner), **GTK3 arayüzü** (tepsi
desteğiyle), **otomatik teşhis raporu** ve **8 adımlı deneysel teknik
testi** (boş SNI, DoT, QUIC, ECH, IPv6…).

## 📦 Kurulum (.deb)

```bash
sudo dpkg -i mebbypass_0.6.0-1_amd64.deb
sudo apt-get install -f   # eksik bağımlılık varsa tamamlar
```

Kurulum şunları yerleştirir:

- `/usr/bin/mebbypass` — tek Rust ikilisi (proxy, arayüz, teşhis, nöbetçi)
- `/usr/bin/mebbypass-gui` — GTK arayüzü (sembolik bağlantı)
- `/usr/bin/mebbypass-dur` — başlat/durdur sarmalayıcısı (sembolik bağlantı)
- `mebbypass` simgesi (uygulama menüsü ve görev çubuğu)

Kaldırmak için: `sudo apt remove mebbypass` — çalışan proxy durdurulur,
sistem proxy ayarları geri alınır, otomatik başlatma ve sertifika güven
kayıtları temizlenir.

## 🖥️ Kullanım

```bash
mebbypass                     # 127.0.0.1:8080'de dinler (doluysa yedek port)
mebbypass --sistem            # Firefox/masaüstü proxy'sini de ayarlar
mebbypass --sistem --geri-al  # sistem ayarlarını geri alır
mebbypass --gui               # GTK arayüzü
mebbypass --test              # DoH + SNI kendini testi
mebbypass --tani              # teşhis raporu (masaüstüne Markdown)
mebbypass --chunk 0           # ClientHello parçalamayı kapatır
```

- Varsayılan port 8080'dir; doluysa 8081, 8888, 9090, 3128, 8443, 1080
  sırayla denenir, son çare boş bir port seçilir.
- Sistem proxy'si açıkken `gsettings` ayarları (`http`, `https`, `ftp`) ve
  `~/.profile` / `~/.bashrc` ortam değişkenleri yazılır; kapatırken önceki
  ayarlar yedekten aynen geri yüklenir.
- Yerel sertifika otoritesi `~/.mebbypass/ca/` altında üretilir; yaprak
  sertifikalar rustls/rcgen ile bellekte oluşturulur. Kök olarak çalışırken
  sistem, Firefox politikası ve Chrome NSS depolarına güven eklenir.
- `mebbypass-dur start|stop|status|test|tani|geri-al|log` kısayolları da
  aynı ikili tarafından sağlanır.

## 📝 Tünel yapılandırması

`~/.mebbypass/tunnel.json` (0600):

```json
{
  "url": "wss://mebbypass-edge.taylansoylu.workers.dev/tunnel",
  "urls": [],
  "token": "<paylaşılan anahtar>",
  "all": true
}
```

- `all: true` (varsayılan): tüm HTTPS trafiği ve DoH tünelden geçer; düz HTTP
  istekleri HTTPS'e yönlendirilir.
- `urls`: birden fazla uç; ilk erişilebilen kullanılır (`url` sona eklenir).
- Eski `?k=TOKEN` biçimi ve `MEBBYPASS_TUNNEL_URL` ortam değişkeni de okunur.
- Protokol v4: `[tür 1B][sid 2B][uzunluk 4B][yük]` paketleri ChaCha20 akış
  şifresiyle şifrelenir, her WebSocket çerçevesine rastgele dolgu eklenir,
  dış TLS ClientHello parçalı gönderilir. Paket türleri: OPEN, DATA, CLOSE,
  FETCH, ENDREQ, RESPHEAD.

## 🗒️ Sürüm notları

**0.6.0 — tüm kod Rust'a geçti**

- Çekirdek, DoH, SNI kamufle, fronting, tünel, teşhis, GTK3 arayüzü, tepsi
  (StatusNotifierItem), başlat/durdur sarmalayıcısı ve koruma nöbetçisi tek
  bir Rust ikilisinde toplandı; Python modülleri ve kabuk betikleri kaldırıldı.
- Yeni: Cloudflare'de barındırılan engelli siteler için Worker fetch kipi
  (tünel protokolü v4, `T_FETCH`/`T_ENDREQ`/`T_RESPHEAD`).
- Yeni: çok uçlu tünel yedeği, rustls ile gerçekçi parçalı ClientHello
  (probe/DoH), Cloudflare IP aralığı tespiti.
- Paketleme `paketle` ikilisiyle Rust'a taşındı; günlük hâlâ
  `~/.mebbypass/log.txt` (2 MB'da döner).

**0.5.2 — arayüz arka plandaki proxy'yi görüyor**

- `mebbypass.pid` / `port` dosyalarından arka plandaki proxy izlenir; elle
  durdurmada `kullanici-durdu` işareti koruma nöbetçisini sakinleştirir.

**0.5.1 — grafik arayüz düzeltmeleri** · **0.5.0 — hızlı ve çoklu akışlı tünel**

## 🧪 Geliştirme

```bash
cargo check --bin mebbypass
cargo build --release --bin mebbypass
cargo run --bin paketle            # dist/mebbypass_<sürüm>-1_amd64.deb
```

Pardus ETAP 23 / Debian 12 hedefi için `libgtk-3-dev` ve `libdbus-1-dev`
başlıkları gerekir. Uç işçisi `edge/src/index.js` (Cloudflare Worker)
platform gereği JavaScript'tir; `wrangler deploy` ile yayımlanır.
