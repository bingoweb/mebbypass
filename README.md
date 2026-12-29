<div align="center">

# 🛰️ mebbypass

[![sürüm](https://img.shields.io/badge/s%C3%BCr%C3%BCm-0.11.7-blue)](#)
[![rust](https://img.shields.io/badge/Rust-1.88%2B-informational?logo=rust&logoColor=white)](https://www.rust-lang.org)
[![platform](https://img.shields.io/badge/platform-Pardus%20ETAP%2023%20%7C%20Debian%2012-green)](#)
[![arayüz](https://img.shields.io/badge/aray%C3%BCz-GTK3-purple)](#)
[![lisans](https://img.shields.io/badge/lisans-MIT-yellow)](LICENSE)

**MEB/f@tih okul ağı filtrelerini sunucusuz aşan, yerel HTTP proxy.**
Akıllı tahtada (Pardus ETAP 23) doğrudan çalışır; Rust ile yazılmıştır.
Proxy, arayüz ve güncelleyici ayrı ikililerdir: yalnız proxy ağ yetkisi
(`cap_net_admin`) taşır. Python ya da ayrı bir çalışma zamanı gerekmez.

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
| 🛰️ | **Şifreli uç tüneli (gizlilik kipi)** | Tüm HTTPS/HTTP trafiği, AES-256-GCM ile çerçeve çerçeve şifrelenip doğrulanan dolgulu, çoklu akışlı WebSocket tüneliyle izinli `workers.dev` ucundaki `mebbypass-edge` işçisinden geçer; ağ geçidi yalnızca opak bir bağlantı görür |
| ☁️ | **Worker fetch kipi (otomatik)** | Cloudflare adreslerinde ya da Worker hedefe TCP bağlanamadığında istekler tünel içindeki Worker `fetch()` özelliğiyle aktarılır; site listesi yoktur, her hedef için otomatik seçilir. Ücretsiz plandaki 50 alt istek sınırı için kanal 40 istekte bir tazelenir (yeni Worker çağrısı) |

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
sudo dpkg -i mebbypass_0.11.7-1_amd64.deb
sudo apt-get install -f   # eksik bağımlılık varsa tamamlar
```

Kurulum şunları yerleştirir:

- `/usr/bin/mebbypass` — proxy, teşhis ve nöbetçi; tek yetenekli ikili (`cap_net_admin`)
- `/usr/bin/mebbypass-gui` — GTK arayüzü (ayrı ikili, yetenek taşımaz)
- `/usr/bin/mebbypass-guncelle` — otomatik güncelleyici (ayrı ikili, yetenek taşımaz; ağ istekleri `mebbypass-update` sistem kullanıcısıyla çalışan yardımcı kip üzerinden yapılır)
- `/usr/bin/mebbypass-dur` — başlat/durdur sarmalayıcısı (sembolik bağlantı)
- `mebbypass` simgesi (uygulama menüsü ve görev çubuğu)
- Yerel sertifika otoritesi her gerçek kullanıcı için `/home/<kullanıcı>/.mebbypass/ca/` altında üretilip sistem, Firefox ve NSS güvenine eklenir.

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
mebbypass --guncelle          # GitHub'dan güncelleme denetle (root ise kur)
mebbypass-guncelle --guncelle # aynı denetim, ayrı güncelleyici ikilisiyle
```

- Varsayılan port 8080'dir; doluysa 8081, 8888, 9090, 3128, 8443, 1080
  sırayla denenir, son çare boş bir port seçilir.
- Sistem proxy'si açıkken `gsettings` ayarları (`http`, `https`, `ftp`) ve
  `~/.profile` / `~/.bashrc` ortam değişkenleri yazılır; kapatırken önceki
  ayarlar yedekten aynen geri yüklenir.
- Yerel sertifika otoritesi `~/.mebbypass/ca/` altında üretilir; yaprak
  sertifikalar rcgen ile engelleyici iş parçacığında üretilir. Kurulum betiği
  kök olarak her kullanıcının CA'sını sistem, Firefox politikası ve NSS
  depolarına ekler.
- `mebbypass --gui` çağrısı, yetenek taşımayan `mebbypass-gui` ikilisine
  devredilir.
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
- Protokol v6: El sıkışma 12 bayttır (`[b"MBP6"][8 bayt rastgele önek]`).
  Her yön ayrı AES-256-GCM anahtarı kullanır
  (`SHA-256("mebbypass-tunnel-v6:" + "c2s"|"s2c" + ":" + token)`), nonce önek +
  yön sayacıdır. Her WebSocket çerçevesi `[dolgu boyu 2B][rastgele dolgu]
  [şifreli metin + 16B GCM etiketi]` biçimindedir ve dolgu başlığı AAD'dir;
  kimlik doğrulaması başarısız çerçeve ya da taşan sayaç bağlantıyı kapatır.
  Edge işçisi şifrelemeyi WebCrypto (`AES-GCM`) ile yapar. İç paket biçimi
  `[tür 1B][sid 2B][uzunluk 4B][yük]` korunur: OPEN, DATA, CLOSE, FETCH, ENDREQ,
  RESPHEAD, OPENOK, OPENFAIL. Boş anahtar kabul edilmez; yalnız relay
  yapılandırması (Worker ucu olmadan) geçerlidir.
- Özel, döngüel, bağlantı-yerel ve ayrılmış adreslere (127/8, 10/8, 172.16/12,
  192.168/16, 169.254/16, 100.64/10, ::1, fe80::/10, fc00::/7, IPv4-eşli IPv6)
  proxy, relay ve işçi üzerinden erişim reddedilir.
- Worker `socket.opened` ile hedef bağlantısının kurulup kurulmadığını bildirir
  (`OPENOK`/`OPENFAIL`); kurulamazsa istemci aynı bağlantıda tarayıcının
  ClientHello'sunu yerel TLS'e geri besleyip fetch kipine geçer. Fetch akışları
  bir kanalda 40 isteğe ulaşınca kanal emekliye ayrılır ve yeni WebSocket
  oturumu açılır; ücretsiz plandaki 50 alt istek sınırı aşılmaz.
- Eski `?k=TOKEN` biçimi yalnız anahtar olarak kullanılır, adres yoluna
  taşınmaz; `MEBBYPASS_TUNNEL_URL` ortam değişkeni de okunur.

## ⚡ Otomatik güncelleme

Paket kurulunca root systemd servisi `mebbypass-guncelle.service` etkinleşir
(`ExecStart=/usr/bin/mebbypass-guncelle --guncelle-bekci`). Servis GitHub'ın
kararlı sürüm Atom akışını ETag koşullu istekle ~4-5 dakikada bir (rastgele
gecikmeyle) yoklar. Ağ istekleri root olarak değil, güvenlik duvarında yalnız
443/TCP izni olan `mebbypass-update` sistem kullanıcısıyla çalışan
`--indir` yardımcı kipiyle yapılır; izinli alan adları GitHub'a aittir
(`api.github.com`, `github.com`, `*.githubusercontent.com`), yönlendirmeler
yalnız HTTPS ve aynı alan adlarına izin verir. Yeni kararlı sürüm çıkınca:

1. `amd64 .deb`, `.deb.sha256` ve `.deb.sig` yan dosyalarını indirir; SHA-256
   özeti ve Ed25519 imzası zorunlu olarak doğrulanır (yan dosya yoksa ya da
   imza geçersizse kurulum yapılmaz), `dpkg-deb -f` ile paket sürümü denetlenir,
2. `dpkg -i` ile kurar; çalışan proxy'yi yeni ikiliyle yeniden başlatır,
3. kendini yeni sürümle yeniden başlatır (`Restart=always`).

Sürüm yayınına `.deb`, `.sha256` ve `tools/imzala` ile üretilen `.sig`
dosyaları birlikte yüklenmelidir. Kullanıcı adı/ev dizini yalnız
`/etc/passwd` üzerinden okunur (süreç ortamına güvenilmez). Günlük:
`/var/log/mebbypass-guncelle.log` (1 MB'ta döner). Elle denetim:
`sudo mebbypass-guncelle --guncelle`.

## 🗒️ Sürüm notları

**0.11.7 — Tam denetim düzeltmeleri**

Bu sürüm, 0.11.6 kaynak ağacı üzerindeki tam denetimde bulunan hataları ve
güvenlik açıklarını giderir.

- Arayüz çıkışta çökmüyor: proxy arayüz ve güncelleyici ayrı ikililere
  ayrıldı (`mebbypass`, `mebbypass-gui`, `mebbypass-guncelle`); iç içe tokio
  çalışma zamanı kaldırıldı, `panic = "abort"` kaldırıldı.
- Ağ yetkisi yalnız `/usr/bin/mebbypass` üzerinde; arayüz ve güncelleyici
  `cap_net_admin` taşımaz.
- Tünel protokolü v6: ChaCha20 akış şifresi yerine yön başına anahtarlı,
  sayaçlı nonce'lu AES-256-GCM çerçeve kimlik doğrulaması (edge işçisinde
  WebCrypto AES-GCM). Boş tünel anahtarı reddedilir; paket ve tampon boyları
  sınırlıdır; relay ve işçide kuyruklar sınırlı, akış/oturum sızıntıları
  giderildi.
- Güncelleme paketi Ed25519 imzası ve zorunlu SHA-256 yan dosyasıyla
  doğrulanır; HTTP ve yabancı alan adlarına yönlendirme reddedilir; root
  sürecin kullanıcı proxy'si ve ortam değişkenleri kullanılmaz; ağ istekleri
  ayrı `mebbypass-update` kullanıcısıyla çalışan yardımcıya devredilir;
  güvenlik duvarı bu kullanıcıya yalnız 443/TCP izni verir.
- Güvenlik duvarı: `8.4.4.4` yazım hatası `8.8.4.4` yapıldı; sabit VPS IP
  kuralı yerine işaretli (`SO_MARK=1`) tünel/relay/DoH soketlerine 443 izni
  eklendi, arayüzden eklenen relay uçları da çalışır. Wake-on-LAN ve
  `tahtapilot` kuralları korunur.
- SSRF koruması: proxy (CONNECT ve düz HTTP), relay ve edge işçisi özel,
  döngüel, bağlantı-yerel, CGNAT ve ayrılmış adreslere erişimi reddeder; relay
  hedefi çözüp doğrulanmış IP'ye bağlanır.
- Korumacı geri alma artık `dpkg --purge` çalıştırmıyor; yalnız kendi kurduğu
  ayarları güvenle geri alır (sembolik bağlantı güvenli dosya düzenleme, güvenli
  NSS temizliği).
- Kurulum betiği her kullanıcının yerel CA'sını üretip sistem, Firefox ve NSS
  güvenine ekler; Firefox politikası artık var olan sertifika yolunu gösterir.
- Sembolik bağlantı güvenliği: root süreçlerin `.profile`/`.bashrc` ve NSS
  dizinlerinde bağlantı izlemesi engellendi.
- Düz HTTP proxy: IPv6 `[..]:443` hedefleri, `Host: ad:port` portu, TE+CL
  kaçakçılığı, çoklu site keep-alive karışması ve yanıt başlıklarında CR/LF
  düzeltildi; SNI yeniden yazımı TLS 1.3 `pre_shared_key` uzantılı
  ClientHello'da devre dışı ve sahte sertifika veren adlara karşı issuer
  denetimi eklendi.
- Edge işçi: `Set-Cookie` başlıkları `getSetCookie()` ile ayrı ayrı aktarılır,
  `alt-svc` yanıtlardan düşürülür, fetch istekleri ve akışlar sınırlıdır.
- Arayüz: eklenen relay uçları görünür; "Devam etsin" arka plan sürecinde
  yedek porta otomatik geçiş açık; durdurma, güvenlik durumu, otomatik başlatma
  gibi sistem çağrıları arayüz iş parçacığını bloklamaz; günlük görünümü
  sınırlı; "Temizle" son etkinlik satırlarını da temizler; Chromium politika
  yolu da denetlenir.
- Dayanıklılık: düz HTTP, frontal SSL ve teşhis isteklerine zaman aşımları,
  proxy'ye eşzamanlı istemci sınırı, ClientHello boyut sınırı, TLS bağlam
  önbelleği sınırı, sınırlı `TtlMap`, `SO_MARK` hatasında günlük kaydı, teşhis
  raw socket tanıtıcı sızıntısı giderildi; DoT teşhisi sertifika doğrular.
- Güvenlik duvarı kuralları `nft -c` ile sınanır; relay Docker derlemesi
  `Cargo.lock` ve `--locked` kullanır; CI relay testlerini, edge sözdizimini,
  clippy ve `cargo audit` adımını da çalıştırır. Git bağımlılıkları: kullanılmayan
  `chacha20`, `sha1`, `time` ve `serde` kaldırıldı; `aes-gcm`, `ed25519-dalek`
  eklendi.

**0.11.6 — Kaynak denetimi düzeltmeleri**

Bu sürüm, kaynak ağacı ve dağıtım paketi üzerinde yapılan denetimin bulgularını giderir.

- Paketleyicideki metin dönüştürme hatası giderildi. Önceden belgeler paketlenirken
  CRLF içeren dosyaların satır sonları ikiye katlanıyor, LF içeren dosyaların ise
  son baytı düşüyordu (README'nin son satır sonu, bazı belgelerin son harfi).
  Artık yalnızca CRLF çifti ve CR dizisinden sonra gelen LF tek LF olur; diğer
  baytlar ve dosya sonu korunur, işlem iki kez uygulansa da sonuç değişmez.
  `control` belgesi de aynı yoldan geçer.
- Lisans bildirimi pakete eklendi. `/usr/share/doc/mebbypass/copyright` artık
  Debian telif biçiminde telif sahibini, MIT izin metnini ve garanti reddini
  eksiksiz içerir; `LICENSE` dosyası ve üçüncü taraf bileşen listesi de belge
  dizinine kopyalanır.
- Belgelenen en düşük Rust sürümü 1.88 olarak düzeltildi ve `Cargo.toml` içine
  `rust-version = "1.88"` eklendi. README rozeti, manifest ve CI denetimi aynı
  sürümü gösterir.
- Paketleyici doğrulaması güçlendirildi. Paket diske yazıldıktan sonra bağımsız
  okuyucuyla baştan sona açılır; eksik son üye, artık bayt, yanlış mimari, eski
  sürüm kaydı, eksik belge ve özeti tutmayan program reddedilir. Derleme çıktısının
  x86-64 ELF olduğu ve paket içindeki programın SHA-256 özetinin derleme çıktısıyla
  aynı olduğu denetlenir.
- Paketleme tekrarlanabilir hale getirildi. `SOURCE_DATE_EPOCH` tanımlıysa arşiv
  zaman damgası sabit kalır; paketleyici `.deb` yanında aynı biçimde `.sha256`
  yan dosyasını da üretir.
- Arayüz renkleri WCAG AA kontrastına göre düzeltildi. Sürüm metni, etkin durum
  etiketi, ikincil metinler, yeşil rozetler ve degrade zeminli düğme ile başlıklar
  artık 4,5:1 altında kalmıyor. Odaklanılan düğme, giriş ve menü öğeleri belirgin
  bir odak halkası gösteriyor.
- Pencere dar ekranlara sığar duruma geldi. En küçük pencere 600×440, varsayılan
  boyut ekranın kullanılabilir alanına göre küçülür, sayfalar kendi içinde
  kaydırılır; günlükte klavyeyle sona ulaşmak için pencere taşınmaz.
- Gömülü stil ayrıştırılamazsa arayüz varsayılan temayla açılır ve günlüğe
  kişisel veri içermeyen tek bir tanı satırı yazılır.
- Arayüz kodu sayfa başına ayrı oluşturma işlevlerine bölündü; düğme etiketleri,
  odak sırası ve görünür durumlar korundu.
- Satır sonu regresyon tablosu, belge ve paket doğrulama, lisans, sürüm tutarlılığı
  ve arayüz kontrastı için otomatik testler eklendi; GitHub CI her itmede testleri
  ve en düşük Rust sürümü denetimini çalıştırır.

**0.11.5 — Wake-on-LAN yeniden çalışıyor**

- Sıfır sızıntı duvarı `wakeonlan` ve `gwakeonlan` paketlerini kesiyordu.
  Uyandırma paketi (UDP 9) artık yalnız yerel ağa çıkabilir; internete çıkış
  kuralları değişmedi.

**0.11.4 — Sıfır Sızıntı durum denetimi kullanıcı yetkisiyle çalışır**

- Sıfır Sızıntı sayfası güvenlik duvarı durumunu artık `nft` komutuyla değil
  `systemctl is-active mebbypass-firewall.service` ile okur; `getcap` yolu
  bulunamazsa sırasıyla `/usr/sbin/getcap`, `/sbin/getcap` ve `getcap` denenir.
  Böylece sayfa yönetici yetkisi istemeden doğru durumu gösterir.

**0.11.3 — Relay listesi ve ayar stilleri düzeltildi**

- Relay uçları listesi `ListBox` yerine düzenli satırlardan oluşan bir kutuya
  taşındı; her satır kendi çerçevesiyle görünür.
- Port ve parça boyu sayı alanları ile relay listesi yeni stillerini aldı;
  sistem proxy'si anahtarı artık durdurulmuşken de kullanılabilir.

**0.11.2 — Arayüz sayfa geçiş zamanlaması düzeltildi**

- Açılışta sayfa gösterme çağrısı pencerenin görünmesinden sonraya alındı;
  etkin sayfa ve yan menü işareti pencere görünmeden önce doğru kuruluyor.

**0.11.1 — Arayüz rötuşları: son etkinlik kartı ve başlık boşluğu**

- Genel Bakış sayfasına son altı günlük satırını gösteren "Son Etkinlik" kartı
  eklendi; çalışma anında gelen günlük satırlarıyla canlı güncellenir.
- Durum başlığı ile durum etiketi arasındaki boşluk ayarlandı ve
  `MEBBYPASS_GUI_PAGE` ortam değişkeniyle açılış sayfası seçilebilir oldu.

**0.11.0 — Yeni arayüz ve arayüzden ayarlar**

- GTK arayüzü baştan tasarlandı: koyu yan menü, renkli durum kartı, ikonlu
  düğmeler ve dört sayfa: Genel Bakış, Tünel & Relay, Sıfır Sızıntı, Günlük.
- Tünel & Relay sayfasından relay uçları eklenip kaldırılabilir, gizlilik kipi
  açılıp kapatılabilir; "Kaydet" tunnel.json'ı günceller ve yeni bağlantılarda
  hemen geçerli olur (token korunur).
- Sıfır Sızıntı sayfası güvenlik duvarı, SO_MARK yeteneği, Firefox ve Chrome
  politikalarının durumunu gösterir; duvar polkit (pkexec) ile açılıp kapatılabilir.
- Kullanılmayan eski ayar akışları kaldırıldı; port, parça boyu, sistem proxy
  ve otomatik başlatma Tünel & Relay sayfasında.

**0.10.0 — Sıfır sızıntı: kill switch, tarayıcı politikaları, SO_MARK**

- `mebbypass-firewall.service` (nftables) makineden dışarı yalnız kendi VPS
  relay'imize (443) ve SO_MARK=1 işaretli proxy/guard soketlerinin tünel/DoH
  uçlarına çıkışa izin verir; kalan tüm TCP RST, UDP/QUIC/WebRTC/ICMP ve IPv6
  reddedilir. Proxy çökse ya da dursa bile doğrudan internet kapalı kalır
  (kill switch). Paketle gelir, postinst etkinleştirir; kaldırma/geri almada
  temizlenir.
- Proxy ve guard dışa giden tüm TLS/tünel soketlerine SO_MARK=1 koyar
  (postinst `cap_net_admin` verir). Güvenlik duvarı Cloudflare/DoH uçlarına
  yalnız bu işaretli soketleri geçirir; tarayıcı ve diğer uygulamalar bu IP'lere
  doğrudan ulaşamaz.
- Firefox politikası: WebRTC tamamen kapalı, TURN kapalı, ICE yalnız proxy,
  DoH kapalı, HTTP/3/QUIC kapalı, DNS/bağlantı ön okuma kapalı, proxy
  düşünce doğrudan bağlanma yok.
- Chrome politikası: `WebRtcIPHandling: disable_non_proxied_udp`, QUIC kapalı,
  yerleşik DNS istemcisi ve DoH kapalı, ağ tahmini kapalı, Media Router kapalı.
- tahtapilot servisi kendi kullanıcı kimliğiyle Cloudflare uçlarına çıkabilir;
  Worker tüneli bu süreç için kapalıysa proxy otomatik olarak VPS relay'e düşer.

**0.9.0 — DPI ve izlenmeye karşı güçlendirme**

- Relay yapılandırması artık `"relays": ["wss://...", ...]` listesi kabul eder;
  uçlar sırayla denenir. Açılamayan relay 30 saniye dinlenmeye alınır, bu sırada
  her istekte zaman kaybetmeden Worker yoluna düşülür.
- DNS-over-HTTPS sorguları önce VPS relay üzerinden şifreli gider; MEB'in yerel
  DNS'ine düşen sorgu sayısı azalır.
- Düz HTTP'de `Proxy-Connection` ve `Proxy-Authorization` başlıkları hedefe
  sızmaz.
- Relay: yalnız WebSocket yükseltmesini kabul eder, kapalı yolda 404 döner
  (426 tünel ipucu vermez), 2048 eşzamanlı bağlantı ve 2 MB çerçeve sınırı vardır.

**0.8.1 — VPS relay: Cloudflare adresleri için, karışık yol seçimi**

- Cloudflare adreslerine giden trafik (Cloudflare WAF siteleri ve `.workers.dev`
  dahil) önce VPS relay üzerinden uçtan uca TLS ile aktarılır. Diğer adresler
  Worker ham tünelinden geçer; böylece Cloudflare'in çıkış IP'sinin engellendiği
  siteler de açık kalır.
- Relay açılamazsa eski davranışa (Worker fetch kipi) düşülür.

**0.7.10 — Derin denetim düzeltmeleri**

- Yarım gelen istek satırı artık `CONNECT` hedefini bölmüyor; satır sonu
  görülene dek okunur.
- Bırakılan ya da zaman aşımına uğrayan tünel/fetch akışları sunucu tarafında
  kapatılır (kanalda biriken ölü akış kalmıyor).
- fetch kipinde 204/1xx yanıtlarına `Content-Length` eklenmiyor, HEAD/304
  uzunluğu korunuyor, gövde akışına boşta kalma zaman aşımı ve istek gövdesine
  16 MB sınırı geldi.
- `Expect: 100-continue`ya doğrudan nihai yanıt veren sunucularda yanıt iki kez
  okunmuyor; bozuk chunk boyu taşması kapatıldı.
- Koruma nöbetçisi prob okumalarına zaman aşımı eklendi; güncelleyici birden
  çok kullanıcılı makinede proxy portunu bulabiliyor.
- Worker: aynı `sid` ile ikinci OPEN eski akışı ezmiyor, bozuk OPEN paketi tüm
  tüneli kapatmıyor, 16 MB üstü paket reddediliyor.
- Paket kaldırılırken asıl kullanıcıların otomatik başlatma dosyaları ve
  ayarları da temizleniyor (dpkg root evine bakıyordu).

**0.7.9 — Güncelleyici yeniden deneme düzeltmesi**

- GitHub akışı `304` döndüğünde son görülen sürüm etiketi hatırlanır; paket
  indirme bir kez başarısız olursa (ör. yayın anında varlık henüz yüklenmemişse)
  güncelleyici aynı sürümü 15 saniyede bir yeniden dener.

**0.7.8 — Cloudflare dışı relay desteği (Cloudflare WAF siteleri için)**

- `tunnel.json` içine `"relay": "wss://.../tunnel"` eklendiğinde Cloudflare
  adreslerine giden trafik önce bu relay üzerinden ham TCP (uçtan uca TLS)
  ile aktarılır; böylece Cloudflare WAF korumalı sitelerde tarayıcı gerçek
  bağlantıdaki gibi kontrolü çözer. Relay erişilemezse Worker fetch kipine
  düşülür. Relay uygulaması `relay/` klasöründedir (`flyctl deploy`).

**0.7.7 — alt istek kotası ham tünel ve fetch için birlikte sayılıyor**

- Cloudflare ücretsiz planda bir Worker çağrısında `connect()` ve `fetch()`
  aynı 50 alt istek kotasını paylaşır. Önceki sürüm yalnız fetch'leri
  sayıyordu; yoğun gezinmede ham tüneller de kota dolunca "Too many
  subrequests" hatası alıp siteler açılmıyordu. Artık her OPEN ve her fetch
  tek sayaçtan düşülüyor; kanal 40 alt istekte emekliye ayrılıp yeni
  WebSocket oturumu açılıyor.

**0.7.6 — güncelleme sonrası proxy kendini onarır**

- Kurulum betiği `just-updated` işareti bırakır; güncellerken proxy'yi
  yeniden başlatamayan eski sürümden sonra yeni güncelleyici servisi
  başlarken proxy kapalıysa otomatik başlatır (otomatik başlatması olan
  kullanıcı için, `systemd-run` doğru argümanlarla).
- 0.7.5'in Atom yoklaması, API kotası doluyken paket adresini kuralla
  üretip `.sha256` yan dosyasıyla doğrulayarak güncelleme yapabiliyor.

**0.7.5 — sürüm yoklaması API kotasından bağımsız (Atom akışı)**

- Paylaşılan okul IP'sinde GitHub API'nin 60/saat kotası dolunca güncelleme
  403 alıyordu. Yoklama artık `releases.atom` akışıyla (ETag koşullu, API
  kotası dışı) yapılıyor; yeni sürüm görülünce API'den varlık özeti alınır,
  alınamazsa paket adı kuralla üretilip `.sha256` yan dosyasıyla doğrulanır.
- Sürüm yayınlarına `mebbypass_<sürüm>-1_amd64.deb.sha256` dosyası da eklenir.

**0.7.4 — güncelleme sonrası proxy yeniden başlatma düzeltildi**

- `systemd-run` ortam seçenekleri (`-p` ve `Environment=...`) ayrı argüman
  olarak veriliyor; önceki sürümde "Unknown assignment" hatası yüzünden
  güncelleme sonrası proxy yeniden başlatılamıyordu.

**0.7.3 — otomatik güncelleme doğrulama sürümü** · **0.7.2 — güncelleme indirmesi yönlendirmeyi izliyor**

- GitHub varlık adresi `objects.githubusercontent.com`'a 302 yönlendirdiği
  için otomatik güncelleme "paket indirilemedi: HTTP 302" diyordu; artık
  yönlendirmeler izleniyor (en çok 6 adım).

**0.7.1 — fetch kanal rotasyonu yarışı düzeltildi**

- Fetch akışı kanala kilit altında kaydediliyor; aynı anda gelen isteklerde
  emekliye ayrılan kanalın erken kapatılıp nadiren 502 üretmesi giderildi.
- Ham tünel akışları emekli fetch kanallarına atanmaz.

**0.7.0 — otomatik güncelleme + akıllı fetch kipi**

- GitHub sürümlerinden otomatik güncelleyici (`--guncelle-bekci` systemd
  servisi, SHA-256 doğrulamalı, proxy'yi yeni sürümle yeniden başlatan).
- Fetch kipinde site listesi kaldırıldı: Worker `OPENOK`/`OPENFAIL` ve
  ilk-veri denetimiyle her hedef için otomatik fetch geçişi; 50 alt istek
  sınırı için kanal başına 40 istekte yeni WebSocket oturumu.
- `mebbypass --guncelle` elle denetim komutu.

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

En düşük desteklenen Rust sürümü **1.88**'dir (`Cargo.toml` içinde
`rust-version = "1.88"`). Kilitli bağımlılıklarla denetim:

```bash
rustup toolchain install 1.88.0   # bir kez
cargo +1.88.0 check --locked --all-targets
cargo +1.88.0 test --locked
```

Derleme, test ve paketleme:

```bash
cargo check --bin mebbypass
cargo test --locked                # paketleyici ve arayüz testleri
cargo build --release --bin mebbypass
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) cargo run --locked --bin paketle
```

`paketle` iki çıktı üretir: `dist/mebbypass_<sürüm>-1_amd64.deb` ve aynı adlı
`.deb.sha256` yan dosyası. Yan dosyanın biçimi `sha256sum` ile uyumludur:
`<64 haneli küçük harfli özet>  <dosya adı>` ve sonunda tek satır sonu. Sürüm
yayınına ayrıca Ed25519 imzası (`mebbypass_<sürüm>-1_amd64.deb.sig`) yüklenir:

```bash
cd tools/imzala
cargo run --release -- imzala <özel-anahtar> ../../dist/mebbypass_0.11.7-1_amd64.deb ../../dist/mebbypass_0.11.7-1_amd64.deb.sig
cargo run --release -- dogrula <açık-anahtar-hex> ../../dist/mebbypass_0.11.7-1_amd64.deb ../../dist/mebbypass_0.11.7-1_amd64.deb.sig
```

Özel anahtar depo dışında (`C:\Users\tayla\.mebbypass\update-signing.key`) tutulur;
açık anahtar `src/update.rs` içine gömülüdür.

Paketleyici çıktıyı önce geçici dosyaya yazıp diske yazılan dosyayı bağımsız
okuyucuyla (ar + gzip + tar) açar; `control`, belgeler, sembolik bağlantılar,
x86-64 ELF başlığı ve programın SHA-256 özeti tutmazsa hata verir ve paketi
yerine koymaz. Zaman damgası `SOURCE_DATE_EPOCH` verilmişse ondan alınır ve aynı
girdilerle iki temiz dizinde bayt bayt aynı paket üretilir; verilmezse sistem
saati kullanılır.

Pardus ETAP 23 / Debian 12 hedefi için `libgtk-3-dev` ve `libdbus-1-dev`
başlıkları gerekir. Uç işçisi `edge/src/index.js` (Cloudflare Worker)
platform gereği JavaScript'tir; `wrangler deploy` ile yayımlanır. GitHub CI
(`.github/workflows/ci.yml`) her itmede 1.88 sürüm denetimini, ana proje ve
relay testlerini, clippy'yi, edge sözdizimi denetimini ve `cargo audit`
adımını çalıştırır. Protokol v6'ya geçildiği için edge işçisi ve relay aynı
sürümle birlikte güncellenmelidir.

Paketteki `usr/share/doc/mebbypass/copyright` yalnızca mebbypass kaynak kodunun
MIT telif, izin ve garanti reddi metnini içerir. İkili, `Cargo.lock` içindeki
üçüncü taraf Rust paketlerini statik olarak bağlar; bu bileşenlerin adları,
sürümleri ve lisansları `usr/share/doc/mebbypass/THIRD-PARTY.md` dosyasında
listelenir, tam lisans metinleri kendi paket kayıtlarında bulunur.
