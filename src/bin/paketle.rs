//! mebbypass .deb paketi oluşturucu (Rust): derlenmiş ikiliyi ve veri
//! dosyalarını ar + tar.gz biçiminde paketler. Dış araç gerektirmez.
//!
//! Kullanım: `cargo run --bin paketle [-- <ikili-yolu>]`
//! Çıktı: dist/mebbypass_<sürüm>-1_amd64.deb ve aynı adlı .sha256 yan dosyası.
//! Zaman damgası SOURCE_DATE_EPOCH tanımlıysa ondan alınır (tekrarlanabilir paket).

use std::env;
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use flate2::Compression;
use sha2::{Digest, Sha256};
use tar::{Builder, EntryType, Header};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = env!("CARGO_MANIFEST_DIR");
const ARCH: &str = "amd64";
const ELF_MACHINE_X86_64: u16 = 62;

/// Lisans bildiriminde bulunması zorunlu MIT metni parçaları.
const LICENSE_MARKERS: &[&str] = &[
    "2026 Taylan Soylu",
    "Permission is hereby granted, free of charge",
    "THE SOFTWARE IS PROVIDED \"AS IS\", WITHOUT WARRANTY OF ANY KIND",
    "OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.",
];

/// Ardışık boşluk ve satır sonlarını tek boşluğa indirger; lisans metni
/// satırlara farklı sarıldığında da parça araması çalışır.
fn collapse_ws(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Clone)]
enum Entry {
    File(&'static str, Vec<u8>, u32),
    Symlink(&'static str, &'static str),
}

/// Satır sonlarını normalize eder: CRLF çifti ve birden çok CR'den sonra gelen
/// LF tek LF olur; diğer baytlar ve dosya sonu olduğu gibi korunur. Çıktıda
/// CR'nin hemen ardından LF gelmediği için ikinci kez uygulamak sonucu değiştirmez.
fn normalize_lf(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len());
    let mut i = 0;
    while i < data.len() {
        if data[i] == b'\r' {
            let mut j = i;
            while j < data.len() && data[j] == b'\r' {
                j += 1;
            }
            if j < data.len() && data[j] == b'\n' {
                out.push(b'\n');
                i = j + 1;
            } else {
                out.extend_from_slice(&data[i..j]);
                i = j;
            }
        } else {
            out.push(data[i]);
            i += 1;
        }
    }
    out
}

fn read_lf(path: &Path) -> Vec<u8> {
    let data = fs::read(path).unwrap_or_else(|e| panic!("okunamadı {}: {e}", path.display()));
    normalize_lf(&data)
}

fn read_text_lf(path: &Path) -> String {
    String::from_utf8(read_lf(path))
        .unwrap_or_else(|e| panic!("geçersiz UTF-8 {}: {e}", path.display()))
}

fn plain_header(size: u64, mode: u32, mtime: u64) -> Header {
    let mut h = Header::new_gnu();
    h.set_entry_type(EntryType::Regular);
    h.set_size(size);
    h.set_mode(mode);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(mtime);
    h.set_username("root").ok();
    h.set_groupname("root").ok();
    h.set_cksum();
    h
}

fn dir_header(path: &str, mtime: u64) -> Header {
    let mut h = Header::new_gnu();
    h.set_entry_type(EntryType::Directory);
    h.set_size(0);
    h.set_mode(0o755);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(mtime);
    h.set_username("root").ok();
    h.set_groupname("root").ok();
    h.set_path(path).expect("dizin adı");
    h.set_cksum();
    h
}

fn symlink_header(name: &str, target: &str, mtime: u64) -> Header {
    let mut h = Header::new_gnu();
    h.set_entry_type(EntryType::Symlink);
    h.set_size(0);
    h.set_mode(0o777);
    h.set_uid(0);
    h.set_gid(0);
    h.set_mtime(mtime);
    h.set_username("root").ok();
    h.set_groupname("root").ok();
    h.set_link_name(target).expect("bağlantı hedefi");
    h.set_path(name).expect("bağlantı adı");
    h.set_cksum();
    h
}

fn tar_gz(dirs: &[&str], entries: &[Entry], mtime: u64) -> Vec<u8> {
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut b = Builder::new(enc);
    b.mode(tar::HeaderMode::Deterministic);
    for d in dirs {
        let h = dir_header(&format!("{d}/"), mtime);
        b.append(&h, std::io::empty()).expect("dizin başlığı");
    }
    for e in entries {
        match e {
            Entry::File(name, data, mode) => {
                let mut h = plain_header(data.len() as u64, *mode, mtime);
                h.set_path(name).expect("dosya adı");
                h.set_cksum();
                b.append(&h, &data[..]).expect("dosya");
            }
            Entry::Symlink(name, target) => {
                let h = symlink_header(name, target, mtime);
                b.append(&h, std::io::empty()).expect("symlink");
            }
        }
    }
    let enc = b.into_inner().expect("tar bitişi");
    enc.finish().expect("gzip bitişi")
}

fn ar_member(name: &str, data: &[u8], mtime: u64) -> Vec<u8> {
    let header = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
        name,
        mtime,
        0,
        0,
        "100644",
        data.len()
    );
    let mut out = header.into_bytes();
    out.extend_from_slice(data);
    if data.len() % 2 == 1 {
        out.push(b'\n');
    }
    out
}

fn parse_source_date_epoch(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    trimmed.parse::<u64>().ok()
}

/// Arşiv zaman damgası: SOURCE_DATE_EPOCH verilmişse sabittir (tekrarlanabilir
/// paket), yoksa sistem saatine düşer. İkinci değer kaynağın adıdır.
fn archive_mtime() -> (u64, &'static str) {
    if let Ok(raw) = env::var("SOURCE_DATE_EPOCH") {
        if let Some(secs) = parse_source_date_epoch(&raw) {
            return (secs, "SOURCE_DATE_EPOCH");
        }
        eprintln!("uyarı: SOURCE_DATE_EPOCH geçersiz ({raw:?}); sistem saati kullanılıyor");
    }
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    (now, "sistem saati")
}

fn sha256_hex(data: &[u8]) -> String {
    let digest = Sha256::digest(data);
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Derleme çıktısının 64 bit küçük uçlu x86-64 ELF olduğunu doğrular.
fn check_elf_amd64(bin: &[u8]) -> Result<(), String> {
    if bin.len() < 20 || &bin[..4] != b"\x7fELF" {
        return Err("ikili ELF değil".into());
    }
    if bin[4] != 2 || bin[5] != 1 {
        return Err("ikili 64 bit küçük uçlu ELF değil".into());
    }
    let machine = u16::from_le_bytes([bin[18], bin[19]]);
    if machine != ELF_MACHINE_X86_64 {
        return Err(format!("ikili x86-64 değil (e_machine={machine})"));
    }
    Ok(())
}

struct ArMember<'a> {
    name: String,
    data: &'a [u8],
}

/// ar dosyasını baştan sona sıkı okur: başlık sonu, boyut, kesiklik ve dosya
/// sonu denetlenir; sondaki artık bayt kabul edilmez.
fn parse_ar(deb: &[u8]) -> Result<Vec<ArMember<'_>>, String> {
    if deb.len() < 8 || &deb[..8] != b"!<arch>\n" {
        return Err("ar başlığı yok".into());
    }
    let mut off = 8usize;
    let mut members = Vec::new();
    while off < deb.len() {
        if off + 60 > deb.len() {
            return Err(format!("kesik ar başlığı ({off} konumunda)"));
        }
        let hdr = &deb[off..off + 60];
        if &hdr[58..60] != b"`\n" {
            return Err(format!("bozuk ar başlık sonu ({off} konumunda)"));
        }
        let name = String::from_utf8_lossy(&hdr[0..16])
            .trim()
            .trim_end_matches('/')
            .to_string();
        if name.is_empty() {
            return Err(format!("adsız ar üyesi ({off} konumunda)"));
        }
        let size: usize = String::from_utf8_lossy(&hdr[48..58])
            .trim()
            .parse()
            .map_err(|_| format!("bozuk ar boyu: {name}"))?;
        let start = off + 60;
        let end = start
            .checked_add(size)
            .ok_or_else(|| format!("ar boyu taştı: {name}"))?;
        if end > deb.len() {
            return Err(format!("ar üyesi kesik: {name} ({size} bayt bekleniyordu)"));
        }
        let padded_end = end + (size % 2);
        if padded_end > deb.len() {
            return Err(format!("ar üyesi dolgusu kesik: {name}"));
        }
        members.push(ArMember { name, data: &deb[start..end] });
        off = padded_end;
    }
    if off != deb.len() {
        return Err("ar dosyası üye sınırında bitmiyor".into());
    }
    Ok(members)
}

struct TarEntry {
    path: String,
    kind: &'static str,
    data: Vec<u8>,
    link: Option<String>,
    mode: u32,
}

/// gzip + tar akışını bağımsız okuyucuyla baştan sona okur: her üyenin içeriği
/// sonuna dek okunur, gzip özeti ve akış sonu denetlenir, tar artığı sıfır olmalı.
fn read_tar_gz(bytes: &[u8]) -> Result<Vec<TarEntry>, String> {
    let dec = GzDecoder::new(bytes);
    let mut archive = tar::Archive::new(dec);
    let mut out = Vec::new();
    let entries = archive.entries().map_err(|e| format!("tar okunamadı: {e}"))?;
    for entry in entries {
        let mut entry = entry.map_err(|e| format!("tar üyesi okunamadı: {e}"))?;
        let path = entry
            .path()
            .map_err(|e| format!("tar yolu okunamadı: {e}"))?
            .to_string_lossy()
            .into_owned();
        let kind = match entry.header().entry_type() {
            t if t.is_file() => "file",
            t if t.is_dir() => "dir",
            t if t.is_symlink() => "symlink",
            _ => "other",
        };
        let link = entry
            .link_name()
            .map_err(|e| format!("tar bağlantısı okunamadı ({path}): {e}"))?
            .map(|p| p.to_string_lossy().into_owned());
        let mut data = Vec::new();
        entry
            .read_to_end(&mut data)
            .map_err(|e| format!("tar içeriği kesik ({path}): {e}"))?;
        if kind == "file" {
            let declared = entry.size();
            if declared != data.len() as u64 {
                return Err(format!("tar üye boyu tutmuyor ({path}: {declared} != {})", data.len()));
            }
        }
        let mode = entry.header().mode().unwrap_or(0);
        out.push(TarEntry { path, kind, data, link, mode });
    }
    let mut inner = archive.into_inner();
    let mut rest = Vec::new();
    inner
        .read_to_end(&mut rest)
        .map_err(|e| format!("gzip akışı kesik ya da özeti bozuk: {e}"))?;
    if let Some(pos) = rest.iter().position(|&b| b != 0) {
        return Err(format!("tar sonundan sonra beklenmeyen bayt ({pos})"));
    }
    Ok(out)
}

fn tar_entry<'a>(entries: &'a [TarEntry], path: &str, kind: &str) -> Option<&'a TarEntry> {
    entries.iter().find(|e| e.path == path && e.kind == kind)
}

/// Yazılan .deb dosyasını bağımsız okuyucuyla açar ve içeriğini doğrular.
fn verify_deb(deb: &[u8], expected_version: &str, expected_bin_sha256: &str) -> Result<(), String> {
    let members = parse_ar(deb)?;
    let names: Vec<&str> = members.iter().map(|m| m.name.as_str()).collect();
    if names != ["debian-binary", "control.tar.gz", "data.tar.gz"] {
        return Err(format!("beklenmeyen ar üyeleri: {names:?}"));
    }
    if members[0].data != b"2.0\n" {
        return Err("debian-binary sürümü 2.0 değil".into());
    }

    let ctrl = read_tar_gz(members[1].data)?;
    let ctrl_names: Vec<&str> = ctrl.iter().map(|e| e.path.as_str()).collect();
    if ctrl_names != ["control", "postinst", "prerm"] {
        return Err(format!("control.tar.gz içeriği beklenmedik: {ctrl_names:?}"));
    }
    let control = std::str::from_utf8(&ctrl[0].data)
        .map_err(|e| format!("control geçerli UTF-8 değil: {e}"))?;
    for wanted in [
        "Package: mebbypass".to_string(),
        format!("Version: {expected_version}-1"),
        format!("Architecture: {ARCH}"),
    ] {
        if !control.lines().any(|l| l.trim() == wanted) {
            return Err(format!("control alanı eksik ya da eski: {wanted}"));
        }
    }
    for (i, exec) in [(1usize, "postinst"), (2usize, "prerm")] {
        if ctrl[i].data.is_empty() {
            return Err(format!("{exec} betiği boş"));
        }
    }

    let data = read_tar_gz(members[2].data)?;
    let bin = tar_entry(&data, "usr/bin/mebbypass", "file")
        .ok_or("pakette usr/bin/mebbypass program dosyası yok")?;
    if bin.mode & 0o777 != 0o755 {
        return Err(format!("usr/bin/mebbypass izni 0755 değil: {:o}", bin.mode & 0o777));
    }
    check_elf_amd64(&bin.data)?;
    let got = sha256_hex(&bin.data);
    if got != expected_bin_sha256 {
        return Err(format!(
            "paket içindeki programın özeti derleme çıktısıyla uyuşmuyor: {got} != {expected_bin_sha256}"
        ));
    }
    for extra in ["usr/bin/mebbypass-gui", "usr/bin/mebbypass-guncelle"] {
        let e = tar_entry(&data, extra, "file")
            .ok_or(format!("pakette {extra} program dosyası yok"))?;
        if e.mode & 0o777 != 0o755 {
            return Err(format!("{extra} izni 0755 değil: {:o}", e.mode & 0o777));
        }
        check_elf_amd64(&e.data)?;
    }
    match tar_entry(&data, "usr/bin/mebbypass-dur", "symlink") {
        Some(e) if e.link.as_deref() == Some("mebbypass") => {}
        _ => return Err("sembolik bağlantı eksik ya da yanlış: usr/bin/mebbypass-dur".into()),
    }
    for (path, want) in [
        ("usr/lib/systemd/system/mebbypass-guncelle.service", 0o644u32),
        ("usr/lib/systemd/system/mebbypass-firewall.service", 0o644),
        ("etc/firefox-esr/policies/policies.json", 0o644),
        ("usr/share/mebbypass/firewall.nft.tpl", 0o644),
    ] {
        let e = tar_entry(&data, path, "file").ok_or(format!("pakette {path} yok"))?;
        if e.mode & 0o777 != want {
            return Err(format!("{path} izni {want:o} değil: {:o}", e.mode & 0o777));
        }
    }
    let doc = tar_entry(&data, "usr/share/doc/mebbypass/copyright", "file")
        .ok_or("lisans bildirimi (usr/share/doc/mebbypass/copyright) pakette yok")?;
    let doc_txt = collapse_ws(&String::from_utf8_lossy(&doc.data));
    for marker in LICENSE_MARKERS {
        if !doc_txt.contains(marker) {
            return Err(format!("lisans bildirimi eksik: {marker}"));
        }
    }
    let readme = tar_entry(&data, "usr/share/doc/mebbypass/README.md", "file")
        .ok_or("usr/share/doc/mebbypass/README.md pakette yok")?;
    if readme.data.is_empty() {
        return Err("README.md pakette boş".into());
    }
    let license = tar_entry(&data, "usr/share/doc/mebbypass/LICENSE", "file")
        .ok_or("usr/share/doc/mebbypass/LICENSE pakette yok")?;
    let license_txt = collapse_ws(&String::from_utf8_lossy(&license.data));
    for marker in LICENSE_MARKERS {
        if !license_txt.contains(marker) {
            return Err(format!("LICENSE dosyası eksik: {marker}"));
        }
    }
    let third = tar_entry(&data, "usr/share/doc/mebbypass/THIRD-PARTY.md", "file")
        .ok_or("üçüncü taraf bileşen listesi (THIRD-PARTY.md) pakette yok")?;
    let third_txt = String::from_utf8_lossy(&third.data);
    if third_txt.trim().lines().count() < 3 {
        return Err("THIRD-PARTY.md boş ya da eksik".into());
    }
    Ok(())
}

const DATA_DIRS: &[&str] = &[
    "usr",
    "usr/bin",
    "usr/lib",
    "usr/lib/systemd",
    "usr/lib/systemd/system",
    "usr/share",
    "usr/share/applications",
    "usr/share/icons",
    "usr/share/icons/hicolor",
    "usr/share/icons/hicolor/scalable",
    "usr/share/icons/hicolor/scalable/apps",
    "usr/share/doc",
    "usr/share/doc/mebbypass",
    "usr/share/mebbypass",
    "etc",
    "etc/mebbypass",
    "etc/firefox-esr",
    "etc/firefox-esr/policies",
    "etc/firefox",
    "etc/firefox/policies",
    "etc/opt",
    "etc/opt/chrome",
    "etc/opt/chrome/policies",
    "etc/opt/chrome/policies/managed",
    "etc/chromium",
    "etc/chromium/policies",
    "etc/chromium/policies/managed",
];

fn assemble_deb(control: &[Entry], files: &[Entry], mtime: u64) -> Vec<u8> {
    let control_gz = tar_gz(&[], control, mtime);
    let data_gz = tar_gz(DATA_DIRS, files, mtime);
    let mut deb: Vec<u8> = Vec::new();
    deb.extend_from_slice(b"!<arch>\n");
    deb.extend_from_slice(&ar_member("debian-binary", b"2.0\n", mtime));
    deb.extend_from_slice(&ar_member("control.tar.gz", &control_gz, mtime));
    deb.extend_from_slice(&ar_member("data.tar.gz", &data_gz, mtime));
    deb
}

fn main() {
    let args: Vec<String> = env::args().skip(1).collect();
    let bin = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(REPO).join("target/release/mebbypass"));
    let bin_data = fs::read(&bin).unwrap_or_else(|e| panic!("ikili okunamadı {}: {e}", bin.display()));
    check_elf_amd64(&bin_data).unwrap_or_else(|e| panic!("derleme çıktısı uygun değil {}: {e}", bin.display()));
    let bin_sha = sha256_hex(&bin_data);
    let bin_dir = bin.parent().map(Path::to_path_buf).unwrap_or_else(|| PathBuf::from("."));
    let gui_data = fs::read(bin_dir.join("mebbypass-gui"))
        .unwrap_or_else(|e| panic!("mebbypass-gui ikilisi okunamadı: {e}"));
    check_elf_amd64(&gui_data).unwrap_or_else(|e| panic!("mebbypass-gui uygun değil: {e}"));
    let upd_data = fs::read(bin_dir.join("mebbypass-guncelle"))
        .unwrap_or_else(|e| panic!("mebbypass-guncelle ikilisi okunamadı: {e}"));
    check_elf_amd64(&upd_data).unwrap_or_else(|e| panic!("mebbypass-guncelle uygun değil: {e}"));

    let repo = Path::new(REPO);
    let pack = repo.join("packaging");
    let (mtime, mtime_source) = archive_mtime();

    let control_tpl = read_text_lf(&pack.join("debian/control"));
    if !control_tpl.contains("@VERSION@") {
        panic!("control şablonunda @VERSION@ yer tutucusu yok");
    }
    let control = control_tpl.replace("@VERSION@", VERSION);
    let ctrl = [
        Entry::File("control", control.into_bytes(), 0o644),
        Entry::File("postinst", read_lf(&pack.join("debian/postinst")), 0o755),
        Entry::File("prerm", read_lf(&pack.join("debian/prerm")), 0o755),
    ];

    let mut files = Vec::new();
    files.push(Entry::File("usr/bin/mebbypass", bin_data, 0o755));
    files.push(Entry::File("usr/bin/mebbypass-gui", gui_data, 0o755));
    files.push(Entry::File("usr/bin/mebbypass-guncelle", upd_data, 0o755));
    files.push(Entry::Symlink("usr/bin/mebbypass-dur", "mebbypass"));
    files.push(Entry::File(
        "usr/lib/systemd/system/mebbypass-guncelle.service",
        read_lf(&pack.join("mebbypass-guncelle.service")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/applications/mebbypass.desktop",
        read_lf(&pack.join("mebbypass.desktop")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/icons/hicolor/scalable/apps/mebbypass.svg",
        read_lf(&pack.join("mebbypass.svg")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/mebbypass/firewall.nft.tpl",
        read_lf(&pack.join("firewall.nft.tpl")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/lib/systemd/system/mebbypass-firewall.service",
        read_lf(&pack.join("mebbypass-firewall.service")),
        0o644,
    ));
    let chrome_policy = read_lf(&pack.join("mebbypass-chrome-policy.json"));
    files.push(Entry::File(
        "etc/opt/chrome/policies/managed/mebbypass.json",
        chrome_policy.clone(),
        0o644,
    ));
    files.push(Entry::File(
        "etc/chromium/policies/managed/mebbypass.json",
        chrome_policy,
        0o644,
    ));
    let firefox_policy = read_lf(&pack.join("mebbypass-firefox-policy.json"));
    files.push(Entry::File(
        "etc/firefox-esr/policies/policies.json",
        firefox_policy.clone(),
        0o644,
    ));
    files.push(Entry::File(
        "etc/firefox/policies/policies.json",
        firefox_policy,
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/doc/mebbypass/README.md",
        read_lf(&repo.join("README.md")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/doc/mebbypass/LICENSE",
        read_lf(&repo.join("LICENSE")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/doc/mebbypass/copyright",
        read_lf(&pack.join("debian/copyright")),
        0o644,
    ));
    files.push(Entry::File(
        "usr/share/doc/mebbypass/THIRD-PARTY.md",
        read_lf(&pack.join("THIRD-PARTY.md")),
        0o644,
    ));

    let deb = assemble_deb(&ctrl, &files, mtime);

    let out_dir = repo.join("dist");
    fs::create_dir_all(&out_dir).expect("dist");
    let out = out_dir.join(format!("mebbypass_{VERSION}-1_{ARCH}.deb"));
    let tmp = out_dir.join(format!("mebbypass_{VERSION}-1_{ARCH}.deb.tmp"));
    fs::write(&tmp, &deb).expect("deb yazılamadı");
    // Başarı, diske yazılan son dosya bağımsız okuyucuyla doğrulandıktan sonra bildirilir.
    let written = fs::read(&tmp).expect("deb geri okunamadı");
    if let Err(e) = verify_deb(&written, VERSION, &bin_sha) {
        let _ = fs::remove_file(&tmp);
        panic!("paket doğrulanamadı: {e}");
    }
    fs::rename(&tmp, &out).expect("deb yerine konamadı");

    let deb_sha = sha256_hex(&written);
    let deb_name = out.file_name().expect("paket adı").to_string_lossy().into_owned();
    let side = out_dir.join(format!("{deb_name}.sha256"));
    fs::write(&side, format!("{deb_sha}  {deb_name}\n")).expect("yan dosya yazılamadı");

    println!("Paket: {} ({} bayt)", out.display(), written.len());
    println!("Özet: {deb_sha}");
    println!("Yan dosya: {}", side.display());
    println!("Zaman damgası: {mtime} ({mtime_source})");
    println!("Doğrulama OK — bağımsız okuyucuyla ar + tar.gz denetlendi");
    let _ = std::io::stdout().flush();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn repo() -> PathBuf {
        PathBuf::from(REPO)
    }

    fn fake_elf(machine: u16) -> Vec<u8> {
        let mut b = vec![0u8; 64];
        b[..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // 64 bit
        b[5] = 1; // küçük uçlu
        b[18..20].copy_from_slice(&machine.to_le_bytes());
        b
    }

    fn control_entry(version: &str, arch: &str) -> Entry {
        let text = format!(
            "Package: mebbypass\nVersion: {version}-1\nArchitecture: {arch}\nDescription: deneme\n"
        );
        Entry::File("control", text.into_bytes(), 0o644)
    }

    fn fixture_files(with_doc: bool, bin: &[u8]) -> Vec<Entry> {
        let mut files = vec![
            Entry::File("usr/bin/mebbypass", bin.to_vec(), 0o755),
            Entry::File("usr/bin/mebbypass-gui", bin.to_vec(), 0o755),
            Entry::File("usr/bin/mebbypass-guncelle", bin.to_vec(), 0o755),
            Entry::Symlink("usr/bin/mebbypass-dur", "mebbypass"),
            Entry::File(
                "usr/share/doc/mebbypass/README.md",
                b"# mebbypass\n".to_vec(),
                0o644,
            ),
            Entry::File("usr/share/doc/mebbypass/LICENSE", read_lf(&repo().join("LICENSE")), 0o644),
            Entry::File("usr/lib/systemd/system/mebbypass-guncelle.service", b"[Unit]\n".to_vec(), 0o644),
            Entry::File("usr/lib/systemd/system/mebbypass-firewall.service", b"[Unit]\n".to_vec(), 0o644),
            Entry::File("etc/firefox-esr/policies/policies.json", b"{}\n".to_vec(), 0o644),
            Entry::File("usr/share/mebbypass/firewall.nft.tpl", read_lf(&repo().join("packaging/firewall.nft.tpl")), 0o644),
        ];
        if with_doc {
            files.push(Entry::File(
                "usr/share/doc/mebbypass/copyright",
                read_lf(&repo().join("packaging/debian/copyright")),
                0o644,
            ));
            files.push(Entry::File(
                "usr/share/doc/mebbypass/THIRD-PARTY.md",
                read_lf(&repo().join("packaging/THIRD-PARTY.md")),
                0o644,
            ));
        }
        files
    }

    fn fixture_deb(bin: &[u8]) -> Vec<u8> {
        let ctrl = [
            control_entry(VERSION, ARCH),
            Entry::File("postinst", b"#!/bin/sh\nexit 0\n".to_vec(), 0o755),
            Entry::File("prerm", b"#!/bin/sh\nexit 0\n".to_vec(), 0o755),
        ];
        assemble_deb(&ctrl, &fixture_files(true, bin), 1_700_000_000)
    }

    // ---- K01: satır sonu normalizasyonu regresyon tablosu ----

    #[test]
    fn normalize_lf_regression_table() {
        assert_eq!(normalize_lf(b""), b"");
        assert_eq!(normalize_lf(b"A"), b"A");
        assert_eq!(normalize_lf(b"A\n"), b"A\n");
        assert_eq!(normalize_lf(b"A\r\nB\n"), b"A\nB\n");
        let s = "ş".as_bytes();
        assert_eq!(normalize_lf(s), s);
        assert_eq!(String::from_utf8(normalize_lf(s)).unwrap(), "ş");
        assert_eq!(normalize_lf(b"A\n\nB"), b"A\n\nB");
    }

    #[test]
    fn normalize_lf_is_idempotent_and_keeps_lone_cr() {
        // Tek başına CR (ardından LF gelmeyen) korunur.
        assert_eq!(normalize_lf(b"A\rB"), b"A\rB");
        // CR dizisi LF ile bitiyorsa tek LF olur; ikinci geçiş sonucu değiştirmez.
        let input = b"A\r\nB\n\rC\r\r\nD";
        let once = normalize_lf(input);
        assert_eq!(once, b"A\nB\n\rC\nD");
        assert_eq!(normalize_lf(&once), once);
    }

    #[test]
    fn normalized_documents_survive_packaging() {
        let repo = repo();
        let docs: [(&str, &str); 4] = [
            ("README.md", "usr/share/doc/mebbypass/README.md"),
            ("packaging/mebbypass.desktop", "usr/share/applications/mebbypass.desktop"),
            ("packaging/mebbypass.svg", "usr/share/icons/hicolor/scalable/apps/mebbypass.svg"),
            ("packaging/debian/copyright", "usr/share/doc/mebbypass/copyright"),
        ];
        let mut entries = Vec::new();
        for (src, dst) in docs {
            entries.push(Entry::File(dst, read_lf(&repo.join(src)), 0o644));
        }
        let gz = tar_gz(DATA_DIRS, &entries, 1_700_000_000);
        let parsed = read_tar_gz(&gz).expect("paket tar.gz okunmalı");
        for (src, dst) in docs {
            let raw = fs::read(repo.join(src)).unwrap();
            let expected = normalize_lf(&raw);
            let got = tar_entry(&parsed, dst, "file").unwrap_or_else(|| panic!("{dst} pakette yok"));
            assert_eq!(got.data, expected, "{src} paket içeriği kaynağın normalleştirilmiş haliyle eşleşmeli");
            assert!(!expected.contains(&b'\r'), "{src} içinde CR kalmamalı");
            if raw.ends_with(b"\n") || raw.ends_with(b"\r\n") {
                assert_eq!(expected.last(), Some(&b'\n'), "{src} son satır sonu korunmalı");
            }
        }
        let readme = tar_entry(&parsed, "usr/share/doc/mebbypass/README.md", "file").unwrap();
        assert!(readme.data.starts_with(b"<div align=\"center\">"));
        assert!(String::from_utf8_lossy(&readme.data).contains("</div>"));
        assert!(readme.data.len() >= 16_000, "README gövdesi eksiksiz olmalı");
    }

    // ---- D01: lisans ve paket belgeleri ----

    #[test]
    fn copyright_contains_full_mit_notice() {
        let text = read_text_lf(&repo().join("packaging/debian/copyright"));
        let flat = collapse_ws(&text);
        for marker in LICENSE_MARKERS {
            assert!(flat.contains(marker), "copyright içinde eksik: {marker}");
        }
        assert!(text.starts_with("Format: https://www.debian.org/doc/packaging-manuals/copyright-format/1.0/"));
        assert!(!text.contains('\r'));
        assert!(!text.contains("\n\n\n"), "boş satırlar Debian biçimindeki gibi tek '.' paragrafı olmalı");
    }

    #[test]
    fn verify_accepts_valid_fixture_deb() {
        let bin = fake_elf(ELF_MACHINE_X86_64);
        let deb = fixture_deb(&bin);
        verify_deb(&deb, VERSION, &sha256_hex(&bin)).expect("geçerli paket kabul edilmeli");
        let members = parse_ar(&deb).unwrap();
        let parsed = read_tar_gz(members[2].data).unwrap();
        let bin_in_tar = tar_entry(&parsed, "usr/bin/mebbypass", "file").unwrap();
        assert_eq!(sha256_hex(&bin_in_tar.data), sha256_hex(&bin));
    }

    // ---- D02: bozuk paketler reddedilmeli ----

    #[test]
    fn verify_rejects_missing_last_member() {
        let bin = fake_elf(ELF_MACHINE_X86_64);
        let deb = fixture_deb(&bin);
        let sha = sha256_hex(&bin);
        let cut = deb[..deb.len() - 17].to_vec();
        assert!(verify_deb(&cut, VERSION, &sha).is_err(), "kesik data üyesi reddedilmeli");
        let last_len = {
            let members = parse_ar(&deb).unwrap();
            let d = members[2].data.len();
            60 + d + (d % 2)
        };
        let no_member = deb[..deb.len() - last_len].to_vec();
        assert!(verify_deb(&no_member, VERSION, &sha).is_err(), "eksik son üye reddedilmeli");
    }

    #[test]
    fn verify_rejects_trailing_garbage() {
        let bin = fake_elf(ELF_MACHINE_X86_64);
        let mut deb = fixture_deb(&bin);
        deb.extend_from_slice(b"artik");
        assert!(verify_deb(&deb, VERSION, &sha256_hex(&bin)).is_err(), "sondaki artık bayt reddedilmeli");
    }

    #[test]
    fn verify_rejects_wrong_architecture_or_stale_version() {
        let bin = fake_elf(ELF_MACHINE_X86_64);
        let sha = sha256_hex(&bin);
        let files = fixture_files(true, &bin);
        let post = [Entry::File("postinst", b"#!/bin/sh\n".to_vec(), 0o755), Entry::File("prerm", b"#!/bin/sh\n".to_vec(), 0o755)];
        let mut ctrl = vec![control_entry(VERSION, "arm64"), post[0].clone(), post[1].clone()];
        let deb = assemble_deb(&ctrl, &files, 1);
        assert!(verify_deb(&deb, VERSION, &sha).is_err(), "yanlış mimari reddedilmeli");
        ctrl[0] = control_entry("0.0.1", ARCH);
        let deb = assemble_deb(&ctrl, &files, 1);
        assert!(verify_deb(&deb, VERSION, &sha).is_err(), "önceki sürümün control kaydı reddedilmeli");
    }

    #[test]
    fn verify_rejects_missing_documents_and_wrong_binary() {
        let bin = fake_elf(ELF_MACHINE_X86_64);
        let sha = sha256_hex(&bin);
        let ctrl = [
            control_entry(VERSION, ARCH),
            Entry::File("postinst", b"#!/bin/sh\n".to_vec(), 0o755),
            Entry::File("prerm", b"#!/bin/sh\n".to_vec(), 0o755),
        ];
        let deb = assemble_deb(&ctrl, &fixture_files(false, &bin), 1);
        assert!(verify_deb(&deb, VERSION, &sha).is_err(), "lisans belgesi olmayan paket reddedilmeli");
        let deb = fixture_deb(&bin);
        assert!(verify_deb(&deb, VERSION, &sha256_hex(b"baska ikili")).is_err(), "özeti tutmayan program reddedilmeli");
        let other_arch = fake_elf(183); // aarch64
        let deb = assemble_deb(&ctrl, &fixture_files(true, &other_arch), 1);
        assert!(verify_deb(&deb, VERSION, &sha256_hex(&other_arch)).is_err(), "x86-64 olmayan ELF reddedilmeli");
    }

    #[test]
    fn elf_check_and_entries() {
        assert!(check_elf_amd64(&fake_elf(ELF_MACHINE_X86_64)).is_ok());
        assert!(check_elf_amd64(b"#!/bin/sh\n").is_err());
        assert!(check_elf_amd64(&fake_elf(183)).is_err());
        assert!(parse_ar(b"!<arch>\n").unwrap().is_empty());
        assert!(parse_ar(b"bozuk").is_err());
    }

    // ---- D03: tekrarlanabilirlik ----

    #[test]
    fn source_date_epoch_parsing() {
        assert_eq!(parse_source_date_epoch("1700000000"), Some(1_700_000_000));
        assert_eq!(parse_source_date_epoch(" 42 "), Some(42));
        assert_eq!(parse_source_date_epoch(""), None);
        assert_eq!(parse_source_date_epoch("-1"), None);
        assert_eq!(parse_source_date_epoch("abc"), None);
    }

    #[test]
    fn fixed_epoch_makes_identical_archives() {
        let bin = fake_elf(ELF_MACHINE_X86_64);
        let ctrl = [
            control_entry(VERSION, ARCH),
            Entry::File("postinst", b"#!/bin/sh\n".to_vec(), 0o755),
            Entry::File("prerm", b"#!/bin/sh\n".to_vec(), 0o755),
        ];
        let files = fixture_files(true, &bin);
        let a = assemble_deb(&ctrl, &files, 1_700_000_000);
        let b = assemble_deb(&ctrl, &files, 1_700_000_000);
        let c = assemble_deb(&ctrl, &files, 1_700_000_001);
        assert_eq!(a, b, "aynı girdi ve zaman damgası bayt bayt aynı paketi üretmeli");
        assert_ne!(a, c, "farklı zaman damgası arşiv başlığına yansımalı");
    }

    // ---- K02: sürüm beyanı tutarlılığı ----

    #[test]
    fn readme_msrv_badge_matches_manifest() {
        let manifest = fs::read_to_string(repo().join("Cargo.toml")).unwrap();
        let rust_version = manifest
            .lines()
            .find_map(|l| l.trim().strip_prefix("rust-version").map(str::trim))
            .and_then(|l| l.strip_prefix('='))
            .map(|v| v.trim().trim_matches('"').to_string())
            .expect("Cargo.toml içinde rust-version olmalı");
        let readme = fs::read_to_string(repo().join("README.md")).unwrap();
        let badge = format!("Rust-{rust_version}%2B");
        assert!(readme.contains(&badge), "README rozeti Cargo.toml rust-version ile aynı olmalı: {badge}");
        let version = manifest
            .lines()
            .find_map(|l| l.trim().strip_prefix("version = "))
            .map(|v| v.trim().trim_matches('"').to_string())
            .expect("Cargo.toml sürümü");
        assert!(readme.contains(&format!("s%C3%BCr%C3%BCm-{version}-blue")), "README sürüm rozeti Cargo.toml ile aynı olmalı");
    }
}
