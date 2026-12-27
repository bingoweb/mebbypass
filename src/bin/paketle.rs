//! mebbypass .deb paketi oluşturucu (Rust): derlenmiş ikiliyi ve veri
//! dosyalarını ar + tar.gz biçiminde paketler. Dış araç gerektirmez.
//!
//! Kullanım: `cargo run --bin paketle [-- <ikili-yolu>]`
//! Çıktı: dist/mebbypass_<sürüm>-1_amd64.deb

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use flate2::write::GzEncoder;
use flate2::Compression;
use tar::{Builder, EntryType, Header};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO: &str = env!("CARGO_MANIFEST_DIR");

enum Entry {
    File(&'static str, Vec<u8>, u32),
    Symlink(&'static str, &'static str),
}

fn read_lf(path: &Path) -> Vec<u8> {
    let data = fs::read(path).unwrap_or_else(|e| panic!("okunamadı {}: {e}", path.display()));
    data.windows(2).fold(Vec::with_capacity(data.len()), |mut acc, w| {
        if w == b"\r\n" && acc.last() != Some(&b'\r') {
            acc.push(b'\n');
        } else if w[1] != b'\n' || w[0] != b'\r' {
            acc.push(w[0]);
        }
        acc
    })
}

fn plain_header(name: &str, size: u64, mode: u32, mtime: u64) -> Header {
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
    let _ = name;
    h
}

fn tar_gz(dirs: &[&str], entries: &[Entry], mtime: u64) -> Vec<u8> {
    let enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut b = Builder::new(enc);
    b.mode(tar::HeaderMode::Deterministic);
    for d in dirs {
        let mut h = Header::new_gnu();
        h.set_entry_type(EntryType::Directory);
        h.set_size(0);
        h.set_mode(0o755);
        h.set_uid(0);
        h.set_gid(0);
        h.set_mtime(mtime);
        h.set_username("root").ok();
        h.set_groupname("root").ok();
        h.set_path(format!("{d}/")).ok();
        h.set_cksum();
        b.append(&h, std::io::empty()).expect("dizin başlığı");
    }
    for e in entries {
        match e {
            Entry::File(name, data, mode) => {
                let mut h = plain_header(name, data.len() as u64, *mode, mtime);
                h.set_path(name).expect("dosya adı");
                h.set_cksum();
                b.append(&h, &data[..]).expect("dosya");
            }
            Entry::Symlink(name, target) => {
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
        format!("{name}/"),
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

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let bin = args
        .first()
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(REPO).join("target/release/mebbypass"));
    let bin_data = fs::read(&bin).unwrap_or_else(|e| panic!("ikili okunamadı {}: {e}", bin.display()));
    let repo = Path::new(REPO);
    let pack = repo.join("packaging");
    let mtime = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);

    let data_dirs = [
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
    let mut files = Vec::new();
    files.push(Entry::File("usr/bin/mebbypass", bin_data, 0o755));
    files.push(Entry::Symlink("usr/bin/mebbypass-gui", "mebbypass"));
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
        "usr/share/doc/mebbypass/copyright",
        read_lf(&pack.join("debian/copyright")),
        0o644,
    ));

    let control_tpl = fs::read_to_string(pack.join("debian/control")).expect("control okunamadı");
    let control = control_tpl.replace("@VERSION@", VERSION);
    let ctrl = [
        Entry::File("control", control.into_bytes(), 0o644),
        Entry::File("postinst", read_lf(&pack.join("debian/postinst")), 0o755),
        Entry::File("prerm", read_lf(&pack.join("debian/prerm")), 0o755),
    ];

    let control_gz = tar_gz(&[], &ctrl, mtime);
    let data_gz = tar_gz(&data_dirs, &files, mtime);

    let mut deb: Vec<u8> = Vec::new();
    deb.extend_from_slice(b"!<arch>\n");
    deb.extend_from_slice(&ar_member("debian-binary", b"2.0\n", mtime));
    deb.extend_from_slice(&ar_member("control.tar.gz", &control_gz, mtime));
    deb.extend_from_slice(&ar_member("data.tar.gz", &data_gz, mtime));

    a_r_verify(&deb);

    let out_dir = repo.join("dist");
    fs::create_dir_all(&out_dir).expect("dist");
    let out = out_dir.join(format!("mebbypass_{VERSION}-1_amd64.deb"));
    fs::write(&out, &deb).expect("deb yazılamadı");
    println!("Paket: {} ({} bayt)", out.display(), deb.len());
}

fn a_r_verify(deb: &[u8]) {
    assert_eq!(&deb[..8], b"!<arch>\n", "ar sihri yok");
    let mut off = 8usize;
    let mut names = Vec::new();
    while off + 60 <= deb.len() {
        let hdr = &deb[off..off + 60];
        let name = String::from_utf8_lossy(&hdr[0..16]).trim().trim_end_matches('/').to_string();
        let size: usize = String::from_utf8_lossy(&hdr[48..58]).trim().parse().expect("ar boyu");
        off += 60 + size + (size % 2);
        names.push(name);
    }
    assert_eq!(names, vec!["debian-binary", "control.tar.gz", "data.tar.gz"]);
    println!("Doğrulama OK — {} üye", names.len());
    let _ = std::io::stdout().flush();
}
