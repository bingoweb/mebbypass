//! mebbypass otomatik güncelleyici ikilisi.
//!
//! `--guncelle-bekci` (root systemd servisi) sürümü yoklar; ağ isteklerini
//! `mebbypass-update` sistem kullanıcısıyla çalışan `--indir` yardımcısına
//! devreder; indirilen paketin SHA-256 özetini ve Ed25519 imzasını doğruladıktan
//! sonra `dpkg -i` ile kurar. Bu ikili dosya yetenekleri (cap_net_admin) taşımaz.

use clap::Parser;

#[derive(Parser, Debug)]
#[command(name = "mebbypass-guncelle", about = "mebbypass otomatik güncelleyici")]
struct Args {
    /// sürüm yoklama döngüsü (root systemd servisi)
    #[arg(long = "guncelle-bekci")]
    guncelle_bekci: bool,
    /// tek seferlik güncelleme denetimi
    #[arg(long)]
    guncelle: bool,
    /// ağ isteği yardımcısı (mebbypass-update kullanıcısı; yalnızca HTTPS GET)
    #[arg(long = "indir", hide = true)]
    indir: Option<String>,
    /// ETag koşullu istek için başlık değeri
    #[arg(long = "etag", hide = true)]
    etag: Option<String>,
    /// yanıt gövdesi üst sınırı, bayt
    #[arg(long = "azami", hide = true, default_value_t = 64 * 1024 * 1024)]
    azami: usize,
}

fn main() {
    mebbypass::tls::ensure_provider();
    let args = Args::parse();
    if let Some(url) = args.indir {
        let code = mebbypass::update::run_fetch_helper(&url, args.etag.as_deref(), args.azami);
        std::process::exit(code);
    }
    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio çalışma zamanı");
    if args.guncelle_bekci {
        rt.block_on(mebbypass::update::run_watcher());
        return;
    }
    if args.guncelle {
        let code = rt.block_on(mebbypass::update::run_cli());
        std::process::exit(code);
    }
    eprintln!("Kullanım: mebbypass-guncelle [--guncelle | --guncelle-bekci]");
    std::process::exit(2);
}
