//! mebbypass komut satırı arayüzü (Rust).

use std::time::{Duration, Instant};

use clap::Parser;
use tokio::signal::unix::{signal, SignalKind};

use mebbypass::diagnosis;
use mebbypass::fronting;
use mebbypass::guard;
use mebbypass::gui;
use mebbypass::proxy::{self, Server, StartError};
use mebbypass::system;
use mebbypass::tls;
use mebbypass::update;
use mebbypass::util;

#[derive(Parser, Debug)]
#[command(
    name = "mebbypass",
    about = "mebbypass — MEB/f@tih filtrelerini sunucusuz aşan proxy (Pardus ETAP 23)"
)]
struct Args {
    /// dinlenecek yerel port (varsayılan: 8080; doluysa otomatik yedek port)
    #[arg(short, long)]
    port: Option<u16>,
    /// ClientHello parça boyutu, bayt (varsayılan: 8; 0 = kapalı)
    #[arg(long, default_value_t = 8)]
    chunk: usize,
    /// port doluysa yedek port adaylarına otomatik geç
    #[arg(long = "yedek-port", hide = true)]
    yedek_port: bool,
    /// başlatırken Firefox + masaüstü proxy'ini otomatik ayarla
    #[arg(long)]
    sistem: bool,
    /// proxy'yi kapatıp sistem ayarlarını geri al
    #[arg(long = "geri-al")]
    geri_al: bool,
    /// bağlantı testlerini çalıştır ve çık
    #[arg(long)]
    test: bool,
    /// otomatik teşhisi çalıştır, raporu masaüstüne yaz
    #[arg(long, alias = "teshis")]
    tani: bool,
    /// GTK arayüzünü başlat
    #[arg(long)]
    gui: bool,
    /// koruma nöbetçisi döngüsü (root systemd servisi)
    #[arg(long, hide = true)]
    bekci: bool,
    /// koruma nöbetçisi geri alma (root)
    #[arg(long = "korumaci-geri-al", hide = true)]
    korumaci_geri_al: Option<String>,
    /// GitHub'dan güncelleme denetle (root ise kur)
    #[arg(long)]
    guncelle: bool,
    /// otomatik güncelleme nöbetçisi (root systemd servisi)
    #[arg(long = "guncelle-bekci", hide = true)]
    guncelle_bekci: bool,
    /// yerel CA'yı sistem/Firefox/Chrome güvenine ekle (root)
    #[arg(long = "trust-kur", hide = true)]
    trust_kur: bool,
    /// bu kullanıcının yerel CA'sını hazırla (kurulum betiği çağırır)
    #[arg(long = "ca-hazirla", hide = true)]
    ca_hazirla: bool,
    /// yerel CA ve yaprak sertifika üretimini sına (tanılama)
    #[arg(long = "ca-sina", hide = true)]
    ca_sina: bool,
}

fn print_banner(port: u16, chunk: usize) {
    println!(
        r#"
  ┌──────────────────────────────────────────────────────┐
  │  mebbypass — MEB/f@tih bypass proxy (Rust)           │
  │  Katmanlar: DoH + SNI kamufle + CH parçalama + tünel │
  └──────────────────────────────────────────────────────┘
"#
    );
    println!("Dinleniyor : http://{}:{}", util::LISTEN_HOST, port);
    println!(
        "Parça boyu : {} bayt{}",
        chunk,
        if chunk == 0 { " (kapalı)" } else { "" }
    );
    println!("Log        : {}", util::log_file().display());
    println!("\nTarayıcıda HTTP proxy olarak 127.0.0.1:{port} gösterin.");
    println!("Test:  curl -x http://{}:{port} https://www.youtube.com\n", util::LISTEN_HOST);
    println!("Durdurmak için Ctrl+C  (sistem ayarları korunur; geri almak için '--sistem --geri-al')");
    println!("{}", "-".repeat(60));
}

async fn dur_command(args: Vec<String>) {
    let action = args.first().map(|s| s.as_str()).unwrap_or("start");
    let port_env: Option<u16> = std::env::var("MBP_PORT").ok().and_then(|s| s.parse().ok());
    let pid = util::read_pid_file();
    let running = util::pid_alive(pid);
    let used_port = || {
        util::read_trim(&util::port_file())
            .or_else(|| port_env.map(|p| p.to_string()))
            .unwrap_or_else(|| util::DEFAULT_PORT.to_string())
    };
    match action {
        "start" => {
            if running {
                println!("Zaten çalışıyor (PID {pid}, port {}).", used_port());
                return;
            }
            let exe = std::env::current_exe().unwrap_or_else(|_| std::path::PathBuf::from("/usr/bin/mebbypass"));
            let mut cmd = std::process::Command::new(exe);
            cmd.arg("--sistem");
            if let Some(p) = port_env {
                cmd.args(["-p", &p.to_string()]);
            }
            use std::os::unix::process::CommandExt;
            unsafe {
                cmd.pre_exec(|| {
                    libc::setsid();
                    Ok(())
                });
            }
            cmd.stdin(std::process::Stdio::null());
            let nohup = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(util::state_dir().join("nohup.out"))
                .ok();
            if let Some(f) = nohup {
                if let Ok(f2) = f.try_clone() {
                    cmd.stdout(std::process::Stdio::from(f));
                    cmd.stderr(std::process::Stdio::from(f2));
                }
            }
            // Önceki çalıştırmadan kalan port dosyası bekleme döngüsünü
            // yanıltmasın.
            let _ = std::fs::remove_file(util::port_file());
            let _ = std::fs::remove_file(util::pid_file());
            let child = match cmd.spawn() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Başlatılamadı: {e}");
                    std::process::exit(1);
                }
            };
            let pid = child.id() as i32;
            let _ = std::fs::create_dir_all(util::state_dir());
            let _ = std::fs::write(util::pid_file(), pid.to_string());
            let deadline = Instant::now() + Duration::from_secs(6);
            while Instant::now() < deadline {
                if util::read_pid_file() == pid && util::port_file().exists() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(500));
            }
            if util::pid_alive(pid) && util::port_file().exists() {
                let p = used_port();
                println!("mebbypass başlatıldı (PID {pid}, port {p}).");
                println!("Tarayıcı proxy ayarı otomatik yapıldı.");
                println!("Test:  curl -x http://127.0.0.1:{p} https://www.youtube.com");
            } else {
                println!("Başlamadı. Son satırlar:");
                if let Ok(text) = std::fs::read_to_string(util::state_dir().join("nohup.out")) {
                    let lines: Vec<&str> = text.lines().collect();
                    let start = lines.len().saturating_sub(8);
                    println!("{}", lines[start..].join("\n"));
                }
                let _ = std::fs::remove_file(util::pid_file());
                std::process::exit(1);
            }
        }
        "stop" => {
            let p = used_port();
            let was_running = running;
            if running {
                unsafe {
                    libc::kill(pid, libc::SIGTERM);
                }
                for _ in 0..10 {
                    if !util::pid_alive(pid) {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(300));
                }
                if util::pid_alive(pid) {
                    unsafe {
                        libc::kill(pid, libc::SIGKILL);
                    }
                }
            }
            let _ = std::fs::remove_file(util::pid_file());
            let port: u16 = p.parse().unwrap_or(util::DEFAULT_PORT);
            if was_running || util::gs_backup_file().exists() {
                system::set_system(port, false);
                println!("Proxy durduruldu; tarayıcı proxy ayarı geri alındı.");
            } else {
                println!("Proxy çalışmıyordu.");
            }
        }
        "status" => {
            if running {
                println!("Çalışıyor (PID {pid}, port {}).", used_port());
            } else {
                println!("Çalışmıyor.");
            }
        }
        "test" => {
            let code = proxy::run_self_test(8).await;
            std::process::exit(code);
        }
        "tani" | "teşhis" => {
            let path = diagnosis::run_diagnosis(|_| {}).await;
            println!("\nTeşhis raporu yazıldı: {path}");
        }
        "geri-al" => {
            let port = port_env.unwrap_or(util::DEFAULT_PORT);
            system::set_system(port, false);
            println!("Sistem proxy ayarları geri alındı. Tarayıcı önbelleğini boşaltıp yeni sekme açın.");
        }
        "log" => {
            if let Ok(text) = std::fs::read_to_string(util::log_file()) {
                let lines: Vec<&str> = text.lines().collect();
                let start = lines.len().saturating_sub(30);
                println!("{}", lines[start..].join("\n"));
            } else {
                println!("Log yok.");
            }
        }
        other => {
            eprintln!("Kullanım: bash $0 [start|stop|status|test|tani|geri-al|log]");
            eprintln!("Bilinmeyen komut: {other}");
            std::process::exit(2);
        }
    }
}

fn build_rt() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio çalışma zamanı")
}

/// `--gui` çağrısını yetki taşımayan ayrı arayüz ikilisine devreder.
fn delegate_gui() {
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let gui_bin = dir.join("mebbypass-gui");
            if gui_bin.is_file() {
                use std::os::unix::process::CommandExt;
                let err = std::process::Command::new(&gui_bin).exec();
                eprintln!("arayüz başlatılamadı: {err}");
                return;
            }
        }
    }
    gui::run();
}

fn main() {
    tls::ensure_provider();
    let argv0 = std::env::args().next().unwrap_or_default();
    if argv0.contains("mebbypass-gui") {
        gui::run();
        return;
    }
    if argv0.contains("mebbypass-dur") {
        let rt = build_rt();
        let rest: Vec<String> = std::env::args().skip(1).collect();
        rt.block_on(dur_command(rest));
        return;
    }
    let args = Args::parse();
    if args.gui {
        delegate_gui();
        return;
    }
    if let Some(reason) = args.korumaci_geri_al {
        guard::rollback_cli(&reason);
        return;
    }
    if args.ca_hazirla {
        match fronting::ensure_ca() {
            Ok(()) => return,
            Err(e) => {
                eprintln!("CA hazırlanamadı: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.trust_kur {
        let ok = fronting::install_trust_if_root();
        println!("yerel sertifika güveni: {}", if ok { "eklendi" } else { "eklenemedi (root değil)" });
        return;
    }
    let rt = build_rt();
    rt.block_on(async_main(args));
}

async fn async_main(args: Args) {
    if args.bekci {
        guard::run_guard().await;
        return;
    }
    if args.guncelle_bekci {
        update::run_watcher().await;
        return;
    }
    if args.guncelle {
        std::process::exit(update::run_cli().await);
    }
    if args.ca_sina {
        match fronting::ensure_ca() {
            Ok(()) => match fronting::leaf_for("example.com").await {
                Ok((crt, key)) => {
                    println!("CA hazır; yaprak sertifika: {} / {}", crt.display(), key.display());
                    return;
                }
                Err(e) => {
                    eprintln!("yaprak sertifika hatası: {e}");
                    std::process::exit(1);
                }
            },
            Err(e) => {
                eprintln!("CA hatası: {e}");
                std::process::exit(1);
            }
        }
    }
    if args.tani {
        let path = diagnosis::run_diagnosis(|s| println!("[teşhis] {s}")).await;
        println!("\nTeşhis raporu yazıldı: {path}");
        println!("Hata bildirirken bu dosyayı sohbete geri gönderebilirsiniz.");
        return;
    }
    if args.geri_al {
        system::set_system(args.port.unwrap_or(util::DEFAULT_PORT), false);
        println!("Sistem proxy ayarları geri alındı. Tarayıcı önbelleğini boşaltıp yeni sekme açın.");
        return;
    }
    if args.test {
        let code = proxy::run_self_test(args.chunk).await;
        std::process::exit(code);
    }

    let auto_port = args.port.is_none() || args.yedek_port;
    let requested = args.port.unwrap_or(util::DEFAULT_PORT);
    let mut server = Server::new(requested, args.chunk, auto_port, true);
    match server.start().await {
        Ok(()) => {}
        Err(StartError::AlreadyRunning(pid)) => {
            eprintln!("mebbypass zaten çalışıyor (PID {pid}).");
            eprintln!("Durdurmak için: mebbypass-dur stop");
            std::process::exit(3);
        }
        Err(StartError::Io(e)) => {
            eprintln!("Hata: porta bağlanılamadı: {e}");
            std::process::exit(1);
        }
    }
    if auto_port && server.port != requested {
        util::log(&format!(
            "Port {requested} dolu; otomatik yedek port kullanılıyor: {}",
            server.port
        ));
    }
    if args.sistem {
        system::set_system(server.port, true);
        match fronting::ensure_ca() {
            Ok(()) => {
                if fronting::install_trust_if_root() {
                    util::log("yerel sertifika otoritesi güvenilen köklere eklendi");
                } else {
                    util::log(&format!(
                        "yerel sertifika otoritesi hazır: {} (tarayıcının güvenmesi için kurulum betiği kök olarak ekler)",
                        fronting::ca_crt_path().display()
                    ));
                }
            }
            Err(e) => util::log(&format!("yerel sertifika otoritesi hazırlanamadı: {e}")),
        }
    } else {
        println!("İpucu: tarayıcı proxy'sini otomatik ayarlamak için '--sistem' ile başlatın.");
    }
    print_banner(server.port, args.chunk);

    let mut sigterm = signal(SignalKind::terminate()).ok();
    let mut sighup = signal(SignalKind::hangup()).ok();
    let mut sigint = signal(SignalKind::interrupt()).ok();
    tokio::select! {
        _ = sigterm.as_mut().unwrap().recv(), if sigterm.is_some() => { println!("\nSinyal alındı, kapatılıyor..."); }
        _ = sighup.as_mut().unwrap().recv(), if sighup.is_some() => { println!("\nSinyal alındı, kapatılıyor..."); }
        _ = sigint.as_mut().unwrap().recv(), if sigint.is_some() => { println!("\nKapatılıyor..."); }
    }
    server.stop().await;
    if args.sistem {
        system::set_system(server.port, false);
        println!("Sistem proxy ayarları geri alındı.");
    }
}
