//! mebbypass GTK3 arayüzü (Rust): durum kartı, ayarlar, canlı log, tepsi.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gtk::prelude::*;
use gtk::{glib, Orientation};
use ksni::menu::StandardItem;

use crate::diagnosis;
use crate::proxy::{Server, StartError};
use crate::system;
use crate::util;

const CSS: &str = r#"
.mbp-card {
  border-radius: 12px;
  background-color: alpha(currentColor, 0.05);
  border: 1px solid alpha(currentColor, 0.12);
  padding: 14px 16px;
}
.mbp-pill {
  border-radius: 999px;
  padding: 3px 14px;
  font-weight: bold;
}
.mbp-run { background-color: #26a269; color: #ffffff; }
.mbp-stop { background-color: alpha(currentColor, 0.22); }
.mbp-big { font-size: 24px; font-weight: bold; }
.mbp-sub { font-size: 11px; }
.mbp-mono { font-family: monospace; font-size: 10px; }
.mbp-title { font-weight: bold; }
"#;

fn load_css() {
    let prov = gtk::CssProvider::new();
    if let Err(e) = prov.load_from_data(CSS.as_bytes()) {
        let _ = e;
    }
    if let Some(screen) = gdk::Screen::default() {
        gtk::StyleContext::add_provider_for_screen(
            &screen,
            &prov,
            gtk::STYLE_PROVIDER_PRIORITY_APPLICATION,
        );
    }
}

fn icon_btn(text: &str, icon: &str) -> gtk::Button {
    let b = gtk::Button::new();
    let bx = gtk::Box::new(Orientation::Horizontal, 6);
    bx.pack_start(&gtk::Image::from_icon_name(Some(icon), gtk::IconSize::Button), false, false, 0);
    bx.pack_start(&gtk::Label::new(Some(text)), false, false, 0);
    b.add(&bx);
    b
}

#[derive(Clone, Copy)]
enum TrayAction {
    Toggle,
    Start,
    Stop,
    Tani,
    Quit,
}

enum UiMsg {
    Log(String),
    Action(TrayAction),
    Started { port: u16, sistem: bool, fell_back: bool },
    AlreadyRunning { pid: i32 },
    StartFailed(String),
    Stopped { note: String },
    TaniProgress(String),
    TaniDone(String),
    TaniFailed(String),
}

struct TrayState {
    tx: glib::Sender<UiMsg>,
    running: bool,
    port: u16,
    tooltip: String,
}

fn tray_icon_pixmap() -> Vec<ksni::Icon> {
    let size = 24usize;
    let mut data = Vec::with_capacity(size * size * 4);
    let c = (size as f32 - 1.0) / 2.0;
    let r_out = size as f32 / 2.0 - 1.0;
    for y in 0..size {
        for x in 0..size {
            let dist = (((x as f32 - c).powi(2)) + ((y as f32 - c).powi(2))).sqrt();
            if dist <= r_out - 3.0 {
                data.extend_from_slice(&[0xFF, 53, 101, 164]); // ARGB: koyu mavi
            } else if dist <= r_out {
                data.extend_from_slice(&[0xFF, 138, 180, 224]);
            } else {
                data.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    vec![ksni::Icon { width: size as i32, height: size as i32, data }]
}

impl ksni::Tray for TrayState {
    fn id(&self) -> String {
        "mebbypass".into()
    }
    fn title(&self) -> String {
        "mebbypass".into()
    }
    fn icon_name(&self) -> String {
        "network-wired".into()
    }
    fn icon_pixmap(&self) -> Vec<ksni::Icon> {
        tray_icon_pixmap()
    }
    fn tool_tip(&self) -> ksni::ToolTip {
        ksni::ToolTip {
            title: "mebbypass".into(),
            description: self.tooltip.clone(),
            ..Default::default()
        }
    }
    fn activate(&mut self, _x: i32, _y: i32) {
        let _ = self.tx.send(UiMsg::Action(TrayAction::Toggle));
    }
    fn menu(&self) -> Vec<ksni::MenuItem<Self>> {
        let tx = self.tx.clone();
        let mk = |label: &str, enabled: bool, action: TrayAction, tx: glib::Sender<UiMsg>| -> ksni::MenuItem<Self> {
            StandardItem {
                label: label.into(),
                enabled,
                activate: Box::new(move |_t: &mut TrayState| {
                    let _ = tx.send(UiMsg::Action(action));
                }),
                ..Default::default()
            }
            .into()
        };
        vec![
            mk("Pencereyi Göster / Gizle", true, TrayAction::Toggle, tx.clone()),
            ksni::MenuItem::Separator,
            mk("Başlat", !self.running, TrayAction::Start, tx.clone()),
            mk("Durdur", self.running, TrayAction::Stop, tx.clone()),
            mk("Teşhis Çalıştır", true, TrayAction::Tani, tx.clone()),
            ksni::MenuItem::Separator,
            mk("Çıkış", true, TrayAction::Quit, tx),
        ]
    }
}

struct UiState {
    window: gtk::Window,
    status_big: gtk::Label,
    status_sub: gtk::Label,
    pill: gtk::Label,
    btn_start: gtk::Button,
    btn_stop: gtk::Button,
    btn_tani: gtk::Button,
    port: gtk::SpinButton,
    chunk: gtk::SpinButton,
    sw_system: gtk::Switch,
    log_view: gtk::TextView,
    log_hint: gtk::Label,
    tx: glib::Sender<UiMsg>,
    rt: tokio::runtime::Handle,
    server: Arc<tokio::sync::Mutex<Option<Server>>>,
    tray: RefCell<Option<ksni::Handle<TrayState>>>,
    ext_pid: Cell<i32>,
    ext_port: Cell<u16>,
    internal_port: Cell<u16>,
    hidden_hinted: Cell<bool>,
    log_offset: Cell<u64>,
}

impl UiState {
    fn internal_running(&self) -> bool {
        self.internal_port.get() != 0
    }
    fn is_running(&self) -> bool {
        self.internal_running() || self.ext_pid.get() != 0
    }
    fn active_port(&self) -> u16 {
        if self.internal_running() {
            self.internal_port.get()
        } else {
            self.ext_port.get()
        }
    }
    fn append(&self, text: &str) {
        let Some(buf) = self.log_view.buffer() else { return };
        buf.insert(&mut buf.end_iter(), text);
        if let Some(mark) = buf.create_mark(None, &buf.end_iter(), false) {
            self.log_view.scroll_to_mark(&mark, 0.0, true, 0.0, 1.0);
            buf.delete_mark(&mark);
        }
    }
    fn update_tray(&self, running: bool) {
        let tooltip = if running {
            format!("mebbypass — ÇALIŞIYOR (port {})", self.active_port())
        } else {
            "mebbypass — durduruldu".to_string()
        };
        if let Some(h) = self.tray.borrow().as_ref() {
            h.update(|t: &mut TrayState| {
                t.running = running;
                t.tooltip = tooltip;
            });
        }
    }
    fn pill_set(&self, running: bool) {
        let sc = self.pill.style_context();
        if running {
            self.pill.set_text("● ÇALIŞIYOR");
            sc.remove_class("mbp-stop");
            sc.add_class("mbp-run");
        } else {
            self.pill.set_text("● KAPALI");
            sc.remove_class("mbp-run");
            sc.add_class("mbp-stop");
        }
    }
    fn set_running(&self, port: u16, sistem: bool, background: bool) {
        self.status_big.set_text("Çalışıyor");
        let mut sub = format!(
            "http://127.0.0.1:{port} · sistem proxy'si {}",
            if sistem { "AÇIK" } else { "KAPALI" }
        );
        if background {
            sub.push_str(" · arka planda");
        }
        self.status_sub.set_text(&sub);
        self.port.set_value(port as f64);
        self.sw_system.set_active(sistem);
        self.pill_set(true);
        self.btn_start.set_sensitive(false);
        self.btn_stop.set_sensitive(true);
        self.port.set_sensitive(false);
        self.chunk.set_sensitive(false);
        self.sw_system.set_sensitive(false);
        self.update_tray(true);
    }
    fn set_stopped(&self, note: &str) {
        self.ext_pid.set(0);
        self.ext_port.set(0);
        self.status_big.set_text("Durduruldu");
        let sub = if note.is_empty() {
            "Başlat'a basın — 8080 doluysa yedek port otomatik seçilir"
        } else {
            note
        };
        self.status_sub.set_text(sub);
        self.pill_set(false);
        self.btn_start.set_sensitive(true);
        self.btn_stop.set_sensitive(false);
        self.port.set_sensitive(true);
        self.chunk.set_sensitive(true);
        self.sw_system.set_sensitive(true);
        self.update_tray(false);
    }
    fn gsettings_on(&self) -> bool {
        std::process::Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).trim().trim_matches('\'').to_string() == "manual")
            .unwrap_or(false)
    }
    fn refresh_external(&self) {
        if self.internal_running() {
            return;
        }
        let (pid, port) = external_running();
        if pid != 0 && (pid != self.ext_pid.get() || port != self.ext_port.get()) {
            self.ext_pid.set(pid);
            self.ext_port.set(port);
            self.set_running(port, self.gsettings_on(), true);
            self.append(&format!(
                "[gui] arka planda çalışan proxy bulundu (PID {pid}, port {port})\n"
            ));
        } else if pid == 0 && self.ext_pid.get() != 0 {
            self.ext_pid.set(0);
            self.ext_port.set(0);
            self.set_stopped("Arka plandaki proxy kapandı");
            self.append("[gui] arka plandaki proxy artık çalışmıyor\n");
        }
    }
    fn poll_log(&self) {
        let path = util::log_file();
        let Ok(mut f) = fs::File::open(&path) else { return };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let mut off = self.log_offset.get();
        if len < off {
            off = 0;
        }
        if f.seek(SeekFrom::Start(off)).is_err() {
            return;
        }
        let mut buf = Vec::new();
        if f.read_to_end(&mut buf).is_ok() {
            self.log_offset.set(off + buf.len() as u64);
            if !buf.is_empty() {
                self.append(&String::from_utf8_lossy(&buf));
            }
        }
    }
    fn show_error(&self, msg: &str) {
        let dlg = gtk::MessageDialog::new(
            Some(&self.window),
            gtk::DialogFlags::empty(),
            gtk::MessageType::Error,
            gtk::ButtonsType::Ok,
            "Hata",
        );
        dlg.set_secondary_text(Some(msg));
        dlg.run();
        dlg.close();
    }
    fn on_start(self: &Rc<Self>) {
        if self.is_running() {
            return;
        }
        self.btn_start.set_sensitive(false);
        let port = self.port.value() as u16;
        let chunk = self.chunk.value() as usize;
        let sistem = self.sw_system.is_active();
        let tx = self.tx.clone();
        let shared = self.server.clone();
        self.rt.spawn(async move {
            let mut srv = Server::new(port, chunk, true, true);
            match srv.start().await {
                Ok(()) => {
                    let real = srv.port;
                    if sistem {
                        let _ = tokio::task::spawn_blocking(move || system::set_system(real, true)).await;
                    }
                    *shared.lock().await = Some(srv);
                    let _ = tx.send(UiMsg::Started { port: real, sistem, fell_back: real != port });
                }
                Err(StartError::AlreadyRunning(pid)) => {
                    let _ = tx.send(UiMsg::AlreadyRunning { pid });
                }
                Err(StartError::Io(e)) => {
                    let _ = tx.send(UiMsg::StartFailed(e));
                }
            }
        });
    }
    fn stop_external_blocking(&self) -> bool {
        let (mut pid, port) = external_running();
        if pid == 0 {
            pid = self.ext_pid.get();
            let p = self.ext_port.get();
            if pid != 0 && port == 0 {
                return self.kill_external(pid, p);
            }
        }
        if pid != 0 {
            return self.kill_external(pid, port);
        }
        false
    }
    fn kill_external(&self, pid: i32, port: u16) -> bool {
        unsafe {
            libc::kill(pid, libc::SIGTERM);
        }
        let deadline = Instant::now() + Duration::from_secs(4);
        while util::pid_alive(pid) && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(100));
        }
        if util::pid_alive(pid) {
            unsafe {
                libc::kill(pid, libc::SIGKILL);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        system::set_system(port, false);
        self.append(&format!("[gui] arka plandaki proxy durduruldu (PID {pid})\n"));
        true
    }
    fn on_stop(self: &Rc<Self>) {
        self.btn_stop.set_sensitive(false);
        if self.internal_running() {
            let tx = self.tx.clone();
            let shared = self.server.clone();
            self.rt.spawn(async move {
                let mut srv = shared.lock().await.take();
                if let Some(s) = srv.as_mut() {
                    let port = s.port;
                    let _ = tokio::task::spawn_blocking(move || system::set_system(port, false)).await;
                    s.stop().await;
                }
                let _ = tx.send(UiMsg::Stopped { note: "Durduruldu — sistem proxy ayarları geri alındı".into() });
            });
        } else {
            let external = self.ext_pid.get() != 0 || external_running().0 != 0;
            if external {
                // Dış sürecin beklemesi GUI'yi kısa süre meşgul edebilir.
                if let Some((pid, port)) = {
                    let (p, po) = external_running();
                    if p != 0 { Some((p, po)) } else { let p = self.ext_pid.get(); if p != 0 { Some((p, self.ext_port.get())) } else { None } }
                } {
                    self.kill_external(pid, port);
                }
                let note = "Durduruldu — arka plandaki proxy durduruldu";
                self.internal_port.set(0);
                self.set_stopped(note);
                self.append("[gui] proxy durduruldu, sistem ayarları geri alındı\n");
            } else {
                self.set_stopped("");
            }
        }
    }
    fn on_tani(self: &Rc<Self>) {
        self.btn_tani.set_sensitive(false);
        self.append("[gui] otomatik teşhis başlıyor (birkaç dakika sürebilir)…\n");
        let tx = self.tx.clone();
        self.rt.spawn(async move {
            let tx2 = tx.clone();
            let path = diagnosis::run_diagnosis(move |s| {
                let _ = tx2.send(UiMsg::TaniProgress(s));
            })
            .await;
            let _ = tx.send(UiMsg::TaniDone(path));
        });
    }
    fn toggle_window(&self) {
        if self.window.is_visible() {
            self.window.hide();
            if let Some(h) = self.tray.borrow().as_ref() {
                let _ = h;
                if !self.hidden_hinted.get() {
                    self.hidden_hinted.set(true);
                    self.append("[gui] pencere gizlendi; mebbypass tepside çalışmaya devam ediyor. Geri açmak: tepsi simgesine tıklayın. Tam çıkış: tepsi menüsü > Çıkış.\n");
                }
            }
        } else {
            self.window.show_all();
            self.window.present();
        }
    }
    fn quit(self: &Rc<Self>) {
        if self.internal_running() {
            let dlg = gtk::MessageDialog::new(
                Some(&self.window),
                gtk::DialogFlags::empty(),
                gtk::MessageType::Question,
                gtk::ButtonsType::None,
                "Proxy arka planda çalışmaya devam etsin mi?",
            );
            dlg.set_secondary_text(Some("Pencere kapatılsa da tepsi simgesiyle yönetebilirsiniz."));
            dlg.add_button("Devam etsin", gtk::ResponseType::Other(1));
            dlg.add_button("Durdur ve çık", gtk::ResponseType::Other(2));
            dlg.add_button("İptal", gtk::ResponseType::Other(3));
            dlg.set_default_response(gtk::ResponseType::Other(1));
            let resp = dlg.run();
            dlg.close();
            let port = self.active_port();
            let chunk = self.chunk.value() as usize;
            let sistem = self.sw_system.is_active();
            if resp == gtk::ResponseType::Other(1) {
                self.rt.block_on(async {
                    let mut srv = self.server.lock().await.take();
                    if let Some(s) = srv.as_mut() {
                        s.stop().await;
                    }
                });
                self.internal_port.set(0);
                match system::spawn_background(port, chunk, sistem) {
                    Ok(pid) => {
                        util::log(&format!("Proxy arka planda sürüyor (PID {pid}, port {port})"));
                    }
                    Err(e) => {
                        // Arka plan açılamadı: proxy'yi bu pencerede sürdür.
                        let mut again = Server::new(port, chunk, true, true);
                        match self.rt.block_on(again.start()) {
                            Ok(()) => {
                                let real = again.port;
                                self.rt.block_on(async {
                                    *self.server.lock().await = Some(again);
                                });
                                self.internal_port.set(real);
                                self.set_running(real, sistem, false);
                                self.show_error(&format!(
                                    "Proxy arka planda başlatılamadı:\n{e}\n\nAyrıntı için log dosyasına bakın."
                                ));
                                return;
                            }
                            Err(_) => {
                                self.set_stopped("Durduruldu — arka planda başlatılamadı");
                            }
                        }
                        self.show_error(&format!(
                            "Proxy arka planda başlatılamadı:\n{e}\n\nAyrıntı için log dosyasına bakın."
                        ));
                        return;
                    }
                }
            } else if resp == gtk::ResponseType::Other(2) {
                let _ = system::set_system(port, false);
                self.rt.block_on(async {
                    let mut srv = self.server.lock().await.take();
                    if let Some(s) = srv.as_mut() {
                        s.stop().await;
                    }
                });
                self.internal_port.set(0);
            } else {
                return;
            }
        }
        gtk::main_quit();
    }
}

fn external_running() -> (i32, u16) {
    let pid = util::read_pid_file();
    let port = util::read_trim(&util::port_file())
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    if pid <= 0 || port == 0 || !util::pid_alive(pid) {
        return (0, 0);
    }
    if let Ok(cmd) = fs::read(format!("/proc/{pid}/cmdline")) {
        if !cmd.is_empty() && !String::from_utf8_lossy(&cmd).to_lowercase().contains("mebbypass") {
            return (0, 0);
        }
    }
    (pid, port)
}

fn handle_msg(st: &Rc<UiState>, msg: UiMsg) -> glib::ControlFlow {
    match msg {
        UiMsg::Log(s) => st.append(&s),
        UiMsg::Action(TrayAction::Toggle) => st.toggle_window(),
        UiMsg::Action(TrayAction::Start) => st.on_start(),
        UiMsg::Action(TrayAction::Stop) => st.on_stop(),
        UiMsg::Action(TrayAction::Tani) => st.on_tani(),
        UiMsg::Action(TrayAction::Quit) => st.quit(),
        UiMsg::Started { port, sistem, fell_back } => {
            st.internal_port.set(port);
            st.ext_pid.set(0);
            st.set_running(port, sistem, false);
            if fell_back {
                st.append(&format!(
                    "[gui] seçilen port dolu; otomatik yedek port kullanılıyor: {port}\n"
                ));
            }
            st.append(&format!("[gui] proxy başlatıldı (port {port})\n"));
        }
        UiMsg::AlreadyRunning { pid } => {
            st.append(&format!(
                "[gui] proxy zaten çalışıyor (PID {pid}); mevcut proxy gösteriliyor\n"
            ));
            st.refresh_external();
            if !st.is_running() {
                st.set_stopped("Başlatılamadı — ayrıntılar için Hata iletisine bakın");
            }
        }
        UiMsg::StartFailed(e) => {
            st.refresh_external();
            if !st.is_running() {
                st.set_stopped("Başlatılamadı — ayrıntılar için Hata iletisine bakın");
            }
            st.show_error(&format!("Başlatılamadı: {e}\n\nTüm aday portlar dolu görünüyor."));
        }
        UiMsg::Stopped { note } => {
            let was_external = st.ext_pid.get() != 0;
            st.internal_port.set(0);
            st.set_stopped(if was_external { note.as_str() } else { "Durduruldu — sistem proxy ayarları geri alındı" });
            st.append("[gui] proxy durduruldu, sistem ayarları geri alındı\n");
        }
        UiMsg::TaniProgress(s) => st.append(&format!("[teşhis] {s}\n")),
        UiMsg::TaniDone(path) => {
            st.btn_tani.set_sensitive(true);
            st.append(&format!("[teşhis] rapor yazıldı: {path}\n"));
            let dlg = gtk::MessageDialog::new(
                Some(&st.window),
                gtk::DialogFlags::empty(),
                gtk::MessageType::Info,
                gtk::ButtonsType::Ok,
                "Teşhis raporu hazır",
            );
            dlg.set_secondary_text(Some(&format!(
                "Rapor masaüstüne yazıldı:\n{path}\n\nBu dosyayı hata bildirirken sohbete geri gönderin."
            )));
            dlg.run();
            dlg.close();
        }
        UiMsg::TaniFailed(e) => {
            st.btn_tani.set_sensitive(true);
            st.show_error(&format!("Teşhis çalıştırılamadı: {e}"));
        }
    }
    glib::ControlFlow::Continue
}

pub fn run() {
    if system::acquire_gui_lock() == false {
        eprintln!("mebbypass arayüzü zaten açık.");
        eprintln!("Açık pencereyi kullanın ya da tepsi simgesine tıklayın.");
        return;
    }
    if gtk::init().is_err() {
        eprintln!("GTK arayüzü kullanılamıyor: ekran açılamadı.");
        system::release_gui_lock();
        return;
    }
    load_css();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio çalışma zamanı");
    let rt_handle = rt.handle().clone();

    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("mebbypass");
    window.set_default_size(580, 500);
    window.set_position(gtk::WindowPosition::Center);

    // Başlık çubuğu
    let header = gtk::HeaderBar::new();
    header.set_show_close_button(true);
    header.set_title(Some("mebbypass"));
    header.set_subtitle(Some("MEB/f@tih bypass proxy"));
    let btn_start = icon_btn("Başlat", "media-playback-start-symbolic");
    let btn_stop = icon_btn("Durdur", "media-playback-stop-symbolic");
    let btn_tani = icon_btn("Teşhis", "system-search-symbolic");
    btn_stop.set_sensitive(false);
    header.pack_start(&btn_start);
    header.pack_start(&btn_stop);
    header.pack_end(&btn_tani);
    window.set_titlebar(Some(&header));

    let outer = gtk::Box::new(Orientation::Vertical, 12);
    outer.set_margin_top(14);
    outer.set_margin_bottom(14);
    outer.set_margin_start(16);
    outer.set_margin_end(16);
    window.add(&outer);

    // Durum kartı
    let card = gtk::Box::new(Orientation::Vertical, 8);
    card.style_context().add_class("mbp-card");
    outer.pack_start(&card, false, false, 0);
    let pill = gtk::Label::new(Some("● KAPALI"));
    pill.style_context().add_class("mbp-pill");
    pill.style_context().add_class("mbp-stop");
    let pill_box = gtk::Box::new(Orientation::Horizontal, 0);
    pill_box.pack_start(&pill, false, false, 0);
    card.pack_start(&pill_box, false, false, 0);
    let status_big = gtk::Label::new(Some("Durduruldu"));
    status_big.style_context().add_class("mbp-big");
    status_big.set_xalign(0.0);
    card.pack_start(&status_big, false, false, 0);
    let status_sub = gtk::Label::new(Some("Başlat'a basın — 8080 doluysa yedek port otomatik seçilir"));
    status_sub.style_context().add_class("mbp-sub");
    status_sub.style_context().add_class("dim-label");
    status_sub.set_xalign(0.0);
    status_sub.set_line_wrap(true);
    card.pack_start(&status_sub, false, false, 0);

    // Ayarlar kartı
    let settings = gtk::Box::new(Orientation::Vertical, 10);
    settings.style_context().add_class("mbp-card");
    outer.pack_start(&settings, false, false, 0);
    let st_title = gtk::Label::new(Some("Ayarlar"));
    st_title.style_context().add_class("mbp-title");
    st_title.set_xalign(0.0);
    settings.pack_start(&st_title, false, false, 0);
    let grid = gtk::Grid::new();
    grid.set_column_spacing(12);
    grid.set_row_spacing(10);
    settings.pack_start(&grid, false, false, 0);
    let l_port = gtk::Label::new(Some("Port"));
    l_port.set_xalign(0.0);
    grid.attach(&l_port, 0, 0, 1, 1);
    let port = gtk::SpinButton::with_range(1024.0, 65535.0, 1.0);
    port.set_value(util::DEFAULT_PORT as f64);
    port.set_width_chars(9);
    grid.attach(&port, 1, 0, 1, 1);
    let l_chunk = gtk::Label::new(Some("Parça boyu (bayt, 0=kapalı)"));
    l_chunk.set_xalign(0.0);
    grid.attach(&l_chunk, 0, 1, 1, 1);
    let chunk = gtk::SpinButton::with_range(0.0, 64.0, 1.0);
    chunk.set_value(8.0);
    grid.attach(&chunk, 1, 1, 1, 1);
    let l_sys = gtk::Label::new(Some("Sistem proxy'sini ayarla"));
    l_sys.set_xalign(0.0);
    l_sys.set_valign(gtk::Align::Center);
    grid.attach(&l_sys, 0, 2, 1, 1);
    let sw_system = gtk::Switch::new();
    sw_system.set_active(true);
    sw_system.set_valign(gtk::Align::Center);
    grid.attach(&sw_system, 1, 2, 1, 1);
    let l_auto = gtk::Label::new(Some("Açılışta otomatik başlat"));
    l_auto.set_xalign(0.0);
    l_auto.set_valign(gtk::Align::Center);
    grid.attach(&l_auto, 0, 3, 1, 1);
    let sw_auto = gtk::Switch::new();
    sw_auto.set_active(system::autostart_enabled());
    sw_auto.set_valign(gtk::Align::Center);
    grid.attach(&sw_auto, 1, 3, 1, 1);

    // Log kartı
    let logcard = gtk::Box::new(Orientation::Vertical, 8);
    logcard.style_context().add_class("mbp-card");
    outer.pack_start(&logcard, true, true, 0);
    let log_head = gtk::Box::new(Orientation::Horizontal, 8);
    let log_title = gtk::Label::new(Some("Canlı Log"));
    log_title.style_context().add_class("mbp-title");
    log_title.set_xalign(0.0);
    log_head.pack_start(&log_title, false, false, 0);
    let log_hint = gtk::Label::new(Some("Pencere kapatınca tepside sürer"));
    log_hint.style_context().add_class("dim-label");
    log_head.pack_start(&log_hint, false, false, 0);
    let clear_btn = gtk::Button::with_label("Temizle");
    log_head.pack_end(&clear_btn, false, false, 0);
    logcard.pack_start(&log_head, false, false, 0);
    let log_view = gtk::TextView::new();
    log_view.set_editable(false);
    log_view.set_wrap_mode(gtk::WrapMode::Word);
    log_view.style_context().add_class("mbp-mono");
    let sw = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
    sw.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    sw.set_shadow_type(gtk::ShadowType::In);
    sw.add(&log_view);
    logcard.pack_start(&sw, true, true, 0);

    let (tx, rx) = glib::MainContext::channel::<UiMsg>(glib::Priority::default());
    let server: Arc<tokio::sync::Mutex<Option<Server>>> = Arc::new(tokio::sync::Mutex::new(None));

    let state = Rc::new(UiState {
        window: window.clone(),
        status_big,
        status_sub,
        pill,
        btn_start: btn_start.clone(),
        btn_stop: btn_stop.clone(),
        btn_tani: btn_tani.clone(),
        port,
        chunk,
        sw_system,
        log_view,
        log_hint: log_hint.clone(),
        tx: tx.clone(),
        rt: rt_handle,
        server,
        tray: RefCell::new(None),
        ext_pid: Cell::new(0),
        ext_port: Cell::new(0),
        internal_port: Cell::new(0),
        hidden_hinted: Cell::new(false),
        log_offset: Cell::new(0),
    });

    // Tepsi (StatusNotifierItem / xapp-sn-watcher)
    let tray_state = TrayState {
        tx: tx.clone(),
        running: false,
        port: 0,
        tooltip: "mebbypass — durduruldu (tık: menü)".into(),
    };
    let svc = ksni::TrayService::new(tray_state);
    let tray_handle = svc.handle();
    svc.spawn();
    *state.tray.borrow_mut() = Some(tray_handle);

    // Düğmeler
    {
        let st = state.clone();
        btn_start.connect_clicked(move |_| st.on_start());
        let st = state.clone();
        btn_stop.connect_clicked(move |_| st.on_stop());
        let st = state.clone();
        btn_tani.connect_clicked(move |_| st.on_tani());
        let st = state.clone();
        clear_btn.connect_clicked(move |_| {
            if let Some(b) = st.log_view.buffer() { b.set_text(""); }
            st.log_offset.set(fs::metadata(util::log_file()).map(|m| m.len()).unwrap_or(0));
        });
        let st = state.clone();
        sw_auto.connect_state_set(move |_sw, active| {
            system::set_autostart(active);
            st.append(&format!(
                "[gui] açılışta otomatik başlat: {}\n",
                if active { "AÇIK" } else { "KAPALI" }
            ));
            glib::Propagation::Proceed
        });
    }

    // Pencere kapatma: tepside gizle
    {
        let st = state.clone();
        window.connect_delete_event(move |_w, _e| {
            st.window.hide();
            if !st.hidden_hinted.get() && st.tray.borrow().is_some() {
                st.hidden_hinted.set(true);
                st.append("[gui] pencere gizlendi; mebbypass tepside çalışmaya devam ediyor. Geri açmak: tepsi simgesine tıklayın. Tam çıkış: tepsi menüsü > Çıkış.\n");
            }
            glib::Propagation::Stop
        });
    }

    state.append("mebbypass arayüzü hazır.\n");

    // Mesaj kanalı
    {
        let st = state.clone();
        rx.attach(None, move |msg| handle_msg(&st, msg));
    }

    // Log izleme (1.5 sn)
    {
        let st = state.clone();
        glib::timeout_add_local(Duration::from_millis(1500), move || {
            st.poll_log();
            glib::ControlFlow::Continue
        });
    }
    // Arka plan proxy tespiti (2 sn)
    {
        let st = state.clone();
        glib::timeout_add_local(Duration::from_millis(2000), move || {
            st.refresh_external();
            glib::ControlFlow::Continue
        });
    }

    state.refresh_external();
    window.show_all();
    gtk::main();
    system::release_gui_lock();
    drop(rt);
}
