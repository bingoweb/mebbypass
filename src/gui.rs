//! mebbypass GTK3 arayüzü: modern yan menü, durum kartı, tünel/relay
//! ayarları, sıfır sızıntı durumu, canlı günlük ve tepsi.

use std::cell::{Cell, RefCell};
use std::fs;
use std::io::{Read, Seek, SeekFrom};
use std::process::Command;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use gtk::prelude::*;
use gtk::{glib, Orientation};
use ksni::menu::StandardItem;

use crate::diagnosis;
use crate::proxy::{Server, StartError};
use crate::system;
use crate::tunnel;
use crate::util;
use crate::VERSION;

const CSS: &str = r#"
* { font-family: "Inter", "Cantarell", "DejaVu Sans", sans-serif; }

window.mbp-win { background-color: #eef2f7; color: #0f172a; }

.mbp-side {
  background-color: #101827;
  color: #cbd5e1;
  padding: 18px 12px;
  min-width: 190px;
}
.mbp-brand { padding: 4px 8px 18px 8px; }
.mbp-logo {
  background-image: linear-gradient(135deg, #1d4ed8, #0369a1);
  color: #ffffff;
  border-radius: 10px;
  font-weight: 800;
  font-size: 18px;
  padding: 6px 11px;
}
.mbp-brand-title { color: #ffffff; font-weight: 700; font-size: 15px; }
.mbp-brand-sub { color: #94a3b8; font-size: 11px; }
.mbp-nav {
  background: transparent;
  border: none;
  border-radius: 9px;
  box-shadow: none;
  color: #cbd5e1;
  padding: 10px 12px;
  margin: 2px 0;
  font-weight: 600;
  font-size: 13px;
}
.mbp-nav:hover { background-color: rgba(255,255,255,0.07); color: #ffffff; }
.mbp-nav.mbp-nav-active { background-color: #2563eb; color: #ffffff; }
.mbp-ver { color: #94a3b8; font-size: 11px; padding: 8px; }

.mbp-content { padding: 22px 26px; }
.mbp-h1 { font-size: 22px; font-weight: 800; color: #0f172a; }
.mbp-h2 { font-size: 13px; font-weight: 700; color: #0f172a; }
.mbp-muted { color: #475569; font-size: 12px; }
.mbp-card {
  background-color: #ffffff;
  border: 1px solid #dbe3ee;
  border-radius: 14px;
  padding: 16px 18px;
}
.mbp-hero {
  background-image: linear-gradient(135deg, #1d4ed8, #0369a1);
  border-radius: 16px;
  padding: 20px 22px;
  color: #ffffff;
}
.mbp-hero-title { font-size: 26px; font-weight: 800; color: #ffffff; }
.mbp-hero-sub { font-size: 12px; color: #dbeafe; }
.mbp-hero-icon { color: #ffffff; }
.mbp-pill {
  border-radius: 999px;
  padding: 4px 14px;
  font-weight: 700;
  font-size: 12px;
  color: #ffffff;
  background-color: #15803d;
}
.mbp-pill.mbp-pill-off { background-color: rgba(15,23,42,0.55); }
.mbp-btn-primary {
  background-image: linear-gradient(135deg, #1d4ed8, #0369a1);
  color: #ffffff;
  border: none;
  border-radius: 10px;
  padding: 10px 20px;
  font-weight: 700;
  box-shadow: none;
}
.mbp-btn-primary:hover { background-image: linear-gradient(135deg, #1e40af, #075985); }
.mbp-btn-primary:focus, .mbp-btn-ghost:focus, .mbp-nav:focus, .mbp-entry:focus, .mbp-spin:focus { box-shadow: 0 0 0 2px #1d4ed8, 0 0 0 4px #bfdbfe; }
.mbp-btn-primary:disabled { opacity: 0.45; }
.mbp-btn-ghost {
  background-color: #ffffff;
  color: #0f172a;
  border: 1px solid #cbd5e1;
  border-radius: 10px;
  padding: 9px 16px;
  font-weight: 600;
  box-shadow: none;
}
.mbp-btn-ghost:hover { background-color: #f1f5f9; }
.mbp-btn-ghost:disabled { opacity: 0.45; }
.mbp-chip {
  background-color: #ffffff;
  border: 1px solid #dbe3ee;
  border-radius: 12px;
  padding: 12px 14px;
}
.mbp-chip-val { font-size: 18px; font-weight: 800; color: #0f172a; }
.mbp-chip-lbl { font-size: 11px; color: #475569; }
.mbp-row { padding: 9px 0; }
.mbp-relay-row {
  background-color: #f8fafc;
  border: 1px solid #e2e8f0;
  border-radius: 10px;
  padding: 8px 10px;
  margin: 4px 0;
}
.mbp-relay-row label { color: #0f172a; }
.mbp-spin {
  background-color: #ffffff;
  border: 1px solid #cbd5e1;
  border-radius: 9px;
  color: #0f172a;
}
.mbp-spin entry { background-color: #ffffff; color: #0f172a; border: none; }
.mbp-spin button { background-color: #f1f5f9; color: #0f172a; border: none; }
.mbp-row-title { font-weight: 600; font-size: 13px; color: #0f172a; }
.mbp-row-sub { font-size: 11px; color: #475569; }
.mbp-badge {
  border-radius: 999px;
  padding: 3px 12px;
  font-weight: 700;
  font-size: 11px;
  color: #ffffff;
  background-color: #dc2626;
}
.mbp-badge.mbp-badge-ok { background-color: #15803d; }
.mbp-entry {
  border-radius: 9px;
  border: 1px solid #cbd5e1;
  padding: 8px 10px;
  background-color: #ffffff;
  color: #0f172a;
}
.mbp-entry:focus { border-color: #2563eb; }
.mbp-mono {
  font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
  font-size: 11px;
  background-color: #0f172a;
  color: #e2e8f0;
  padding: 12px;
  border-radius: 10px;
}
.mbp-status-ok { color: #15803d; font-weight: 700; font-size: 12px; }
.mbp-status-err { color: #dc2626; font-weight: 700; font-size: 12px; }
"#;

/// Stil yüklenemezse GTK'nın varsayılan teması kullanılabilir kalır. Tanı kaydı
/// tek satırdır ve kullanıcı adı, yol ya da dosya adı içermez.
const CSS_ERROR_NOTE: &str =
    "[gui] stil ayrıştırma hatası: gömülü stil okunamadı, varsayılan tema kullanılıyor";

fn load_css() -> Result<(), String> {
    let prov = gtk::CssProvider::new();
    prov.load_from_data(CSS.as_bytes())
        .map_err(|_| CSS_ERROR_NOTE.to_string())?;
    let screen = gdk::Screen::default().ok_or_else(|| CSS_ERROR_NOTE.to_string())?;
    gtk::StyleContext::add_provider_for_screen(&screen, &prov, gtk::STYLE_PROVIDER_PRIORITY_APPLICATION);
    Ok(())
}

/// Pencere en küçük ölçüsü: 800×600 kullanılabilir alana başlık çubuğuyla sığar.
const MIN_WIN_WIDTH: i32 = 600;
const MIN_WIN_HEIGHT: i32 = 440;
const DEFAULT_WIN_WIDTH: i32 = 960;
const DEFAULT_WIN_HEIGHT: i32 = 660;

/// Varsayılan pencere ölçüsü; ekranın kullanılabilir alanı darsa küçülür.
fn default_window_size() -> (i32, i32) {
    let (mut w, mut h) = (DEFAULT_WIN_WIDTH, DEFAULT_WIN_HEIGHT);
    if let Some(display) = gdk::Display::default() {
        if let Some(monitor) = display.primary_monitor() {
            let area = monitor.workarea();
            w = w.min(area.width() - 40).max(MIN_WIN_WIDTH);
            h = h.min(area.height() - 80).max(MIN_WIN_HEIGHT);
        }
    }
    (w, h)
}

/// Sayfa içeriğini kaydırılabilir kaba alır; dar pencerede ve büyük yazıda
/// içerik taşmak yerine kaydırılır.
fn scroll_page(page: &gtk::Box) -> gtk::ScrolledWindow {
    let sw = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
    sw.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    sw.set_shadow_type(gtk::ShadowType::None);
    sw.set_hexpand(true);
    sw.set_vexpand(true);
    sw.add(page);
    sw
}

fn btn(text: &str, icon: Option<&str>, class: &str) -> gtk::Button {
    let b = gtk::Button::new();
    let bx = gtk::Box::new(Orientation::Horizontal, 7);
    bx.set_halign(gtk::Align::Center);
    if let Some(ic) = icon {
        bx.pack_start(&gtk::Image::from_icon_name(Some(ic), gtk::IconSize::Button), false, false, 0);
    }
    bx.pack_start(&gtk::Label::new(Some(text)), false, false, 0);
    b.add(&bx);
    b.style_context().add_class(class);
    b
}

fn label(text: &str, class: &str) -> gtk::Label {
    let l = gtk::Label::new(Some(text));
    l.style_context().add_class(class);
    l.set_xalign(0.0);
    l
}

fn card(outer: &gtk::Box, margin_bottom: i32) -> gtk::Box {
    let c = gtk::Box::new(Orientation::Vertical, 10);
    c.style_context().add_class("mbp-card");
    c.set_margin_bottom(margin_bottom);
    outer.pack_start(&c, false, false, 0);
    c
}

fn chip(outer: &gtk::Box, title: &str) -> (gtk::Label, gtk::Label) {
    let c = gtk::Box::new(Orientation::Vertical, 2);
    c.style_context().add_class("mbp-chip");
    let val = label("-", "mbp-chip-val");
    let lbl = label(title, "mbp-chip-lbl");
    c.pack_start(&val, false, false, 0);
    c.pack_start(&lbl, false, false, 0);
    outer.pack_start(&c, true, true, 0);
    (val, lbl)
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
    Notice(String),
    Security(SecurityInfo),
}

#[derive(Clone, Copy)]
struct SecurityInfo {
    fw: bool,
    cap: bool,
    ff: bool,
    chrome: bool,
}

struct TrayState {
    tx: glib::Sender<UiMsg>,
    running: bool,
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
                data.extend_from_slice(&[0xFF, 53, 101, 164]);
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
        ksni::ToolTip { title: "mebbypass".into(), description: self.tooltip.clone(), ..Default::default() }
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
    stack: gtk::Stack,
    nav_btns: Vec<(gtk::Button, &'static str)>,
    status_big: gtk::Label,
    status_sub: gtk::Label,
    status_icon: gtk::Image,
    pill: gtk::Label,
    btn_start: gtk::Button,
    btn_stop: gtk::Button,
    btn_tani: gtk::Button,
    chip_port: gtk::Label,
    chip_mode: gtk::Label,
    chip_relay: gtk::Label,
    chip_doh: gtk::Label,
    port: gtk::SpinButton,
    chunk: gtk::SpinButton,
    sw_system: gtk::Switch,
    sw_auto: gtk::Switch,
    sw_all: gtk::Switch,
    relays: RefCell<Vec<String>>,
    relays_box: gtk::Box,
    relay_entry: gtk::Entry,
    relay_status: gtk::Label,
    fw_badge: gtk::Label,
    cap_badge: gtk::Label,
    ff_badge: gtk::Label,
    chrome_badge: gtk::Label,
    fw_note: gtk::Label,
    btn_fw: gtk::Button,
    log_view: gtk::TextView,
    tail_label: gtk::Label,
    tail_lines: RefCell<Vec<String>>,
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

fn firewall_active() -> bool {
    Command::new("systemctl")
        .args(["is-active", "mebbypass-firewall.service"])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "active")
        .unwrap_or(false)
}

fn cap_ok() -> bool {
    for prog in ["/usr/sbin/getcap", "/sbin/getcap", "getcap"] {
        if let Ok(o) = Command::new(prog).arg("/usr/bin/mebbypass").output() {
            return String::from_utf8_lossy(&o.stdout).contains("cap_net_admin");
        }
    }
    false
}

fn ff_policy_ok() -> bool {
    fs::read_to_string("/etc/firefox-esr/policies/policies.json")
        .map(|s| s.contains("media.peerconnection.enabled") && s.contains("\"Enabled\": false"))
        .unwrap_or(false)
}

fn chrome_policy_ok() -> bool {
    [
        "/etc/opt/chrome/policies/managed/mebbypass.json",
        "/etc/chromium/policies/managed/mebbypass.json",
    ]
    .iter()
    .any(|p| {
        fs::read_to_string(p)
            .map(|s| s.contains("disable_non_proxied_udp") && s.contains("QuicAllowed"))
            .unwrap_or(false)
    })
}

fn gather_security() -> SecurityInfo {
    SecurityInfo {
        fw: firewall_active(),
        cap: cap_ok(),
        ff: ff_policy_ok(),
        chrome: chrome_policy_ok(),
    }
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
        for line in text.lines() {
            let t = line.trim();
            if !t.is_empty() {
                let mut tl = self.tail_lines.borrow_mut();
                tl.push(t.to_string());
                let n = tl.len();
                if n > 6 {
                    tl.drain(0..n - 6);
                }
            }
        }
        let joined = self.tail_lines.borrow().join("\n");
        self.tail_label.set_text(&joined);
        let Some(buf) = self.log_view.buffer() else { return };
        buf.insert(&mut buf.end_iter(), text);
        // Günlük görünümü sınırlı tutulur (bellek büyümesin).
        if buf.char_count() > 200_000 {
            let mut start = buf.start_iter();
            let mut end = buf.iter_at_offset(60_000);
            buf.delete(&mut start, &mut end);
        }
        if let Some(mark) = buf.create_mark(None, &buf.end_iter(), false) {
            self.log_view.scroll_to_mark(&mark, 0.0, true, 0.0, 1.0);
            buf.delete_mark(&mark);
        }
    }
    fn show_page(&self, name: &str) {
        self.stack.set_visible_child_name(name);
        for (b, n) in &self.nav_btns {
            let sc = b.style_context();
            if *n == name {
                sc.add_class("mbp-nav-active");
            } else {
                sc.remove_class("mbp-nav-active");
            }
        }
        if name == "sifir" {
            self.update_security();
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
            sc.remove_class("mbp-pill-off");
        } else {
            self.pill.set_text("● DURDURULDU");
            sc.add_class("mbp-pill-off");
        }
    }
    fn update_chips(&self) {
        let n_relay = self.relays.borrow().len();
        self.chip_port.set_text(&self.active_port().to_string());
        self.chip_mode.set_text(if self.sw_all.is_active() { "Gizlilik" } else { "Karma" });
        self.chip_relay.set_text(&n_relay.to_string());
        let st = util::stats();
        let ok = st.get("doh_ok").copied().unwrap_or(0);
        let fail = st.get("doh_fail").copied().unwrap_or(0);
        self.chip_doh.set_text(&format!("{ok}/{fail}"));
    }
    fn set_running(&self, port: u16, sistem: bool, background: bool) {
        self.status_big.set_text("Koruma etkin");
        let mut sub = format!(
            "Proxy 127.0.0.1:{port} adresinde dinliyor · sistem proxy'si {}",
            if sistem { "AÇIK" } else { "KAPALI" }
        );
        if background {
            sub.push_str(" · arka planda");
        }
        self.status_sub.set_text(&sub);
        let _ = self.status_icon.set_icon_name(Some("security-high-symbolic"));
        self.port.set_value(port as f64);
        self.sw_system.set_active(sistem);
        self.pill_set(true);
        self.btn_start.set_sensitive(false);
        self.btn_stop.set_sensitive(true);
        self.port.set_sensitive(false);
        self.chunk.set_sensitive(false);
        self.update_tray(true);
        self.update_chips();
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
        let _ = self.status_icon.set_icon_name(Some("network-offline-symbolic"));
        self.pill_set(false);
        self.btn_start.set_sensitive(true);
        self.btn_stop.set_sensitive(false);
        self.port.set_sensitive(true);
        self.chunk.set_sensitive(true);
        self.update_tray(false);
        self.update_chips();
    }
    fn gsettings_on(&self) -> bool {
        Command::new("gsettings")
            .args(["get", "org.gnome.system.proxy", "mode"])
            .output()
            .map(|o| {
                String::from_utf8_lossy(&o.stdout).trim().trim_matches('\'').to_string() == "manual"
            })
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
            self.append(&format!("[gui] arka planda çalışan proxy bulundu (PID {pid}, port {port})\n"));
        } else if pid == 0 && self.ext_pid.get() != 0 {
            self.ext_pid.set(0);
            self.ext_port.set(0);
            self.set_stopped("Arka plandaki proxy kapandı");
            self.append("[gui] arka plandaki proxy artık çalışmıyor\n");
        }
        self.update_chips();
    }
    fn poll_log(&self) {
        let path = util::log_file();
        let Ok(mut f) = fs::File::open(&path) else { return };
        let len = f.metadata().map(|m| m.len()).unwrap_or(0);
        let mut off = self.log_offset.get();
        if len < off {
            off = 0;
        }
        if len == off {
            return;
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
    /// systemctl/getcap çağrıları GTK iş parçacığını bloklamasın diye arka
    /// planda toplanır; sonuç UiMsg::Security ile arayüze döner.
    fn update_security(&self) {
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let info = gather_security();
            let _ = tx.send(UiMsg::Security(info));
        });
    }
    fn apply_security(&self, info: SecurityInfo) {
        let fw = info.fw;
        set_badge(&self.fw_badge, info.fw);
        set_badge(&self.cap_badge, info.cap);
        set_badge(&self.ff_badge, info.ff);
        set_badge(&self.chrome_badge, info.chrome);
        self.fw_note.set_text(if fw {
            "Etkin: doğrudan internet, QUIC, WebRTC, IPv6 ve keyfi portlar kapalı; yalnız VPS relay ve işaretli tünel soketleri çıkabilir."
        } else {
            "Kapalı: doğrudan bağlantılar serbest. Sıfır sızıntı için duvarı başlatın."
        });
        let txt = if fw { "Duvarı Durdur" } else { "Duvarı Başlat" };
        if let Some(child) = self.btn_fw.child().and_then(|c| c.downcast::<gtk::Box>().ok()) {
            for c in child.children() {
                if let Ok(l) = c.downcast::<gtk::Label>() {
                    l.set_text(txt);
                }
            }
        }
    }
    fn refresh_relays_ui(self: &Rc<Self>) {
        while let Some(child) = self.relays_box.children().last().cloned() {
            self.relays_box.remove(&child);
        }
        let list = self.relays.borrow().clone();
        if list.is_empty() {
            let l = label("Henüz relay ucu yok — Cloudflare Worker tüneli kullanılıyor.", "mbp-muted");
            l.set_margin_top(4);
            l.set_margin_bottom(4);
            self.relays_box.add(&l);
        }
        for url in list {
            let row = gtk::Box::new(Orientation::Horizontal, 10);
            row.style_context().add_class("mbp-relay-row");
            let lbl = label(&url, "mbp-row-title");
            lbl.set_hexpand(true);
            lbl.set_ellipsize(gtk::pango::EllipsizeMode::Middle);
            lbl.set_tooltip_text(Some(&url));
            let rm = btn("Kaldır", Some("list-remove-symbolic"), "mbp-btn-ghost");
            let this = self.clone();
            rm.connect_clicked(move |_| {
                this.relays.borrow_mut().retain(|x| x != &url);
                this.refresh_relays_ui();
                this.relay_status.set_text("Kaydedilmedi — Kaydet'e basın.");
            });
            row.pack_start(&lbl, true, true, 0);
            row.pack_end(&rm, false, false, 0);
            self.relays_box.add(&row);
        }
        // Yeni eklenen satırlar görünür olsun (show_all olmadan gizli kalır).
        self.relays_box.show_all();
        self.update_chips();
    }
    fn refresh_all_settings(self: &Rc<Self>) {
        if let Some(c) = tunnel::ui_conf() {
            self.sw_all.set_active(c.all);
            *self.relays.borrow_mut() = c.relays;
        }
        self.refresh_relays_ui();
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
                let target = {
                    let (p, po) = external_running();
                    if p != 0 {
                        Some((p, po))
                    } else {
                        let p = self.ext_pid.get();
                        if p != 0 { Some((p, self.ext_port.get())) } else { None }
                    }
                };
                if let Some((pid, port)) = target {
                    // Bekleme/sinyal GTK iş parçacığını bloklamaz.
                    let tx = self.tx.clone();
                    self.append(&format!("[gui] arka plandaki proxy durduruluyor (PID {pid})…\n"));
                    std::thread::spawn(move || {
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
                        let _ = tx.send(UiMsg::Stopped {
                            note: "Durduruldu — arka plandaki proxy durduruldu".into(),
                        });
                    });
                } else {
                    let note = "Durduruldu — arka plandaki proxy durduruldu";
                    self.internal_port.set(0);
                    self.set_stopped(note);
                }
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
    fn on_fw_toggle(self: &Rc<Self>) {
        let active = firewall_active();
        let action = if active { "stop" } else { "start" };
        let tx = self.tx.clone();
        std::thread::spawn(move || {
            let res = Command::new("pkexec")
                .args(["systemctl", action, "mebbypass-firewall.service"])
                .output();
            let msg = match res {
                Ok(o) if o.status.success() => format!("Sıfır sızıntı duvarı {}", if active { "durduruldu" } else { "başlatıldı" }),
                Ok(o) => format!(
                    "Duvar değiştirilemedi (yönetici yetkisi gerekli): {}",
                    String::from_utf8_lossy(&o.stderr).trim()
                ),
                Err(e) => format!("pkexec çalıştırılamadı: {e}"),
            };
            let _ = tx.send(UiMsg::Notice(msg));
        });
    }
    fn on_relay_add(self: &Rc<Self>) {
        let url = self.relay_entry.text().trim().to_string();
        if !(url.starts_with("wss://") || url.starts_with("ws://")) {
            self.relay_status.set_text("Geçersiz adres: wss:// ile başlamalı.");
            return;
        }
        if !self.relays.borrow().iter().any(|x| x == &url) {
            self.relays.borrow_mut().push(url);
        }
        self.relay_entry.set_text("");
        self.refresh_relays_ui();
        self.relay_status.set_text("Kaydedilmedi — Kaydet'e basın.");
    }
    fn on_relay_save(self: &Rc<Self>) {
        let all = self.sw_all.is_active();
        let list = self.relays.borrow().clone();
        match tunnel::ui_save(all, &list) {
            Ok(()) => {
                self.relay_status.set_text("Kaydedildi ✓ Yeni bağlantılarda hemen geçerli.");
                self.append(&format!(
                    "[gui] tünel ayarları kaydedildi: {} relay ucu, gizlilik kipi {}\n",
                    list.len(),
                    if all { "açık" } else { "kapalı" }
                ));
            }
            Err(e) => {
                self.relay_status.set_text(&format!("Kaydedilemedi: {e}"));
            }
        }
        self.update_chips();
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
                // Yedek porta otomatik geçiş açık: port dolduysa proxy kendisi seçer.
                match system::spawn_background(port, true, chunk, sistem) {
                    Ok(pid) => {
                        let real = util::read_trim(&util::port_file())
                            .and_then(|s| s.parse::<u16>().ok())
                            .unwrap_or(port);
                        util::log(&format!("Proxy arka planda sürüyor (PID {pid}, port {real})"));
                    }
                    Err(e) => {
                        let _ = system::set_system(port, false);
                        self.set_stopped("Durduruldu — arka planda başlatılamadı");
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

fn set_badge(b: &gtk::Label, ok: bool) {
    let sc = b.style_context();
    if ok {
        b.set_text("AKTİF");
        sc.add_class("mbp-badge-ok");
    } else {
        b.set_text("KAPALI");
        sc.remove_class("mbp-badge-ok");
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
                st.append(&format!("[gui] port doluydu; yedek port kullanılıyor: {port}\n"));
            }
        }
        UiMsg::AlreadyRunning { pid } => {
            st.refresh_external();
            let _ = pid;
        }
        UiMsg::StartFailed(e) => {
            st.set_stopped("Başlatılamadı");
            st.show_error(&format!("Proxy başlatılamadı:\n{e}"));
        }
        UiMsg::Stopped { note } => {
            st.internal_port.set(0);
            st.set_stopped(&note);
        }
        UiMsg::TaniProgress(s) => st.append(&format!("[teşhis] {s}\n")),
        UiMsg::TaniDone(path) => {
            st.btn_tani.set_sensitive(true);
            st.append(&format!("[gui] teşhis raporu: {path}\n"));
        }
        UiMsg::Notice(msg) => {
            st.append(&format!("[gui] {msg}\n"));
            st.update_security();
        }
        UiMsg::Security(info) => st.apply_security(info),
    }
    glib::ControlFlow::Continue
}

struct GenelPage {
    page: gtk::Box,
    status_big: gtk::Label,
    status_sub: gtk::Label,
    status_icon: gtk::Image,
    pill: gtk::Label,
    btn_start: gtk::Button,
    btn_stop: gtk::Button,
    btn_tani: gtk::Button,
    chip_port: gtk::Label,
    chip_mode: gtk::Label,
    chip_relay: gtk::Label,
    chip_doh: gtk::Label,
    tail_label: gtk::Label,
}

fn build_genel_page() -> GenelPage {
    let p_genel = gtk::Box::new(Orientation::Vertical, 0);
    p_genel.style_context().add_class("mbp-content");
    p_genel.pack_start(&label("Genel Bakış", "mbp-h1"), false, false, 0);
    let gsub = label("Proxy durumu, bağlantı sayıları ve hızlı işlemler.", "mbp-muted");
    gsub.set_margin_top(2);
    gsub.set_margin_bottom(14);
    p_genel.pack_start(&gsub, false, false, 0);

    let hero = gtk::Box::new(Orientation::Horizontal, 16);
    hero.style_context().add_class("mbp-hero");
    hero.set_margin_bottom(14);
    let status_icon = gtk::Image::from_icon_name(Some("network-offline-symbolic"), gtk::IconSize::Dialog);
    status_icon.style_context().add_class("mbp-hero-icon");
    hero.pack_start(&status_icon, false, false, 0);
    let hero_txt = gtk::Box::new(Orientation::Vertical, 3);
    hero_txt.set_hexpand(true);
    let top_row = gtk::Box::new(Orientation::Horizontal, 14);
    let status_big = label("Durduruldu", "mbp-hero-title");
    status_big.set_margin_end(4);
    let pill = label("● DURDURULDU", "mbp-pill");
    pill.set_halign(gtk::Align::Center);
    pill.set_valign(gtk::Align::Center);
    pill.style_context().add_class("mbp-pill-off");
    top_row.pack_start(&status_big, false, false, 0);
    top_row.pack_start(&pill, false, false, 0);
    hero_txt.pack_start(&top_row, false, false, 0);
    let status_sub = label("Başlat'a basın — 8080 doluysa yedek port otomatik seçilir", "mbp-hero-sub");
    status_sub.set_line_wrap(true);
    hero_txt.pack_start(&status_sub, false, false, 0);
    hero.pack_start(&hero_txt, true, true, 0);
    p_genel.pack_start(&hero, false, false, 0);

    let actions = gtk::Box::new(Orientation::Horizontal, 10);
    actions.set_margin_bottom(14);
    let btn_start = btn("Başlat", Some("media-playback-start-symbolic"), "mbp-btn-primary");
    let btn_stop = btn("Durdur", Some("media-playback-stop-symbolic"), "mbp-btn-ghost");
    btn_stop.set_sensitive(false);
    let btn_tani = btn("Teşhis Çalıştır", Some("system-search-symbolic"), "mbp-btn-ghost");
    actions.pack_start(&btn_start, false, false, 0);
    actions.pack_start(&btn_stop, false, false, 0);
    actions.pack_end(&btn_tani, false, false, 0);
    p_genel.pack_start(&actions, false, false, 0);

    let chips = gtk::Box::new(Orientation::Horizontal, 12);
    let (chip_port, _) = chip(&chips, "DİNLENEN PORT");
    let (chip_mode, _) = chip(&chips, "TÜNEL KİPİ");
    let (chip_relay, _) = chip(&chips, "RELAY UCU");
    let (chip_doh, _) = chip(&chips, "DoH OK / HATA");
    p_genel.pack_start(&chips, false, false, 0);
    let c_tail = card(&p_genel, 0);
    c_tail.set_margin_top(14);
    c_tail.pack_start(&label("Son Etkinlik", "mbp-h2"), false, false, 0);
    let tail_label = label("Henüz etkinlik yok.", "mbp-mono");
    tail_label.set_line_wrap(true);
    tail_label.set_selectable(true);
    c_tail.pack_start(&tail_label, false, false, 0);

    GenelPage {
        page: p_genel,
        status_big,
        status_sub,
        status_icon,
        pill,
        btn_start,
        btn_stop,
        btn_tani,
        chip_port,
        chip_mode,
        chip_relay,
        chip_doh,
        tail_label,
    }
}

struct TunelPage {
    page: gtk::Box,
    sw_all: gtk::Switch,
    relays_box: gtk::Box,
    relay_entry: gtk::Entry,
    relay_status: gtk::Label,
    btn_add: gtk::Button,
    btn_save: gtk::Button,
    port: gtk::SpinButton,
    chunk: gtk::SpinButton,
    sw_system: gtk::Switch,
    sw_auto: gtk::Switch,
}

fn build_tunel_page() -> TunelPage {
    let p_tunel = gtk::Box::new(Orientation::Vertical, 0);
    p_tunel.style_context().add_class("mbp-content");
    p_tunel.pack_start(&label("Tünel & Relay", "mbp-h1"), false, false, 0);
    let tsub = label("VPS relay uçları, gizlilik kipi ve bağlantı ayarları.", "mbp-muted");
    tsub.set_margin_top(2);
    tsub.set_margin_bottom(14);
    p_tunel.pack_start(&tsub, false, false, 0);

    let c_mode = card(&p_tunel, 12);
    c_mode.pack_start(&label("Gizlilik kipi", "mbp-h2"), false, false, 0);
    let mode_row = gtk::Box::new(Orientation::Horizontal, 10);
    let mode_txt = gtk::Box::new(Orientation::Vertical, 2);
    mode_txt.set_hexpand(true);
    mode_txt.pack_start(&label("Tüm HTTPS trafiği tünelden geçir", "mbp-row-title"), false, false, 0);
    let mode_sub = label(
        "Kapatılırsa yalnızca engelli siteler tünele alınır; açıkken her bağlantı korunur.",
        "mbp-row-sub",
    );
    mode_sub.set_line_wrap(true);
    mode_txt.pack_start(&mode_sub, false, false, 0);
    let sw_all = gtk::Switch::new();
    sw_all.set_valign(gtk::Align::Center);
    mode_row.pack_start(&mode_txt, true, true, 0);
    mode_row.pack_end(&sw_all, false, false, 0);
    c_mode.pack_start(&mode_row, false, false, 0);

    let c_relay = card(&p_tunel, 12);
    c_relay.pack_start(&label("VPS relay uçları", "mbp-h2"), false, false, 0);
    let rsub = label(
        "Cloudflare adresleri bu uçlardan uçtan uca TLS ile aktarılır. Uçlar sırayla denenir; ilk çalışan kullanılır.",
        "mbp-muted",
    );
    rsub.set_line_wrap(true);
    rsub.set_max_width_chars(80);
    c_relay.pack_start(&rsub, false, false, 0);
    let relays_box = gtk::Box::new(Orientation::Vertical, 6);
    c_relay.pack_start(&relays_box, false, false, 0);
    let entry_row = gtk::Box::new(Orientation::Horizontal, 8);
    let relay_entry = gtk::Entry::new();
    relay_entry.style_context().add_class("mbp-entry");
    relay_entry.set_placeholder_text(Some("wss://ornek.taylansoylu.tech/tunel-yolu"));
    relay_entry.set_hexpand(true);
    let btn_add = btn("Ekle", Some("list-add-symbolic"), "mbp-btn-ghost");
    entry_row.pack_start(&relay_entry, true, true, 0);
    entry_row.pack_end(&btn_add, false, false, 0);
    c_relay.pack_start(&entry_row, false, false, 0);
    let save_row = gtk::Box::new(Orientation::Horizontal, 10);
    let relay_status = label("", "mbp-muted");
    relay_status.set_hexpand(true);
    relay_status.set_line_wrap(true);
    let btn_save = btn("Kaydet", Some("document-save-symbolic"), "mbp-btn-primary");
    save_row.pack_start(&relay_status, true, true, 0);
    save_row.pack_end(&btn_save, false, false, 0);
    c_relay.pack_start(&save_row, false, false, 0);

    let c_conn = card(&p_tunel, 0);
    c_conn.pack_start(&label("Bağlantı ayarları", "mbp-h2"), false, false, 0);
    let grid = gtk::Grid::new();
    grid.set_column_spacing(14);
    grid.set_row_spacing(10);
    let port = gtk::SpinButton::with_range(1024.0, 65535.0, 1.0);
    port.set_value(util::DEFAULT_PORT as f64);
    port.set_hexpand(false);
    port.style_context().add_class("mbp-spin");
    let chunk = gtk::SpinButton::with_range(0.0, 64.0, 1.0);
    chunk.set_value(8.0);
    chunk.style_context().add_class("mbp-spin");
    let sw_system = gtk::Switch::new();
    sw_system.set_active(true);
    sw_system.set_halign(gtk::Align::Start);
    let sw_auto = gtk::Switch::new();
    sw_auto.set_active(system::autostart_enabled());
    sw_auto.set_halign(gtk::Align::Start);
    let grid_label = |text: &str| {
        let l = label(text, "mbp-row-title");
        l.set_line_wrap(true);
        l
    };
    grid.attach(&grid_label("Yerel port (doluysa yedek seçilir)"), 0, 0, 1, 1);
    grid.attach(&port, 1, 0, 1, 1);
    grid.attach(&grid_label("ClientHello parça boyu (0 = kapalı)"), 0, 1, 1, 1);
    grid.attach(&chunk, 1, 1, 1, 1);
    grid.attach(&grid_label("Sistem proxy'sini otomatik ayarla"), 0, 2, 1, 1);
    grid.attach(&sw_system, 1, 2, 1, 1);
    grid.attach(&grid_label("Açılışta otomatik başlat"), 0, 3, 1, 1);
    grid.attach(&sw_auto, 1, 3, 1, 1);
    c_conn.pack_start(&grid, false, false, 0);
    let chint = label(
        "Port ve parça boyu bir sonraki başlatmada geçerli olur; relay ve gizlilik kipi kaydedince hemen uygulanır.",
        "mbp-muted",
    );
    chint.set_line_wrap(true);
    c_conn.pack_start(&chint, false, false, 0);

    TunelPage {
        page: p_tunel,
        sw_all,
        relays_box,
        relay_entry,
        relay_status,
        btn_add,
        btn_save,
        port,
        chunk,
        sw_system,
        sw_auto,
    }
}

struct SifirPage {
    page: gtk::Box,
    fw_badge: gtk::Label,
    fw_note: gtk::Label,
    btn_fw: gtk::Button,
    btn_fw_ref: gtk::Button,
    cap_badge: gtk::Label,
    ff_badge: gtk::Label,
    chrome_badge: gtk::Label,
}

fn build_sifir_page() -> SifirPage {
    let p_sifir = gtk::Box::new(Orientation::Vertical, 0);
    p_sifir.style_context().add_class("mbp-content");
    p_sifir.pack_start(&label("Sıfır Sızıntı", "mbp-h1"), false, false, 0);
    let zsub = label("Gerçek IP, DNS, QUIC, WebRTC ve doğrudan bağlantı sızıntılarına karşı katmanlar.", "mbp-muted");
    zsub.set_margin_top(2);
    zsub.set_margin_bottom(14);
    p_sifir.pack_start(&zsub, false, false, 0);

    let c_fw = card(&p_sifir, 12);
    let fw_head = gtk::Box::new(Orientation::Horizontal, 10);
    fw_head.pack_start(&label("Sıfır sızıntı duvarı (kill switch)", "mbp-h2"), true, true, 0);
    let fw_badge = label("KAPALI", "mbp-badge");
    fw_head.pack_end(&fw_badge, false, false, 0);
    c_fw.pack_start(&fw_head, false, false, 0);
    let fw_note = label("", "mbp-muted");
    fw_note.set_line_wrap(true);
    fw_note.set_max_width_chars(85);
    c_fw.pack_start(&fw_note, false, false, 0);
    let fw_row = gtk::Box::new(Orientation::Horizontal, 8);
    let btn_fw = btn("Duvarı Başlat", Some("security-high-symbolic"), "mbp-btn-ghost");
    let btn_fw_ref = btn("Yenile", Some("view-refresh-symbolic"), "mbp-btn-ghost");
    fw_row.pack_start(&btn_fw, false, false, 0);
    fw_row.pack_end(&btn_fw_ref, false, false, 0);
    c_fw.pack_start(&fw_row, false, false, 0);
    let fwhint = label(
        "Duvar, proxy kapansa bile doğrudan interneti kapalı tutar. Açıp kapatmak yönetici (polkit) izni ister.",
        "mbp-muted",
    );
    fwhint.set_line_wrap(true);
    c_fw.pack_start(&fwhint, false, false, 0);

    let c_layers = card(&p_sifir, 0);
    c_layers.pack_start(&label("Koruma katmanları", "mbp-h2"), false, false, 0);
    let mut badges: Vec<gtk::Label> = Vec::new();
    let layers = [
        ("Soket işareti (SO_MARK)", "Tünel ve DoH soketleri işaretli; işaretsiz hiçbir soket Cloudflare/DoH uçlarına çıkamaz."),
        ("Firefox sıfır sızıntı politikası", "WebRTC, TURN, DoH, HTTP/3, DNS/bağlantı ön okuma kapalı; proxy düşünce doğrudan bağlanma yok."),
        ("Chrome sıfır sızıntı politikası", "WebRTC yalnız proxy üzerinden UDP, QUIC kapalı, yerleşik DNS ve DoH kapalı, ağ tahmini kapalı."),
    ];
    for (title, detail) in layers {
        let row = gtk::Box::new(Orientation::Horizontal, 10);
        row.style_context().add_class("mbp-row");
        let txt = gtk::Box::new(Orientation::Vertical, 2);
        txt.set_hexpand(true);
        txt.pack_start(&label(title, "mbp-row-title"), false, false, 0);
        let d = label(detail, "mbp-row-sub");
        d.set_line_wrap(true);
        d.set_max_width_chars(75);
        txt.pack_start(&d, false, false, 0);
        let badge = label("KAPALI", "mbp-badge");
        badge.set_valign(gtk::Align::Center);
        row.pack_start(&txt, true, true, 0);
        row.pack_end(&badge, false, false, 0);
        c_layers.pack_start(&row, false, false, 0);
        badges.push(badge);
    }
    let chrome_badge = badges.pop().expect("chrome rozeti");
    let ff_badge = badges.pop().expect("firefox rozeti");
    let cap_badge = badges.pop().expect("SO_MARK rozeti");
    let blocked = label(
        "Kapalı olan sızıntı yolları: doğrudan HTTP/HTTPS, QUIC/HTTP3 (UDP 443), WebRTC/STUN/TURN, IPv6, keyfi portlar, işaretsiz DoH.",
        "mbp-muted",
    );
    blocked.set_line_wrap(true);
    blocked.set_margin_top(6);
    c_layers.pack_start(&blocked, false, false, 0);

    SifirPage {
        page: p_sifir,
        fw_badge,
        fw_note,
        btn_fw,
        btn_fw_ref,
        cap_badge,
        ff_badge,
        chrome_badge,
    }
}

struct GunlukPage {
    page: gtk::Box,
    log_view: gtk::TextView,
    clear_btn: gtk::Button,
}

fn build_gunluk_page() -> GunlukPage {
    let p_log = gtk::Box::new(Orientation::Vertical, 0);
    p_log.style_context().add_class("mbp-content");
    p_log.pack_start(&label("Günlük", "mbp-h1"), false, false, 0);
    let lsub = label("Proxy'nin canlı günlüğü — hangi site hangi yoldan (relay/tünel) gitti.", "mbp-muted");
    lsub.set_margin_top(2);
    lsub.set_margin_bottom(14);
    p_log.pack_start(&lsub, false, false, 0);
    let c_log = gtk::Box::new(Orientation::Vertical, 10);
    c_log.style_context().add_class("mbp-card");
    c_log.set_vexpand(true);
    p_log.pack_start(&c_log, true, true, 0);
    let log_view = gtk::TextView::new();
    log_view.set_editable(false);
    log_view.set_wrap_mode(gtk::WrapMode::Word);
    log_view.set_monospace(true);
    log_view.style_context().add_class("mbp-mono");
    let sw = gtk::ScrolledWindow::new(gtk::Adjustment::NONE, gtk::Adjustment::NONE);
    sw.set_policy(gtk::PolicyType::Automatic, gtk::PolicyType::Automatic);
    sw.set_shadow_type(gtk::ShadowType::None);
    sw.set_min_content_height(220);
    sw.add(&log_view);
    c_log.pack_start(&sw, true, true, 0);
    let log_hint = label("Pencere kapatınca tepside sürer", "mbp-muted");
    let clear_btn = btn("Temizle", Some("edit-clear-symbolic"), "mbp-btn-ghost");
    let log_btns = gtk::Box::new(Orientation::Horizontal, 8);
    log_hint.set_hexpand(true);
    log_btns.pack_start(&log_hint, true, true, 0);
    log_btns.pack_end(&clear_btn, false, false, 0);
    c_log.pack_start(&log_btns, false, false, 0);

    GunlukPage {
        page: p_log,
        log_view,
        clear_btn,
    }
}

fn build_sidebar() -> (gtk::Box, Vec<(gtk::Button, &'static str)>) {
    let side = gtk::Box::new(Orientation::Vertical, 2);
    side.style_context().add_class("mbp-side");

    let brand = gtk::Box::new(Orientation::Horizontal, 10);
    brand.style_context().add_class("mbp-brand");
    let logo = label("M", "mbp-logo");
    brand.pack_start(&logo, false, false, 0);
    let brand_txt = gtk::Box::new(Orientation::Vertical, 0);
    brand_txt.pack_start(&label("mebbypass", "mbp-brand-title"), false, false, 0);
    brand_txt.pack_start(&label("gizli tünel proxy", "mbp-brand-sub"), false, false, 0);
    brand.pack_start(&brand_txt, false, false, 0);
    side.pack_start(&brand, false, false, 0);

    let mut nav_btns: Vec<(gtk::Button, &'static str)> = Vec::new();
    for (icon, text, name) in [
        ("go-home-symbolic", "Genel Bakış", "genel"),
        ("network-transmit-receive-symbolic", "Tünel & Relay", "tunel"),
        ("security-high-symbolic", "Sıfır Sızıntı", "sifir"),
        ("utilities-terminal-symbolic", "Günlük", "gunluk"),
    ] {
        let b = gtk::Button::new();
        let bx = gtk::Box::new(Orientation::Horizontal, 10);
        bx.pack_start(&gtk::Image::from_icon_name(Some(icon), gtk::IconSize::Menu), false, false, 0);
        bx.pack_start(&gtk::Label::new(Some(text)), false, false, 0);
        b.add(&bx);
        b.style_context().add_class("mbp-nav");
        b.set_relief(gtk::ReliefStyle::None);
        nav_btns.push((b.clone(), name));
        side.pack_start(&b, false, false, 0);
    }
    let spacer = gtk::Box::new(Orientation::Vertical, 0);
    spacer.set_vexpand(true);
    side.pack_end(&spacer, true, true, 0);
    side.pack_end(&label(&format!("v{VERSION} · taylansoylu.tech"), "mbp-ver"), false, false, 0);
    (side, nav_btns)
}

pub fn run() {
    if !system::acquire_gui_lock() {
        eprintln!("mebbypass arayüzü zaten açık.");
        eprintln!("Açık pencereyi kullanın ya da tepsi simgesine tıklayın.");
        return;
    }
    if gtk::init().is_err() {
        eprintln!("GTK arayüzü kullanılamıyor: ekran açılamadı.");
        system::release_gui_lock();
        return;
    }
    let css_note = load_css().err();

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("tokio çalışma zamanı");
    let rt_handle = rt.handle().clone();

    let window = gtk::Window::new(gtk::WindowType::Toplevel);
    window.set_title("mebbypass");
    let (win_w, win_h) = default_window_size();
    window.set_default_size(win_w, win_h);
    window.set_size_request(MIN_WIN_WIDTH, MIN_WIN_HEIGHT);
    window.set_position(gtk::WindowPosition::Center);
    window.style_context().add_class("mbp-win");

    let header = gtk::HeaderBar::new();
    header.set_show_close_button(true);
    header.set_title(Some("mebbypass"));
    header.set_subtitle(Some("MEB bypass proxy"));
    window.set_titlebar(Some(&header));

    let root = gtk::Box::new(Orientation::Horizontal, 0);
    window.add(&root);

    let (side, nav_btns) = build_sidebar();
    root.pack_start(&side, false, false, 0);

    let stack = gtk::Stack::new();
    stack.set_hexpand(true);
    stack.set_vexpand(true);
    stack.set_transition_type(gtk::StackTransitionType::Crossfade);
    stack.set_transition_duration(160);

    let genel = build_genel_page();
    stack.add_named(&scroll_page(&genel.page), "genel");
    let tunel = build_tunel_page();
    stack.add_named(&scroll_page(&tunel.page), "tunel");
    let sifir = build_sifir_page();
    stack.add_named(&scroll_page(&sifir.page), "sifir");
    let gunluk = build_gunluk_page();
    stack.add_named(&scroll_page(&gunluk.page), "gunluk");

    root.pack_start(&stack, true, true, 0);

    #[allow(deprecated)]
    let (tx, rx) = glib::MainContext::channel::<UiMsg>(glib::Priority::default());
    let server: Arc<tokio::sync::Mutex<Option<Server>>> = Arc::new(tokio::sync::Mutex::new(None));

    let state = Rc::new(UiState {
        window: window.clone(),
        stack,
        nav_btns,
        status_big: genel.status_big.clone(),
        status_sub: genel.status_sub.clone(),
        status_icon: genel.status_icon.clone(),
        pill: genel.pill.clone(),
        btn_start: genel.btn_start.clone(),
        btn_stop: genel.btn_stop.clone(),
        btn_tani: genel.btn_tani.clone(),
        chip_port: genel.chip_port.clone(),
        chip_mode: genel.chip_mode.clone(),
        chip_relay: genel.chip_relay.clone(),
        chip_doh: genel.chip_doh.clone(),
        port: tunel.port.clone(),
        chunk: tunel.chunk.clone(),
        sw_system: tunel.sw_system.clone(),
        sw_auto: tunel.sw_auto.clone(),
        sw_all: tunel.sw_all.clone(),
        relays: RefCell::new(Vec::new()),
        relays_box: tunel.relays_box.clone(),
        relay_entry: tunel.relay_entry.clone(),
        relay_status: tunel.relay_status.clone(),
        fw_badge: sifir.fw_badge.clone(),
        cap_badge: sifir.cap_badge.clone(),
        ff_badge: sifir.ff_badge.clone(),
        chrome_badge: sifir.chrome_badge.clone(),
        fw_note: sifir.fw_note.clone(),
        btn_fw: sifir.btn_fw.clone(),
        log_view: gunluk.log_view.clone(),
        tail_label: genel.tail_label.clone(),
        tail_lines: RefCell::new(Vec::new()),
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

    // Yan menü tıklamaları
    for (b, name) in &state.nav_btns {
        let st = state.clone();
        let name = *name;
        b.connect_clicked(move |_| st.show_page(name));
    }
    // Tepsi
    let tray_state = TrayState {
        tx: tx.clone(),
        running: false,
        tooltip: "mebbypass — durduruldu (tık: menü)".into(),
    };
    let svc = ksni::TrayService::new(tray_state);
    let tray_handle = svc.handle();
    svc.spawn();
    *state.tray.borrow_mut() = Some(tray_handle);

    // Düğmeler ve anahtarlar
    {
        let st = state.clone();
        genel.btn_start.connect_clicked(move |_| st.on_start());
        let st = state.clone();
        genel.btn_stop.connect_clicked(move |_| st.on_stop());
        let st = state.clone();
        genel.btn_tani.connect_clicked(move |_| st.on_tani());
        let st = state.clone();
        gunluk.clear_btn.connect_clicked(move |_| {
            if let Some(b) = st.log_view.buffer() {
                b.set_text("");
            }
            st.tail_lines.borrow_mut().clear();
            st.tail_label.set_text("");
            st.log_offset.set(fs::metadata(util::log_file()).map(|m| m.len()).unwrap_or(0));
        });
        let st = state.clone();
        state.sw_auto.connect_state_set(move |_sw, active| {
            // systemctl çağrısı GTK iş parçacığını bloklamaz.
            let tx = st.tx.clone();
            std::thread::spawn(move || {
                system::set_autostart(active);
                let _ = tx.send(UiMsg::Log(format!(
                    "[gui] açılışta otomatik başlat: {}\n",
                    if active { "AÇIK" } else { "KAPALI" }
                )));
            });
            glib::Propagation::Proceed
        });
        let st = state.clone();
        tunel.btn_add.connect_clicked(move |_| st.on_relay_add());
        let st = state.clone();
        let entry = state.relay_entry.clone();
        entry.connect_activate(move |_| st.on_relay_add());
        let st = state.clone();
        tunel.btn_save.connect_clicked(move |_| st.on_relay_save());
        let st = state.clone();
        state.btn_fw.connect_clicked(move |_| st.on_fw_toggle());
        let st = state.clone();
        sifir.btn_fw_ref.connect_clicked(move |_| st.update_security());
        let st = state.clone();
        state.sw_all.connect_state_set(move |_sw, _active| {
            st.relay_status.set_text("Kaydedilmedi — Kaydet'e basın.");
            glib::Propagation::Proceed
        });
    }

    // Pencere kapatma → tepsiye gizle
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

    state.refresh_all_settings();
    state.relay_status.set_text("");
    state.update_security();
    if let Some(note) = &css_note {
        state.append(&format!("{note}\n"));
        eprintln!("{note}");
    }
    state.append("mebbypass arayüzü hazır.\n");

    {
        let st = state.clone();
        rx.attach(None, move |msg| handle_msg(&st, msg));
    }
    // Log izleme
    {
        let st = state.clone();
        glib::timeout_add_local(Duration::from_millis(1200), move || {
            st.poll_log();
            glib::ControlFlow::Continue
        });
    }
    // Arka plan proxy tespiti + sayaç tazeleme
    {
        let st = state.clone();
        glib::timeout_add_local(Duration::from_millis(2000), move || {
            st.refresh_external();
            glib::ControlFlow::Continue
        });
    }
    // Sıfır sızıntı durumu tazeleme
    {
        let st = state.clone();
        glib::timeout_add_local(Duration::from_millis(4000), move || {
            if st.stack.visible_child_name().as_deref() == Some("sifir") {
                st.update_security();
            }
            glib::ControlFlow::Continue
        });
    }

    state.refresh_external();
    window.show_all();
    state.show_page("genel");
    if let Ok(p) = std::env::var("MEBBYPASS_GUI_PAGE") {
        if ["genel", "tunel", "sifir", "gunluk"].contains(&p.as_str()) {
            state.show_page(&p);
        }
    }
    gtk::main();
    system::release_gui_lock();
    drop(rt);
}

#[cfg(test)]
mod tests {
    use super::*;

    const WHITE: [f64; 3] = [255.0, 255.0, 255.0];

    fn block(selector: &str) -> &'static str {
        let key = format!("{selector} {{");
        let start = CSS.find(&key).unwrap_or_else(|| panic!("seçici yok: {selector}")) + key.len();
        let end = CSS[start..].find('}').unwrap() + start;
        &CSS[start..end]
    }

    fn prop(selector: &str, name: &str) -> &'static str {
        let prefix = format!("{name}:");
        block(selector)
            .split(';')
            .filter_map(|seg| seg.trim().strip_prefix(&prefix))
            .next()
            .unwrap_or_else(|| panic!("{selector} içinde {name} yok"))
            .trim()
    }

    fn hexes(value: &str) -> Vec<[f64; 3]> {
        value
            .split(|c: char| !(c == '#' || c.is_ascii_hexdigit()))
            .filter(|t| t.len() == 7 && t.starts_with('#'))
            .map(|t| {
                let p = |i: usize| u8::from_str_radix(&t[i..i + 2], 16).unwrap() as f64;
                [p(1), p(3), p(5)]
            })
            .collect()
    }

    fn rgb(selector: &str, property: &str) -> [f64; 3] {
        let v = hexes(prop(selector, property));
        assert_eq!(v.len(), 1, "{selector} {property} tek renk olmalı");
        v[0]
    }

    fn gradient_stops(selector: &str) -> Vec<[f64; 3]> {
        let v = hexes(prop(selector, "background-image"));
        assert!(v.len() >= 2, "{selector} iki duraklı degrade olmalı");
        v
    }

    fn parse_rgba(value: &str) -> ([f64; 3], f64) {
        let inner = value.trim().trim_start_matches("rgba(").trim_end_matches(')');
        let p: Vec<f64> = inner.split(',').map(|x| x.trim().parse().unwrap()).collect();
        ([p[0], p[1], p[2]], p[3])
    }

    fn linear(c: f64) -> f64 {
        let s = c / 255.0;
        if s <= 0.03928 {
            s / 12.92
        } else {
            ((s + 0.055) / 1.055).powf(2.4)
        }
    }

    fn luminance(c: [f64; 3]) -> f64 {
        0.2126 * linear(c[0]) + 0.7152 * linear(c[1]) + 0.0722 * linear(c[2])
    }

    fn ratio(a: [f64; 3], b: [f64; 3]) -> f64 {
        let (la, lb) = (luminance(a), luminance(b));
        (la.max(lb) + 0.05) / (la.min(lb) + 0.05)
    }

    fn blend(fg: [f64; 3], bg: [f64; 3], alpha: f64) -> [f64; 3] {
        [0, 1, 2].map(|i| fg[i] * alpha + bg[i] * (1.0 - alpha))
    }

    // ---- K04: WCAG 2.2 AA metin kontrastı (normal metin >= 4.5:1) ----

    #[test]
    fn version_text_contrast_on_sidebar() {
        let r = ratio(rgb(".mbp-ver", "color"), rgb(".mbp-side", "background-color"));
        assert!(r >= 4.5, ".mbp-ver / .mbp-side kontrastı {r:.2} < 4.5");
        let r = ratio(rgb(".mbp-brand-sub", "color"), rgb(".mbp-side", "background-color"));
        assert!(r >= 4.5, ".mbp-brand-sub / .mbp-side kontrastı {r:.2} < 4.5");
    }

    #[test]
    fn pill_contrast_active_and_off() {
        let fg = rgb(".mbp-pill", "color");
        let active = ratio(fg, rgb(".mbp-pill", "background-color"));
        assert!(active >= 4.5, "etkin durum etiketi kontrastı {active:.2} < 4.5");
        let (bg, alpha) = parse_rgba(prop(".mbp-pill.mbp-pill-off", "background-color"));
        for stop in gradient_stops(".mbp-hero") {
            let r = ratio(fg, blend(bg, stop, alpha));
            assert!(r >= 4.5, "durmuş durum etiketi degrade ucunda {r:.2} < 4.5");
        }
    }

    #[test]
    fn secondary_texts_reach_threshold_on_real_backgrounds() {
        let window = rgb(".mbp-win", "background-color");
        let card = rgb(".mbp-card", "background-color");
        let relay = rgb(".mbp-relay-row", "background-color");
        for sel in [".mbp-muted", ".mbp-chip-lbl", ".mbp-row-sub"] {
            let fg = rgb(sel, "color");
            for (name, bg) in [("pencere", window), ("kart", card), ("beyaz", WHITE), ("relay satırı", relay)] {
                let r = ratio(fg, bg);
                assert!(r >= 4.5, "{sel} / {name} kontrastı {r:.2} < 4.5");
            }
        }
    }

    #[test]
    fn status_badges_and_labels_reach_threshold() {
        let r = ratio(rgb(".mbp-status-ok", "color"), WHITE);
        assert!(r >= 4.5, "başarı etiketi kontrastı {r:.2} < 4.5");
        let r = ratio(rgb(".mbp-status-err", "color"), WHITE);
        assert!(r >= 4.5, "hata etiketi kontrastı {r:.2} < 4.5");
        let badge_fg = rgb(".mbp-badge", "color");
        let r = ratio(badge_fg, rgb(".mbp-badge", "background-color"));
        assert!(r >= 4.5, "kapalı rozeti kontrastı {r:.2} < 4.5");
        let r = ratio(badge_fg, rgb(".mbp-badge.mbp-badge-ok", "background-color"));
        assert!(r >= 4.5, "açık rozeti kontrastı {r:.2} < 4.5");
        let r = ratio(
            rgb(".mbp-nav.mbp-nav-active", "color"),
            rgb(".mbp-nav.mbp-nav-active", "background-color"),
        );
        assert!(r >= 4.5, "etkin menü kontrastı {r:.2} < 4.5");
    }

    #[test]
    fn hero_buttons_and_logo_reach_threshold() {
        let hero_sub = rgb(".mbp-hero-sub", "color");
        let hero_title = rgb(".mbp-hero-title", "color");
        for stop in gradient_stops(".mbp-hero") {
            let r = ratio(hero_title, stop);
            assert!(r >= 4.5, "hero başlığı degrade ucunda {r:.2} < 4.5");
            let r = ratio(hero_sub, stop);
            assert!(r >= 4.5, "hero alt yazısı degrade ucunda {r:.2} < 4.5");
        }
        let btn_fg = rgb(".mbp-btn-primary", "color");
        for sel in [".mbp-btn-primary", ".mbp-btn-primary:hover"] {
            for stop in gradient_stops(sel) {
                let r = ratio(btn_fg, stop);
                assert!(r >= 4.5, "{sel} degrade ucunda {r:.2} < 4.5");
            }
        }
        let logo_fg = rgb(".mbp-logo", "color");
        for stop in gradient_stops(".mbp-logo") {
            let r = ratio(logo_fg, stop);
            assert!(r >= 4.5, "logo degrade ucunda {r:.2} < 4.5");
        }
    }

    // ---- K05: pencere en küçük ölçüsü 800×600 kullanılabilir alana sığar ----

    #[test]
    fn window_minimum_fits_small_screen() {
        assert!(MIN_WIN_WIDTH + 40 <= 800, "en küçük genişlik 800 px ekrana sığmalı");
        assert!(MIN_WIN_HEIGHT + 100 <= 600, "en küçük yükseklik başlık çubuğuyla 600 px ekrana sığmalı");
        assert!(MIN_WIN_WIDTH <= DEFAULT_WIN_WIDTH && MIN_WIN_HEIGHT <= DEFAULT_WIN_HEIGHT);
        let side_min: i32 = prop(".mbp-side", "min-width").trim_end_matches("px").parse().unwrap();
        assert!(side_min <= 200, "yan menü dar ekranda yer bırakmalı");
    }

    // ---- K06: stil hatası tek ve kişisel veri içermeyen tanı kaydı ----

    #[test]
    fn css_error_note_is_single_sanitized_line() {
        assert_eq!(CSS_ERROR_NOTE.lines().count(), 1);
        assert!(!CSS_ERROR_NOTE.contains('"'));
        for forbidden in ["/", "\\", "~", "tayla", "home", "C:", ".css"] {
            assert!(
                !CSS_ERROR_NOTE.to_lowercase().contains(&forbidden.to_lowercase()),
                "tanı kaydı kişisel veri ya da yol içermemeli: {forbidden}"
            );
        }
        assert!(CSS_ERROR_NOTE.contains("stil"));
        assert!(CSS_ERROR_NOTE.contains("varsayılan tema"));
    }
}
