//! mebbypass GTK arayüzü ikilisi.
//!
//! Proxy ikilisinden ayrıdır ve dosya yetenekleri (cap_net_admin) taşımaz;
//! GTK ana döngüsü kendi Tokio çalışma zamanını yalnızca gerekli olduğunda
//! açar. Böylece çıkışta iç içe çalışma zamanı paniği oluşmaz.

fn main() {
    mebbypass::tls::ensure_provider();
    mebbypass::gui::run();
}
