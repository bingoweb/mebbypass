//! mebbypass — MEB/f@tih okul ağı filtrelerini aşan yerel HTTP proxy.
//!
//! Katmanlar: DoH DNS + SNI kamufle + ClientHello parçalama + alan adı
//! önleme (yerel sertifika) + şifreli çoklu akışlı uç tüneli.

pub mod dns;
pub mod fronting;
pub mod guard;
pub mod gui;
pub mod proxy;
pub mod sni;
pub mod system;
pub mod tls;
pub mod tunnel;
pub mod update;
pub mod util;
pub mod diagnosis;

pub const VERSION: &str = env!("CARGO_PKG_VERSION");
