# mebbypass sifir sizinti duvari: disariya yalniz kendi VPS aktarimiz,
# isaretli (SO_MARK=1) proxy/guard soketlerinin tunel ve DoH uclari ile
# tahtapilot servisi cikabilir. Kalan tum TCP RST, UDP/ICMP reddedilir.
table inet mebbypass {
  chain out {
    type filter hook output priority 0; policy drop;
    oifname "lo" accept
    ct state established,related accept
    udp sport 68 udp dport 67 accept
    udp sport 67 udp dport 68 accept
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 53 accept
    ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } tcp dport 53 accept
    ip6 daddr fe80::/10 udp dport 53 accept
    udp dport 123 accept
    # Wake-on-LAN: uyandirma paketi yalniz yerel aga (yayin adresi dahil).
    ip daddr { 255.255.255.255, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } udp dport 9 accept
    ip daddr 179.198.221.105 tcp dport 443 accept
    meta mark 1 ip daddr { 8.8.8.8, 8.4.4.4, 1.1.1.1, 1.0.0.1 } tcp dport 443 accept
    meta mark 1 ip daddr { 103.21.244.0/22, 103.22.200.0/22, 103.31.4.0/22, 104.16.0.0/13, 104.24.0.0/14, 108.162.192.0/18, 131.0.72.0/22, 141.101.64.0/18, 162.158.0.0/15, 172.64.0.0/13, 173.245.48.0/20, 188.114.96.0/20, 190.93.240.0/20, 197.234.240.0/22, 198.41.128.0/17 } tcp dport 443 accept
    meta skuid @TP_UID@ ip daddr { 103.21.244.0/22, 103.22.200.0/22, 103.31.4.0/22, 104.16.0.0/13, 104.24.0.0/14, 108.162.192.0/18, 131.0.72.0/22, 141.101.64.0/18, 162.158.0.0/15, 172.64.0.0/13, 173.245.48.0/20, 188.114.96.0/20, 190.93.240.0/20, 197.234.240.0/22, 198.41.128.0/17 } tcp dport 443 accept
    meta nfproto ipv4 meta l4proto tcp reject with tcp reset
    meta nfproto ipv4 reject with icmp type admin-prohibited
    meta nfproto ipv6 reject with icmpv6 type admin-prohibited
  }
}
