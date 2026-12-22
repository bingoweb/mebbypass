#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mebbypass alan adı önleme (fronting) + yerel sertifika katmanı.

MEB ağı bağlantıyı SNI'ya göre kesmek yerine TLS'yi kendisi sonlandırıp
(SSL inceleme, MEB kök sertifikaları) HTTP ``Host`` başlığına bakarak
engelliyor. Bu durumda SNI kamufle işe yaramaz; çünkü engel kararı
``Host`` aşamasında verilir ve CDN'ler uyumsuz SNI'ya hedefi kapsamayan
bir sertifika döndürür.

Bu katman engelli bir alan adı için şunu yapar:

1. Doğrudan bağlantıda MEB engel sayfası (503 + "MEB Erişim Engeli")
   görülürse siteyi "engelli" sayar (sonuç önbelleğe alınır).
2. Ağ geçidinin incelemeden muaf tuttuğu bir SNI (ör. ``api.whatsapp.net``)
   ile hedefin gerçek IP'sine bağlanıp ``Host: <hedef>`` başlığıyla
   isteği dener; gerçek yanıt gelirse bu SNI "ön yüz" olarak seçilir.
3. Tarayıcıya kendi yerel sertifika otoritesiyle (``~/.mebbypass/ca``)
   imzalanmış hedef sertifikası sunar, TLS'yi tarayıcıyla sonlandırır,
   HTTP/1.1 isteklerini ön yüz SNI'sıyla kurulan gerçek TLS bağlantısı
   üzerinden aktarır. Böylece tarayıcıda sertifika uyarısı çıkmaz.

Yalnızca Python standart kitaplığı ve ``openssl`` komutu kullanılır.
"""

import os
import re
import shutil
import socket
import ssl
import subprocess
import threading
import time

STATE_DIR = os.path.join(os.path.expanduser("~"), ".mebbypass")
CA_DIR = os.path.join(STATE_DIR, "ca")
CA_KEY = os.path.join(CA_DIR, "ca.key")
CA_CRT = os.path.join(CA_DIR, "ca.crt")
LEAF_DIR = os.path.join(CA_DIR, "certs")

BUF_SIZE = 65536
PROBE_TIMEOUT = 5.0
DECIDE_TTL = 600.0      # engelli / ön yüzlü sonuç ömrü
DIRECT_TTL = 300.0      # engelli değil sonucu ömrü
IDLE_TIMEOUT = 120.0

# Ağ geçidinin TLS incelemesinden muaf tuttuğu bilinen SNI'lar. Hedef
# sunucu bu SNI'yı kabul edip Host başlığıyla doğru yanıt veriyorsa
# ön yüz olarak kullanılır.
FRONT_SNIS = ["api.whatsapp.net", "whatsapp.com", "wa.me"]

# MEB engel sayfası imzaları (küçük harf karşılaştırma).
_BLOCK_MARKERS = (
    "meb erişim engeli",
    "erişim engellendi",
    "erişim engellenmiştir",
    "erişimi engellenmiştir",
    "erişim engeli",
)

_lock = threading.Lock()
_ca_lock = threading.Lock()
_leaf_lock = threading.Lock()
_decisions = {}     # host -> (karar sözlüğü, son kullanma)
_ctx_cache = {}     # host -> SSLContext (sunucu)


def _log(msg: str) -> None:
    try:
        from . import core
        core.log(msg)
    except Exception:
        pass


def _run(args, timeout=25.0):
    r = subprocess.run(args, capture_output=True, timeout=timeout, text=True)
    if r.returncode != 0:
        raise OSError("openssl başarısız: %s" % (r.stderr or "").strip()[:200])
    return r.stdout


# ------------------------------------------------------------ sertifikalar

def have_openssl() -> bool:
    return shutil.which("openssl") is not None


def ensure_ca() -> bool:
    """Yerel kök sertifikayı (yoksa) üretir. Özel anahtar 0600 olur."""
    with _ca_lock:
        if os.path.exists(CA_KEY) and os.path.exists(CA_CRT):
            return True
        if not have_openssl():
            return False
        try:
            os.makedirs(CA_DIR, mode=0o700, exist_ok=True)
            tmp_key = CA_KEY + ".tmp"
            tmp_crt = CA_CRT + ".tmp"
            _run(["openssl", "ecparam", "-name", "prime256v1", "-genkey",
                  "-noout", "-out", tmp_key])
            _run(["openssl", "req", "-x509", "-new", "-key", tmp_key,
                  "-sha256", "-days", "3650", "-out", tmp_crt,
                  "-subj", "/O=mebbypass/CN=mebbypass Yerel Sertifika Otoritesi",
                  "-addext", "basicConstraints=critical,CA:TRUE,pathlen:0",
                  "-addext", "keyUsage=critical,keyCertSign,cRLSign"])
            os.chmod(tmp_key, 0o600)
            os.replace(tmp_key, CA_KEY)
            os.replace(tmp_crt, CA_CRT)
            _log("yerel sertifika otoritesi oluşturuldu: %s" % CA_CRT)
            return True
        except (OSError, subprocess.SubprocessError) as e:
            _log("yerel sertifika otoritesi oluşturulamadı: %s" % e)
            return False


def leaf_for(host: str):
    """host için CA ile imzalı yaprak sertifika; (crt, key) yolları."""
    import hashlib
    # Host adı dosya adına güvenle çevrilir (sha1).
    base = hashlib.sha1(host.encode("utf-8", "ignore")).hexdigest()
    crt = os.path.join(LEAF_DIR, base + ".crt")
    key = os.path.join(LEAF_DIR, base + ".key")
    with _leaf_lock:
        fresh = (os.path.exists(crt) and os.path.exists(key)
                 and os.path.getmtime(crt) >= os.path.getmtime(CA_CRT))
        if fresh:
            return crt, key
        if not ensure_ca():
            raise OSError("yerel CA yok ve üretilemedi (openssl gerekli)")
        os.makedirs(LEAF_DIR, mode=0o700, exist_ok=True)
        csr = crt + ".csr"
        ext = crt + ".ext"
        try:
            safe_host = host if re.match(r"^[A-Za-z0-9.-]+$", host) else "localhost"
            with open(ext, "w", encoding="ascii") as f:
                f.write("subjectAltName=DNS:%s\n"
                        "basicConstraints=critical,CA:FALSE\n"
                        "keyUsage=critical,digitalSignature,keyEncipherment\n"
                        "extendedKeyUsage=serverAuth\n" % safe_host)
            _run(["openssl", "req", "-new", "-newkey", "ec",
                  "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                  "-keyout", key, "-out", csr, "-subj", "/CN=%s" % safe_host])
            serial = "0x%032x" % int.from_bytes(os.urandom(16), "big")
            _run(["openssl", "x509", "-req", "-in", csr, "-CA", CA_CRT,
                  "-CAkey", CA_KEY, "-set_serial", serial, "-out", crt,
                  "-days", "397", "-sha256", "-extfile", ext])
            os.chmod(key, 0o600)
        except (OSError, subprocess.SubprocessError) as e:
            raise OSError("yaprak sertifika üretilemedi (%s): %s" % (host, e))
        finally:
            for p in (csr, ext):
                try:
                    os.remove(p)
                except OSError:
                    pass
    return crt, key


def server_context(host: str):
    """Tarayıcıya sunulacak TLS bağlamı (ALPN: http/1.1)."""
    with _lock:
        ctx = _ctx_cache.get(host)
    if ctx is not None:
        return ctx
    crt, key = leaf_for(host)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(crt, key)
    try:
        ctx.set_alpn_protocols(["http/1.1"])
    except (AttributeError, NotImplementedError):
        pass
    with _lock:
        _ctx_cache[host] = ctx
    return ctx


def install_trust_if_root() -> bool:
    """Kök isek yerel CA'yı sistem ve Firefox güvenine ekler.

    Kök değilsek hiçbir şey yapmaz (False döner); kurulum betiği aynı
    dosyaları kök olarak yerleştirir.
    """
    try:
        if os.name == "nt" or os.geteuid() != 0:
            return False
    except AttributeError:
        return False
    if not os.path.exists(CA_CRT):
        return False
    try:
        dst = "/usr/local/share/ca-certificates/mebbypass-ca.crt"
        shutil.copyfile(CA_CRT, dst)
        os.chmod(dst, 0o644)
        if shutil.which("update-ca-certificates"):
            subprocess.run(["update-ca-certificates"], capture_output=True,
                           timeout=60)
    except (OSError, subprocess.SubprocessError):
        pass
    policy = ('{"policies":{"Certificates":{"Install":["%s"]}}}\n' % CA_CRT)
    for d in ("/etc/firefox-esr/policies", "/etc/firefox/policies"):
        try:
            os.makedirs(d, exist_ok=True)
            with open(os.path.join(d, "policies.json"), "w",
                      encoding="utf-8") as f:
                f.write(policy)
        except OSError:
            pass
    # Chrome/Chromium NSS deposu (certutil kuruluysa).
    certutil = shutil.which("certutil")
    if certutil:
        for db in _nss_dbs():
            try:
                subprocess.run([certutil, "-d", "sql:" + db, "-A", "-t", "C,,",
                                "-n", "mebbypass", "-i", CA_CRT],
                               capture_output=True, timeout=30)
                _chown_db(db)
            except (OSError, subprocess.SubprocessError):
                pass
    return True


def uninstall_trust_if_root() -> bool:
    """Kök isek yerel CA'nın güven kayıtlarını kaldırır (--geri-al/kaldırma)."""
    try:
        if os.name == "nt" or os.geteuid() != 0:
            return False
    except AttributeError:
        return False
    removed = False
    dst = "/usr/local/share/ca-certificates/mebbypass-ca.crt"
    try:
        if os.path.exists(dst):
            os.remove(dst)
            removed = True
        if removed and shutil.which("update-ca-certificates"):
            subprocess.run(["update-ca-certificates"], capture_output=True,
                           timeout=60)
    except (OSError, subprocess.SubprocessError):
        pass
    for d in ("/etc/firefox-esr/policies", "/etc/firefox/policies"):
        p = os.path.join(d, "policies.json")
        try:
            with open(p, encoding="utf-8", errors="replace") as f:
                if "mebbypass" in f.read():
                    os.remove(p)
                    removed = True
        except OSError:
            pass
    certutil = shutil.which("certutil")
    if certutil:
        for db in _nss_dbs():
            try:
                subprocess.run([certutil, "-d", "sql:" + db, "-D",
                                "-n", "mebbypass"], capture_output=True,
                               timeout=30)
                _chown_db(db)
            except (OSError, subprocess.SubprocessError):
                pass
    return removed


def _chown_db(db: str) -> None:
    """Kök olarak yazılan NSS dosyalarını ev sahibi kullanıcıya verir."""
    parts = os.path.abspath(db).split(os.sep)
    if len(parts) < 3 or parts[1] != "home":
        return
    user = parts[2]
    try:
        os.chown(db, _uid(user), _gid(user))
        for name in os.listdir(db):
            p = os.path.join(db, name)
            try:
                os.chown(p, _uid(user), _gid(user))
            except OSError:
                pass
    except OSError:
        pass


def _uid(name: str) -> int:
    import pwd
    return pwd.getpwnam(name).pw_uid


def _gid(name: str) -> int:
    import pwd
    return pwd.getpwnam(name).pw_gid


def _nss_dbs():
    """Kullanıcı evindeki Chrome NSS depoları (varsa)."""
    out = []
    try:
        for name in os.listdir("/home"):
            db = os.path.join("/home", name, ".pki", "nssdb")
            if os.path.isdir(db):
                out.append(db)
    except OSError:
        pass
    home = os.path.expanduser("~")
    db = os.path.join(home, ".pki", "nssdb")
    if os.path.isdir(db) and db not in out:
        out.append(db)
    return out


# ------------------------------------------------------------- keşif/sınama

def _is_block(status: int, body: bytes) -> bool:
    if status != 503:
        return False
    low = body[:8192].decode("utf-8", "replace").lower()
    return any(m in low for m in _BLOCK_MARKERS)


def _tls_probe(ip: str, sni: str, timeout: float = PROBE_TIMEOUT):
    ctx = ssl.create_default_context()
    raw = socket.create_connection((ip, 443), timeout=timeout)
    try:
        tls = ctx.wrap_socket(raw, server_hostname=sni)
    except Exception:
        try:
            raw.close()
        except OSError:
            pass
        raise
    tls.settimeout(timeout)
    return tls


def _probe_http(tls, host: str):
    req = ("GET / HTTP/1.1\r\n"
           "Host: %s\r\n"
           "User-Agent: Mozilla/5.0 (X11; Linux x86_64) mebbypass\r\n"
           "Accept: */*\r\n"
           "Accept-Encoding: identity\r\n"
           "Connection: close\r\n\r\n" % host).encode("latin1", "replace")
    tls.sendall(req)
    data = b""
    while len(data) < 8192:
        try:
            part = tls.recv(4096)
        except (ssl.SSLError, OSError):
            break
        if not part:
            break
        data += part
        if b"\r\n\r\n" in data and len(data) >= 2048:
            break
    head, _, body = data.partition(b"\r\n\r\n")
    status = 0
    first = head.split(b"\r\n", 1)[0].split(b" ")
    if len(first) >= 2 and first[1].isdigit():
        status = int(first[1])
    return status, body


def _direct_blocked(ip: str, host: str) -> bool:
    try:
        tls = _tls_probe(ip, host)
    except (OSError, ssl.SSLError):
        return False
    try:
        status, body = _probe_http(tls, host)
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            tls.close()
        except OSError:
            pass
    return _is_block(status, body)


def _issuer_text(tls) -> str:
    try:
        cert = tls.getpeercert() or {}
    except (ValueError, ssl.SSLError):
        return ""
    parts = []
    for rdn in cert.get("issuer") or ():
        for key, val in rdn:
            parts.append("%s=%s" % (key, val))
    return " ".join(parts)


def _front_works(ip: str, host: str, sni: str) -> bool:
    try:
        tls = _tls_probe(ip, sni)
    except (OSError, ssl.SSLError):
        return False
    try:
        issuer = _issuer_text(tls)
        if "MEB" in issuer.upper():
            return False  # MEB araya girdi: bu SNI muaf değil
        status, body = _probe_http(tls, host)
    except (OSError, ssl.SSLError):
        return False
    finally:
        try:
            tls.close()
        except OSError:
            pass
    if status in (0, 421):
        return False
    return not _is_block(status, body)


def decide(host: str, ips: list) -> dict:
    """host için yol kararı: {'mode': 'direct'} ya da
    {'mode': 'front', 'sni': ..., 'ip': ...}. Önbellekli ve iş parçacığı
    güvenlidir; hata durumunda her zaman 'direct' döner."""
    if not host or not ips:
        return {"mode": "direct"}
    hl = host.lower()
    if hl in ("localhost",) or hl.endswith(".local") or hl.endswith(".lan"):
        return {"mode": "direct"}
    if all(c.isdigit() or c == "." or c == ":" for c in hl):
        return {"mode": "direct"}
    now = time.time()
    with _lock:
        hit = _decisions.get(host)
    if hit and hit[1] > now:
        return hit[0]
    res = {"mode": "direct"}
    ttl = DIRECT_TTL
    try:
        blocked = any(_direct_blocked(ip, host) for ip in ips[:3])
        if blocked:
            ttl = DECIDE_TTL
            found = False
            for sni in FRONT_SNIS:
                for ip in ips[:3]:
                    if _front_works(ip, host, sni):
                        res = {"mode": "front", "sni": sni, "ip": ip}
                        found = True
                        _log("alan adı önleme: %s engelli -> SNI %s, IP %s"
                             % (host, sni, ip))
                        break
                if found:
                    break
            if not found:
                ttl = 120.0
                res = {"mode": "direct", "blocked": True}
                _log("alan adı önleme: %s engelli, uygun ön yüz SNI yok"
                     % host)
    except Exception as e:  # keşif asla proxy akışını bozmasın
        _log("alan adı önleme keşfi hata (%s): %s" % (host, e))
        res = {"mode": "direct"}
        ttl = 60.0
    with _lock:
        _decisions[host] = (res, now + ttl)
    return res


# ------------------------------------------------------------- HTTP aktarımı

class _Reader:
    """SSL soketi üzerinde tamponlu okuyucu."""

    def __init__(self, sock):
        self.sock = sock
        self.buf = bytearray()

    def read_until(self, marker: bytes, limit: int = 65536) -> bytes:
        while True:
            idx = self.buf.find(marker)
            if idx >= 0:
                end = idx + len(marker)
                data = bytes(self.buf[:end])
                del self.buf[:end]
                return data
            if len(self.buf) > limit:
                raise OSError("başlık çok büyük")
            part = self.sock.recv(BUF_SIZE)
            if not part:
                raise EOFError("bağlantı kapandı")
            self.buf.extend(part)

    def read_exact(self, n: int) -> bytes:
        out = bytearray()
        if self.buf:
            take = min(n, len(self.buf))
            out += self.buf[:take]
            del self.buf[:take]
        while len(out) < n:
            part = self.sock.recv(min(BUF_SIZE, n - len(out)))
            if not part:
                raise EOFError("bağlantı kapandı")
            out += part
        return bytes(out)

    def take_buffered(self) -> bytes:
        data = bytes(self.buf)
        self.buf.clear()
        return data

    def read_some(self, n: int) -> bytes:
        if self.buf:
            take = min(n, len(self.buf))
            data = bytes(self.buf[:take])
            del self.buf[:take]
            return data
        return self.sock.recv(n)


def _open_upstream(ips: list, sni: str, timeout: float = 10.0):
    last = None
    for ip in ips:
        ctx = ssl.create_default_context()
        try:
            ctx.set_alpn_protocols(["http/1.1"])
        except (AttributeError, NotImplementedError):
            pass
        try:
            raw = socket.create_connection((ip, 443), timeout=timeout)
        except OSError as e:
            last = e
            continue
        try:
            tls = ctx.wrap_socket(raw, server_hostname=sni)
            tls.settimeout(None)
            return tls
        except (OSError, ssl.SSLError) as e:
            last = e
            try:
                raw.close()
            except OSError:
                pass
    raise OSError("ön yüz bağlantısı kurulamadı: %s" % last)


def _forward_chunked(reader: _Reader, send) -> None:
    """chunked gövdeyi çerçevesini bozmadan aktarır."""
    while True:
        line = reader.read_until(b"\r\n", 8192)
        send(line)
        size_txt = line.split(b";", 1)[0].strip()
        try:
            size = int(size_txt, 16)
        except ValueError:
            raise OSError("bozuk chunk boyu")
        if size == 0:
            while True:
                tr = reader.read_until(b"\r\n", 8192)
                send(tr)
                if tr == b"\r\n":
                    break
            return
        remaining = size + 2  # veri + CRLF
        while remaining > 0:
            part = reader.read_some(min(BUF_SIZE, remaining))
            if not part:
                raise EOFError("chunk yarıda kaldı")
            send(part)
            remaining -= len(part)


def _relay_body_from_client(reader: _Reader, up, headers: list,
                            chunked: bool, clen: int) -> None:
    if chunked:
        _forward_chunked(reader, up.sendall)
    elif clen > 0:
        remaining = clen
        while remaining > 0:
            part = reader.read_some(min(BUF_SIZE, remaining))
            if not part:
                raise EOFError("istek gövdesi yarıda kaldı")
            up.sendall(part)
            remaining -= len(part)


def _strip_proxy_headers(raw_headers: list) -> list:
    out = []
    for line in raw_headers:
        low = line.lower()
        if low.startswith(b"proxy-connection:") or low.startswith(b"proxy-authorization:"):
            continue
        out.append(line)
    return out


def _parse_header_lines(lines: list):
    """[(ad küçük, değer)] döndürür."""
    out = []
    for line in lines:
        if b":" in line:
            k, v = line.split(b":", 1)
            out.append((k.strip().lower(), v.strip()))
    return out


def _header_get(hdrs, name: bytes, default=None):
    for k, v in hdrs:
        if k == name:
            return v
    return default


def _raw_bridge(client_tls, cbuf: bytes, up, ubuf: bytes) -> None:
    """101/WebSocket gibi yükseltmelerde çift yönlü ham aktarım."""
    if cbuf:
        try:
            up.sendall(cbuf)
        except OSError:
            return
    if ubuf:
        try:
            client_tls.sendall(ubuf)
        except OSError:
            return

    def one_way(src, dst):
        try:
            while True:
                data = src.recv(BUF_SIZE)
                if not data:
                    break
                dst.sendall(data)
        except (OSError, ssl.SSLError):
            pass
        finally:
            try:
                dst.close()
            except OSError:
                pass

    t1 = threading.Thread(target=one_way, args=(client_tls, up), daemon=True)
    t2 = threading.Thread(target=one_way, args=(up, client_tls), daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()


def serve_fronted(client_sock, host: str, ips: list, sni: str) -> None:
    """CONNECT 200 döndükten sonra: tarayıcı TLS'ini yerel sertifikayla
    sonlandır, HTTP/1.1 isteklerini ön yüz SNI'sıyla aktar."""
    try:
        ctx = server_context(host)
    except OSError as e:
        _log("alan adı önleme: sertifika sorunu (%s): %s" % (host, e))
        return
    try:
        client_sock.settimeout(20.0)
        ctls = ctx.wrap_socket(client_sock, server_side=True)
        ctls.settimeout(IDLE_TIMEOUT)
    except (OSError, ssl.SSLError) as e:
        _log("alan adı önleme: tarayıcı TLS'i kurulamadı (%s): %s"
             % (host, e))
        return

    cread = _Reader(ctls)
    up = None
    uread = None
    try:
        while True:
            try:
                head = cread.read_until(b"\r\n\r\n")
            except EOFError:
                break
            lines = head[:-4].split(b"\r\n")
            if not lines or not lines[0]:
                break
            try:
                method, target, version = lines[0].split(b" ", 2)
            except ValueError:
                break
            hdrs = _parse_header_lines(lines[1:])
            keep = _strip_proxy_headers(lines[1:])
            conn_txt = (_header_get(hdrs, b"connection") or b"").lower()
            client_close = (conn_txt.find(b"close") >= 0
                            or (version == b"HTTP/1.0"
                                and conn_txt.find(b"keep-alive") < 0))
            te = (_header_get(hdrs, b"transfer-encoding") or b"").lower()
            req_chunked = b"chunked" in te
            clen_txt = _header_get(hdrs, b"content-length")
            try:
                clen = int(clen_txt) if clen_txt is not None else 0
            except ValueError:
                clen = 0
            expect_cont = ((_header_get(hdrs, b"expect") or b"").lower()
                           .find(b"100-continue") >= 0)
            has_body = req_chunked or clen > 0

            if up is None:
                try:
                    up = _open_upstream(ips, sni)
                    uread = _Reader(up)
                except (OSError, ssl.SSLError) as e:
                    _log("alan adı önleme: üst bağlantı yok (%s): %s"
                         % (host, e))
                    ctls.sendall(b"HTTP/1.1 502 Bad Gateway\r\n"
                                 b"Content-Length: 0\r\nConnection: close\r\n\r\n")
                    break

            req_head = b"\r\n".join([lines[0]] + keep) + b"\r\n\r\n"
            try:
                if expect_cont:
                    up.sendall(req_head)
                    # 100 Continue bekle, istemciye ilet, sonra gövdeyi al.
                    while True:
                        ih = uread.read_until(b"\r\n\r\n")
                        ctls.sendall(ih)
                        first = ih.split(b"\r\n", 1)[0].split(b" ")
                        code = int(first[1]) if len(first) > 1 and first[1].isdigit() else 0
                        if code != 100:
                            break
                    if has_body:
                        _relay_body_from_client(cread, up, keep, req_chunked, clen)
                else:
                    if has_body:
                        up.sendall(req_head)
                        _relay_body_from_client(cread, up, keep, req_chunked, clen)
                    else:
                        up.sendall(req_head)
            except (OSError, ssl.SSLError, EOFError):
                break

            # Yanıt başlıkları (1xx ara yanıtları atlanarak).
            status = 0
            resp_hdrs = []
            while True:
                try:
                    rhead = uread.read_until(b"\r\n\r\n")
                except (EOFError, OSError, ssl.SSLError):
                    status = 0
                    break
                rlines = rhead[:-4].split(b"\r\n")
                first = rlines[0].split(b" ")
                status = int(first[1]) if len(first) > 1 and first[1].isdigit() else 0
                if 100 <= status < 200 and status != 101:
                    ctls.sendall(rhead)
                    continue
                ctls.sendall(rhead)
                resp_hdrs = _parse_header_lines(rlines[1:])
                break
            if status == 0:
                break

            if status == 101:
                _raw_bridge(ctls, cread.take_buffered(), up,
                            uread.take_buffered())
                return

            r_conn = (_header_get(resp_hdrs, b"connection") or b"").lower()
            r_te = (_header_get(resp_hdrs, b"transfer-encoding") or b"").lower()
            r_chunked = b"chunked" in r_te
            r_cl_txt = _header_get(resp_hdrs, b"content-length")
            try:
                r_clen = int(r_cl_txt) if r_cl_txt is not None else None
            except ValueError:
                r_clen = None
            no_body = (method == b"HEAD" or status in (204, 304)
                       or 100 <= status < 200)
            upstream_reusable = True
            try:
                if no_body:
                    pass
                elif r_chunked:
                    _forward_chunked(uread, ctls.sendall)
                elif r_clen is not None:
                    remaining = r_clen
                    while remaining > 0:
                        part = uread.read_some(min(BUF_SIZE, remaining))
                        if not part:
                            raise EOFError("yanıt gövdesi yarıda kaldı")
                        ctls.sendall(part)
                        remaining -= len(part)
                else:
                    # Uzunluk bilinmiyor: bağlantı kapanana dek aktar.
                    upstream_reusable = False
                    while True:
                        part = uread.read_some(BUF_SIZE)
                        if not part:
                            break
                        ctls.sendall(part)
                    client_close = True
            except (OSError, ssl.SSLError, EOFError):
                upstream_reusable = False
                client_close = True

            if b"close" in r_conn or (not no_body and not r_chunked
                                      and r_clen is None):
                upstream_reusable = False
            if not upstream_reusable:
                try:
                    up.close()
                except OSError:
                    pass
                up = None
                uread = None
            if client_close:
                break
    except (OSError, ssl.SSLError):
        pass
    finally:
        for s in (up, ctls):
            if s is not None:
                try:
                    s.close()
                except OSError:
                    pass
