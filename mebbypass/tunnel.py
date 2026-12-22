#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mebbypass şifreli tünel istemcisi: engelli siteleri ve (gizlilik kipi
açıksa) tüm HTTPS/HTTP trafiğini izinli bir Cloudflare Worker ucu
(``mebbypass-edge``) üzerinden WebSocket ile aktarır.

Okul ağı geçidi TLS'yi kendisi sonlandırıp (MEB-CERT-DSL) HTTP Host
başlığına bakıyor; ``workers.dev`` bağlantıları da araya girilerek
çözülüyor. Bu yüzden tünel yükü paylaşılan anahtardan türetilen
ChaCha20 akış şifresiyle şifrelenir: hedef alan adı ve bağlantı içeriği
araya giren cihaza görünmez, yalnızca ``workers.dev`` adresine giden
opak bir WebSocket görülür. TLS uçtan uca tarayıcı ile site arasında
kalır (sertifika değişmez).

Yapılandırma: ``~/.mebbypass/tunnel.json`` ->
``{"url": "wss://.../tunnel", "token": "...", "all": true}``
(eski biçim ``"url": "wss://.../tunnel?k=TOKEN"`` de okunur).
``all`` varsayılan ``true``: tüm trafik tünelden geçer; ``false`` ise
yalnızca engelli ve ön yüz SNI'sı bulunamayan alan adları geçer.
Dosya yoksa tünel kapalıdır. Yalnızca Python standart kitaplığı kullanılır.
"""

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import threading
import urllib.parse

STATE_DIR = os.path.join(os.path.expanduser("~"), ".mebbypass")
CONF_FILE = os.path.join(STATE_DIR, "tunnel.json")
ENV_URL = "MEBBYPASS_TUNNEL_URL"
BUF_SIZE = 65536
CONNECT_TIMEOUT = 10.0
_MASK = 0xFFFFFFFF


def _log(msg: str) -> None:
    try:
        from . import core
        core.log(msg)
    except Exception:
        pass


def _load_conf() -> dict:
    env = os.environ.get(ENV_URL)
    if env:
        return {"url": env}
    if not os.path.exists(CONF_FILE):
        return {}
    try:
        with open(CONF_FILE, encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _parse_conf():
    """(host, port, path, secure, token, all_flag) döndürür."""
    cfg = _load_conf()
    url = cfg.get("url") or ""
    if not url:
        raise OSError("tünel yapılandırılmamış")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("ws", "wss", "http", "https") or not u.hostname:
        raise OSError("tünel adresi geçersiz")
    secure = u.scheme in ("wss", "https")
    port = u.port or (443 if secure else 80)
    q = urllib.parse.parse_qs(u.query)
    token = cfg.get("token") or (q.get("k") or [""])[0]
    all_flag = cfg.get("all", True)
    return u.hostname, port, (u.path or "/tunnel"), secure, token, bool(all_flag)


def available() -> bool:
    """Tünel yapılandırılmış mı?"""
    try:
        _parse_conf()
        return True
    except OSError:
        return False


def all_enabled() -> bool:
    """Gizlilik kipi: tüm trafik tünelden mi geçsin?"""
    try:
        return _parse_conf()[5]
    except OSError:
        return False


# --------------------------------------------------------- ChaCha20 (RFC 8439)

def _rotl(v: int, n: int) -> int:
    return ((v << n) & _MASK) | (v >> (32 - n))


def _chacha_block(key: bytes, counter: int, nonce: bytes) -> bytes:
    constants = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    state = (list(constants) + list(struct.unpack("<8I", key))
             + [counter & _MASK] + list(struct.unpack("<3I", nonce)))
    x = list(state)

    def qr(a, b, c, d):
        x[a] = (x[a] + x[b]) & _MASK
        x[d] = _rotl(x[d] ^ x[a], 16)
        x[c] = (x[c] + x[d]) & _MASK
        x[b] = _rotl(x[b] ^ x[c], 12)
        x[a] = (x[a] + x[b]) & _MASK
        x[d] = _rotl(x[d] ^ x[a], 8)
        x[c] = (x[c] + x[d]) & _MASK
        x[b] = _rotl(x[b] ^ x[c], 7)

    for _ in range(10):
        qr(0, 4, 8, 12)
        qr(1, 5, 9, 13)
        qr(2, 6, 10, 14)
        qr(3, 7, 11, 15)
        qr(0, 5, 10, 15)
        qr(1, 6, 11, 12)
        qr(2, 7, 8, 13)
        qr(3, 4, 9, 14)
    words = [(x[i] + state[i]) & _MASK for i in range(16)]
    return struct.pack("<16I", *words)


def tunnel_key(token: str) -> bytes:
    return hashlib.sha256(b"mebbypass-tunnel-v2:" + token.encode("utf-8")).digest()


def direction_nonce(nonce: bytes, server_to_client: bool) -> bytes:
    if server_to_client:
        return nonce[:11] + bytes([nonce[11] ^ 0xFF])
    return nonce


class ChaCha20Stream:
    """Kesintisiz ChaCha20 akışı: art arda gelen parçaları tek sayaçla şifreler."""

    def __init__(self, key: bytes, nonce: bytes):
        self.key = key
        self.nonce = nonce
        self.counter = 0
        self.buf = b""

    def xor(self, data: bytes) -> bytes:
        if not data:
            return b""
        out = bytearray()
        pos = 0
        n = len(data)
        while pos < n:
            if not self.buf:
                self.buf = _chacha_block(self.key, self.counter, self.nonce)
                self.counter = (self.counter + 1) & _MASK
            take = min(len(self.buf), n - pos)
            chunk = data[pos:pos + take]
            ks = self.buf[:take]
            self.buf = self.buf[take:]
            out += (int.from_bytes(chunk, "big")
                    ^ int.from_bytes(ks, "big")).to_bytes(take, "big")
            pos += take
        return bytes(out)


# ------------------------------------------------------------------ WebSocket

class WSConn:
    """Minimal RFC 6455 istemcisi (ikili çerçeve, maskeleyerek gönderim)."""

    def __init__(self, sock, initial: bytes = b""):
        self.sock = sock
        self.buf = bytearray(initial)
        self._send_lock = threading.Lock()
        self._closed = False

    def _frame(self, opcode: int, payload: bytes) -> bytes:
        out = bytearray([0x80 | opcode])
        n = len(payload)
        if n < 126:
            out.append(0x80 | n)
        elif n < 65536:
            out.append(0x80 | 126)
            out += struct.pack(">H", n)
        else:
            out.append(0x80 | 127)
            out += struct.pack(">Q", n)
        mask = os.urandom(4)
        out += mask
        out += bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
        return bytes(out)

    def send_binary(self, data: bytes) -> None:
        frame = self._frame(0x2, data)
        with self._send_lock:
            self.sock.sendall(frame)

    def _send_control(self, opcode: int, payload: bytes) -> None:
        try:
            frame = self._frame(opcode, payload[:125])
            with self._send_lock:
                self.sock.sendall(frame)
        except OSError:
            pass

    def _read_exact(self, n: int) -> bytes:
        while len(self.buf) < n:
            data = self.sock.recv(BUF_SIZE)
            if not data:
                raise EOFError("tünel bağlantısı kapandı")
            self.buf.extend(data)
        out = bytes(self.buf[:n])
        del self.buf[:n]
        return out

    def recv(self) -> bytes:
        """Sonraki ikili veriyi döndürür; kapanınca b''."""
        while True:
            try:
                head = self._read_exact(2)
                opcode = head[0] & 0x0F
                masked = head[1] & 0x80
                length = head[1] & 0x7F
                if length == 126:
                    length = struct.unpack(">H", self._read_exact(2))[0]
                elif length == 127:
                    length = struct.unpack(">Q", self._read_exact(8))[0]
                mask = self._read_exact(4) if masked else None
                payload = self._read_exact(length) if length else b""
            except (EOFError, OSError, ssl.SSLError):
                return b""
            if mask:
                payload = bytes(b ^ mask[i & 3] for i, b in enumerate(payload))
            if opcode in (0x0, 0x2):
                if payload:
                    return payload
                continue
            if opcode == 0x8:          # close
                return b""
            if opcode == 0x9:          # ping -> pong
                self._send_control(0xA, payload)
            # pong (0xA) ve metin (0x1) yok sayılır

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._send_control(0x8, struct.pack(">H", 1000))
        try:
            self.sock.close()
        except OSError:
            pass


class CryptedWS:
    """WSConn sarmalayıcısı: giden/gelen ikili çerçeveleri ChaCha20 ile
    şifreler/çözer (yön başına ayrı anahtar akışı). Her çerçevenin başına
    0-255 baytlık rastgele dolgu eklenir; araya giren cihaz kesin boyutları
    ve içerik türünü çıkaramasın diye çerçeve uzunlukları da örtülür."""

    def __init__(self, ws: WSConn, key: bytes, nonce: bytes):
        self.ws = ws
        self._enc = ChaCha20Stream(key, direction_nonce(nonce, False))
        self._dec = ChaCha20Stream(key, direction_nonce(nonce, True))
        self._recv_lock = threading.Lock()

    def send_binary(self, data: bytes) -> None:
        ct = self._enc.xor(data)
        pad = os.urandom(1 + (os.urandom(1)[0] % 255))
        self.ws.send_binary(struct.pack(">H", len(pad)) + pad + ct)

    def recv(self) -> bytes:
        with self._recv_lock:
            while True:
                frame = self.ws.recv()
                if not frame:
                    return b""
                if len(frame) < 2:
                    continue
                pad_len = struct.unpack(">H", frame[:2])[0]
                if 2 + pad_len > len(frame):
                    return b""
                ct = frame[2 + pad_len:]
                if ct:
                    return self._dec.xor(ct)
        # not: boş şifreli çerçeve dolgudan ibarettir, sonraki çerçeve beklenir

    def close(self) -> None:
        self.ws.close()


def _send_frag(raw: socket.socket, data: bytes, chunk: int) -> None:
    """TLS kayıt sınırlarına saygılı küçük parçalama (DPI kararsızlığı)."""
    if chunk <= 0:
        raw.sendall(data)
        return
    off = 0
    n = len(data)
    while off < n:
        if n - off >= 5:
            rec_len = 5 + int.from_bytes(data[off + 3:off + 5], "big")
        else:
            rec_len = n - off
        rec_len = min(rec_len, n - off)
        record = data[off:off + rec_len]
        off += rec_len
        for i in range(0, len(record), chunk):
            raw.sendall(record[i:i + chunk])


class _TLSSock:
    """Dış TLS bağlantısı: ClientHello 8 baytlık parçalarla gönderilir
    (derin paket analizini yanıltmak için). Soket benzeri arayüz sunar."""

    def __init__(self, raw: socket.socket, host: str,
                 timeout: float = CONNECT_TIMEOUT, chunk: int = 8):
        self.raw = raw
        self.chunk = chunk
        self.inc = ssl.MemoryBIO()
        self.out = ssl.MemoryBIO()
        ctx = ssl.create_default_context()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_hostname=host)
        raw.settimeout(timeout)
        self._flush()
        while True:
            try:
                self.obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                data = raw.recv(BUF_SIZE)
                if not data:
                    raise OSError("tünel TLS: el sıkışmada bağlantı kapandı")
                self.inc.write(data)
            except ssl.SSLWantWriteError:
                self._flush()
        self._flush()
        self.chunk = 0  # el sıkışmadan sonra veri tek parça gider

    def _flush(self) -> None:
        while True:
            data = self.out.read()
            if not data:
                break
            _send_frag(self.raw, data, self.chunk)

    def sendall(self, data: bytes) -> None:
        self.obj.write(data)
        self._flush()

    def recv(self, size: int = BUF_SIZE) -> bytes:
        while True:
            try:
                return self.obj.read(size)
            except ssl.SSLWantReadError:
                data = self.raw.recv(BUF_SIZE)
                if not data:
                    return b""
                self.inc.write(data)
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    def settimeout(self, t) -> None:
        self.raw.settimeout(t)

    def close(self) -> None:
        try:
            self.raw.close()
        except OSError:
            pass


def open_tunnel(target_host: str, target_port: int):
    """Hedef için işçi üzerinden şifreli tünel açar; CryptedWS döndürür."""
    host, port, path, secure, token, _all = _parse_conf()
    raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    if not secure:
        sock = raw
    else:
        try:
            sock = _TLSSock(raw, host, CONNECT_TIMEOUT)
        except (OSError, ssl.SSLError):
            try:
                raw.close()
            except OSError:
                pass
            raise
    sock.settimeout(CONNECT_TIMEOUT)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = ("GET %s HTTP/1.1\r\n"
           "Host: %s\r\n"
           "Upgrade: websocket\r\n"
           "Connection: Upgrade\r\n"
           "Sec-WebSocket-Key: %s\r\n"
           "Sec-WebSocket-Version: 13\r\n"
           "User-Agent: Mozilla/5.0\r\n\r\n"
           % (path, host, key)).encode("ascii")
    sock.sendall(req)
    buf = bytearray()
    while b"\r\n\r\n" not in buf:
        if len(buf) > 16384:
            sock.close()
            raise OSError("tünel el sıkışma yanıtı çok büyük")
        part = sock.recv(4096)
        if not part:
            sock.close()
            raise OSError("tünel el sıkışması yarıda kaldı")
        buf.extend(part)
    head, _, rest = bytes(buf).partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0]
    parts = status_line.split(b" ")
    if len(parts) < 2 or parts[1] != b"101":
        sock.close()
        raise OSError("tünel reddedildi: %s" % status_line.decode("latin1", "replace"))
    sock.settimeout(None)
    ws = WSConn(sock, rest)
    nonce = os.urandom(12)
    ws.send_binary(nonce)                      # düz nonce (hedef gizli kalır)
    cws = CryptedWS(ws, tunnel_key(token), nonce)
    cws.send_binary(json.dumps(
        {"host": target_host, "port": int(target_port)}).encode("utf-8"))
    return cws


class TLSSocket:
    """CryptedWS üzerinde TLS (MemoryBIO); DoH gibi iç istemciler için."""

    def __init__(self, ws: CryptedWS, server_hostname: str,
                 timeout: float = 10.0):
        self.ws = ws
        self.inc = ssl.MemoryBIO()
        self.out = ssl.MemoryBIO()
        ctx = ssl.create_default_context()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_hostname=server_hostname)
        self.ws.ws.sock.settimeout(timeout)
        self._flush()
        while True:
            try:
                self.obj.do_handshake()
                break
            except ssl.SSLWantReadError:
                self._flush()
                data = ws.recv()
                if not data:
                    raise OSError("tünel TLS: bağlantı kapandı")
                self.inc.write(data)
            except ssl.SSLWantWriteError:
                self._flush()
        self._flush()

    def _flush(self) -> None:
        while True:
            data = self.out.read()
            if not data:
                break
            self.ws.send_binary(data)

    def sendall(self, data: bytes) -> None:
        self.obj.write(data)
        self._flush()

    def recv(self, size: int = BUF_SIZE) -> bytes:
        while True:
            try:
                return self.obj.read(size)
            except ssl.SSLWantReadError:
                data = self.ws.recv()
                if not data:
                    return b""
                self.inc.write(data)
            except (ssl.SSLZeroReturnError, ssl.SSLEOFError):
                return b""

    def close(self) -> None:
        self.ws.close()


def https_request(ip: str, sni: str, request: bytes,
                  timeout: float = 10.0) -> bytes:
    """Tünel üzerinden ip:443'e TLS ile istek atıp yanıtı döndürür
    (Connection: close beklenir). DoH gibi iç çağrılar kullanır."""
    ws = open_tunnel(ip, 443)
    try:
        tls = TLSSocket(ws, sni, timeout)
        tls.sendall(request)
        chunks = []
        total = 0
        while True:
            part = tls.recv(BUF_SIZE)
            if not part:
                break
            chunks.append(part)
            total += len(part)
            if total > 1 << 20:
                break
        return b"".join(chunks)
    finally:
        ws.close()


def bridge(client, ws: CryptedWS, initial: bytes = b"") -> None:
    """Tarayıcı soketi ile tünel arasında çift yönlü ham aktarım."""
    if initial:
        try:
            ws.send_binary(initial)
        except OSError:
            return

    def to_ws():
        try:
            while True:
                data = client.recv(BUF_SIZE)
                if not data:
                    break
                ws.send_binary(data)
        except (OSError, ssl.SSLError):
            pass
        finally:
            ws.close()

    def to_client():
        try:
            while True:
                data = ws.recv()
                if not data:
                    break
                client.sendall(data)
        except (OSError, ssl.SSLError):
            pass

    t1 = threading.Thread(target=to_ws, daemon=True)
    t2 = threading.Thread(target=to_client, daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()
