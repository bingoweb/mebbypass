#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""mebbypass tünel istemcisi: engelli siteleri izinli bir Cloudflare
Worker ucu (``mebbypass-edge``) üzerinden WebSocket ile aktarır.

Ağ geçidi TLS'yi Host başlığına göre engelliyor ve hedef için alan adı
önleme (fronting) mümkün değilse (Cloudflare, Akamai gibi uyumsuz SNI
reddeden CDN'ler) trafik ``wss://<işçi>.workers.dev/tunnel`` adresine
açılan bir WebSocket üzerinden hedefin gerçek TCP bağlantısına aktarılır.
Okul ağı yalnızca izinli ``workers.dev`` alan adını görür; TLS uçtan uca
tarayıcı ile site arasında kalır, sertifika değişmez.

Yapılandırma: ``~/.mebbypass/tunnel.json`` -> ``{"url": "wss://.../tunnel?k=TOKEN"}``
ya da ``MEBBYPASS_TUNNEL_URL`` ortam değişkeni. Dosya yoksa tünel kapalıdır.
Yalnızca Python standart kitaplığı kullanılır.
"""

import base64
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


def _log(msg: str) -> None:
    try:
        from . import core
        core.log(msg)
    except Exception:
        pass


def _tunnel_url():
    url = os.environ.get(ENV_URL)
    if not url and os.path.exists(CONF_FILE):
        try:
            with open(CONF_FILE, encoding="utf-8") as f:
                url = (json.load(f) or {}).get("url")
        except (OSError, ValueError):
            url = None
    return url or None


def available() -> bool:
    """Tünel yapılandırılmış mı?"""
    url = _tunnel_url()
    if not url:
        return False
    u = urllib.parse.urlsplit(url)
    return u.scheme in ("ws", "wss", "http", "https") and bool(u.hostname)


def _parse_conf():
    url = _tunnel_url()
    if not url:
        raise OSError("tünel yapılandırılmamış")
    u = urllib.parse.urlsplit(url)
    if u.scheme not in ("ws", "wss", "http", "https") or not u.hostname:
        raise OSError("tünel adresi geçersiz")
    secure = u.scheme in ("wss", "https")
    default_port = 443 if secure else 80
    return (u.hostname, u.port or default_port, u.path or "/tunnel",
            u.query, secure)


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


def open_tunnel(target_host: str, target_port: int) -> WSConn:
    """Hedef için işçi üzerinden WebSocket bağlantısı açar."""
    host, port, path, base_query, secure = _parse_conf()
    query = (base_query + "&" if base_query else "")
    query += ("host=%s&port=%d" % (urllib.parse.quote(target_host, safe=""),
                                   int(target_port)))
    raw = socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    if not secure:
        sock = raw
    else:
        try:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(raw, server_hostname=host)
        except (OSError, ssl.SSLError):
            try:
                raw.close()
            except OSError:
                pass
            raise
    sock.settimeout(CONNECT_TIMEOUT)
    key = base64.b64encode(os.urandom(16)).decode("ascii")
    req = ("GET %s?%s HTTP/1.1\r\n"
           "Host: %s\r\n"
           "Upgrade: websocket\r\n"
           "Connection: Upgrade\r\n"
           "Sec-WebSocket-Key: %s\r\n"
           "Sec-WebSocket-Version: 13\r\n"
           "User-Agent: mebbypass\r\n\r\n"
           % (path, query, host, key)).encode("ascii")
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
    return WSConn(sock, rest)


class TLSSocket:
    """WSConn üzerinde TLS (MemoryBIO); DoH gibi iç istemciler için."""

    def __init__(self, ws: WSConn, server_hostname: str, timeout: float = 10.0):
        self.ws = ws
        self.inc = ssl.MemoryBIO()
        self.out = ssl.MemoryBIO()
        ctx = ssl.create_default_context()
        self.obj = ctx.wrap_bio(self.inc, self.out, server_hostname=server_hostname)
        self.ws.sock.settimeout(timeout)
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
    """İşçi tüneli üzerinden ip:443'e TLS ile istek atıp yanıtı döndürür
    (Connection: close beklenir). DoH gibi iç çağrılar kullanır."""
    ws = open_tunnel(ip, 443)
    try:
        tls = TLSSocket(ws, sni, timeout)
        tls.sendall(request)
        chunks = []
        while True:
            if len(chunks) > 0 and sum(len(c) for c in chunks) > 1 << 20:
                break
            part = tls.recv(BUF_SIZE)
            if not part:
                break
            chunks.append(part)
        return b"".join(chunks)
    finally:
        ws.close()


def bridge(client, ws: WSConn) -> None:
    """Tarayıcı soketi ile tünel arasında çift yönlü ham aktarım."""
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
