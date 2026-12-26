// mebbypass-edge v3: şifreli, çoklu akışlı WebSocket tünel işçisi.
//
// Okul ağı geçidi workers.dev bağlantılarını da TLS çözerek inceleyebildiği
// için yük, paylaşılan anahtardan (TUNNEL_TOKEN) türetilen ChaCha20 akış
// şifresiyle şifrelenir. Hız için tek WebSocket kanalı üzerinden çok sayıda
// TCP akışı çoğullanır (her hedef için yeni el sıkışma yapılmaz).
//
// Protokol (tüm çerçeveler ikili):
//   1) istemci -> işçi: 12 bayt rastgele nonce (şifresiz)
//   2) sonrası: ChaCha20(key, nonce) ile şifreli akış; işçi -> istemci
//      yönünde nonce'un son baytı 0xFF ile XOR'lanır. Her WS çerçevesi
//      [2 bayt dolgu boyu][rastgele dolgu][şifreli parça] biçimindedir.
//   3) Şifreli akışın içi paket dizisidir: [tür 1B][sid 2B][uzunluk 4B][yük]
//      tür 1 OPEN (yük: {"host","port"}), tür 2 DATA (ham bayt), tür 3 CLOSE
// Anahtar = SHA-256("mebbypass-tunnel-v2:" + TUNNEL_TOKEN)

import { connect } from "cloudflare:sockets";

const MASK = 0xffffffff;
const T_OPEN = 1;
const T_DATA = 2;
const T_CLOSE = 3;
// v5: hedef TCP bağlantısı kurulunca OPENOK, kurulamayınca OPENFAIL gider.
const T_OPENOK = 7;
const T_OPENFAIL = 8;
const MAX_STREAMS = 256;
// v4: Cloudflare'de barındırılan engelli siteler için Worker fetch() kipi.
const T_FETCH = 4;
const T_ENDREQ = 5;
const T_RESPHEAD = 6;
const MAX_FETCH_BODY = 16 * 1024 * 1024;
const MAX_PACKET = 16 * 1024 * 1024;

function text(body, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
}

function rotl(v, n) {
  return ((v << n) | (v >>> (32 - n))) >>> 0;
}

function chachaBlock(keyWords, counter, nonceWords) {
  const s = new Uint32Array(16);
  s[0] = 0x61707865; s[1] = 0x3320646e; s[2] = 0x79622d32; s[3] = 0x6b206574;
  for (let i = 0; i < 8; i++) s[4 + i] = keyWords[i];
  s[12] = counter >>> 0;
  s[13] = nonceWords[0]; s[14] = nonceWords[1]; s[15] = nonceWords[2];
  const x = new Uint32Array(s);
  const qr = (a, b, c, d) => {
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 16);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 12);
    x[a] = (x[a] + x[b]) >>> 0; x[d] = rotl(x[d] ^ x[a], 8);
    x[c] = (x[c] + x[d]) >>> 0; x[b] = rotl(x[b] ^ x[c], 7);
  };
  for (let i = 0; i < 10; i++) {
    qr(0, 4, 8, 12); qr(1, 5, 9, 13); qr(2, 6, 10, 14); qr(3, 7, 11, 15);
    qr(0, 5, 10, 15); qr(1, 6, 11, 12); qr(2, 7, 8, 13); qr(3, 4, 9, 14);
  }
  const out = new Uint8Array(64);
  const view = new DataView(out.buffer);
  for (let i = 0; i < 16; i++) {
    view.setUint32(i * 4, (x[i] + s[i]) >>> 0, true);
  }
  return out;
}

class Stream {
  constructor(keyBytes, nonceBytes) {
    const kv = new DataView(keyBytes.buffer, keyBytes.byteOffset, 32);
    const nv = new DataView(nonceBytes.buffer, nonceBytes.byteOffset, 12);
    this.key = new Uint32Array(8);
    for (let i = 0; i < 8; i++) this.key[i] = kv.getUint32(i * 4, true);
    this.nonce = [nv.getUint32(0, true), nv.getUint32(4, true), nv.getUint32(8, true)];
    this.counter = 0;
    this.buf = new Uint8Array(0);
  }
  xor(data) {
    const out = new Uint8Array(data.length);
    let pos = 0;
    while (pos < data.length) {
      if (this.buf.length === 0) {
        this.buf = chachaBlock(this.key, this.counter++, this.nonce);
      }
      const take = Math.min(this.buf.length, data.length - pos);
      for (let i = 0; i < take; i++) out[pos + i] = data[pos + i] ^ this.buf[i];
      this.buf = this.buf.subarray(take);
      pos += take;
    }
    return out;
  }
}

async function deriveKey(token) {
  const enc = new TextEncoder().encode("mebbypass-tunnel-v2:" + token);
  const digest = await crypto.subtle.digest("SHA-256", enc);
  return new Uint8Array(digest);
}

async function toBytes(data) {
  if (typeof data === "string") return new TextEncoder().encode(data);
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (ArrayBuffer.isView(data)) {
    return new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
  }
  return new Uint8Array(await data.arrayBuffer());
}

function concatBytes(a, b) {
  if (!a.length) return b;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === "/" || url.pathname === "/health") {
      return text("mebbypass-edge ok\n");
    }
    if (url.pathname !== "/tunnel") {
      return text("not found\n", 404);
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return text("websocket required\n", 426);
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    const keyBytes = await deriveKey(env.TUNNEL_TOKEN || "");
    let ready = false;
    let dec = null;
    let enc = null;
    let rx = new Uint8Array(0);
    let closed = false;
    const streams = new Map();     // sid -> {socket, writer, closed} | {fetch, closed, reader}
    const fetchReqs = new Map();   // sid -> {method, url, headers, chunks, size}
    let chain = Promise.resolve();

    const closeAll = () => {
      if (closed) return;
      closed = true;
      for (const st of streams.values()) {
        st.closed = true;
        try { if (st.reader) st.reader.cancel(); } catch (e) {}
        try { if (st.writer) st.writer.abort(); } catch (e) {}
        try { if (st.socket) st.socket.close(); } catch (e) {}
      }
      streams.clear();
      fetchReqs.clear();
      try { server.close(); } catch (e) {}
    };

    const sendPacket = (ptype, sid, payload) => {
      if (closed || !ready) return;
      const packet = new Uint8Array(7 + payload.length);
      packet[0] = ptype;
      packet[1] = (sid >> 8) & 0xff;
      packet[2] = sid & 0xff;
      packet[3] = (payload.length >>> 24) & 0xff;
      packet[4] = (payload.length >>> 16) & 0xff;
      packet[5] = (payload.length >>> 8) & 0xff;
      packet[6] = payload.length & 0xff;
      packet.set(payload, 7);
      const ct = enc.xor(packet);
      const padLen = crypto.getRandomValues(new Uint8Array(1))[0];
      const frame = new Uint8Array(2 + padLen + ct.length);
      frame[0] = padLen >> 8;
      frame[1] = padLen & 0xff;
      if (padLen) crypto.getRandomValues(frame.subarray(2, 2 + padLen));
      frame.set(ct, 2 + padLen);
      try { server.send(frame); } catch (e) { closeAll(); }
    };

    const closeStream = (sid) => {
      const st = streams.get(sid);
      fetchReqs.delete(sid);
      if (st) {
        st.closed = true;
        streams.delete(sid);
        try { if (st.reader) st.reader.cancel(); } catch (e) {}
        try { if (st.writer) st.writer.abort(); } catch (e) {}
        try { if (st.socket) st.socket.close(); } catch (e) {}
      }
      sendPacket(T_CLOSE, sid, new Uint8Array(0));
    };

    const runFetch = async (sid, req) => {
      if (closed) return;
      if (streams.size >= MAX_STREAMS) { closeStream(sid); return; }
      const st = { fetch: true, closed: false, reader: null };
      streams.set(sid, st);
      let headSent = false;
      try {
        const method = String(req.method || "GET").toUpperCase();
        const url = String(req.url || "");
        if (!/^https?:\/\//i.test(url)) throw new Error("URL gecersiz");
        const headers = new Headers();
        for (const [k, v] of req.headers || []) {
          const ks = String(k).toLowerCase();
          if (ks === "host" || ks === "connection" || ks === "content-length" ||
              ks === "transfer-encoding" || ks === "upgrade") continue;
          try { headers.append(String(k), String(v)); } catch (e) {}
        }
        const init = { method, headers, redirect: "manual" };
        if (method !== "GET" && method !== "HEAD" && req.size > 0) {
          const body = new Uint8Array(req.size);
          let off = 0;
          for (const c of req.chunks) { body.set(c, off); off += c.length; }
          init.body = body;
        }
        const resp = await fetch(url, init);
        if (st.closed || closed) return;
        const hs = [];
        resp.headers.forEach((v, k) => hs.push([k, v]));
        sendPacket(T_RESPHEAD, sid, new TextEncoder().encode(JSON.stringify({ status: resp.status, headers: hs })));
        headSent = true;
        if (resp.body) {
          const reader = resp.body.getReader();
          st.reader = reader;
          while (!st.closed && !closed) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength) sendPacket(T_DATA, sid, value);
          }
        }
      } catch (e) {
        if (!headSent && !closed) {
          sendPacket(T_RESPHEAD, sid, new TextEncoder().encode(JSON.stringify({
            status: 502,
            headers: [["content-type", "text/plain; charset=utf-8"]],
          })));
          sendPacket(T_DATA, sid, new TextEncoder().encode("fetch hatasi: " + String(e && e.message || e)));
        }
      }
      if (streams.has(sid) && !st.closed) {
        streams.delete(sid);
        sendPacket(T_CLOSE, sid, new Uint8Array(0));
      }
    };

    const openFail = (sid, why) => {
      streams.delete(sid);
      sendPacket(T_OPENFAIL, sid, new TextEncoder().encode(String(why || "baglanti kurulamadi")));
      sendPacket(T_CLOSE, sid, new Uint8Array(0));
    };

    const openStream = (sid, host, port) => {
      if (streams.size >= MAX_STREAMS) { openFail(sid, "cok fazla akis"); return; }
      if (!host || !/^[A-Za-z0-9._:-]+$/.test(host) || !(port >= 1 && port <= 65535)) {
        openFail(sid, "hedef gecersiz");
        return;
      }
      let socket;
      let writer;
      try {
        socket = connect({ hostname: host, port });
        writer = socket.writable.getWriter();
      } catch (e) {
        openFail(sid, e && e.message);
        return;
      }
      const st = { socket, writer, closed: false, open: false, pendingData: [] };
      streams.set(sid, st);
      (async () => {
        try {
          await socket.opened;
        } catch (e) {
          if (st.closed || closed) { try { socket.close(); } catch (x) {} return; }
          openFail(sid, e && e.message);
          try { writer.abort(); } catch (x) {}
          try { socket.close(); } catch (x) {}
          return;
        }
        if (st.closed || closed) return;
        st.open = true;
        sendPacket(T_OPENOK, sid, new Uint8Array(0));
        const queued = st.pendingData;
        st.pendingData = [];
        for (const p of queued) {
          if (st.closed || closed) break;
          try { await writer.write(p); } catch (e) { closeStream(sid); return; }
        }
        const reader = socket.readable.getReader();
        st.reader = reader;
        try {
          while (!st.closed && !closed) {
            const { value, done } = await reader.read();
            if (done) break;
            if (value && value.byteLength) sendPacket(T_DATA, sid, value);
          }
        } catch (e) {}
        if (!st.closed) closeStream(sid);
      })();
    };

    const handlePacket = async (ptype, sid, payload) => {
      if (ptype === T_OPEN) {
        if (streams.has(sid) || fetchReqs.has(sid)) { closeStream(sid); return; }
        let target;
        try { target = JSON.parse(new TextDecoder().decode(payload)); } catch (e) { closeStream(sid); return; }
        openStream(sid, String(target.host || "").trim(), parseInt(target.port, 10));
      } else if (ptype === T_FETCH) {
        let meta;
        try { meta = JSON.parse(new TextDecoder().decode(payload)); } catch (e) { closeStream(sid); return; }
        if (fetchReqs.has(sid) || streams.has(sid)) { closeStream(sid); return; }
        fetchReqs.set(sid, {
          method: String(meta.method || "GET"),
          url: String(meta.url || ""),
          headers: Array.isArray(meta.headers) ? meta.headers : [],
          chunks: [],
          size: 0,
        });
      } else if (ptype === T_ENDREQ) {
        const req = fetchReqs.get(sid);
        if (req) {
          fetchReqs.delete(sid);
          runFetch(sid, req);
        }
      } else if (ptype === T_DATA) {
        const fr = fetchReqs.get(sid);
        if (fr && payload.length) {
          if (fr.size + payload.length > MAX_FETCH_BODY) { fetchReqs.delete(sid); closeStream(sid); return; }
          fr.chunks.push(payload);
          fr.size += payload.length;
          return;
        }
        const st = streams.get(sid);
        if (st && payload.length) {
          if (st.fetch) return;
          if (!st.open) {
            if (st.pendingData.length < 256) st.pendingData.push(payload);
            return;
          }
          try { await st.writer.write(payload); } catch (e) { closeStream(sid); }
        }
      } else if (ptype === T_CLOSE) {
        const st = streams.get(sid);
        fetchReqs.delete(sid);
        if (st) {
          st.closed = true;
          streams.delete(sid);
          try { if (st.reader) st.reader.cancel(); } catch (e) {}
          try { if (st.writer) st.writer.abort(); } catch (e) {}
          try { if (st.socket) st.socket.close(); } catch (e) {}
        }
      }
    };

    server.addEventListener("message", (event) => {
      chain = chain.then(async () => {
        if (closed && ready) return;
        try {
          const bytes = await toBytes(event.data);
          if (!ready) {
            if (bytes.length !== 12) { closeAll(); return; }
            const snonce = new Uint8Array(bytes);
            snonce[11] ^= 0xff;
            dec = new Stream(keyBytes, bytes);
            enc = new Stream(keyBytes, snonce);
            ready = true;
            return;
          }
          if (bytes.length < 2) { closeAll(); return; }
          const padLen = (bytes[0] << 8) | bytes[1];
          if (2 + padLen > bytes.length) { closeAll(); return; }
          const ct = bytes.subarray(2 + padLen);
          if (ct.length) rx = concatBytes(rx, dec.xor(ct));
          while (rx.length >= 7) {
            const ptype = rx[0];
            const sid = (rx[1] << 8) | rx[2];
            const len = ((rx[3] << 24) | (rx[4] << 16) | (rx[5] << 8) | rx[6]) >>> 0;
            if (len > MAX_PACKET) { closeAll(); return; }
            if (rx.length < 7 + len) break;
            const payload = rx.slice(7, 7 + len);
            rx = rx.subarray(7 + len);
            await handlePacket(ptype, sid, payload);
          }
        } catch (e) {
          closeAll();
        }
      });
    });
    server.addEventListener("close", closeAll);
    server.addEventListener("error", closeAll);

    return new Response(null, { status: 101, webSocket: client });
  },
};
