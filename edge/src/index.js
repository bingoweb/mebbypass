// mebbypass-edge v4: şifreli, çoklu akışlı WebSocket tünel işçisi (protokol v6).
//
// Okul ağı geçidi workers.dev bağlantılarını da TLS çözerek inceleyebildiği
// için yük, paylaşılan anahtardan (TUNNEL_TOKEN) türetilen AES-256-GCM
// çerçeve şifresiyle (WebCrypto) şifrelenir ve doğrulanır. Hız için tek
// WebSocket kanalı üzerinden çok sayıda TCP akışı çoğullanır.
//
// Protokol (tüm çerçeveler ikili):
//   1) istemci -> işçi: 12 bayt el sıkışma `[b"MBP6"][8 bayt rastgele önek]`
//   2) her yön ayrı AES-256-GCM anahtarı kullanır:
//      SHA-256("mebbypass-tunnel-v6:" + ("c2s"|"s2c") + ":" + TUNNEL_TOKEN)
//      Nonce = önek (8B) + yön sayacı (4B büyük uçlu). Her WS çerçevesi
//      `[2B dolgu boyu][rastgele dolgu][şifreli metin + 16B GCM etiketi]`;
//      dolgu başlığı AAD'dir. Sayaç taşarsa bağlantı kapatılır.
//   3) Açılan paket dizisi: [tür 1B][sid 2B][uzunluk 4B][yük]
//      tür 1 OPEN (yük: {"host","port"}), tür 2 DATA (ham bayt), tür 3 CLOSE,
//      4 FETCH (HTTP meta), 5 ENDREQ, 6 RESPHEAD, 7 OPENOK, 8 OPENFAIL

import { connect } from "cloudflare:sockets";

const T_OPEN = 1;
const T_DATA = 2;
const T_CLOSE = 3;
const T_OPENOK = 7;
const T_OPENFAIL = 8;
const MAX_STREAMS = 256;
const MAX_FETCH_REQS = 64;
const T_FETCH = 4;
const T_ENDREQ = 5;
const T_RESPHEAD = 6;
const MAX_FETCH_BODY = 16 * 1024 * 1024;
const MAX_PACKET = 16 * 1024 * 1024;
const MAX_RX_BYTES = MAX_PACKET + 64 * 1024;
const PROTO_MAGIC = [0x4d, 0x42, 0x50, 0x36]; // "MBP6"

function text(body, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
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
  if (!b.length) return a;
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

function parseIpv4(host) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(host);
  if (!m) return null;
  const parts = [Number(m[1]), Number(m[2]), Number(m[3]), Number(m[4])];
  if (parts.some((p) => p > 255)) return null;
  return parts;
}

// Özel, döngüel, bağlantı-yerel ve ayrılmış hedefleri engeller (SSRF koruması).
function forbiddenHost(host) {
  const h = String(host || "").trim().toLowerCase().replace(/^\[|\]$/g, "");
  if (!h) return true;
  if (h.includes(":")) return true; // IPv6 sabit adresleri kabul edilmez
  const v4 = parseIpv4(h);
  if (v4) {
    const [a, b] = v4;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && v4[2] === 0) return true;
    if (a >= 224) return true;
    return false;
  }
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  if (h.endsWith(".local") || h.endsWith(".internal") || h.endsWith(".home.arpa")) return true;
  if (!/^[a-z0-9.-]+$/.test(h) || h.startsWith(".") || h.endsWith(".")) return true;
  return false;
}

async function deriveKey(token, label) {
  const enc = new TextEncoder().encode("mebbypass-tunnel-v6:" + label + ":" + token);
  const raw = await crypto.subtle.digest("SHA-256", enc);
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

function makeNonce(prefix, counter) {
  const n = new Uint8Array(12);
  n.set(prefix, 0);
  n[8] = (counter >>> 24) & 0xff;
  n[9] = (counter >>> 16) & 0xff;
  n[10] = (counter >>> 8) & 0xff;
  n[11] = counter & 0xff;
  return n;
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
    const token = env.TUNNEL_TOKEN || "";
    if (!token) {
      return text("tunnel unavailable\n", 503);
    }
    const keyC2S = await deriveKey(token, "c2s");
    const keyS2C = await deriveKey(token, "s2c");
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    let ready = false;
    let encPrefix = null;
    let encCounter = 0;
    let decCounter = 0;
    let rx = new Uint8Array(0);
    let closed = false;
    let sendChain = Promise.resolve();
    const streams = new Map();     // sid -> {socket, writer, closed, open, pendingData} | {fetch:true, closed, reader}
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
      if (payload.length > MAX_PACKET) { closeAll(); return; }
      if (encCounter >= 0xffffffff) { closeAll(); return; }
      const counter = encCounter++;
      const packet = new Uint8Array(7 + payload.length);
      packet[0] = ptype;
      packet[1] = (sid >> 8) & 0xff;
      packet[2] = sid & 0xff;
      packet[3] = (payload.length >>> 24) & 0xff;
      packet[4] = (payload.length >>> 16) & 0xff;
      packet[5] = (payload.length >>> 8) & 0xff;
      packet[6] = payload.length & 0xff;
      packet.set(payload, 7);
      const padLen = 1 + (crypto.getRandomValues(new Uint8Array(1))[0] % 255);
      const header = new Uint8Array([padLen >> 8, padLen & 0xff]);
      const frameHead = new Uint8Array(2 + padLen);
      frameHead.set(header, 0);
      if (padLen) crypto.getRandomValues(frameHead.subarray(2));
      const nonce = makeNonce(encPrefix, counter);
      sendChain = sendChain
        .then(async () => {
          if (closed) return;
          const ct = new Uint8Array(await crypto.subtle.encrypt(
            { name: "AES-GCM", iv: nonce, additionalData: frameHead, tagLength: 128 },
            keyS2C,
            packet,
          ));
          if (closed) return;
          try { server.send(concatBytes(frameHead, ct)); } catch (e) { closeAll(); }
        })
        .catch(() => closeAll());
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
        const u = new URL(String(req.url || ""));
        if (u.protocol !== "https:" && u.protocol !== "http:") throw new Error("URL gecersiz");
        if (forbiddenHost(u.hostname)) throw new Error("hedef yasak");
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
        const resp = await fetch(u.toString(), init);
        if (st.closed || closed) return;
        const hs = [];
        if (typeof resp.headers.getSetCookie === "function") {
          resp.headers.forEach((v, k) => { if (k.toLowerCase() !== "set-cookie") hs.push([k, v]); });
          for (const c of resp.headers.getSetCookie()) hs.push(["set-cookie", c]);
        } else {
          resp.headers.forEach((v, k) => hs.push([k, v]));
        }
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
      if (!host || host.length > 253 || !/^[A-Za-z0-9._:-]+$/.test(host) || !(port >= 1 && port <= 65535)) {
        openFail(sid, "hedef gecersiz");
        return;
      }
      if (forbiddenHost(host)) { openFail(sid, "hedef yasak"); return; }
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
        if (fetchReqs.size >= MAX_FETCH_REQS || fetchReqs.size + streams.size >= MAX_STREAMS) {
          closeStream(sid);
          return;
        }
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
            else closeStream(sid);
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
        if (closed) return;
        try {
          const bytes = await toBytes(event.data);
          if (!ready) {
            if (bytes.length !== 12) { closeAll(); return; }
            for (let i = 0; i < 4; i++) {
              if (bytes[i] !== PROTO_MAGIC[i]) { closeAll(); return; }
            }
            encPrefix = bytes.slice(4, 12);
            ready = true;
            return;
          }
          if (bytes.length < 2) { closeAll(); return; }
          const padLen = (bytes[0] << 8) | bytes[1];
          if (2 + padLen > bytes.length) { closeAll(); return; }
          if (decCounter >= 0xffffffff) { closeAll(); return; }
          const nonce = makeNonce(encPrefix, decCounter++);
          const aad = bytes.subarray(0, 2 + padLen);
          const ct = bytes.subarray(2 + padLen);
          let plain;
          try {
            plain = new Uint8Array(await crypto.subtle.decrypt(
              { name: "AES-GCM", iv: nonce, additionalData: aad, tagLength: 128 },
              keyC2S,
              ct,
            ));
          } catch (e) {
            closeAll();
            return;
          }
          if (rx.length + plain.length > MAX_RX_BYTES) { closeAll(); return; }
          rx = concatBytes(rx, plain);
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
