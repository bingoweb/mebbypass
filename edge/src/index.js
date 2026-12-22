// mebbypass-edge: engelli siteler için WebSocket tünel işçisi.
// İzinli workers.dev alan adından açılan bir WebSocket bağlantısını
// hedefin gerçek TCP bağlantısına çevirir. Böylece okul ağı geçidi
// yalnızca izinli alan adını görür; hedef sitenin TLS'si uçtan uca
// tarayıcı ile site arasında kalır (sertifika uyarısı çıkmaz).
//
// Kullanım: wss://<işçi>.workers.dev/tunnel?k=<TUNNEL_TOKEN>&host=<hedef>&port=443

import { connect } from "cloudflare:sockets";

function text(body, status = 200) {
  return new Response(body, {
    status,
    headers: { "content-type": "text/plain; charset=utf-8" },
  });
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
    if (env.TUNNEL_TOKEN && url.searchParams.get("k") !== env.TUNNEL_TOKEN) {
      return text("forbidden\n", 403);
    }
    if ((request.headers.get("Upgrade") || "").toLowerCase() !== "websocket") {
      return text("websocket required\n", 426);
    }
    const host = (url.searchParams.get("host") || "").trim();
    const port = parseInt(url.searchParams.get("port") || "443", 10);
    if (!host || !/^[A-Za-z0-9._:-]+$/.test(host) || !(port >= 1 && port <= 65535)) {
      return text("bad target\n", 400);
    }
    const pair = new WebSocketPair();
    const client = pair[0];
    const server = pair[1];
    server.accept();

    let socket = null;
    let writer = null;
    let closed = false;
    const closeAll = () => {
      if (closed) return;
      closed = true;
      try { if (writer) writer.abort(); } catch (e) {}
      try { if (socket) socket.close(); } catch (e) {}
      try { server.close(); } catch (e) {}
    };

    try {
      socket = connect({ hostname: host, port });
      writer = socket.writable.getWriter();
    } catch (e) {
      try { server.close(1011, "connect failed"); } catch (e2) {}
      return new Response(null, { status: 101, webSocket: client });
    }

    server.addEventListener("message", async (event) => {
      if (closed) return;
      const data = event.data;
      try {
        let bytes;
        if (typeof data === "string") {
          bytes = new TextEncoder().encode(data);
        } else if (data instanceof ArrayBuffer) {
          bytes = new Uint8Array(data);
        } else if (ArrayBuffer.isView(data)) {
          bytes = new Uint8Array(data.buffer, data.byteOffset, data.byteLength);
        } else {
          // Blob ya da benzeri
          bytes = new Uint8Array(await data.arrayBuffer());
        }
        await writer.write(bytes);
      } catch (e) {
        closeAll();
      }
    });
    server.addEventListener("close", closeAll);
    server.addEventListener("error", closeAll);

    (async () => {
      const reader = socket.readable.getReader();
      try {
        while (!closed) {
          const { value, done } = await reader.read();
          if (done) break;
          if (value && value.byteLength) server.send(value);
        }
      } catch (e) {}
      try { server.close(1000, "done"); } catch (e) {}
      closeAll();
    })();

    return new Response(null, { status: 101, webSocket: client });
  },
};
