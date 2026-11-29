/**
 * Vantablack — Ephemeral KV-Backed Mesh Bootstrap Worker (`red-star-512e`)
 *
 * Registers active mesh peers with a 180s TTL in Cloudflare KV (`PEERS_KV`)
 * and returns reachable peer SocketAddrs:
 *   - Same public IP (same Wi-Fi/LAN) -> returns peer's `lan` endpoint
 *   - Different public IP (WAN / 5G)  -> returns peer's `pub` endpoint
 *
 * Privacy invariant: no persistent logs (`observability.enabled = false`),
 * 180s auto-expiring ephemeral entries, `Cache-Control: no-store`.
 */

const PEER_TTL_SECS = 180;
const MAX_RETURN_PEERS = 64;

const HEADERS = {
  "Content-Type": "application/json",
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Access-Control-Allow-Origin": "*",
};

function sanitizeEndpoint(raw) {
  if (!raw || typeof raw !== "string") return "";
  const trimmed = raw.trim();
  // IPv4:port or [IPv6]:port
  if (/^\d{1,3}(\.\d{1,3}){3}:\d{1,5}$/.test(trimmed)) return trimmed;
  if (/^\[[0-9a-fA-F:]+\]:\d{1,5}$/.test(trimmed)) return trimmed;
  return "";
}

function formatHostPort(ip, port) {
  if (!ip) return "";
  const p = Number(port);
  const validPort = Number.isInteger(p) && p >= 1 && p <= 65535 ? p : 55225;
  return ip.includes(":") ? `[${ip}]:${validPort}` : `${ip}:${validPort}`;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { status: 204, headers: HEADERS });
    }

    if (url.pathname !== "/peers" && url.pathname !== "/") {
      return new Response(JSON.stringify({ error: "not_found" }), {
        status: 404,
        headers: HEADERS,
      });
    }

    const kv = env.PEERS_KV;
    if (!kv) {
      return new Response(JSON.stringify([]), { status: 200, headers: HEADERS });
    }

    const cfIp = (request.headers.get("CF-Connecting-IP") || "").trim();
    const port = url.searchParams.get("port") || "55225";
    const idRaw = (url.searchParams.get("id") || "").trim();
    const lan = sanitizeEndpoint(url.searchParams.get("lan") || "");
    const pub = formatHostPort(cfIp, port);

    // Register caller if it has a valid id and public IP (ignore diag probes)
    const id = idRaw.replace(/[^a-zA-Z0-9_-]/g, "").slice(0, 64);
    if (id && pub && !id.startsWith("diag")) {
      const record = JSON.stringify({
        id,
        ip: cfIp,
        pub,
        lan,
        ts: Date.now(),
      });
      await kv.put(`peer:${id}`, record, { expirationTtl: PEER_TTL_SECS });
    }

    const list = await kv.list({ prefix: "peer:", limit: MAX_RETURN_PEERS });
    const out = [];
    const seen = new Set();

    await Promise.all(
      list.keys.map(async (k) => {
        if (id && k.name === `peer:${id}`) return;
        const val = await kv.get(k.name);
        if (!val) return;
        try {
          const p = JSON.parse(val);
          const sameNat = cfIp && p.ip && p.ip === cfIp;
          const chosen = sameNat && p.lan ? p.lan : p.pub;
          if (chosen && !seen.has(chosen)) {
            seen.add(chosen);
            out.push(chosen);
          }
        } catch (_) {}
      })
    );

    return new Response(JSON.stringify(out), { status: 200, headers: HEADERS });
  },
};
