// TDS GA8 Q6 Durable Ledger — exactly-once apply via a single Durable Object.
const ATTEST_KEY_HEX = "6905833032a811e298ab8ea043f5ef2217ba4b79299634a6b1a478e7c25f13bc";

function hexToBytes(hex) {
  const b = new Uint8Array(hex.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
  return b;
}
function bytesToHex(buf) {
  return [...new Uint8Array(buf)].map((x) => x.toString(16).padStart(2, "0")).join("");
}
async function hmacHex(keyBytes, msg) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg));
  return bytesToHex(sig);
}
async function attest(nonce) {
  const proof = await hmacHex(hexToBytes(ATTEST_KEY_HEX), nonce);
  const proofUtf8 = await hmacHex(new TextEncoder().encode(ATTEST_KEY_HEX), nonce);
  return { proof: proofUtf8, attest: proofUtf8, proof_hex: proof, nonce };
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });
}

export class Ledger {
  constructor(state) {
    this.state = state;
  }
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && (url.pathname === "/apply" || url.pathname === "/events")) {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      let runId, key, account, delta;
      if (url.pathname === "/apply") {
        runId = String(body.run_id ?? "");
        key = String(body.key ?? "");
        account = String(body.op?.account ?? body.account ?? "");
        delta = Number(body.op?.delta ?? body.delta ?? body.amount);
      } else {
        runId = String(body.run_id ?? "events");
        key = String(body.id ?? body.key ?? "");
        account = String(body.account ?? "");
        delta = Number(body.amount ?? body.delta);
      }
      if (!key || !account || !Number.isFinite(delta)) return json({ error: "missing fields" }, 400);
      const appliedKey = `a:${runId}:${key}`;
      // Durable Object is single-threaded: check+apply+store is atomic here,
      // and storage is durable before we ack.
      const prev = await this.state.storage.get(appliedKey);
      if (prev !== undefined) {
        return json({ balance: prev.balance, account: prev.account, applied: false, duplicate: true });
      }
      const balKey = `bal:${account}`;
      const cur = (await this.state.storage.get(balKey)) || 0;
      const balance = cur + delta;
      await this.state.storage.put({ [balKey]: balance, [appliedKey]: { balance, account } });
      return json({ balance, account, applied: true, duplicate: false });
    }
    if (request.method === "GET" && url.pathname === "/balance") {
      const account = url.searchParams.get("account") || "";
      const balance = (await this.state.storage.get(`bal:${account}`)) || 0;
      return json({ account, balance });
    }
    if (request.method === "POST" && url.pathname === "/reset") {
      await this.state.storage.deleteAll();
      return json({ ok: true });
    }
    return json({ error: "not found" }, 404);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: { "access-control-allow-origin": "*", "access-control-allow-headers": "*", "access-control-allow-methods": "*" } });
    }
    if (url.pathname === "/attest") {
      return json(await attest(url.searchParams.get("nonce") || ""));
    }
    if (url.pathname === "/" || url.pathname === "/health") {
      return json({ ok: true, status: "ok" });
    }
    const stub = env.LEDGER.get(env.LEDGER.idFromName("ledger"));
    return stub.fetch(request);
  },
};
