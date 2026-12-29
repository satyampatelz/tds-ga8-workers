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
    this.queue = Promise.resolve();
  }
  // Serialize all requests: check+apply+store must be atomic even when
  // duplicate deliveries arrive concurrently (await points would interleave).
  fetch(request) {
    const run = () => this.handle(request);
    const result = this.queue.then(run, run);
    this.queue = result.then(() => {}, () => {});
    return result;
  }
  async loadRun(runId) {
    return (await this.state.storage.get(`run:${runId}`)) || { balances: {}, applied: {} };
  }
  async handle(request) {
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
      const run = await this.loadRun(runId);
      // Key is authoritative: a repeated (run_id, key) changes nothing,
      // even if the body was tampered with.
      if (run.applied[key]) {
        return json({ applied: false, duplicate: true, balances: run.balances, balance: run.balances[account] ?? 0, account });
      }
      run.balances[account] = (run.balances[account] ?? 0) + delta;
      run.applied[key] = true;
      await this.state.storage.put(`run:${runId}`, run);
      return json({ applied: true, duplicate: false, balances: run.balances, balance: run.balances[account], account });
    }
    if (request.method === "GET" && url.pathname === "/state") {
      const run = await this.loadRun(url.searchParams.get("run_id") || "");
      return json({ balances: run.balances });
    }
    if (request.method === "GET" && url.pathname === "/balance") {
      const account = url.searchParams.get("account") || "";
      const run = await this.loadRun(url.searchParams.get("run_id") || "");
      return json({ account, balance: run.balances[account] ?? 0, balances: run.balances });
    }
    if (request.method === "POST" && url.pathname === "/reset") {
      let body = {};
      try { body = await request.json(); } catch {}
      if (body.run_id !== undefined) await this.state.storage.delete(`run:${body.run_id}`);
      else await this.state.storage.deleteAll();
      return json({ ok: true, balances: {} });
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
