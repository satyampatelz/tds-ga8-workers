// TDS GA8 Q7 Merkle Vault — RFC 6962 Merkle log in a Durable Object.
const ATTEST_KEY_HEX = "60d20745d4b33093deeec30e6c01ed04f2fc231b36d123313d35c5d5ce7b1103";

function hexToBytes(hex) {
  const b = new Uint8Array(hex.length / 2);
  for (let i = 0; i < b.length; i++) b[i] = parseInt(hex.substr(i * 2, 2), 16);
  return b;
}
function bytesToHex(bytes) {
  return [...bytes].map((x) => x.toString(16).padStart(2, "0")).join("");
}
function b64ToBytes(s) {
  const bin = atob(s);
  const b = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) b[i] = bin.charCodeAt(i);
  return b;
}
function bytesToB64(bytes) {
  let bin = "";
  for (const x of bytes) bin += String.fromCharCode(x);
  return btoa(bin);
}
async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
}
async function leafHash(leafBytes) {
  const buf = new Uint8Array(1 + leafBytes.length);
  buf[0] = 0x00;
  buf.set(leafBytes, 1);
  return sha256(buf);
}
async function nodeHash(left, right) {
  const buf = new Uint8Array(1 + left.length + right.length);
  buf[0] = 0x01;
  buf.set(left, 1);
  buf.set(right, 1 + left.length);
  return sha256(buf);
}
// Merkle Tree Hash over leaf hashes[lo..hi) per RFC 6962.
async function mth(hashes, lo, hi) {
  const n = hi - lo;
  if (n === 0) return sha256(new Uint8Array(0));
  if (n === 1) return hashes[lo];
  let k = 1;
  while (k * 2 < n) k *= 2;
  const left = await mth(hashes, lo, lo + k);
  const right = await mth(hashes, lo + k, hi);
  return nodeHash(left, right);
}
// Audit path for leaf index m in tree of n leaves (hashes[lo..lo+n)), leaf-to-root.
async function auditPath(hashes, m, lo, n) {
  if (n === 1) return [];
  let k = 1;
  while (k * 2 < n) k *= 2;
  if (m < k) {
    const path = await auditPath(hashes, m, lo, k);
    path.push(await mth(hashes, lo + k, lo + n));
    return path;
  } else {
    const path = await auditPath(hashes, m - k, lo + k, n - k);
    path.push(await mth(hashes, lo, lo + k));
    return path;
  }
}
// RFC 6962 consistency proof SUBPROOF(m, D_n, b): first=m, second=n.
async function subproof(hashes, m, lo, n, b) {
  if (m === n) {
    if (b) return [];
    return [await mth(hashes, lo, lo + n)];
  }
  let k = 1;
  while (k * 2 < n) k *= 2;
  if (m <= k) {
    const path = await subproof(hashes, m, lo, k, b);
    path.push(await mth(hashes, lo + k, lo + n));
    return path;
  } else {
    const path = await subproof(hashes, m - k, lo + k, n - k, false);
    path.push(await mth(hashes, lo, lo + k));
    return path;
  }
}
async function hmacHex(keyBytes, msg) {
  const key = await crypto.subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return bytesToHex(new Uint8Array(await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(msg))));
}
function json(obj, status = 200) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: { "content-type": "application/json", "access-control-allow-origin": "*" },
  });
}

export class MerkleLog {
  constructor(state) {
    this.state = state;
    this.queue = Promise.resolve();
  }
  // Serialize: append is read-modify-write; concurrent appends must not lose leaves.
  fetch(request) {
    const run = () => this.handle(request);
    const result = this.queue.then(run, run);
    this.queue = result.then(() => {}, () => {});
    return result;
  }
  async leaves(runId) {
    return (await this.state.storage.get(`leaves:${runId}`)) || [];
  }
  async hashes(leaves) {
    // Spec: leaf_hash = SHA-256(0x00 || utf8(data)); data is a plain string.
    const out = [];
    for (const d of leaves) out.push(await leafHash(new TextEncoder().encode(d)));
    return out;
  }
  async handle(request) {
    const url = new URL(request.url);
    if (request.method === "POST" && url.pathname === "/reset") {
      let body = {};
      try { body = await request.json(); } catch {}
      const runId = String(body.run_id ?? "");
      await this.state.storage.delete(`leaves:${runId}`);
      const root = bytesToHex(await mth([], 0, 0));
      return json({ ok: true, tree_size: 0, size: 0, root });
    }
    if (request.method === "POST" && url.pathname === "/append") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      const runId = String(body.run_id ?? "");
      let data = body.data;
      if (data === undefined) data = body.leaf;
      if (data === undefined || data === null) return json({ error: "data required" }, 400);
      if (typeof data !== "string") data = JSON.stringify(data);
      const leaves = await this.leaves(runId);
      leaves.push(data);
      await this.state.storage.put(`leaves:${runId}`, leaves);
      const hashes = await this.hashes(leaves);
      const root = bytesToHex(await mth(hashes, 0, hashes.length));
      return json({ index: leaves.length - 1, tree_size: leaves.length, size: leaves.length, root });
    }
    if (url.pathname === "/proof" && (request.method === "POST" || request.method === "GET")) {
      let runId = url.searchParams.get("run_id") || "";
      let index = Number(url.searchParams.get("index"));
      if (request.method === "POST") {
        let body;
        try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
        runId = String(body.run_id ?? runId);
        index = Number(body.index);
      }
      const leaves = await this.leaves(runId);
      if (!Number.isInteger(index) || index < 0 || index >= leaves.length) {
        return json({ error: "index out of range" }, 400);
      }
      const hashes = await this.hashes(leaves);
      const path = (await auditPath(hashes, index, 0, leaves.length)).map(bytesToHex);
      const root = bytesToHex(await mth(hashes, 0, hashes.length));
      return json({
        index,
        tree_size: leaves.length,
        size: leaves.length,
        leaf: leaves[index],
        audit_path: path,
        proof: path,
        root,
      });
    }
    if (request.method === "GET" && url.pathname === "/root") {
      const leaves = await this.leaves(url.searchParams.get("run_id") || "");
      const hashes = await this.hashes(leaves);
      const root = bytesToHex(await mth(hashes, 0, hashes.length));
      return json({ tree_size: leaves.length, size: leaves.length, root });
    }
    if (request.method === "POST" && url.pathname === "/consistency") {
      let body;
      try { body = await request.json(); } catch { return json({ error: "bad json" }, 400); }
      const leaves = await this.leaves(String(body.run_id ?? ""));
      const first = Number(body.first);
      const second = Number(body.second ?? leaves.length);
      if (!Number.isInteger(first) || !Number.isInteger(second) || first < 0 || second < first || second > leaves.length) {
        return json({ error: "bad first/second" }, 400);
      }
      const hashes = await this.hashes(leaves);
      let proof = [];
      if (first > 0 && first < second) {
        proof = (await subproof(hashes, first, 0, second, true)).map(bytesToHex);
      }
      return json({ first, second, proof, consistency_proof: proof });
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
      const nonce = url.searchParams.get("nonce") || "";
      const proof = await hmacHex(hexToBytes(ATTEST_KEY_HEX), nonce);
      const proofUtf8 = await hmacHex(new TextEncoder().encode(ATTEST_KEY_HEX), nonce);
      return json({ proof: proofUtf8, attest: proofUtf8, proof_hex: proof, nonce });
    }
    if (url.pathname === "/" || url.pathname === "/health") return json({ ok: true, status: "ok" });
    const stub = env.MERKLE.get(env.MERKLE.idFromName("merkle"));
    return stub.fetch(request);
  },
};
// attest fix
