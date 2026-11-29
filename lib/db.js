// Storage layer: Upstash Redis (Vercel) in production, local JSON file for development.
const fs = require('fs');
const os = require('os');
const path = require('path');

const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;
const remote = !!(URL_ && TOKEN);

async function cmd(args) {
  const r = await fetch(URL_, {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(args),
  });
  const j = await r.json();
  if (j.error) throw new Error('DB: ' + j.error);
  return j.result;
}

// ---- local fallback (dev only) ----
const FILE = path.join(process.env.ZEEN_DATA_DIR || os.tmpdir(), 'zeen-data.json');
let mem = null;
function load() {
  if (mem) return mem;
  try { mem = JSON.parse(fs.readFileSync(FILE, 'utf8')); } catch { mem = {}; }
  return mem;
}
function save() { try { fs.writeFileSync(FILE, JSON.stringify(mem)); } catch {} }

function assertReady() {
  if (!remote && process.env.VERCEL) {
    const e = new Error('Database connect nahi hai. Vercel > Storage mein Upstash Redis connect karein.');
    e.status = 500;
    throw e;
  }
}

const hitMem = {};
module.exports = {
  remote,
  // counts a hit for `key`; the count resets after windowSec seconds
  async hit(key, windowSec) {
    if (remote) {
      const n = await cmd(['INCR', key]);
      if (n === 1) await cmd(['EXPIRE', key, String(windowSec)]);
      return n;
    }
    const now = Date.now(), e = hitMem[key];
    if (!e || e.exp < now) { hitMem[key] = { n: 1, exp: now + windowSec * 1000 }; return 1; }
    return ++e.n;
  },
  // read several counters (made with hit) in one go
  async counts(keys) {
    if (!keys.length) return [];
    if (remote) { const r = await cmd(['MGET', ...keys]); return r.map((v) => Number(v) || 0); }
    const now = Date.now();
    return keys.map((k) => (hitMem[k] && hitMem[k].exp >= now ? hitMem[k].n : 0));
  },
  async get(key) {
    assertReady();
    if (remote) {
      const v = await cmd(['GET', key]);
      return v == null ? null : JSON.parse(v);
    }
    const v = load()[key];
    return v === undefined ? null : JSON.parse(JSON.stringify(v));
  },
  async set(key, val) {
    assertReady();
    if (remote) return cmd(['SET', key, JSON.stringify(val)]);
    load()[key] = JSON.parse(JSON.stringify(val));
    save();
  },
  async del(key) {
    assertReady();
    if (remote) return cmd(['DEL', key]);
    delete load()[key];
    save();
  },
  async incr(key) {
    assertReady();
    if (remote) return cmd(['INCR', key]);
    const m = load();
    m[key] = (Number(m[key]) || 0) + 1;
    save();
    return m[key];
  },
};
