'use strict';
// NYRO Premium: GitHub Actions "server". Phase 1 (no args): decide every open request, write data + out/replies.json.
// Phase 2 ("reply"): post encrypted replies and close the issues. Data is committed BETWEEN the phases.
const fs = require('fs'), path = require('path'), crypto = require('crypto');
const nacl = require('tweetnacl');
const API = process.env.GH_API || 'https://api.github.com';
const REPO = process.env.GITHUB_REPOSITORY, TOKEN = process.env.GITHUB_TOKEN;
const DATA = process.env.NYRO_DATA || 'data', OUT = process.env.NYRO_OUT || 'out';
const ALPH = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const b64 = s => new Uint8Array(Buffer.from(s, 'base64'));
const enc = u => Buffer.from(u).toString('base64');
const b64u = b => Buffer.from(b).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

async function gh(method, url, body) {
  const r = await fetch(API + url, { method, headers: { Authorization: 'Bearer ' + TOKEN, Accept: 'application/vnd.github+json',
    'X-GitHub-Api-Version': '2022-11-28', 'Content-Type': 'application/json', 'User-Agent': 'nyro-bot' }, body: body ? JSON.stringify(body) : undefined });
  if (!r.ok) throw new Error(method + ' ' + url + ' -> ' + r.status);
  return r.status === 204 ? null : r.json();
}
function secrets() {
  const hmac = process.env.HMAC_SECRET, seed = process.env.SIGN_SEED, box = process.env.BOX_SK;
  if (!hmac || !seed || !box) throw new Error('missing secrets');
  const sseed = b64(seed), bsk = b64(box);
  if (sseed.length !== 32 || bsk.length !== 32) throw new Error('bad secret length');
  return { hmac, signSk: nacl.sign.keyPair.fromSeed(sseed).secretKey, boxSk: bsk };
}
function readJSON(f, dflt) { try { return JSON.parse(fs.readFileSync(f, 'utf8')); } catch (e) { return dflt; } }
function loadCodes() {
  const set = new Set();
  let files = []; try { files = fs.readdirSync(DATA); } catch (e) {}
  files.filter(f => /^codes.*\.json$/.test(f)).forEach(f => (readJSON(path.join(DATA, f), {}).codes || []).forEach(h => set.add(h)));
  return set;
}
function encryptTo(epk, boxSk, obj) {
  const nonce = nacl.randomBytes(24);
  const ct = nacl.box(new Uint8Array(Buffer.from(JSON.stringify(obj))), nonce, epk, boxSk);
  return JSON.stringify({ n: enc(nonce), c: enc(ct) });
}
function decide(it, S, codes, used, state) {
  const out = { number: it.number, body: null };
  let req; try { req = JSON.parse(String(it.body || '').trim()); } catch (e) { return out; }
  if (!req || req.v !== 1 || typeof req.did !== 'string' || !/^[A-Za-z0-9_-]{16,64}$/.test(req.did)) return out;
  let epk, n, c; try { epk = b64(req.epk); n = b64(req.n); c = b64(req.c); } catch (e) { return out; }
  if (epk.length !== 32 || n.length !== 24 || c.length < 16 || c.length > 200) return out;
  const reply = o => { console.log("DBG_DECIDE", JSON.stringify({ok:o.ok,error:o.error||null})); out.body = encryptTo(epk, S.boxSk, o); return out; };
  const pt = nacl.box.open(c, n, epk, S.boxSk);
  if (!pt) return out;                                   // not encrypted for us: ignore silently
  const parts = Buffer.from(pt).toString('utf8').split('|');
  const code = parts[0], did = parts[1];
  if (did !== req.did || !/^[A-Z0-9]{12}$/.test(code) || [...code].some(ch => !ALPH.includes(ch))) return reply({ ok: false, error: 'format' });
  const h = crypto.createHmac('sha256', S.hmac).update(code).digest('hex');
  const dh = crypto.createHash('sha256').update(did).digest('hex').slice(0, 16);
  if (used[h]) { if (used[h] !== dh) return reply({ ok: false, error: 'used' }); }   // same device again: idempotent re-issue
  else if (codes.has(h)) { used[h] = dh; state.changed = true; }
  else return reply({ ok: false, error: 'invalid' });
  const payload = b64u(Buffer.from(JSON.stringify({ v: 1, tier: 'premium', did, cid: h.slice(0, 8), iat: Math.floor(Date.now() / 1000) })));
  const sig = nacl.sign.detached(new Uint8Array(Buffer.from(payload, 'ascii')), S.signSk);
  console.log("DBG_DECIDE_ACCEPT"); return reply({ ok: true, token: payload + '.' + b64u(sig) });
}
async function phase1() {
  const S = secrets(), codes = loadCodes();
  const usedFile = path.join(DATA, 'used.json');
  const used = (readJSON(usedFile, {}).used) || {};
  const list = await gh('GET', '/repos/' + REPO + '/issues?state=open&per_page=100&sort=created&direction=asc');
  const reqs = list.filter(i => !i.pull_request && String(i.title || '').startsWith('nyro-req')).slice(0, 60);
  const state = { changed: false }, replies = [];
  for (const it of reqs) replies.push(decide(it, S, codes, used, state));
  fs.mkdirSync(OUT, { recursive: true });
  fs.writeFileSync(path.join(OUT, 'replies.json'), JSON.stringify(replies));
  if (state.changed) {
    const sorted = {}; Object.keys(used).sort().forEach(k => sorted[k] = used[k]);
    fs.mkdirSync(DATA, { recursive: true });
    fs.writeFileSync(usedFile, JSON.stringify({ v: 1, used: sorted }, null, 1) + '\n');
  }
  console.log('requests:', reqs.length, 'data changed:', state.changed);
}
async function phase2() {
  const replies = readJSON(path.join(OUT, 'replies.json'), []);
  for (const r of replies) {
    try {
      if (r.body) await gh('POST', '/repos/' + REPO + '/issues/' + r.number + '/comments', { body: r.body });
      await gh('PATCH', '/repos/' + REPO + '/issues/' + r.number, { state: 'closed', state_reason: 'completed', body: 'processed' });
    } catch (e) { console.log('reply failed for #' + r.number + ': ' + e.message); }
  }
  console.log('replied:', replies.length);
}
(process.argv[2] === 'reply' ? phase2() : phase1()).catch(e => { console.error(e.message); process.exit(1); });
