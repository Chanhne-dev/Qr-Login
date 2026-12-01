// Plays the role of a phone: loads the pages from the real server, runs the page's own <script>
// against a fake navigator.credentials backed by a WebCrypto software authenticator.
const fs = require('node:fs'), vm = require('node:vm'), nodeCrypto = require('node:crypto');
const subtle = nodeCrypto.webcrypto.subtle;
const a = Object.fromEntries(process.argv.slice(2).map(s => { const i = s.indexOf('='); return [s.slice(0, i), s.slice(i + 1)]; }));
const BASE = a.base, TOKEN = a.token, ORIGIN = a.origin || BASE, RPID = a.rpid, XFF = a.xff || '10.0.0.1';
const b64u = b => Buffer.from(b).toString('base64url');
const ab = b => { const u = new Uint8Array(b.length); u.set(b); return u.buffer; };
const sha = b => nodeCrypto.createHash('sha256').update(b).digest();
const out = o => { console.log('RESULT ' + JSON.stringify(o)); process.exit(0); };

// ---- minimal CBOR + DER helpers
function head(major, n) { if (n < 24) return Buffer.from([major << 5 | n]); if (n < 256) return Buffer.from([major << 5 | 24, n]); return Buffer.from([major << 5 | 25, n >> 8, n & 255]); }
function cbor(v) {
  if (Buffer.isBuffer(v)) return Buffer.concat([head(2, v.length), v]);
  if (typeof v === 'string') { const b = Buffer.from(v); return Buffer.concat([head(3, b.length), b]); }
  if (typeof v === 'number') return v >= 0 ? head(0, v) : head(1, -1 - v);
  if (v instanceof Map) { const p = [head(5, v.size)]; for (const [k, x] of v) p.push(cbor(k), cbor(x)); return Buffer.concat(p); }
  throw new Error('cbor type');
}
function derInt(b) { let i = 0; while (i < b.length - 1 && b[i] === 0) i++; b = b.subarray(i); if (b[0] & 0x80) b = Buffer.concat([Buffer.from([0]), b]); return Buffer.concat([Buffer.from([2, b.length]), b]); }
function toDer(sig) { const body = Buffer.concat([derInt(sig.subarray(0, 32)), derInt(sig.subarray(32))]); return Buffer.concat([Buffer.from([0x30, body.length]), body]); }
const u32 = n => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

// ---- software authenticator persisted in a key file
async function loadAuthn(file, forgeFrom) {
  if (fs.existsSync(file) && !a.fresh) return JSON.parse(fs.readFileSync(file, 'utf8'));
  const kp = await subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const st = { priv: await subtle.exportKey('jwk', kp.privateKey), pub: b64u(Buffer.from(await subtle.exportKey('raw', kp.publicKey))),
               credId: b64u(nodeCrypto.randomBytes(32)), counter: 0, userHandle: null };
  fs.writeFileSync(file, JSON.stringify(st)); return st;
}
async function makeCredentials(st, file) {
  const priv = await subtle.importKey('jwk', st.priv, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign']);
  const credId = Buffer.from(st.credId, 'base64url');
  const save = () => fs.writeFileSync(file, JSON.stringify(st));
  return {
    async create(opts) {
      const pk = opts.publicKey;
      if (!(pk.challenge instanceof ArrayBuffer) || !(pk.user.id instanceof ArrayBuffer)) throw new Error('page did not decode challenge/user.id to ArrayBuffer');
      if (pk.rp.id !== RPID) throw new Error('rp id mismatch ' + pk.rp.id);
      st.userHandle = b64u(Buffer.from(pk.user.id)); save();
      const raw = Buffer.from(st.pub, 'base64url');
      const cose = cbor(new Map([[1, 2], [3, -7], [-1, 1], [-2, raw.subarray(1, 33)], [-3, raw.subarray(33)]]));
      const authData = Buffer.concat([sha(RPID), Buffer.from([0x45]), u32(0), Buffer.alloc(16), Buffer.from([credId.length >> 8, credId.length & 255]), credId, cose]);
      const att = cbor(new Map([['fmt', 'none'], ['attStmt', new Map()], ['authData', authData]]));
      const cd = Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge: b64u(Buffer.from(pk.challenge)), origin: ORIGIN, crossOrigin: false }));
      return { type: 'public-key', id: b64u(credId), rawId: ab(credId),
        response: { attestationObject: ab(att), clientDataJSON: ab(cd), getTransports() { return ['internal']; } },
        getClientExtensionResults() { return {}; } };
    },
    async get(opts) {
      const pk = opts.publicKey;
      if (!(pk.challenge instanceof ArrayBuffer)) throw new Error('page did not decode challenge to ArrayBuffer');
      const allowed = (pk.allowCredentials || []).map(c => { if (!(c.id instanceof ArrayBuffer)) throw new Error('allowCredentials id not ArrayBuffer'); return b64u(Buffer.from(c.id)); });
      const idToUse = a.forgeid ? a.forgeid : st.credId;
      if (!a.forgeid && !allowed.includes(st.credId)) { const e = new Error('no matching credential'); e.name = 'NotAllowedError'; throw e; }
      st.counter += 1; save();
      const authData = Buffer.concat([sha(RPID), Buffer.from([0x05]), u32(st.counter)]);
      const cd = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge: b64u(Buffer.from(pk.challenge)), origin: ORIGIN, crossOrigin: false }));
      const sig = toDer(Buffer.from(await subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, priv, Buffer.concat([authData, sha(cd)]))));
      const id = Buffer.from(idToUse, 'base64url');
      return { type: 'public-key', id: b64u(id), rawId: ab(id),
        response: { authenticatorData: ab(authData), clientDataJSON: ab(cd), signature: ab(sig), userHandle: st.userHandle ? ab(Buffer.from(st.userHandle, 'base64url')) : null },
        getClientExtensionResults() { return {}; } };
    }
  };
}

const IPHONE_UA = 'Mozilla/5.0 (iPhone; CPU iPhone OS 17_4 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.4 Mobile/15E148 Safari/604.1';
const H = { 'X-Forwarded-For': XFF, 'Origin': a.badorigin || ORIGIN, 'User-Agent': a.ua || IPHONE_UA };
(async () => {
  const get = await fetch(BASE + '/s/' + TOKEN, { headers: { 'X-Forwarded-For': XFF } });
  const getHtml = await get.text();
  if (a.mode === 'nocode') { const r = await fetch(BASE + '/s/' + TOKEN + '/options', { method: 'POST', headers: H, body: '' }); return out({ status: r.status }); }
  const policy = (get.headers.get('referrer-policy') || '').toLowerCase();
  const formOrigin = a.badorigin ? a.badorigin : (policy === 'no-referrer' ? 'null' : ORIGIN);
  let codeRes, html;
  if (a.code === undefined) { codeRes = get; html = getHtml; }
  else { codeRes = await fetch(BASE + '/s/' + TOKEN, { method: 'POST', headers: { ...H, 'Origin': formOrigin, 'Content-Type': 'application/x-www-form-urlencoded' }, body: 'code=' + a.code });
  html = await codeRes.text(); }
  if (a.mode === 'codeonly' || codeRes.status !== 200 || !html.includes('id="go"')) return out({ status: codeRes.status, wrongCode: html.includes('Wrong code'), page: false });
  const csp = codeRes.headers.get('content-security-policy') || '';
  const m = html.match(/<script nonce="([^"]+)">([\s\S]*?)<\/script>/);
  if (!m || !csp.includes("script-src 'nonce-" + m[1] + "'")) return out({ ok: false, message: 'CSP nonce missing or mismatched' });

  const file = a.keyfile; const st = await loadAuthn(file); const creds = await makeCredentials(st, file);
  let finalCb; const done = new Promise(r => finalCb = r);
  const el = id => { const o = { disabled: false, style: {}, value: a.label || '', _cls: '', _txt: '', handlers: {},
    addEventListener(ev, fn) { this.handlers[ev] = fn; } };
    Object.defineProperty(o, 'className', { set(v) { this._cls = v; if (v === 'o' || v === 'e') finalCb({ ok: v === 'o', message: this._txt }); }, get() { return this._cls; } });
    Object.defineProperty(o, 'textContent', { set(v) { this._txt = v; }, get() { return this._txt; } }); return o; };
  const els = { go: el('go'), st: el('st'), label: el('label') };
  const sandbox = { document: { getElementById: id => els[id] }, navigator: { credentials: { create: o => creds.create(o), get: o => creds.get(o) } },
    window: { PublicKeyCredential: function () {} }, location: { pathname: '/s/' + TOKEN }, atob, btoa, JSON, Uint8Array, String, Promise, Error, encodeURIComponent,
    fetch: (u, o) => fetch(BASE + u, { ...o, headers: { ...(o && o.headers), ...H } }) };
  vm.runInNewContext(m[2], sandbox);
  els.go.handlers.click();
  const res = await Promise.race([done, new Promise(r => setTimeout(() => r({ ok: false, message: 'TIMEOUT' }), 10000))]);
  out(res);
})().catch(e => out({ ok: false, message: 'DRIVER ERROR ' + e.message }));
