// Chumalens client galleries — single-file Cloudflare Worker (no imports).
//
// Storage layout:
//   - Gallery metadata (title, salted password hash, expiry, file list) lives
//     in Cloudflare KV, binding name: GALLERIES.
//   - Photo originals and thumbnails live in a PRIVATE Backblaze B2 bucket,
//     accessed through its S3-compatible API with AWS Signature Version 4
//     signed requests (implemented below with WebCrypto). Clients only ever
//     receive short-lived (1h) presigned GET URLs, issued after the Worker
//     has checked their session cookie.
//
// Required configuration (Worker settings):
//   Bindings: GALLERIES (KV namespace)
//   Vars:     B2_ENDPOINT  e.g. "s3.us-west-004.backblazeb2.com" (host only, no scheme)
//             B2_BUCKET    the private B2 bucket name
//   Secrets:  B2_KEY_ID    B2 application key ID (bucket-scoped, read+write)
//             B2_APP_KEY   B2 application key secret
//             ADMIN_PASSWORD, SESSION_SECRET
//
// Object keys in B2: photos/<slug>/<fileId> and thumbs/<slug>/<fileId>.

const enc = new TextEncoder();
const dec = new TextDecoder();

function b64url(bytes) {
  let s = btoa(String.fromCharCode(...new Uint8Array(bytes)));
  return s.replaceAll('+', '-').replaceAll('/', '_').replaceAll('=', '');
}
function b64urlJson(obj) { return b64url(enc.encode(JSON.stringify(obj))); }
async function sha256hex(text) {
  const h = await crypto.subtle.digest('SHA-256', enc.encode(text));
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, '0')).join('');
}
async function hmacHex(secret, text) {
  const key = await crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(text));
  return [...new Uint8Array(sig)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function randHex(n) { const a = new Uint8Array(n); crypto.getRandomValues(a); return [...a].map(b => b.toString(16).padStart(2, '0')).join(''); }
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let out = 0; for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return out === 0;
}
function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', 'Cache-Control': 'no-store', ...headers } });
}
function parseCookies(req) {
  const out = {}; const h = req.headers.get('Cookie') || '';
  for (const part of h.split(';')) { const i = part.indexOf('='); if (i > 0) out[part.slice(0, i).trim()] = decodeURIComponent(part.slice(i + 1).trim()); }
  return out;
}

// ---------- sessions ----------
async function makeSession(env, scope, expMs) {
  const payload = b64urlJson({ scope, exp: Date.now() + expMs });
  const sig = await hmacHex(env.SESSION_SECRET, payload);
  return payload + '.' + sig;
}
async function readSession(env, req, scopeWanted) {
  const cookies = parseCookies(req);
  const raw = cookies['cg_sess']; if (!raw) return null;
  const dot = raw.lastIndexOf('.'); if (dot < 0) return null;
  const payload = raw.slice(0, dot), sig = raw.slice(dot + 1);
  const expect = await hmacHex(env.SESSION_SECRET, payload);
  if (!timingSafeEqual(sig, expect)) return null;
  try {
    const data = JSON.parse(dec.decode(Uint8Array.from(atob(payload.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0))));
    if (data.exp < Date.now()) return null;
    if (scopeWanted && data.scope !== scopeWanted && data.scope !== 'admin') return null;
    return data;
  } catch { return null; }
}
function sessionCookie(value, maxAgeSec) {
  return `cg_sess=${encodeURIComponent(value)}; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age=${maxAgeSec}`;
}

// ---------- gallery records (KV) ----------
async function getGallery(env, slug) {
  const raw = await env.GALLERIES.get('gallery:' + slug);
  return raw ? JSON.parse(raw) : null;
}
async function putGallery(env, g) { await env.GALLERIES.put('gallery:' + g.slug, JSON.stringify(g)); }
function isExpired(g) { return Date.now() > g.expiresAt; }

// ---------- Backblaze B2 (S3-compatible) storage, SigV4 signed ----------
function b2Region(env) {
  // Endpoint host looks like "s3.us-west-004.backblazeb2.com"; B2 expects the
  // region string exactly as it appears there ("us-west-004").
  const parts = String(env.B2_ENDPOINT || '').split('.');
  return parts[0] === 's3' ? parts[1] : parts[0];
}
function s3Encode(str) {
  return encodeURIComponent(str).replace(/[!'()*]/g, c => '%' + c.charCodeAt(0).toString(16).toUpperCase());
}
function b2ObjectUrl(env, key) {
  const path = '/' + s3Encode(String(env.B2_BUCKET)) + '/' + key.split('/').map(s3Encode).join('/');
  return { host: env.B2_ENDPOINT, path, url: 'https://' + env.B2_ENDPOINT + path };
}
async function hmacBytes(keyBytes, text) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(text)));
}
async function sha256hexData(data) {
  const h = await crypto.subtle.digest('SHA-256', data);
  return [...new Uint8Array(h)].map(b => b.toString(16).padStart(2, '0')).join('');
}
function hexOf(bytes) { return [...bytes].map(b => b.toString(16).padStart(2, '0')).join(''); }
function amzDates() {
  const d = new Date();
  const p = n => String(n).padStart(2, '0');
  const date = '' + d.getUTCFullYear() + p(d.getUTCMonth() + 1) + p(d.getUTCDate());
  return { date, amz: date + 'T' + p(d.getUTCHours()) + p(d.getUTCMinutes()) + p(d.getUTCSeconds()) + 'Z' };
}
function b2Scope(env, date) { return `${date}/${b2Region(env)}/s3/aws4_request`; }
async function b2SigningKey(env, date) {
  let k = await hmacBytes(enc.encode('AWS4' + env.B2_APP_KEY), date);
  k = await hmacBytes(k, b2Region(env));
  k = await hmacBytes(k, 's3');
  k = await hmacBytes(k, 'aws4_request');
  return k;
}
// Header-signed fetch call against B2 (payload signed with its SHA-256 hash).
async function b2Request(env, method, key, body, contentType) {
  const { host, path, url } = b2ObjectUrl(env, key);
  const payloadHash = await sha256hexData(body || new ArrayBuffer(0));
  const { date, amz } = amzDates();
  const signed = { host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amz };
  if (contentType) signed['content-type'] = contentType;
  const names = Object.keys(signed).sort();
  const canonicalHeaders = names.map(n => `${n}:${signed[n]}\n`).join('');
  const canonicalRequest = [method, path, '', canonicalHeaders, names.join(';'), payloadHash].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
  const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
  const out = new Headers();
  // 'host' is signed but not set explicitly: fetch derives it from the URL.
  for (const n of names) if (n !== 'host') out.set(n, signed[n]);
  out.set('Authorization', `AWS4-HMAC-SHA256 Credential=${env.B2_KEY_ID}/${b2Scope(env, date)}, SignedHeaders=${names.join(';')}, Signature=${signature}`);
  return fetch(url, { method, headers: out, body: body || undefined });
}
async function b2Put(env, key, buf, contentType) {
  await env.PHOTOS.put(key, buf, { httpMetadata: { contentType: contentType || 'application/octet-stream' } });
}
async function b2GetReal(env, key) {
  const r = await b2Request(env, 'GET', key);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('B2 GET failed: ' + r.status);
  return { body: r.body, size: Number(r.headers.get('Content-Length') || 0), contentType: r.headers.get('Content-Type') || 'application/octet-stream' };
}
async function b2Delete(env, key) {
  await env.PHOTOS.delete(key);
}
// ListObjectsV2 over the B2 bucket (optionally under a prefix), following
// continuation tokens. Returns [{key, size}]. Kept for the R2 migration.
async function b2ListReal(env, prefix) {
  const out = [];
  let token = null;
  for (let page = 0; page < 20; page++) {
    const params = { 'list-type': '2' };
    if (prefix) params.prefix = prefix;
    if (token) params['continuation-token'] = token;
    const qs = Object.keys(params).sort().map(k => s3Encode(k) + '=' + s3Encode(params[k])).join('&');
    const host = env.B2_ENDPOINT;
    const path = '/' + s3Encode(String(env.B2_BUCKET));
    const { date, amz } = amzDates();
    const payloadHash = await sha256hexData(new ArrayBuffer(0));
    const signed = { host, 'x-amz-content-sha256': payloadHash, 'x-amz-date': amz };
    const names = Object.keys(signed).sort();
    const canonicalHeaders = names.map(n => `${n}:${signed[n]}\n`).join('');
    const canonicalRequest = ['GET', path, qs, canonicalHeaders, names.join(';'), payloadHash].join('\n');
    const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
    const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
    const headers = new Headers();
    for (const n of names) if (n !== 'host') headers.set(n, signed[n]);
    headers.set('Authorization', `AWS4-HMAC-SHA256 Credential=${env.B2_KEY_ID}/${b2Scope(env, date)}, SignedHeaders=${names.join(';')}, Signature=${signature}`);
    const r = await fetch(`https://${host}${path}?${qs}`, { headers });
    if (!r.ok) throw new Error('B2 LIST failed: ' + r.status);
    const xml = await r.text();
    for (const m of xml.matchAll(/<Contents>([\s\S]*?)<\/Contents>/g)) {
      const km = /<Key>([\s\S]*?)<\/Key>/.exec(m[1]);
      const sm = /<Size>(\d+)<\/Size>/.exec(m[1]);
      if (km) out.push({ key: km[1].replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>'), size: sm ? +sm[1] : 0 });
    }
    const trunc = /<IsTruncated>true<\/IsTruncated>/.test(xml);
    const tm = /<NextContinuationToken>([\s\S]*?)<\/NextContinuationToken>/.exec(xml);
    if (!trunc || !tm) break;
    token = tm[1];
  }
  return out;
}
// Primary storage is Cloudflare R2 (binding PHOTOS). These keep the b2*
// names/signatures so existing call sites work unchanged.
async function b2Get(env, key) {
  const o = await env.PHOTOS.get(key);
  if (!o) return null;
  return { body: o.body, size: o.size, contentType: (o.httpMetadata && o.httpMetadata.contentType) || 'application/octet-stream' };
}
async function b2ListObjects(env, prefix) {
  const out = [];
  let cursor = null;
  for (let page = 0; page < 50; page++) {
    const opts = { limit: 1000 };
    if (prefix) opts.prefix = prefix;
    if (cursor) opts.cursor = cursor;
    const r = await env.PHOTOS.list(opts);
    for (const o of r.objects) out.push({ key: o.key, size: o.size });
    if (!r.truncated) break;
    cursor = r.cursor;
  }
  return out;
}
function contentTypeFor(name) {
  const ext = String(name || '').split('.').pop().toLowerCase();
  if (ext === 'jpg' || ext === 'jpeg') return 'image/jpeg';
  if (ext === 'png') return 'image/png';
  if (ext === 'heic') return 'image/heic';
  if (ext === 'webp') return 'image/webp';
  if (ext === 'gif') return 'image/gif';
  return 'application/octet-stream';
}
// Presigned GET URL (query-signed, UNSIGNED-PAYLOAD), valid for expiresSec.
async function b2PresignedGet(env, key, expiresSec = 3600, downloadName) {
  const { host, path } = b2ObjectUrl(env, key);
  const { date, amz } = amzDates();
  const params = {
    'X-Amz-Algorithm': 'AWS4-HMAC-SHA256',
    'X-Amz-Credential': `${env.B2_KEY_ID}/${b2Scope(env, date)}`,
    'X-Amz-Date': amz,
    'X-Amz-Expires': String(expiresSec),
    'X-Amz-SignedHeaders': 'host'
  };
  if (downloadName) { const dn = downloadName.replace(/["\r\n]/g, ''); const ascii = dn.replace(/[^\x20-\x7e]/g, '_'); params['response-content-disposition'] = `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(dn).replace(/'/g, '%27')}`; }
  params['response-content-type'] = contentTypeFor(downloadName);
  const canonicalQuery = Object.keys(params).sort().map(k => `${s3Encode(k)}=${s3Encode(params[k])}`).join('&');
  const canonicalRequest = ['GET', path, canonicalQuery, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
  const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
  return `https://${host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// ---------- HTML shell (shared design) ----------
const LOGO_SVG = `<img src="data:image/png;base64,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" width="84" height="100" alt="Chumalens" style="display:block;margin:0 auto">`;
const CSS = `
:root{--ink:#111;--sub:#6b6b6b;--line:#e7e7e7;--bg:#fff}
*{box-sizing:border-box;margin:0;padding:0}
html,body{background:var(--bg);color:var(--ink);font-family:-apple-system,BlinkMacSystemFont,"Helvetica Neue","Hiragino Kaku Gothic ProN",sans-serif;-webkit-font-smoothing:antialiased}
a{color:inherit}
.wrap{max-width:1120px;margin:0 auto;padding:0 20px}
header.site{padding:28px 0 8px;text-align:center}
header.site .brand{font-size:15px;letter-spacing:.42em;font-weight:600;text-transform:uppercase}
header.site .brand small{display:block;letter-spacing:.3em;font-size:10px;color:var(--sub);margin-top:6px;font-weight:400}
.center{min-height:62vh;display:flex;flex-direction:column;align-items:center;justify-content:center;text-align:center;padding:40px 20px}
h1.title{font-size:clamp(26px,5vw,44px);font-weight:600;letter-spacing:.02em;line-height:1.25}
.sub{color:var(--sub);font-size:14px;margin-top:12px;letter-spacing:.06em}
input[type=password],input[type=text]{width:min(340px,86vw);padding:14px 16px;border:1px solid var(--line);border-radius:999px;font-size:16px;text-align:center;outline:none;margin-top:26px;background:#fff}
input:focus{border-color:#111}
button.btn{margin-top:14px;padding:13px 34px;border-radius:999px;border:1px solid #111;background:#111;color:#fff;font-size:14px;letter-spacing:.14em;cursor:pointer;transition:opacity .2s}
button.btn:hover{opacity:.82}
button.ghost{background:#fff;color:#111}
.err{color:#c0392b;font-size:13px;margin-top:14px;min-height:18px}
.cd{text-align:center;padding:18px 12px 2px}.cd b{display:block;font-size:16px;letter-spacing:.24em;font-weight:600}.cd span{display:block;color:var(--sub);font-size:12.5px;margin-top:5px;letter-spacing:.04em}.cd.soon b{color:#c0392b}
.hero{position:relative;margin-top:18px;border-radius:18px;overflow:hidden;background:#f4f4f4}
.hero img{width:100%;height:auto;display:block}
.hero .cap{position:absolute;inset:auto 0 0 0;padding:56px 28px 26px;background:linear-gradient(transparent,rgba(0,0,0,.52));color:#fff;text-align:left}
.hero .cap h1{font-size:clamp(26px,4.6vw,42px);font-weight:600}
.hero .cap p{opacity:.85;font-size:13px;letter-spacing:.12em;margin-top:6px}
.grid{display:flex;gap:10px;padding:26px 0 10px;align-items:flex-start}
@media(min-width:768px){.grid{gap:14px}}
.gcol{flex:1 1 0;min-width:0;display:flex;flex-direction:column;gap:10px}
@media(min-width:768px){.gcol{gap:14px}}
.grid figure{border-radius:12px;overflow:hidden;background:#f4f4f4;cursor:pointer;position:relative;margin:0}
.pdel{position:absolute;top:8px;right:8px;width:30px;height:30px;border-radius:50%;border:none;background:rgba(17,17,17,.72);color:#fff;font-size:17px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;z-index:2}.pdel:hover{background:#c0392b}
.grid figure.tile{cursor:grab}
.grid figure.tile.dragging{opacity:.4}
.grid figure.tile.dragover-before{box-shadow:-5px 0 0 #111}
.grid figure.tile.dragover-after{box-shadow:5px 0 0 #111}
.grid img{width:100%;height:auto;display:block;transition:transform .5s}
.grid figure:hover img{transform:scale(1.03)}
.reveal{opacity:0;transform:translateY(16px)}
.reveal.in{opacity:1;transform:none;transition:opacity .8s ease,transform .8s ease}
.hero-anim{animation:heroIn 1.4s cubic-bezier(.22,.8,.3,1) both}
@keyframes heroIn{from{opacity:0;transform:scale(1.05)}to{opacity:1;transform:scale(1)}}
.fadeup{animation:fadeUp 1s ease .25s both}
@keyframes fadeUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.toolbar{display:flex;gap:10px;justify-content:center;padding:8px 0 0;flex-wrap:wrap}
footer.site{padding:44px 0 30px;text-align:center;color:var(--sub);font-size:12px;letter-spacing:.18em}
.ig-link{display:inline-flex;color:#111;opacity:.7;margin-bottom:14px;transition:opacity .3s}
.ig-link svg{width:22px;height:22px}
.ig-link:hover{opacity:1}
.lb{position:fixed;inset:0;background:rgba(10,10,10,.94);display:none;align-items:center;justify-content:center;flex-direction:column;z-index:50;padding:calc(6px + env(safe-area-inset-top)) 0 calc(30px + env(safe-area-inset-bottom))}
.lb.open{display:flex}
.lbview{flex:1;min-height:0;width:100%;overflow:hidden}
.lbtrack{display:flex;height:100%;will-change:transform}
.lbslide{flex:0 0 100%;height:100%;display:flex;align-items:center;justify-content:center}
.lbslide img{max-width:94vw;max-height:100%;border-radius:8px;display:block}
.lb .row{position:static;transform:none;display:flex;gap:10px;justify-content:center;width:100%;margin:0;padding-top:12px;flex:0 0 auto}
.lb button{padding:10px 22px;border-radius:999px;border:1px solid #fff;background:transparent;color:#fff;cursor:pointer;font-size:13px;letter-spacing:.1em}
.lb .lbnav{position:absolute;top:50%;transform:translateY(-50%);border:none;padding:18px 16px;font-size:38px;line-height:1;opacity:.5;text-shadow:0 1px 10px rgba(0,0,0,.7);z-index:3;background:none}
.lb .lbnav.prev{left:2px}
.lb .lbnav.next{right:2px}
.lb .lbnav.off{opacity:.12;pointer-events:none}
.lbtop{flex:0 0 auto;width:100%;display:flex;justify-content:flex-end;padding:0 4px 4px}
.lb .lbx{position:static;border:none;background:none;color:#fff;font-size:30px;line-height:1;opacity:.6;padding:8px 10px;cursor:pointer}
.note{font-size:12px;color:var(--sub);margin-top:10px}
`;
function pageShell(body) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><link rel="icon" type="image/png" href="data:image/png;base64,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"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chumalens — Client Gallery</title><style>${CSS}</style></head><body>
<header class="site"><div class="brand">Chumalens<small>GALLERY</small></div></header>
${body}
<footer class="site"><a class="ig-link" href="https://www.instagram.com/monday_canberran/" target="_blank" rel="noreferrer" aria-label="Instagram — @monday_canberran"><svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><rect x="2.5" y="2.5" width="19" height="19" rx="5.5"/><circle cx="12" cy="12" r="4.2"/><circle cx="17.4" cy="6.6" r="1" fill="currentColor" stroke="none"/></svg></a><div>CHUMALENS · CANBERRA</div></footer></body></html>`;
}

// ---------- client pages ----------
function landingPage() {
  return pageShell(`<main class="center">${LOGO_SVG}
  <h1 class="title" style="margin-top:18px">Your gallery awaits</h1>
  <p class="sub">Enter your gallery code to continue.</p>
  <input type="text" id="code" placeholder="Gallery code" autocomplete="off">
  <button class="btn" onclick="location.href='/g/'+encodeURIComponent(document.getElementById('code').value.trim())">OPEN</button>
  </main>`);
}
function galleryPage(slug) {
  return pageShell(`<main class="wrap" id="app"><div class="center"><p class="sub">Loading…</p></div></main>
<script>
const slug=${JSON.stringify(slug)};
const app=document.getElementById('app');
document.querySelectorAll('.ig-link').forEach(a=>{a.href='/g/'+slug+'/ig'});
let viewed=false;
function esc(s){return s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function load(){
  const r=await fetch('/api/g/'+slug+'/info'); const d=await r.json();
  if(!d.exists){app.innerHTML='<div class="center"><h1 class="title">Gallery not found</h1><p class="sub">Please check your link.</p></div>';return}
  if(d.expired){app.innerHTML='<div class="center"><h1 class="title">'+esc(d.title)+'</h1><p class="sub">This gallery has expired. Please contact your photographer.</p></div>';return}
  if(!d.unlocked){lockScreen(d);return}
  showGallery(d);
  if(!viewed){viewed=true;fetch('/api/g/'+slug+'/view',{method:'POST'}).catch(()=>{})}
}
function lockScreen(d){
  app.innerHTML=\`<div class="center">
    <div style="opacity:.9">${LOGO_SVG}</div>
    <h1 class="title" style="margin-top:20px">\${esc(d.title)}</h1>
    <p class="sub">This gallery is private. Enter the password to open it.</p>
    <input type="password" id="pw" placeholder="Password" autocomplete="current-password">
    <button class="btn" id="open">OPEN GALLERY</button>
    <div class="err" id="err"></div></div>\`;
  const pw=document.getElementById('pw'), err=document.getElementById('err');
  async function go(){
    err.textContent='';
    const r=await fetch('/api/g/'+slug+'/unlock',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value})});
    if(r.ok){load()} else {err.textContent='Incorrect password. Please try again.'}
  }
  document.getElementById('open').onclick=go;
  pw.addEventListener('keydown',e=>{if(e.key==='Enter')go()});
  pw.focus();
}
function fmtDate(ms){const d=new Date(ms);return d.getFullYear()+'.'+String(d.getMonth()+1).padStart(2,'0')+'.'+String(d.getDate()).padStart(2,'0')}
function crcTable(){const t=[];for(let n=0;n<256;n++){let c=n;for(let k=0;k<8;k++)c=c&1?(0xEDB88320^(c>>>1)):(c>>>1);t[n]=c>>>0}return t}
const CRCT=crcTable();
function crc32(buf){let c=~0;for(let i=0;i<buf.length;i++)c=CRCT[(c^buf[i])&255]^(c>>>8);return (~c)>>>0}
function u16(n){return new Uint8Array([n&255,(n>>8)&255])}
function u32(n){return new Uint8Array([n&255,(n>>8)&255,(n>>16)&255,(n>>24)&255])}
function ucat(arrs){let len=0;arrs.forEach(a=>len+=a.length);const out=new Uint8Array(len);let o=0;arrs.forEach(a=>{out.set(a,o);o+=a.length});return out}
async function zipStore(files){
  const enc=new TextEncoder(); const chunks=[]; const central=[]; let offset=0;
  const _now=new Date(); const dtime=((_now.getHours()<<11)|(_now.getMinutes()<<5)|(_now.getSeconds()>>1))&0xffff; const ddate=(((Math.max(_now.getFullYear(),1980)-1980)<<9)|((_now.getMonth()+1)<<5)|_now.getDate())&0xffff;
  for(const f of files){
    const buf=new Uint8Array(await f.arrayBuffer());
    const name=enc.encode(f.name); const crc=crc32(buf);
    const local=ucat([u32(0x04034b50),u16(20),u16(0x0800),u16(0),u16(dtime),u16(ddate),u32(crc),u32(buf.length),u32(buf.length),u16(name.length),u16(0),name]);
    chunks.push(local); chunks.push(buf);
    central.push(ucat([u32(0x02014b50),u16(20),u16(20),u16(0x0800),u16(0),u16(dtime),u16(ddate),u32(crc),u32(buf.length),u32(buf.length),u16(name.length),u16(0),u16(0),u16(0),u16(0),u32(0),u32(offset),name]));
    offset+=local.length+buf.length;
  }
  let csize=0; central.forEach(c=>csize+=c.length);
  const end=ucat([u32(0x06054b50),u16(0),u16(0),u16(files.length),u16(files.length),u32(csize),u32(offset),u16(0)]);
  return new Blob(chunks.concat(central).concat([end]),{type:'application/zip'});
}
function gridCols(){const w=window.innerWidth;return w>=1200?5:(w>=768?4:3)}
function distributeGrid(grid){
  if(!grid)return;
  const figs=Array.from(grid.querySelectorAll('figure'));
  if(!figs.length)return;
  const n=gridCols();
  if(grid.dataset.cols==String(n)&&grid.querySelector('.gcol'))return;
  grid.dataset.cols=String(n);
  grid.innerHTML='';
  const cols=[];
  for(let i=0;i<n;i++){const c=document.createElement('div');c.className='gcol';grid.appendChild(c);cols.push(c)}
  figs.forEach((f,i)=>{cols[i%n].appendChild(f)});
}
function showGallery(d){
  const cover=d.cover?('/media/'+slug+'/'+d.cover+'/orig'):(d.files[0]?('/media/'+slug+'/'+d.files[0].id+'/orig'):'');
  const daysLeft=Math.ceil((d.expiresAt-Date.now())/86400000);
  const cd=\`<div class="cd\${daysLeft<7?' soon':''}"><b>\${daysLeft<=0?'LAST DAY':(daysLeft===1?'1 DAY LEFT':daysLeft+' DAYS LEFT')}</b><span>Please download your photos before this gallery expires</span></div>\`;
  let h=cd;
  if(cover) h+=\`<div class="hero hero-anim"><img src="\${cover}" alt=""><div class="cap"><h1>\${esc(d.title)}</h1><p>AVAILABLE UNTIL \${fmtDate(d.expiresAt)}<br>\${d.files.length} PHOTOS</p></div></div>\`;
  else h+=\`<div class="center"><h1 class="title">\${esc(d.title)}</h1></div>\`;
  h+=\`<div class="toolbar fadeup"><button class="btn ghost" id="dlall">DOWNLOAD ALL</button></div><p class="note" style="text-align:center">Downloads are the original full-resolution files.</p>\`;
  h+='<section class="grid">';
  for(const f of d.files){h+=\`<figure class="reveal" data-id="\${f.id}"><img loading="lazy" src="/media/\${slug}/\${f.id}/thumb" alt="\${esc(f.name)}"></figure>\`}
  h+='</section>';
  h+=\`<div class="lb" id="lb"><div class="lbtop"><button class="lbx" id="lbclose">×</button></div><button class="lbnav prev" id="lbprev">‹</button><div class="lbview" id="lbview"><div class="lbtrack" id="lbtrack">\${d.files.map(f=>\`<div class="lbslide"><img src="/media/\${slug}/\${f.id}/thumb" alt=""></div>\`).join('')}</div></div><button class="lbnav next" id="lbnext">›</button><div class="row" id="lbrow"><button id="lbdl">DOWNLOAD ORIGINAL</button></div></div>\`;
  app.innerHTML=h;
  distributeGrid(document.querySelector('.grid'));
  const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target)}}),{threshold:.08});
  document.querySelectorAll('.reveal').forEach(el=>io.observe(el));
  const lb=document.getElementById('lb'), track=document.getElementById('lbtrack'), lbview=document.getElementById('lbview');
  const ids=d.files.map(f=>f.id); let idx=0, cur=null;
  const slides=Array.from(track.children);
  const prevB=document.getElementById('lbprev'), nextB=document.getElementById('lbnext');
  function W(){return lbview.clientWidth}
  function ensureOrig(i){if(i<0||i>=ids.length)return;const img=slides[i].querySelector('img');if(!img||img.dataset.orig)return;img.dataset.orig='1';const o=new Image();o.onload=function(){img.src='/media/'+slug+'/'+ids[i]+'/orig'};o.src='/media/'+slug+'/'+ids[i]+'/orig'}
  const rawCache={};
  function prefetchRaw(i){if(i<0||i>=ids.length)return;const id=ids[i];if(rawCache[id])return;rawCache[id]=fetch('/media/'+slug+'/'+id+'/raw').then(r=>r.ok?r.blob():Promise.reject(new Error('fetch failed'))).then(b=>{const f=d.files.find(x=>x.id===id);return new File([b],f?f.name:('photo-'+id+'.jpg'),{type:b.type||'image/jpeg'})});rawCache[id].catch(()=>{delete rawCache[id]})}
  function place(anim){track.style.transition=anim?'transform .34s cubic-bezier(.22,.8,.24,1)':'none';track.style.transform='translateX('+(-idx*W())+'px)';cur=ids[idx];prevB.classList.toggle('off',idx===0);nextB.classList.toggle('off',idx===ids.length-1);ensureOrig(idx);ensureOrig(idx-1);ensureOrig(idx+1);prefetchRaw(idx);prefetchRaw(idx+1);prefetchRaw(idx-1)}
  function goLb(i){idx=Math.max(0,Math.min(ids.length-1,i));place(true)}
  const lbx=document.getElementById('lbclose'), lbrow=document.getElementById('lbrow');
  document.querySelectorAll('.grid figure').forEach(fig=>{fig.onclick=()=>{idx=ids.indexOf(fig.dataset.id);lb.classList.add('open');requestAnimationFrame(()=>place(false))}});
  prevB.onclick=e=>{e.stopPropagation();goLb(idx-1)};
  nextB.onclick=e=>{e.stopPropagation();goLb(idx+1)};
  document.getElementById('lbclose').onclick=()=>lb.classList.remove('open');
  document.getElementById('lbdl').onclick=async e=>{
    e.stopPropagation();
    if(!cur)return;
    const f=d.files.find(x=>x.id===cur);
    const fname=f?f.name:('photo-'+cur+'.jpg');
    let shared=false, cancelled=false;
    try{
      let file=null;
      if(rawCache[cur]){try{file=await rawCache[cur]}catch(err){file=null}}
      if(!file){
        const r=await fetch('/media/'+slug+'/'+cur+'/raw');
        if(!r.ok)throw new Error('fetch failed');
        const b=await r.blob();
        file=new File([b],fname,{type:b.type||'image/jpeg'});
      }
      if(navigator.canShare&&navigator.canShare({files:[file]})){
        try{await navigator.share({files:[file]});shared=true}catch(err){if(err&&err.name==='AbortError')cancelled=true}
      }
    }catch(err){}
    if(!shared&&!cancelled){
      const a=document.createElement('a');
      a.href='/media/'+slug+'/'+cur+'/orig?dl=1';
      document.body.appendChild(a);a.click();a.remove();
    }
  };
  let sx=null,dx=0;
  lbview.addEventListener('touchstart',e=>{sx=e.touches[0].clientX;dx=0;track.style.transition='none'},{passive:true});
  lbview.addEventListener('touchmove',e=>{if(sx===null)return;dx=e.touches[0].clientX-sx;track.style.transform='translateX('+(-idx*W()+dx)+'px)'},{passive:true});
  lbview.addEventListener('touchend',()=>{if(sx===null)return;if(Math.abs(dx)>40)goLb(idx+(dx<0?1:-1));else place(true);sx=null},{passive:true});
  document.addEventListener('keydown',e=>{if(!lb.classList.contains('open'))return;if(e.key==='ArrowRight')goLb(idx+1);if(e.key==='ArrowLeft')goLb(idx-1);if(e.key==='Escape')lb.classList.remove('open')});
  window.addEventListener('resize',()=>{if(lb.classList.contains('open'))place(false)});
  let grszT=null;
  window.addEventListener('resize',()=>{clearTimeout(grszT);grszT=setTimeout(()=>distributeGrid(document.querySelector('.grid')),150)});
  document.getElementById('dlall').onclick=async e=>{
    const btn=e.target; if(btn.disabled)return; btn.disabled=true;
    const total=d.files.length; const files=[]; let failed=0;
    for(let i=0;i<total;i++){
      btn.textContent='PREPARING '+(i+1)+'/'+total+'…';
      try{
        const r=await fetch('/media/'+slug+'/'+d.files[i].id+'/raw');
        if(!r.ok)throw new Error('fetch failed');
        const b=await r.blob();
        files.push(new File([b],d.files[i].name,{type:b.type||'image/jpeg'}));
      }catch(err){failed++}
    }
    let shared=false;
    if(files.length&&navigator.canShare&&navigator.canShare({files:files})){
      btn.textContent='OPENING SHARE…';
      try{await navigator.share({files:files});shared=true}catch(err){shared=false}
    }
    if(files.length&&!shared){
      btn.textContent='MAKING ZIP…';
      try{
        const zb=await zipStore(files);
        const a=document.createElement('a');
        a.href=URL.createObjectURL(zb);
        a.download=(String(d.title||'gallery').replace(/[^\\w\\- ]+/g,'').trim().replace(/\\s+/g,'-')||'gallery')+'.zip';
        document.body.appendChild(a);a.click();a.remove();
        setTimeout(()=>URL.revokeObjectURL(a.href),5000);
      }catch(err){}
    }
    btn.textContent=files.length?(failed?('SOME FILES FAILED ('+failed+')'):'DOWNLOAD ALL'):'DOWNLOAD FAILED';
    setTimeout(()=>{btn.textContent='DOWNLOAD ALL';btn.disabled=false},2400);
  };
}
load();
</script>`);
}

// ---------- admin page ----------
function adminPage() {
  return pageShell(`<main class="wrap" id="app"><div class="center"><p class="sub">Loading…</p></div></main>
<style>.card{border:1px solid var(--line);border-radius:14px;padding:18px;margin:12px 0;text-align:left}
.cpy{border-bottom:1px dashed #bbb;cursor:pointer;word-break:break-all}
.card h3{font-size:17px}.card p{color:var(--sub);font-size:13px;margin-top:5px}
.rowb{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}.rowb button{padding:8px 16px;border-radius:999px;border:1px solid #111;background:#fff;cursor:pointer;font-size:12px}
.rowb button.dark{background:#111;color:#fff}
input.t{width:100%;text-align:left;border-radius:10px;margin-top:8px}
input[type=date].t{width:min(240px,100%);padding:12px 14px;border:1px solid var(--line);font-size:15px;font-family:inherit;background:#fff;color:#111;appearance:none;-webkit-appearance:none}
input[type=date].t::-webkit-calendar-picker-indicator{opacity:.55;cursor:pointer}
.drop{border:1.6px dashed #bbb;border-radius:14px;padding:30px;text-align:center;color:var(--sub);margin-top:12px}
.drop.over{border-color:#111;color:#111}
progress{width:100%;height:8px;margin-top:10px}</style>
<script>
const app=document.getElementById('app');
const pendingCreated=[],pendingDeleted=[];
function esc(s){return String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function api(path,opts){const r=await fetch(path,opts);if(r.status===401){loginScreen();throw new Error('auth')}return r}
function loginScreen(){
  app.innerHTML=\`<div class="center"><h1 class="title">Admin</h1><input type="password" id="pw" placeholder="Admin password"><button class="btn" id="go">SIGN IN</button><div class="err" id="err"></div></div>\`;
  document.getElementById('go').onclick=async()=>{
    const r=await fetch('/api/admin/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:document.getElementById('pw').value})});
    if(r.ok)listScreen(); else document.getElementById('err').textContent='Wrong password.';
  };
}
async function listScreen(){
  const r=await api('/api/admin/galleries'); const d=await r.json();
  const serverSlugs=new Set(d.galleries.map(x=>x.slug));
  for(let i=pendingCreated.length-1;i>=0;i--)if(serverSlugs.has(pendingCreated[i].slug))pendingCreated.splice(i,1);
  const merged=d.galleries.filter(x=>!pendingDeleted.includes(x.slug));
  for(const pg of pendingCreated)if(!pendingDeleted.includes(pg.slug))merged.unshift(pg);
  let h='<h1 class="title" style="margin:26px 0 4px">Galleries</h1>';
  h+='<p class="sub" id="storagesum" style="text-align:left">Storage: loading…</p>';
  h+=\`<div class="card"><h3>Move photos to R2</h3><p>Copy every photo and invoice PDF from Backblaze to Cloudflare R2. Safe to press again: files already copied are skipped.</p><div class="rowb"><button id="migbtn">MIGRATE TO R2</button></div><p id="migmsg"></p></div>\`;
  h+=\`<div class="card"><h3>New gallery</h3><input class="t" id="nt" type="text" placeholder="Title (e.g. The Tanaka Family)"><input class="t" id="np" type="text" placeholder="Password (blank = auto-generate)"><input class="t" id="nd" type="text" placeholder="Days available (default 30)"><div class="rowb"><button class="dark" id="create">CREATE</button></div><p id="cmsg"></p></div>\`;
  for(const g of merged){
    h+=\`<div class="card"><h3>\${esc(g.title)}</h3><p>\${g.files} photos · until \${new Date(g.expiresAt).toLocaleDateString()} \${g.expired?'· <b style="color:#c0392b">EXPIRED</b>':''}</p><p>Views: \${g.views||0} · People: \${g.uniqueViews||0} · IG clicks: \${g.igClicks||0}\${g.lastViewedAt?' · Last viewed '+new Date(g.lastViewedAt).toLocaleString('en-AU',{day:'numeric',month:'short',hour:'numeric',minute:'2-digit'}):''}</p><p class="gstor" data-slug="\${g.slug}">Storage: …</p><p>Link: <span class="cpy" data-copy="\${encodeURIComponent(location.origin+'/g/'+g.slug)}">\${location.origin}/g/\${g.slug}</span></p><p>Code: <span class="cpy" data-copy="\${encodeURIComponent(g.slug)}">\${g.slug}</span></p><p>Password: \${g.password?\`<span class="cpy" data-copy="\${encodeURIComponent(g.password)}">\${esc(g.password)}</span>\`:'<span style="color:#999">unknown - change it in Manage to display</span>'}</p><div class="rowb"><button onclick="manage('\${g.slug}')">MANAGE / UPLOAD</button><button onclick="delG('\${g.slug}')">DELETE</button></div></div>\`;
  }
  app.innerHTML=h||'<p class="sub">No galleries yet.</p>';
  app.querySelectorAll('.cpy').forEach(el=>{el.onclick=()=>copyTxt(el,decodeURIComponent(el.dataset.copy))});
  loadStorage();
  document.getElementById('create').onclick=async()=>{
    const body={title:document.getElementById('nt').value,password:document.getElementById('np').value,days:parseInt(document.getElementById('nd').value)||30};
    const r=await api('/api/admin/galleries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d2=await r.json();
    if(r.ok){document.getElementById('cmsg').innerHTML='Created. Link: <b>'+location.origin+'/g/'+d2.slug+'</b> · Password: <b>'+esc(d2.password)+'</b>';pendingCreated.unshift({slug:d2.slug,title:body.title,files:0,expiresAt:Date.now()+body.days*86400000,expired:false,password:d2.password});listScreen()}
    else document.getElementById('cmsg').textContent=d2.error||'Error';
  };
  document.getElementById('migbtn').onclick=doMigrate;
}
async function doMigrate(){
  const btn=document.getElementById('migbtn'); const msg=document.getElementById('migmsg');
  btn.disabled=true; let copied=0,skipped=0,total=0; const errs=[];
  for(const prefix of ['photos/','thumbs/','invoices/']){
    msg.textContent='Copying '+prefix+' …';
    try{
      const r=await api('/api/admin/migrate',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({prefix})});
      const d=await r.json();
      if(!r.ok){errs.push(prefix+': '+(d.error||r.status));continue}
      copied+=d.copied; skipped+=d.skipped; total+=d.total; (d.errors||[]).forEach(e=>errs.push(e));
    }catch(e){if(e.message!=='auth')errs.push(prefix+': '+e.message)}
  }
  msg.textContent='Done. '+copied+' copied, '+skipped+' already there, of '+total+' files.'+(errs.length?' Problems: '+errs.slice(0,5).join('; '):'');
  btn.disabled=false;
}
async function delG(slug){if(!confirm('Delete this gallery and all its photos?'))return;try{const r=await api('/api/admin/galleries/'+slug,{method:'DELETE'});if(!r.ok){const d=await r.json().catch(()=>({}));alert('Delete failed: '+(d.detail||d.error||r.status));return}}catch(e){if(e.message!=='auth')alert('Delete failed: '+e.message);return}pendingDeleted.push(slug);listScreen()}
async function copyTxt(el,txt){
  try{await navigator.clipboard.writeText(txt)}
  catch(e){const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();try{document.execCommand('copy')}catch(_){}ta.remove()}
  const old=el.textContent; el.textContent='Copied'; setTimeout(()=>{el.textContent=old},1200);
}
async function delF(slug,id){if(!confirm('Delete this photo?'))return;try{const r=await api('/api/admin/g/'+slug+'/files/'+id,{method:'DELETE'});if(!r.ok){const d=await r.json().catch(()=>({}));alert('Delete failed: '+(d.detail||d.error||r.status));return}}catch(e){if(e.message!=='auth')alert('Delete failed: '+e.message);return}const fig=document.querySelector('figure.tile[data-fid="'+id+'"]');if(fig)fig.remove()}
async function saveTitle(slug){const t=document.getElementById('et').value.trim();if(!t)return;await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:t})});manage(slug)}
async function savePw(slug){const p=document.getElementById('ep').value;const m=document.getElementById('emsg');if(p.length<4){m.textContent='Password needs at least 4 characters.';return}await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:p})});document.getElementById('ep').value='';m.textContent='Password changed.'}
async function setCover(slug,id){const r=await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({cover:id})});if(r.ok)manage(slug);else alert('Could not set the cover. Please try again.')}
async function loadStorage(){
  try{
    const r=await api('/api/admin/storage'); const s=await r.json();
    const fmt=b=>b>=1073741824?(b/1073741824).toFixed(2)+' GB':b>=1048576?(b/1048576).toFixed(1)+' MB':b>=1024?(b/1024).toFixed(1)+' KB':b+' B';
    const pct=Math.min(100,Math.round(s.totalBytes/s.freeTierBytes*100));
    const left=Math.max(0,s.freeTierBytes-s.totalBytes);
    const el=document.getElementById('storagesum');
    if(el)el.textContent='Storage: '+fmt(s.totalBytes)+' used · '+fmt(left)+' left of the 10 GB free tier ('+pct+'% used)';
    document.querySelectorAll('.gstor').forEach(e=>{e.textContent='Storage: '+fmt((s.galleries||{})[e.dataset.slug]||0)});
  }catch(e){}
}
async function saveDate(slug){const v=document.getElementById('edate').value;if(!v)return alert('Pick a date');const ms=new Date(v+'T23:59:59').getTime();const r=await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({expiresAt:ms})});if(r.ok){manage(slug)}else alert('Failed')}
async function renumber(slug){await api('/api/admin/galleries/'+slug+'/renumber',{method:'POST'});manage(slug)}
function setupDragReorder(slug){
  const grid=document.querySelector('.grid'); if(!grid)return;
  let dragId=null;
  const tiles=()=>Array.from(grid.querySelectorAll('figure.tile'));
  const clearMarks=()=>tiles().forEach(x=>x.classList.remove('dragging','dragover-before','dragover-after'));
  const mark=(fig,after)=>{tiles().forEach(x=>x.classList.remove('dragover-before','dragover-after'));if(fig&&fig.dataset.fid!==dragId)fig.classList.add(after?'dragover-after':'dragover-before')};
  const nearestTile=e=>{
    let best=null,bestDist=Infinity;
    for(const fig of tiles()){
      if(fig.dataset.fid===dragId)continue;
      const r=fig.getBoundingClientRect();
      const dx=e.clientX-(r.left+r.width/2),dy=e.clientY-(r.top+r.height/2);
      const d=dx*dx+dy*dy;
      if(d<bestDist){bestDist=d;best=fig}
    }
    return best;
  };
  const doDrop=async(fig,e)=>{
    // Capture everything synchronously: dragend fires right after drop and
    // clears dragId, so reading it after an await loses the moving photo.
    const movingId=dragId;
    const targetId=fig?fig.dataset.fid:null;
    const rect=fig?fig.getBoundingClientRect():null;
    const after=rect?(e.clientX-rect.left)>rect.width/2:false;
    clearMarks();
    if(!movingId||!targetId||movingId===targetId)return;
    try{
      const r0=await api('/api/admin/galleries/'+slug);
      const g=await r0.json();
      const ids=(g.files||[]).map(f=>f.id);
      const from=ids.indexOf(movingId),to=ids.indexOf(targetId);
      if(from<0||to<0)return;
      ids.splice(from,1);
      const insertAt=ids.indexOf(targetId)+(after?1:0);
      ids.splice(insertAt,0,movingId);
      const r=await api('/api/admin/galleries/'+slug+'/reorder',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({order:ids})});
      if(!r.ok)throw new Error('reorder failed');
      manage(slug);
    }catch(err){alert('Could not reorder. Please try again.')}
  };
  tiles().forEach(fig=>{
    fig.addEventListener('dragstart',e=>{dragId=fig.dataset.fid;e.dataTransfer.effectAllowed='move';try{e.dataTransfer.setData('text/plain',dragId)}catch(_){} fig.classList.add('dragging')});
    fig.addEventListener('dragend',()=>{dragId=null;clearMarks()});
    fig.addEventListener('dragover',e=>{e.preventDefault();e.stopPropagation();e.dataTransfer.dropEffect='move';const r=fig.getBoundingClientRect();mark(fig,(e.clientX-r.left)>r.width/2)});
    fig.addEventListener('drop',e=>{e.preventDefault();e.stopPropagation();doDrop(fig,e)});
  });
  // Dropping in the gap between photos counts too: use the nearest photo.
  grid.addEventListener('dragover',e=>{if(!dragId)return;e.preventDefault();e.dataTransfer.dropEffect='move';const fig=nearestTile(e);if(fig){const r=fig.getBoundingClientRect();mark(fig,(e.clientX-r.left)>r.width/2)}});
  grid.addEventListener('drop',e=>{if(!dragId)return;e.preventDefault();doDrop(nearestTile(e),e)});
}
function gridCols(){const w=window.innerWidth;return w>=1200?5:(w>=768?4:3)}
function distributeGrid(grid){
  if(!grid)return;
  const figs=Array.from(grid.querySelectorAll('figure'));
  if(!figs.length)return;
  const n=gridCols();
  if(grid.dataset.cols==String(n)&&grid.querySelector('.gcol'))return;
  grid.dataset.cols=String(n);
  grid.innerHTML='';
  const cols=[];
  for(let i=0;i<n;i++){const c=document.createElement('div');c.className='gcol';grid.appendChild(c);cols.push(c)}
  figs.forEach((f,i)=>{cols[i%n].appendChild(f)});
}
async function manage(slug){
  const r=await api('/api/admin/galleries/'+slug); const g=await r.json();
  renderManage(slug,g);
}
async function manageFresh(slug,minFiles){
  let g=null;
  for(let i=0;i<10;i++){
    const r=await api('/api/admin/galleries/'+slug); g=await r.json();
    if((g.files||[]).length>=minFiles)break;
    await new Promise(r=>setTimeout(r,2500));
  }
  if(g)renderManage(slug,g);
}
function renderManage(slug,g){
  const _dt=new Date(g.expiresAt); const edv=_dt.getFullYear()+'-'+String(_dt.getMonth()+1).padStart(2,'0')+'-'+String(_dt.getDate()).padStart(2,'0');
  let h=\`<div class="rowb" style="margin-top:22px"><button onclick="listScreen()">← ALL GALLERIES</button></div><h1 class="title" style="margin:14px 0 4px">\${esc(g.title)}</h1><p class="sub" style="text-align:left">Share link: \${location.origin}/g/\${g.slug} · Password: set by you · until \${new Date(g.expiresAt).toLocaleDateString()} · <span class="gstor" data-slug="\${g.slug}">Storage: …</span> · IG clicks: \${g.igClicks||0}</p>\`;
  h+=\`<div class=\"card\" style="margin-top:16px"><h3>Edit</h3><input class=\"t\" id="et" type="text" value="\${esc(g.title)}"><div class=\"rowb\"><button onclick="saveTitle('\${slug}')">SAVE TITLE</button></div><input class=\"t\" id="ep" type="text" placeholder="New password (min 4 characters)"><div class=\"rowb\"><button onclick="savePw('\${slug}')">CHANGE PASSWORD</button></div><label style="display:block;font-size:11px;letter-spacing:.14em;color:#8a8a8a;margin:14px 0 4px">AVAILABLE UNTIL</label><input class="t" id="edate" type="date" value="\${edv}"><div class="rowb"><button onclick="saveDate('\${slug}')">SAVE DATE</button></div><p id="emsg"></p></div>\`;
  h+=\`<div class="drop" id="drop">Drop photos here, or click to choose<input type="file" id="fi" multiple accept="image/*" style="display:none"></div><div id="up"></div>\`;
  h+=\`<div class="rowb" style="margin-top:10px"><button onclick="renumber('\${slug}')">RENAME ALL FILES TO TITLE + NUMBER</button></div>\`;
  h+='<div class="grid">';
  for(const f of g.files){const isCov=((g.cover||(g.files[0]||{}).id)===f.id);const covBtn=isCov?'<span style="font-size:10px;letter-spacing:.12em;font-weight:700">★ COVER</span>':("<button style=\\"font-size:10px;letter-spacing:.12em;padding:4px 8px\\" onclick=\\"setCover('"+slug+"','"+f.id+"')\\">SET COVER</button>");h+=\`<figure class="tile" draggable="true" data-fid="\${f.id}"><img draggable="false" src="/media/\${slug}/\${f.id}/thumb"><button class=\"pdel\" title=\"Delete this photo\" onclick=\"delF('\${slug}','\${f.id}')\">×</button><figcaption title="\${esc(f.name||'')}" style="font-size:10px;color:#8a8a8a;padding:4px 6px 6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">\${esc(f.name||'')}</figcaption><div style="padding:0 6px 8px">\${covBtn}</div></figure>\`;}
  h+='</div>'; if(g.files.length)h+='<p class="note">Tip: drag photos to reorder them. Choose the header photo with SET COVER.</p>';
  app.innerHTML=h;
  distributeGrid(document.querySelector('.grid'));
  setupDragReorder(slug);
  const drop=document.getElementById('drop'), fi=document.getElementById('fi');
  drop.onclick=()=>fi.click();
  drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};
  drop.ondragleave=()=>drop.classList.remove('over');
  drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');uploadFiles(slug,e.dataTransfer.files)};
  fi.onchange=()=>uploadFiles(slug,fi.files);
  loadStorage();
}
function makeThumb(file){return new Promise(res=>{
  const img=new Image(); const url=URL.createObjectURL(file);
  img.onload=()=>{const s=Math.min(1,1000/Math.max(img.width,img.height));const c=document.createElement('canvas');c.width=Math.round(img.width*s);c.height=Math.round(img.height*s);c.getContext('2d').drawImage(img,0,0,c.width,c.height);URL.revokeObjectURL(url);c.toBlob(b=>res(b),'image/jpeg',0.82)};
  img.onerror=()=>res(null); img.src=url;
})}
async function uploadFiles(slug,files){
  const up=document.getElementById('up');
  const before=document.querySelectorAll('figure.tile').length;
  for(const file of files){
    const id=Math.random().toString(36).slice(2,10);
    const row=document.createElement('div');row.innerHTML='<p class="sub" style="text-align:left">'+esc(file.name)+'</p><progress max="100" value="10"></progress>';up.appendChild(row);
    const bar=row.querySelector('progress');
    const thumb=await makeThumb(file);
    await fetch('/api/admin/g/'+slug+'/files/'+id+'?name='+encodeURIComponent(file.name),{method:'PUT',headers:{'Content-Type':file.type||'image/jpeg'},body:file});
    bar.value=70;
    if(thumb)await fetch('/api/admin/g/'+slug+'/files/'+id+'/thumb',{method:'PUT',headers:{'Content-Type':'image/jpeg'},body:thumb});
    bar.value=100;
  }
  manageFresh(slug,before+files.length);
}
let agrszT=null;
window.addEventListener('resize',()=>{clearTimeout(agrszT);agrszT=setTimeout(()=>distributeGrid(document.querySelector('.grid')),150)});
(async()=>{const r=await fetch('/api/admin/galleries');if(r.ok)listScreen();else loginScreen()})();
</script>`);
}

// ---------- media ----------
// Authorisation happens here in the Worker (session cookie + expiry); the
// bytes themselves are served by B2. After authorisation we redirect to a
// presigned GET URL valid for 1 hour, so originals never pass through the
// Worker and range requests are handled by B2/S3 natively.
async function serveMedia(env, req, slug, fileId, kind) {
  const g = await getGallery(env, slug);
  if (!g) return new Response('Not found', { status: 404 });
  const sess = await readSession(env, req, 'g:' + slug);
  if (!sess) return new Response('Unauthorized', { status: 401 });
  if (isExpired(g) && sess.scope !== 'admin') return new Response('Expired', { status: 410 });
  const file = (g.files || []).find(f => f.id === fileId);
  if (kind !== 'thumb' && !file) return new Response('Not found', { status: 404 });
  if (kind === 'raw') {
    const obj = await b2Get(env, `photos/${slug}/${fileId}`);
    if (!obj) return new Response('Not found', { status: 404 });
    const h = { 'Content-Type': contentTypeFor(file.name), 'Cache-Control': 'private, no-store' };
    if (obj.size) h['Content-Length'] = String(obj.size);
    return new Response(obj.body, { headers: h });
  }
  const key = kind === 'thumb' ? `thumbs/${slug}/${fileId}` : `photos/${slug}/${fileId}`;
  const dl = new URL(req.url).searchParams.get('dl') === '1' && kind === 'orig';
  const obj = await b2Get(env, key);
  if (!obj) return new Response('Not found', { status: 404 });
  const h = { 'Content-Type': contentTypeFor(file ? file.name : key), 'Cache-Control': 'private, no-store' };
  if (obj.size) h['Content-Length'] = String(obj.size);
  if (dl && file) h['Content-Disposition'] = 'attachment; filename="' + file.name.replace(/[^\x20-\x7e]/g, '_') + '"; filename*=UTF-8\'\'' + encodeURIComponent(file.name).replace(/'/g, '%27');
  return new Response(obj.body, { headers: h });
}

// ---------- file naming ----------
// Client-facing filenames are "<gallery title>_<6-digit number>.<ext>",
// assigned in upload order. Names derive from the title, so a title change
// or an explicit renumber keeps them consistent.
function numberedName(g, originalName, index) {
  const base = String(g.title || 'gallery').replace(/[\\/:*?"<>|]/g, '').trim() || 'gallery';
  const m = /\.([A-Za-z0-9]{2,5})$/.exec(originalName || '');
  const ext = m ? '.' + m[1].toLowerCase() : '.jpg';
  return base + '_' + String(index + 1).padStart(6, '0') + ext;
}
function renumberFiles(g) { (g.files || []).forEach((f, i) => { f.name = numberedName(g, f.name, i); }); }

// ---------- cleanup ----------
async function cleanup(env) {
  const list = await env.GALLERIES.list({ prefix: 'gallery:' });
  for (const k of list.keys) {
    const raw = await env.GALLERIES.get(k.name); if (!raw) continue;
    const g = JSON.parse(raw);
    if (Date.now() > g.expiresAt + 7 * 86400000) { // 7-day grace after expiry, then delete
      for (const f of g.files || []) {
        await b2Delete(env, `photos/${g.slug}/${f.id}`);
        await b2Delete(env, `thumbs/${g.slug}/${f.id}`);
      }
      await env.GALLERIES.delete(k.name);
    }
  }
}

// ---------- router ----------
export default {
  async scheduled(event, env, ctx) { ctx.waitUntil(cleanup(env)); },
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    try {
      if (p === '/') return new Response(landingPage(), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      let m;
      if ((m = /^\/g\/([a-z0-9-]+)$/.exec(p))) return new Response(galleryPage(m[1]), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });
      if ((m = /^\/g\/([a-z0-9-]+)\/ig$/.exec(p))) {
        const g = await getGallery(env, m[1]);
        if (g) {
          const asess = await readSession(env, req, 'admin');
          if (!asess || asess.scope !== 'admin') { g.igClicks = (g.igClicks || 0) + 1; await putGallery(env, g); }
        }
        return Response.redirect('https://www.instagram.com/monday_canberran/', 302);
      }
      if (p === '/admin') return new Response(adminPage(), { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store' } });

      // client API
      if ((m = /^\/api\/g\/([a-z0-9-]+)\/info$/.exec(p))) {
        const g = await getGallery(env, m[1]);
        if (!g) return json({ exists: false });
        const sess = await readSession(env, req, 'g:' + m[1]);
        const unlocked = !!sess && !isExpired(g);
        const out = { exists: true, title: g.title, expired: isExpired(g), unlocked, expiresAt: g.expiresAt };
        if (unlocked) { out.files = g.files || []; out.cover = g.cover || null; }
        return json(out);
      }
      if ((m = /^\/api\/g\/([a-z0-9-]+)\/unlock$/.exec(p)) && req.method === 'POST') {
        const g = await getGallery(env, m[1]);
        if (!g) return json({ error: 'not found' }, 404);
        if (isExpired(g)) return json({ error: 'expired' }, 410);
        const body = await req.json().catch(() => ({}));
        const hash = await sha256hex(g.salt + ':' + (body.password || ''));
        if (!timingSafeEqual(hash, g.passwordHash)) return json({ error: 'incorrect' }, 403);
        const sess = await makeSession(env, 'g:' + m[1], 30 * 86400000);
        return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(sess, 30 * 86400) });
      }
      if ((m = /^\/api\/g\/([a-z0-9-]+)\/view$/.exec(p)) && req.method === 'POST') {
        const g = await getGallery(env, m[1]);
        if (!g) return json({ error: 'not found' }, 404);
        const sess = await readSession(env, req, 'g:' + m[1]);
        if (!sess || sess.scope !== 'g:' + m[1] || isExpired(g)) return json({ ok: false });
        g.views = (g.views || 0) + 1;
        g.lastViewedAt = Date.now();
        const rawSess = parseCookies(req)['cg_sess'] || '';
        const vid = (await sha256hex('viewer:' + rawSess)).slice(0, 16);
        g.viewers = g.viewers || {};
        if (!g.viewers[vid]) {
          g.uniqueViews = (g.uniqueViews || 0) + 1;
          g.viewers[vid] = Date.now();
          const keys = Object.keys(g.viewers);
          if (keys.length > 300) { keys.sort((a, b) => g.viewers[a] - g.viewers[b]); for (const k of keys.slice(0, keys.length - 300)) delete g.viewers[k]; }
        }
        await putGallery(env, g);
        return json({ ok: true });
      }
      if ((m = /^\/media\/([a-z0-9-]+)\/([a-z0-9]+)\/(orig|thumb|raw)$/.exec(p))) {
        return serveMedia(env, req, m[1], m[2], m[3]);
      }

      // invoice share links: public read by unguessable token, upload guarded by the admin password
      if ((m = /^\/i\/([a-f0-9]{32})(?:\.pdf)?$/.exec(p)) && req.method === 'GET') {
        const rec = await env.GALLERIES.get('invoice:' + m[1]);
        if (!rec) return new Response('Not found', { status: 404 });
        const meta = JSON.parse(rec);
        const obj = await b2Get(env, 'invoices/' + m[1] + '.pdf');
        if (!obj) return new Response('Not found', { status: 404 });
        const name = String(meta.name || 'invoice.pdf').replace(/["\r\n]/g, '');
        return new Response(obj.body, { headers: { 'Content-Type': 'application/pdf', 'Content-Disposition': `inline; filename="${name}"`, 'Cache-Control': 'private, max-age=3600' } });
      }
      if (p === '/api/invoice/upload' && req.method === 'POST') {
        const pw = req.headers.get('X-Admin-Password') || '';
        if (!env.ADMIN_PASSWORD || pw !== env.ADMIN_PASSWORD) return json({ error: 'unauthorized' }, 401);
        const buf = await req.arrayBuffer();
        if (!buf.byteLength) return json({ error: 'empty body' }, 400);
        if (buf.byteLength > 25 * 1024 * 1024) return json({ error: 'file too large (max 25MB)' }, 413);
        const token = randHex(16);
        const name = String(url.searchParams.get('name') || 'invoice.pdf').slice(0, 120);
        await b2Put(env, 'invoices/' + token + '.pdf', buf, 'application/pdf');
        await env.GALLERIES.put('invoice:' + token, JSON.stringify({ name, createdAt: Date.now() }));
        return json({ ok: true, url: url.origin + '/i/' + token + '.pdf' });
      }

      // admin API
      if (p === '/api/admin/login' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        if (!env.ADMIN_PASSWORD || body.password !== env.ADMIN_PASSWORD) return json({ error: 'incorrect' }, 403);
        const sess = await makeSession(env, 'admin', 7 * 86400000);
        return json({ ok: true }, 200, { 'Set-Cookie': sessionCookie(sess, 7 * 86400) });
      }
      if (p.startsWith('/api/admin/')) {
        const sess = await readSession(env, req, 'admin');
        if (!sess || sess.scope !== 'admin') return json({ error: 'unauthorized' }, 401);
        if (p === '/api/admin/galleries' && req.method === 'GET') {
          const list = await env.GALLERIES.list({ prefix: 'gallery:' });
          const out = [];
          for (const k of list.keys) { const g = JSON.parse(await env.GALLERIES.get(k.name)); out.push({ slug: g.slug, title: g.title, files: (g.files || []).length, expiresAt: g.expiresAt, expired: isExpired(g), password: g.passwordPlain || null, views: g.views || 0, uniqueViews: g.uniqueViews || 0, lastViewedAt: g.lastViewedAt || null, igClicks: g.igClicks || 0 }); }
          out.sort((a, b) => b.expiresAt - a.expiresAt);
          return json({ galleries: out });
        }
        if (p === '/api/admin/galleries' && req.method === 'POST') {
          const body = await req.json().catch(() => ({}));
          if (!body.title) return json({ error: 'title required' }, 400);
          const slug = randHex(4);
          const password = body.password && body.password.length >= 4 ? body.password : randHex(4);
          const salt = randHex(8);
          const g = { slug, title: String(body.title).slice(0, 120), salt, passwordPlain: password, passwordHash: await sha256hex(salt + ':' + password), createdAt: Date.now(), expiresAt: Date.now() + (body.days || 30) * 86400000, files: [], cover: null };
          await putGallery(env, g);
          return json({ ok: true, slug, password });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)$/.exec(p)) && req.method === 'GET') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          return json({ slug: g.slug, title: g.title, expiresAt: g.expiresAt, files: g.files || [], cover: g.cover, igClicks: g.igClicks || 0 });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)$/.exec(p)) && req.method === 'DELETE') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          for (const f of g.files || []) { try { await b2Delete(env, `photos/${g.slug}/${f.id}`); } catch (e) {} try { await b2Delete(env, `thumbs/${g.slug}/${f.id}`); } catch (e) {} }
          await env.GALLERIES.delete('gallery:' + m[1]);
          return json({ ok: true });
        }
        if (p === '/api/admin/migrate' && req.method === 'POST') {
          if (!env.PHOTOS) return json({ error: 'R2 bucket is not connected yet' }, 500);
          const mbody = await req.json().catch(() => ({}));
          const prefix = String(mbody.prefix || '');
          const objs = await b2ListReal(env, prefix);
          let copied = 0, skipped = 0, mbytes = 0; const merrors = [];
          for (let i = 0; i < objs.length; i += 4) {
            const batch = objs.slice(i, i + 4);
            await Promise.all(batch.map(async (o) => {
              try {
                const head = await env.PHOTOS.head(o.key);
                if (head && head.size === o.size) { skipped++; return; }
                const got = await b2GetReal(env, o.key);
                if (!got) { merrors.push(o.key + ': not found in Backblaze'); return; }
                const buf = await new Response(got.body).arrayBuffer();
                await env.PHOTOS.put(o.key, buf, { httpMetadata: { contentType: got.contentType } });
                copied++; mbytes += o.size;
              } catch (e) { merrors.push(o.key + ': ' + String((e && e.message) || e).slice(0, 120)); }
            }));
          }
          return json({ ok: true, prefix, total: objs.length, copied, skipped, bytes: mbytes, errors: merrors.slice(0, 20) });
        }
        if (p === '/api/admin/storage' && req.method === 'GET') {
          const objs = await b2ListObjects(env, '');
          let total = 0; const per = {};
          for (const o of objs) {
            total += o.size;
            const mm = /^(?:photos|thumbs)\/([a-z0-9-]+)\//.exec(o.key);
            if (mm) per[mm[1]] = (per[mm[1]] || 0) + o.size;
          }
          return json({ totalBytes: total, objectCount: objs.length, freeTierBytes: 10 * 1024 * 1024 * 1024, galleries: per });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)\/extend$/.exec(p)) && req.method === 'POST') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          const body = await req.json().catch(() => ({}));
          g.expiresAt = Math.max(g.expiresAt, Date.now()) + (body.days || 30) * 86400000;
          await putGallery(env, g);
          return json({ ok: true, expiresAt: g.expiresAt });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)$/.exec(p)) && req.method === 'PATCH') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          const body = await req.json().catch(() => ({}));
          if (body.title) { g.title = String(body.title).slice(0, 120); renumberFiles(g); }
          if (body.expiresAt && Number.isFinite(+body.expiresAt)) g.expiresAt = +body.expiresAt;
          if (body.password && String(body.password).length >= 4) { g.salt = randHex(8); g.passwordHash = await sha256hex(g.salt + ':' + body.password); g.passwordPlain = String(body.password); }
          if (body.cover && (g.files || []).some(f => f.id === body.cover)) g.cover = body.cover;
          await putGallery(env, g);
          return json({ ok: true });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)\/renumber$/.exec(p)) && req.method === 'POST') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          renumberFiles(g);
          await putGallery(env, g);
          return json({ ok: true, files: g.files });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)\/reorder$/.exec(p)) && req.method === 'POST') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          const body = await req.json().catch(() => ({}));
          const order = Array.isArray(body.order) ? body.order.map(String) : [];
          const byId = new Map((g.files || []).map(f => [f.id, f]));
          if (order.length !== byId.size || order.some(id => !byId.has(id))) return json({ error: 'order mismatch' }, 400);
          g.files = order.map(id => byId.get(id));
          renumberFiles(g);
          if (!g.files.some(f => f.id === g.cover)) g.cover = g.files.length ? g.files[0].id : null;
          await putGallery(env, g);
          return json({ ok: true, files: g.files });
        }
        if ((m = /^\/api\/admin\/g\/([a-z0-9-]+)\/files\/([a-z0-9]+)(\/thumb)?$/.exec(p)) && req.method === 'PUT') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          const isThumb = !!m[3];
          const key = isThumb ? `thumbs/${m[1]}/${m[2]}` : `photos/${m[1]}/${m[2]}`;
          const buf = await req.arrayBuffer();
          if (buf.byteLength > 25 * 1024 * 1024) return json({ error: 'file too large (max 25MB)' }, 413);
          await b2Put(env, key, buf, req.headers.get('Content-Type') || 'image/jpeg');
          if (!isThumb) {
            if (!(g.files || []).some(f => f.id === m[2])) { g.files = g.files || []; const orig = url.searchParams.get('name') || m[2] + '.jpg'; g.files.push({ id: m[2], name: numberedName(g, orig, g.files.length), size: buf.byteLength }); if (!g.cover) g.cover = m[2]; }
            await putGallery(env, g);
          }
          return json({ ok: true, size: buf.byteLength });
        }
        if ((m = /^\/api\/admin\/g\/([a-z0-9-]+)\/files\/([a-z0-9]+)$/.exec(p)) && req.method === 'DELETE') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          g.files = (g.files || []).filter(f => f.id !== m[2]);
          if (g.cover === m[2]) g.cover = g.files.length ? g.files[0].id : null;
          await putGallery(env, g);
          try { await b2Delete(env, `photos/${m[1]}/${m[2]}`); } catch (e) {}
          try { await b2Delete(env, `thumbs/${m[1]}/${m[2]}`); } catch (e) {}
          return json({ ok: true });
        }
        return json({ error: 'not found' }, 404);
      }
      return new Response('Not found', { status: 404 });
    } catch (e) {
      return json({ error: 'server error', detail: String(e && e.message || e) }, 500);
    }
  }
};
