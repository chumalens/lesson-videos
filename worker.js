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
  return new Response(JSON.stringify(data), { status, headers: { 'Content-Type': 'application/json; charset=utf-8', ...headers } });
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
  const r = await b2Request(env, 'PUT', key, buf, contentType || 'application/octet-stream');
  if (!r.ok) throw new Error('B2 PUT failed: ' + r.status + ' ' + (await r.text()).slice(0, 200));
}
async function b2Get(env, key) {
  const r = await b2Request(env, 'GET', key);
  if (r.status === 404) return null;
  if (!r.ok) throw new Error('B2 GET failed: ' + r.status);
  return { body: r.body, size: Number(r.headers.get('Content-Length') || 0), contentType: r.headers.get('Content-Type') || 'application/octet-stream' };
}
async function b2Delete(env, key) {
  const r = await b2Request(env, 'DELETE', key);
  if (!r.ok && r.status !== 404) throw new Error('B2 DELETE failed: ' + r.status);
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
  if (downloadName) params['response-content-disposition'] = `attachment; filename="${downloadName.replace(/["\r\n]/g, '')}"`;
  params['response-content-type'] = contentTypeFor(downloadName);
  const canonicalQuery = Object.keys(params).sort().map(k => `${s3Encode(k)}=${s3Encode(params[k])}`).join('&');
  const canonicalRequest = ['GET', path, canonicalQuery, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
  const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
  return `https://${host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// ---------- HTML shell (shared design) ----------
const LOGO_SVG = `<img src="data:image/jpeg;base64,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" width="120" height="120" alt="Chumalens" style="display:block;margin:0 auto">`;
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
.grid{columns:3;column-gap:10px;padding:26px 0 10px}
@media(min-width:768px){.grid{columns:4;column-gap:14px}}
@media(min-width:1200px){.grid{columns:5}}
.grid figure{border-radius:12px;overflow:hidden;background:#f4f4f4;cursor:pointer;position:relative;break-inside:avoid;margin:0 0 10px;display:inline-block;width:100%;vertical-align:top}
@media(min-width:768px){.grid figure{margin-bottom:14px}}
.pdel{position:absolute;top:8px;right:8px;width:30px;height:30px;border-radius:50%;border:none;background:rgba(17,17,17,.72);color:#fff;font-size:17px;line-height:1;cursor:pointer;display:flex;align-items:center;justify-content:center;z-index:2}.pdel:hover{background:#c0392b}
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
.lb{position:fixed;inset:0;background:rgba(10,10,10,.94);display:none;align-items:center;justify-content:center;flex-direction:column;z-index:50;padding:calc(6px + env(safe-area-inset-top)) 0 calc(12px + env(safe-area-inset-bottom))}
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
<footer class="site">CHUMALENS · CANBERRA</footer></body></html>`;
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
function esc(s){return s.replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]))}
async function load(){
  const r=await fetch('/api/g/'+slug+'/info'); const d=await r.json();
  if(!d.exists){app.innerHTML='<div class="center"><h1 class="title">Gallery not found</h1><p class="sub">Please check your link.</p></div>';return}
  if(d.expired){app.innerHTML='<div class="center"><h1 class="title">'+esc(d.title)+'</h1><p class="sub">This gallery has expired. Please contact your photographer.</p></div>';return}
  if(!d.unlocked){lockScreen(d);return}
  showGallery(d);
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
  for(const f of files){
    const buf=new Uint8Array(await f.arrayBuffer());
    const name=enc.encode(f.name); const crc=crc32(buf);
    const local=ucat([u32(0x04034b50),u16(20),u16(0x0800),u16(0),u16(0),u16(0x21),u32(crc),u32(buf.length),u32(buf.length),u16(name.length),u16(0),name]);
    chunks.push(local); chunks.push(buf);
    central.push(ucat([u32(0x02014b50),u16(20),u16(20),u16(0x0800),u16(0),u16(0),u16(0x21),u32(crc),u32(buf.length),u32(buf.length),u16(name.length),u16(0),u16(0),u16(0),u16(0),u32(0),u32(offset),name]));
    offset+=local.length+buf.length;
  }
  let csize=0; central.forEach(c=>csize+=c.length);
  const end=ucat([u32(0x06054b50),u16(0),u16(0),u16(files.length),u16(files.length),u32(csize),u32(offset),u16(0)]);
  return new Blob(chunks.concat(central).concat([end]),{type:'application/zip'});
}
function showGallery(d){
  const cover=d.cover?('/media/'+slug+'/'+d.cover+'/orig'):(d.files[0]?('/media/'+slug+'/'+d.files[0].id+'/orig'):'');
  const daysLeft=Math.ceil((d.expiresAt-Date.now())/86400000);
  const cd=\`<div class="cd\${daysLeft<7?' soon':''}"><b>\${daysLeft<=0?'LAST DAY':(daysLeft===1?'1 DAY LEFT':daysLeft+' DAYS LEFT')}</b><span>Please download your photos before this gallery expires</span></div>\`;
  let h=cd;
  if(cover) h+=\`<div class="hero hero-anim"><img src="\${cover}" alt=""><div class="cap"><h1>\${esc(d.title)}</h1><p>AVAILABLE UNTIL \${fmtDate(d.expiresAt)} · \${d.files.length} PHOTOS</p></div></div>\`;
  else h+=\`<div class="center"><h1 class="title">\${esc(d.title)}</h1></div>\`;
  h+=\`<div class="toolbar fadeup"><button class="btn ghost" id="dlall">DOWNLOAD ALL</button></div><p class="note" style="text-align:center">Downloads are the original full-resolution files.</p>\`;
  h+='<section class="grid">';
  for(const f of d.files){h+=\`<figure class="reveal" data-id="\${f.id}"><img loading="lazy" src="/media/\${slug}/\${f.id}/thumb" alt="\${esc(f.name)}"></figure>\`}
  h+='</section>';
  h+=\`<div class="lb" id="lb"><div class="lbtop"><button class="lbx" id="lbclose">×</button></div><button class="lbnav prev" id="lbprev">‹</button><div class="lbview" id="lbview"><div class="lbtrack" id="lbtrack">\${d.files.map(f=>\`<div class="lbslide"><img src="/media/\${slug}/\${f.id}/thumb" alt=""></div>\`).join('')}</div></div><button class="lbnav next" id="lbnext">›</button><div class="row" id="lbrow"><button id="lbdl">DOWNLOAD ORIGINAL</button></div></div>\`;
  app.innerHTML=h;
  const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target)}}),{threshold:.08});
  document.querySelectorAll('.reveal').forEach(el=>io.observe(el));
  const lb=document.getElementById('lb'), track=document.getElementById('lbtrack'), lbview=document.getElementById('lbview');
  const ids=d.files.map(f=>f.id); let idx=0, cur=null;
  const slides=Array.from(track.children);
  const prevB=document.getElementById('lbprev'), nextB=document.getElementById('lbnext');
  function W(){return lbview.clientWidth}
  function ensureOrig(i){if(i<0||i>=ids.length)return;const img=slides[i].querySelector('img');if(!img||img.dataset.orig)return;img.dataset.orig='1';const o=new Image();o.onload=function(){img.src='/media/'+slug+'/'+ids[i]+'/orig'};o.src='/media/'+slug+'/'+ids[i]+'/orig'}
  function place(anim){track.style.transition=anim?'transform .34s cubic-bezier(.22,.8,.24,1)':'none';track.style.transform='translateX('+(-idx*W())+'px)';cur=ids[idx];prevB.classList.toggle('off',idx===0);nextB.classList.toggle('off',idx===ids.length-1);ensureOrig(idx);ensureOrig(idx-1);ensureOrig(idx+1)}
  function goLb(i){idx=Math.max(0,Math.min(ids.length-1,i));place(true)}
  const lbx=document.getElementById('lbclose'), lbrow=document.getElementById('lbrow');
  document.querySelectorAll('.grid figure').forEach(fig=>{fig.onclick=()=>{idx=ids.indexOf(fig.dataset.id);lb.classList.add('open');requestAnimationFrame(()=>place(false))}});
  prevB.onclick=e=>{e.stopPropagation();goLb(idx-1)};
  nextB.onclick=e=>{e.stopPropagation();goLb(idx+1)};
  document.getElementById('lbclose').onclick=()=>lb.classList.remove('open');
  document.getElementById('lbdl').onclick=async e=>{
    const btn=e.target; if(!cur||btn.disabled)return;
    const f=d.files[idx]; if(!f)return;
    if(!(navigator.canShare&&navigator.share)){location.href='/media/'+slug+'/'+cur+'/orig?dl=1';return}
    btn.disabled=true; const old=btn.textContent; btn.textContent='PREPARING…';
    try{
      const r=await fetch('/media/'+slug+'/'+cur+'/raw');
      if(!r.ok)throw new Error('fetch failed');
      const b=await r.blob();
      const file=new File([b],f.name,{type:b.type||'image/jpeg'});
      if(navigator.canShare({files:[file]})){btn.textContent='OPENING SHARE…';await navigator.share({files:[file]})}
      else location.href='/media/'+slug+'/'+cur+'/orig?dl=1';
    }catch(err){ if(err&&err.name!=='AbortError') location.href='/media/'+slug+'/'+cur+'/orig?dl=1'; }
    btn.textContent=old; btn.disabled=false;
  };
  let sx=null,dx=0;
  lbview.addEventListener('touchstart',e=>{sx=e.touches[0].clientX;dx=0;track.style.transition='none'},{passive:true});
  lbview.addEventListener('touchmove',e=>{if(sx===null)return;dx=e.touches[0].clientX-sx;track.style.transform='translateX('+(-idx*W()+dx)+'px)'},{passive:true});
  lbview.addEventListener('touchend',()=>{if(sx===null)return;if(Math.abs(dx)>40)goLb(idx+(dx<0?1:-1));else place(true);sx=null},{passive:true});
  document.addEventListener('keydown',e=>{if(!lb.classList.contains('open'))return;if(e.key==='ArrowRight')goLb(idx+1);if(e.key==='ArrowLeft')goLb(idx-1);if(e.key==='Escape')lb.classList.remove('open')});
  window.addEventListener('resize',()=>{if(lb.classList.contains('open'))place(false)});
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
        a.download=String(d.title||'gallery').replace(/[^\\w\\- ]+/g,'').trim().replace(/\\s+/g,'-')+'.zip';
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
.drop{border:1.6px dashed #bbb;border-radius:14px;padding:30px;text-align:center;color:var(--sub);margin-top:12px}
.drop.over{border-color:#111;color:#111}
progress{width:100%;height:8px;margin-top:10px}</style>
<script>
const app=document.getElementById('app');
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
  let h='<h1 class="title" style="margin:26px 0 4px">Galleries</h1>';
  h+=\`<div class="card"><h3>New gallery</h3><input class="t" id="nt" type="text" placeholder="Title (e.g. The Tanaka Family)"><input class="t" id="np" type="text" placeholder="Password (blank = auto-generate)"><input class="t" id="nd" type="text" placeholder="Days available (default 30)"><div class="rowb"><button class="dark" id="create">CREATE</button></div><p id="cmsg"></p></div>\`;
  for(const g of d.galleries){
    h+=\`<div class="card"><h3>\${esc(g.title)}</h3><p>\${g.files} photos · until \${new Date(g.expiresAt).toLocaleDateString()} \${g.expired?'· <b style="color:#c0392b">EXPIRED</b>':''}</p><p>Link: <span class="cpy" data-copy="\${encodeURIComponent(location.origin+'/g/'+g.slug)}">\${location.origin}/g/\${g.slug}</span></p><p>Code: <span class="cpy" data-copy="\${encodeURIComponent(g.slug)}">\${g.slug}</span></p><p>Password: \${g.password?\`<span class="cpy" data-copy="\${encodeURIComponent(g.password)}">\${esc(g.password)}</span>\`:'<span style="color:#999">unknown - change it in Manage to display</span>'}</p><div class="rowb"><button onclick="manage('\${g.slug}')">MANAGE / UPLOAD</button><button onclick="delG('\${g.slug}')">DELETE</button></div></div>\`;
  }
  app.innerHTML=h||'<p class="sub">No galleries yet.</p>';
  app.querySelectorAll('.cpy').forEach(el=>{el.onclick=()=>copyTxt(el,decodeURIComponent(el.dataset.copy))});
  document.getElementById('create').onclick=async()=>{
    const body={title:document.getElementById('nt').value,password:document.getElementById('np').value,days:parseInt(document.getElementById('nd').value)||30};
    const r=await api('/api/admin/galleries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d2=await r.json();
    if(r.ok){document.getElementById('cmsg').innerHTML='Created. Link: <b>'+location.origin+'/g/'+d2.slug+'</b> · Password: <b>'+esc(d2.password)+'</b>';setTimeout(listScreen,2600)}
    else document.getElementById('cmsg').textContent=d2.error||'Error';
  };
}
async function delG(slug){if(!confirm('Delete this gallery and all its photos?'))return;await api('/api/admin/galleries/'+slug,{method:'DELETE'});listScreen()}
async function copyTxt(el,txt){
  try{await navigator.clipboard.writeText(txt)}
  catch(e){const ta=document.createElement('textarea');ta.value=txt;document.body.appendChild(ta);ta.select();try{document.execCommand('copy')}catch(_){}ta.remove()}
  const old=el.textContent; el.textContent='Copied'; setTimeout(()=>{el.textContent=old},1200);
}
async function delF(slug,id){if(!confirm('Delete this photo?'))return;await api('/api/admin/g/'+slug+'/files/'+id,{method:'DELETE'});manage(slug)}
async function saveTitle(slug){const t=document.getElementById('et').value.trim();if(!t)return;await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({title:t})});manage(slug)}
async function savePw(slug){const p=document.getElementById('ep').value;const m=document.getElementById('emsg');if(p.length<4){m.textContent='Password needs at least 4 characters.';return}await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:p})});document.getElementById('ep').value='';m.textContent='Password changed.'}
async function saveDate(slug){const v=document.getElementById('edate').value;if(!v)return alert('Pick a date');const ms=new Date(v+'T23:59:59').getTime();const r=await api('/api/admin/galleries/'+slug,{method:'PATCH',headers:{'Content-Type':'application/json'},body:JSON.stringify({expiresAt:ms})});if(r.ok){manage(slug)}else alert('Failed')}
async function manage(slug){
  const r=await api('/api/admin/galleries/'+slug); const g=await r.json();
  const _dt=new Date(g.expiresAt); const edv=_dt.getFullYear()+'-'+String(_dt.getMonth()+1).padStart(2,'0')+'-'+String(_dt.getDate()).padStart(2,'0');
  let h=\`<div class="rowb" style="margin-top:22px"><button onclick="listScreen()">← ALL GALLERIES</button></div><h1 class="title" style="margin:14px 0 4px">\${esc(g.title)}</h1><p class="sub" style="text-align:left">Share link: \${location.origin}/g/\${g.slug} · Password: set by you · until \${new Date(g.expiresAt).toLocaleDateString()}</p>\`;
  h+=\`<div class=\"card\" style="margin-top:16px"><h3>Edit</h3><input class=\"t\" id="et" type="text" value="\${esc(g.title)}"><div class=\"rowb\"><button onclick="saveTitle('\${slug}')">SAVE TITLE</button></div><input class=\"t\" id="ep" type="text" placeholder="New password (min 4 characters)"><div class=\"rowb\"><button onclick="savePw('\${slug}')">CHANGE PASSWORD</button></div><label style="display:block;font-size:11px;letter-spacing:.14em;color:#8a8a8a;margin:14px 0 4px">AVAILABLE UNTIL</label><input class="t" id="edate" type="date" value="\${edv}"><div class="rowb"><button onclick="saveDate('\${slug}')">SAVE DATE</button></div><p id="emsg"></p></div>\`;
  h+=\`<div class="drop" id="drop">Drop photos here, or click to choose<input type="file" id="fi" multiple accept="image/*" style="display:none"></div><div id="up"></div>\`;
  h+='<div class="grid">';
  for(const f of g.files)h+=\`<figure><img src="/media/\${slug}/\${f.id}/thumb"><button class=\"pdel\" title=\"Delete this photo\" onclick=\"delF('\${slug}','\${f.id}')\">×</button></figure>\`;
  h+='</div>'; if(g.files.length)h+='<p class="note">Tip: the first photo is used as the cover.</p>';
  app.innerHTML=h;
  const drop=document.getElementById('drop'), fi=document.getElementById('fi');
  drop.onclick=()=>fi.click();
  drop.ondragover=e=>{e.preventDefault();drop.classList.add('over')};
  drop.ondragleave=()=>drop.classList.remove('over');
  drop.ondrop=e=>{e.preventDefault();drop.classList.remove('over');uploadFiles(slug,e.dataTransfer.files)};
  fi.onchange=()=>uploadFiles(slug,fi.files);
}
function makeThumb(file){return new Promise(res=>{
  const img=new Image(); const url=URL.createObjectURL(file);
  img.onload=()=>{const s=Math.min(1,1000/Math.max(img.width,img.height));const c=document.createElement('canvas');c.width=Math.round(img.width*s);c.height=Math.round(img.height*s);c.getContext('2d').drawImage(img,0,0,c.width,c.height);URL.revokeObjectURL(url);c.toBlob(b=>res(b),'image/jpeg',0.82)};
  img.onerror=()=>res(null); img.src=url;
})}
async function uploadFiles(slug,files){
  const up=document.getElementById('up');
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
  manage(slug);
}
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
  const target = await b2PresignedGet(env, key, 3600, dl && file ? file.name : undefined);
  return new Response(null, { status: 302, headers: { Location: target, 'Cache-Control': 'private, no-store' } });
}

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
      if (p === '/admin') return new Response(adminPage(), { headers: { 'Content-Type': 'text/html; charset=utf-8' } });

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
      if ((m = /^\/media\/([a-z0-9-]+)\/([a-z0-9]+)\/(orig|thumb|raw)$/.exec(p))) {
        return serveMedia(env, req, m[1], m[2], m[3]);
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
          for (const k of list.keys) { const g = JSON.parse(await env.GALLERIES.get(k.name)); out.push({ slug: g.slug, title: g.title, files: (g.files || []).length, expiresAt: g.expiresAt, expired: isExpired(g), password: g.passwordPlain || null }); }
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
          return json({ slug: g.slug, title: g.title, expiresAt: g.expiresAt, files: g.files || [], cover: g.cover });
        }
        if ((m = /^\/api\/admin\/galleries\/([a-z0-9-]+)$/.exec(p)) && req.method === 'DELETE') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          for (const f of g.files || []) { await b2Delete(env, `photos/${g.slug}/${f.id}`); await b2Delete(env, `thumbs/${g.slug}/${f.id}`); }
          await env.GALLERIES.delete('gallery:' + m[1]);
          return json({ ok: true });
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
          if (body.title) g.title = String(body.title).slice(0, 120);
          if (body.expiresAt && Number.isFinite(+body.expiresAt)) g.expiresAt = +body.expiresAt;
          if (body.password && String(body.password).length >= 4) { g.salt = randHex(8); g.passwordHash = await sha256hex(g.salt + ':' + body.password); g.passwordPlain = String(body.password); }
          await putGallery(env, g);
          return json({ ok: true });
        }
        if ((m = /^\/api\/admin\/g\/([a-z0-9-]+)\/files\/([a-z0-9]+)(\/thumb)?$/.exec(p)) && req.method === 'PUT') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          const isThumb = !!m[3];
          const key = isThumb ? `thumbs/${m[1]}/${m[2]}` : `photos/${m[1]}/${m[2]}`;
          const buf = await req.arrayBuffer();
          if (buf.byteLength > 25 * 1024 * 1024) return json({ error: 'file too large (max 25MB)' }, 413);
          await b2Put(env, key, buf, req.headers.get('Content-Type') || 'image/jpeg');
          if (!isThumb) {
            const name = url.searchParams.get('name') || m[2] + '.jpg';
            if (!(g.files || []).some(f => f.id === m[2])) { g.files = g.files || []; g.files.push({ id: m[2], name, size: buf.byteLength }); if (!g.cover) g.cover = m[2]; }
            await putGallery(env, g);
          }
          return json({ ok: true, size: buf.byteLength });
        }
        if ((m = /^\/api\/admin\/g\/([a-z0-9-]+)\/files\/([a-z0-9]+)$/.exec(p)) && req.method === 'DELETE') {
          const g = await getGallery(env, m[1]); if (!g) return json({ error: 'not found' }, 404);
          g.files = (g.files || []).filter(f => f.id !== m[2]);
          if (g.cover === m[2]) g.cover = g.files.length ? g.files[0].id : null;
          await b2Delete(env, `photos/${m[1]}/${m[2]}`);
          await b2Delete(env, `thumbs/${m[1]}/${m[2]}`);
          await putGallery(env, g);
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
