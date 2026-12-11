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
