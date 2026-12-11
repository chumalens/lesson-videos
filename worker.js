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
const LOGO_SVG = `<img src="data:image/png;base64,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" width="116" height="120" alt="Chumalens" style="display:block;margin:0 auto">`;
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
