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
  if (downloadName) { const dn = downloadName.replace(/["\r\n]/g, ''); const ascii = dn.replace(/[^\x20-\x7e]/g, '_'); params['response-content-disposition'] = `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(dn).replace(/'/g, '%27')}`; }
  params['response-content-type'] = contentTypeFor(downloadName);
  const canonicalQuery = Object.keys(params).sort().map(k => `${s3Encode(k)}=${s3Encode(params[k])}`).join('&');
  const canonicalRequest = ['GET', path, canonicalQuery, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
  const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
  return `https://${host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// ---------- HTML shell (shared design) ----------
const LOGO_SVG = `<img src="data:image/png;base64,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" width="74" height="110" alt="Chumalens" style="display:block;margin:0 auto">`;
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
  if(cover) h+=\`<div class="hero hero-anim"><img src="\${cover}" alt=""><div class="cap"><h1>\${esc(d.title)}</h1><p>AVAILABLE UNTIL \${fmtDate(d.expiresAt)} · \${d.files.length} PHOTOS</p></div></div>\`;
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
  h+=\`<div class="card"><h3>New gallery</h3><input class="t" id="nt" type="text" placeholder="Title (e.g. The Tanaka Family)"><input class="t" id="np" type="text" placeholder="Password (blank = auto-generate)"><input class="t" id="nd" type="text" placeholder="Days available (default 30)"><div class="rowb"><button class="dark" id="create">CREATE</button></div><p id="cmsg"></p></div>\`;
  for(const g of merged){
    h+=\`<div class="card"><h3>\${esc(g.title)}</h3><p>\${g.files} photos · until \${new Date(g.expiresAt).toLocaleDateString()} \${g.expired?'· <b style="color:#c0392b">EXPIRED</b>':''}</p><p>Link: <span class="cpy" data-copy="\${encodeURIComponent(location.origin+'/g/'+g.slug)}">\${location.origin}/g/\${g.slug}</span></p><p>Code: <span class="cpy" data-copy="\${encodeURIComponent(g.slug)}">\${g.slug}</span></p><p>Password: \${g.password?\`<span class="cpy" data-copy="\${encodeURIComponent(g.password)}">\${esc(g.password)}</span>\`:'<span style="color:#999">unknown - change it in Manage to display</span>'}</p><div class="rowb"><button onclick="manage('\${g.slug}')">MANAGE / UPLOAD</button><button onclick="delG('\${g.slug}')">DELETE</button></div></div>\`;
  }
  app.innerHTML=h||'<p class="sub">No galleries yet.</p>';
  app.querySelectorAll('.cpy').forEach(el=>{el.onclick=()=>copyTxt(el,decodeURIComponent(el.dataset.copy))});
  document.getElementById('create').onclick=async()=>{
    const body={title:document.getElementById('nt').value,password:document.getElementById('np').value,days:parseInt(document.getElementById('nd').value)||30};
    const r=await api('/api/admin/galleries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d2=await r.json();
    if(r.ok){document.getElementById('cmsg').innerHTML='Created. Link: <b>'+location.origin+'/g/'+d2.slug+'</b> · Password: <b>'+esc(d2.password)+'</b>';pendingCreated.unshift({slug:d2.slug,title:body.title,files:0,expiresAt:Date.now()+body.days*86400000,expired:false,password:d2.password});listScreen()}
    else document.getElementById('cmsg').textContent=d2.error||'Error';
  };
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
  let h=\`<div class="rowb" style="margin-top:22px"><button onclick="listScreen()">← ALL GALLERIES</button></div><h1 class="title" style="margin:14px 0 4px">\${esc(g.title)}</h1><p class="sub" style="text-align:left">Share link: \${location.origin}/g/\${g.slug} · Password: set by you · until \${new Date(g.expiresAt).toLocaleDateString()}</p>\`;
  h+=\`<div class=\"card\" style="margin-top:16px"><h3>Edit</h3><input class=\"t\" id="et" type="text" value="\${esc(g.title)}"><div class=\"rowb\"><button onclick="saveTitle('\${slug}')">SAVE TITLE</button></div><input class=\"t\" id="ep" type="text" placeholder="New password (min 4 characters)"><div class=\"rowb\"><button onclick="savePw('\${slug}')">CHANGE PASSWORD</button></div><label style="display:block;font-size:11px;letter-spacing:.14em;color:#8a8a8a;margin:14px 0 4px">AVAILABLE UNTIL</label><input class="t" id="edate" type="date" value="\${edv}"><div class="rowb"><button onclick="saveDate('\${slug}')">SAVE DATE</button></div><p id="emsg"></p></div>\`;
  h+=\`<div class="drop" id="drop">Drop photos here, or click to choose<input type="file" id="fi" multiple accept="image/*" style="display:none"></div><div id="up"></div>\`;
  h+=\`<div class="rowb" style="margin-top:10px"><button onclick="renumber('\${slug}')">RENAME ALL FILES TO TITLE + NUMBER</button></div>\`;
  h+='<div class="grid">';
  for(const f of g.files)h+=\`<figure class="tile" draggable="true" data-fid="\${f.id}"><img draggable="false" src="/media/\${slug}/\${f.id}/thumb"><button class=\"pdel\" title=\"Delete this photo\" onclick=\"delF('\${slug}','\${f.id}')\">×</button><figcaption title="\${esc(f.name||'')}" style="font-size:10px;color:#8a8a8a;padding:4px 6px 6px;white-space:nowrap;overflow:hidden;text-overflow:ellipsis">\${esc(f.name||'')}</figcaption></figure>\`;
  h+='</div>'; if(g.files.length)h+='<p class="note">Tip: drag photos to reorder them. The first photo is used as the cover.</p>';
  app.innerHTML=h;
  distributeGrid(document.querySelector('.grid'));
  setupDragReorder(slug);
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
  const target = await b2PresignedGet(env, key, 3600, dl && file ? file.name : undefined);
  return new Response(null, { status: 302, headers: { Location: target, 'Cache-Control': 'private, no-store' } });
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
          for (const f of g.files || []) { try { await b2Delete(env, `photos/${g.slug}/${f.id}`); } catch (e) {} try { await b2Delete(env, `thumbs/${g.slug}/${f.id}`); } catch (e) {} }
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
          if (body.title) { g.title = String(body.title).slice(0, 120); renumberFiles(g); }
          if (body.expiresAt && Number.isFinite(+body.expiresAt)) g.expiresAt = +body.expiresAt;
          if (body.password && String(body.password).length >= 4) { g.salt = randHex(8); g.passwordHash = await sha256hex(g.salt + ':' + body.password); g.passwordPlain = String(body.password); }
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
          g.cover = g.files.length ? g.files[0].id : null;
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
