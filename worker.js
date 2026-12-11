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
  const canonicalQuery = Object.keys(params).sort().map(k => `${s3Encode(k)}=${s3Encode(params[k])}`).join('&');
  const canonicalRequest = ['GET', path, canonicalQuery, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
  const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
  return `https://${host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// ---------- HTML shell (shared design) ----------
const LOGO_SVG = `<svg viewBox="0 0 64 64" width="54" height="54" aria-hidden="true"><path d="M46.6 12.2a24 24 0 1 0 0 39.6" fill="none" stroke="#111" stroke-width="5" stroke-linecap="round"/><path d="M32 14 L38 26 L32 32 L26 26 Z" fill="#111"/><path d="M32 50 L26 38 L32 32 L38 38 Z" fill="#111" opacity=".55"/></svg>`;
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
.hero{position:relative;margin-top:18px;border-radius:18px;overflow:hidden;background:#f4f4f4}
.hero img{width:100%;height:min(72vh,640px);object-fit:cover;display:block}
.hero .cap{position:absolute;inset:auto 0 0 0;padding:56px 28px 26px;background:linear-gradient(transparent,rgba(0,0,0,.52));color:#fff;text-align:left}
.hero .cap h1{font-size:clamp(26px,4.6vw,42px);font-weight:600}
.hero .cap p{opacity:.85;font-size:13px;letter-spacing:.12em;margin-top:6px}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(240px,1fr));gap:14px;padding:26px 0 10px}
.grid figure{border-radius:12px;overflow:hidden;background:#f4f4f4;cursor:pointer}
.grid img{width:100%;height:100%;aspect-ratio:4/3;object-fit:cover;display:block;transition:transform .5s}
.grid figure:hover img{transform:scale(1.03)}
.reveal{opacity:0;transform:translateY(16px)}
.reveal.in{opacity:1;transform:none;transition:opacity .8s ease,transform .8s ease}
.hero-anim{animation:heroIn 1.4s cubic-bezier(.22,.8,.3,1) both}
@keyframes heroIn{from{opacity:0;transform:scale(1.05)}to{opacity:1;transform:scale(1)}}
.fadeup{animation:fadeUp 1s ease .25s both}
@keyframes fadeUp{from{opacity:0;transform:translateY(14px)}to{opacity:1;transform:none}}
.toolbar{display:flex;gap:10px;justify-content:center;padding:8px 0 0;flex-wrap:wrap}
footer.site{padding:44px 0 30px;text-align:center;color:var(--sub);font-size:12px;letter-spacing:.18em}
.lb{position:fixed;inset:0;background:rgba(10,10,10,.94);display:none;align-items:center;justify-content:center;flex-direction:column;z-index:50}
.lb.open{display:flex}
.lb img{max-width:94vw;max-height:82vh;border-radius:8px}
.lb .row{margin-top:16px;display:flex;gap:10px}
.lb button{padding:10px 22px;border-radius:999px;border:1px solid #fff;background:transparent;color:#fff;cursor:pointer;font-size:13px;letter-spacing:.1em}
.note{font-size:12px;color:var(--sub);margin-top:10px}
`;
function pageShell(body) {
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chumalens — Client Gallery</title><style>${CSS}</style></head><body>
<header class="site"><div class="brand">Chumalens<small>CLIENT GALLERY</small></div></header>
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
function showGallery(d){
  const cover=d.cover?('/media/'+slug+'/'+d.cover+'/orig'):(d.files[0]?('/media/'+slug+'/'+d.files[0].id+'/orig'):'');
  let h='';
  if(cover) h+=\`<div class="hero hero-anim"><img src="\${cover}" alt=""><div class="cap"><h1>\${esc(d.title)}</h1><p>AVAILABLE UNTIL \${fmtDate(d.expiresAt)} · \${d.files.length} PHOTOS</p></div></div>\`;
  else h+=\`<div class="center"><h1 class="title">\${esc(d.title)}</h1></div>\`;
  h+=\`<div class="toolbar fadeup"><button class="btn ghost" id="dlall">DOWNLOAD ALL</button></div><p class="note" style="text-align:center">Downloads are the original full-resolution files.</p>\`;
  h+='<section class="grid">';
  for(const f of d.files){h+=\`<figure class="reveal" data-id="\${f.id}"><img loading="lazy" src="/media/\${slug}/\${f.id}/thumb" alt="\${esc(f.name)}"></figure>\`}
  h+='</section>';
  h+=\`<div class="lb" id="lb"><img id="lbimg"><div class="row"><button id="lbdl">DOWNLOAD ORIGINAL</button><button id="lbclose">CLOSE</button></div></div>\`;
  app.innerHTML=h;
  const io=new IntersectionObserver(es=>es.forEach(e=>{if(e.isIntersecting){e.target.classList.add('in');io.unobserve(e.target)}}),{threshold:.08});
  document.querySelectorAll('.reveal').forEach(el=>io.observe(el));
  const lb=document.getElementById('lb'), lbimg=document.getElementById('lbimg'); let cur=null;
  document.querySelectorAll('.grid figure').forEach(fig=>{fig.onclick=()=>{cur=fig.dataset.id;lbimg.src='/media/'+slug+'/'+cur+'/orig';lb.classList.add('open')}});
  document.getElementById('lbclose').onclick=()=>lb.classList.remove('open');
  lb.onclick=e=>{if(e.target===lb)lb.classList.remove('open')};
  document.getElementById('lbdl').onclick=()=>{if(cur)location.href='/media/'+slug+'/'+cur+'/orig?dl=1'};
  document.getElementById('dlall').onclick=async e=>{
    const btn=e.target; btn.textContent='DOWNLOADING…'; btn.disabled=true;
    for(const f of d.files){const a=document.createElement('a');a.href='/media/'+slug+'/'+f.id+'/orig?dl=1';a.download=f.name;document.body.appendChild(a);a.click();a.remove();await new Promise(r=>setTimeout(r,900))}
    btn.textContent='DOWNLOAD ALL'; btn.disabled=false;
  };
}
load();
</script>`);
}

// ---------- admin page ----------
function adminPage() {
  return pageShell(`<main class="wrap" id="app"><div class="center"><p class="sub">Loading…</p></div></main>
<style>.card{border:1px solid var(--line);border-radius:14px;padding:18px;margin:12px 0;text-align:left}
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
    h+=\`<div class="card"><h3>\${esc(g.title)}</h3><p>Code: <b>\${g.slug}</b> · \${g.files} photos · until \${new Date(g.expiresAt).toLocaleDateString()} \${g.expired?'· <b style="color:#c0392b">EXPIRED</b>':''}</p><p>Link: \${location.origin}/g/\${g.slug}</p><div class="rowb"><button onclick="manage('\${g.slug}')">MANAGE / UPLOAD</button><button onclick="extendG('\${g.slug}')">+30 DAYS</button><button onclick="delG('\${g.slug}')">DELETE</button></div></div>\`;
  }
  app.innerHTML=h||'<p class="sub">No galleries yet.</p>';
  document.getElementById('create').onclick=async()=>{
    const body={title:document.getElementById('nt').value,password:document.getElementById('np').value,days:parseInt(document.getElementById('nd').value)||30};
    const r=await api('/api/admin/galleries',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
    const d2=await r.json();
    if(r.ok){document.getElementById('cmsg').innerHTML='Created. Link: <b>'+location.origin+'/g/'+d2.slug+'</b> · Password: <b>'+esc(d2.password)+'</b>';setTimeout(listScreen,2600)}
    else document.getElementById('cmsg').textContent=d2.error||'Error';
  };
}
async function delG(slug){if(!confirm('Delete this gallery and all its photos?'))return;await api('/api/admin/galleries/'+slug,{method:'DELETE'});listScreen()}
async function extendG(slug){await api('/api/admin/galleries/'+slug+'/extend',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({days:30})});listScreen()}
async function manage(slug){
  const r=await api('/api/admin/galleries/'+slug); const g=await r.json();
  let h=\`<div class="rowb" style="margin-top:22px"><button onclick="listScreen()">← ALL GALLERIES</button></div><h1 class="title" style="margin:14px 0 4px">\${esc(g.title)}</h1><p class="sub" style="text-align:left">Share link: \${location.origin}/g/\${g.slug} · Password: set by you · until \${new Date(g.expiresAt).toLocaleDateString()}</p>\`;
  h+=\`<div class="drop" id="drop">Drop photos here, or click to choose<input type="file" id="fi" multiple accept="image/*" style="display:none"></div><div id="up"></div>\`;
  h+='<div class="grid">';
  for(const f of g.files)h+=\`<figure><img src="/media/\${slug}/\${f.id}/thumb"></figure>\`;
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
  if (kind === 'orig' && !file) return new Response('Not found', { status: 404 });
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
      if ((m = /^\/media\/([a-z0-9-]+)\/([a-z0-9]+)\/(orig|thumb)$/.exec(p))) {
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
          for (const k of list.keys) { const g = JSON.parse(await env.GALLERIES.get(k.name)); out.push({ slug: g.slug, title: g.title, files: (g.files || []).length, expiresAt: g.expiresAt, expired: isExpired(g) }); }
          out.sort((a, b) => b.expiresAt - a.expiresAt);
          return json({ galleries: out });
        }
        if (p === '/api/admin/galleries' && req.method === 'POST') {
          const body = await req.json().catch(() => ({}));
          if (!body.title) return json({ error: 'title required' }, 400);
          const slug = randHex(4);
          const password = body.password && body.password.length >= 4 ? body.password : randHex(4);
          const salt = randHex(8);
          const g = { slug, title: String(body.title).slice(0, 120), salt, passwordHash: await sha256hex(salt + ':' + password), createdAt: Date.now(), expiresAt: Date.now() + (body.days || 30) * 86400000, files: [], cover: null };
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
        return json({ error: 'not found' }, 404);
      }
      return new Response('Not found', { status: 404 });
    } catch (e) {
      return json({ error: 'server error', detail: String(e && e.message || e) }, 500);
    }
  }
};
