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
  if (downloadName) { const dn = downloadName.replace(/["\r\n]/g, ''); const ascii = dn.replace(/[^\x20-\x7e]/g, '_'); params['response-content-disposition'] = `attachment; filename="${ascii}"; filename*=UTF-8''${encodeURIComponent(dn).replace(/'/g, '%27')}`; }
  params['response-content-type'] = contentTypeFor(downloadName);
  const canonicalQuery = Object.keys(params).sort().map(k => `${s3Encode(k)}=${s3Encode(params[k])}`).join('&');
  const canonicalRequest = ['GET', path, canonicalQuery, `host:${host}\n`, 'host', 'UNSIGNED-PAYLOAD'].join('\n');
  const stringToSign = ['AWS4-HMAC-SHA256', amz, b2Scope(env, date), await sha256hex(canonicalRequest)].join('\n');
  const signature = hexOf(await hmacBytes(await b2SigningKey(env, date), stringToSign));
  return `https://${host}${path}?${canonicalQuery}&X-Amz-Signature=${signature}`;
}

// ---------- HTML shell (shared design) ----------
const LOGO_SVG = `<img src="data:image/png;base64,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" width="92" height="100" alt="Chumalens" style="display:block;margin:0 auto">`;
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
  return `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><link rel="icon" type="image/png" href="data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAEAAAABACAYAAACqaXHeAAANqUlEQVR4nO1bf4xVRZb+TlXdH+/1awTabkZpaTuzAw0CDpqoS4iYHXejrjBGDIniZBIzZvhnXV1MSEA3IdlNJjFZsmT9w6yiicbVbHozJsNqw0qYBNnY2XHQQdNJQxtsaOjVppHu193v3lt19o937+X9uPe+9+iG3WTnSyrQVa+qzvnq1K9z6gL/z0E3rCMiQUR5IloMoIOIuokoD4CZ2QcwxszfM/MEM18J866/XNetYSIphFhBRD+RUm4lonsBdBFld8nMABAYY34H4LAx5jfGmD8YY2avi5wL3aAQYpmU8mkp5V8T0W1ArBQAGABB+G8aVJjKAhKBmWGMedMYc0Br/QUzZ9VvCQtGgJTyViHEPinlLyKhAXgoK6sAiDA1A1OTXKBMhtb6C2PM3wRBcBQAZ7TRFOZNABE5lmXtFUK8HGZFIxwpvVAIwuSGRJzQWv9Maz0yn0bnRYCUcq1lWf8BYBnKoy1QYb7XCSbsywUArfVf+b7/Kq7RGq6ZAMuyfq6UeqvC1O3MjohARBAi2yjC+V65bqQhABAQkWuM+cDzvO3M7LWgQlmuVisAgG3bfyul3MfMcygrnqhVpcKe58H3m9vZhBBwHAdSShhjYEzmmjcHwGXmIc/zNoQyNY2WCbBt+++llHuYeQZAPrFRIkgp4XkePK88KB0dHVi5ciX6+vrQ09ODrq4uLFq0CESEmZkZTE5OYnR0FMPDwxgaGsLZs2fBzCAi5PP52DJSMAfANcb83vf9e1s5Q7REgGVZzyul9mcpL6VEEAQolUpYsmQJHnnkETz22GPYuHEjbr311qb6mZ6exueff44PP/wQ/f39GBoaAgAUCgUEQZBWLbKEfyuVStta0aspKKU25XI5dl236LouJ6VCocAAuL29nV988UUeGRnhShhjOAgC9n0/NWmtq+rMzMzwW2+9xWvXrmUAnMvlOJ/PJ/bvum4xl8uxZVk/X1DlhRCLXNfVruvOhv9WdZzL5bitrY0B8IMPPsinTp2KFQiCgIMgYGMMN4tKoiIUi0V+6aWXWErJlmVlkTCby+VYCNG5YAQ4jnMobNxPUj6fzzMA3r17dyxw0mheC4wxVUQcOnSIFy9ezEqpNBJ813W14zgfLojySql7Q9OfTWI8GvlXXnmFmZm11k0pboyJf6u1bmghxhj2PI+ZmU+cOMGLFy9m27bTSJjN5XIspVwzL+WJSDiOMxKxmqb8vn37mJnZ87xMRaLRTCNIa82+72e2EZEwMDDAUkoOByfNCn4739G/P230I+W3bdvGzNxQ8CAIqv4uFot87tw5PnPmDI+OjvLMzEwdGY1IePnllxkAFwqFJBJKoRXcnjnIWYW2bf+XEGIDrp7tI8tAEAS4+eabcfLkSXR2doKZU095xhgIITAxMYH3338fhw4dwtDQECYnJ+F5HizLwtKlS7F69Wo8+uijePrpp1EoFKC1hpSyrj0OzwS+72PDhg0YHh6G4zi15wQPgNJaH/R9/9ksPRMhpVwRjn4pbfRfe+21ePSTEM1zZubXX3+du7u7GeUzOwsh2LZtdhyHbdtmIURctnLlSj569Gii5USI+jx48GCWFWjXdVkI0dYyAbZt763Y+uJG8/k8Syl5zZo1XCqVUhewaCtjZn7++ecZACuluFAocFtbG+dyubrU1tbG7e3tDIAdx+GBgYHU6WCMYWMMT01NcU9PT9p6MJvL5Vgp9Vir+pPjON9Uslh72Dlw4EDm6EfK7927Nx6hjL277kCllOLOzk4+f/58lSUlWcHOnTvTrMB3XZcdxznWkvZCiB9EC0ntnm9ZFnd0dPD4+Hg8EmnKHzlyhAHEI96M8lGKLGHnzp2pUyFaePv7++N+UnYEFkK0J+qalCml/NPQd1e1qggh4Ps+Nm/ejK6uLmitkeTjIyL4vo/du3fHCyM3vt5WIQgC2LaN9957D2NjY2Bm+L6PIAjiZIyB1hp33HEHcrlc2j0hCG+l65smAMBfhAJXlUfKPvTQQ2DmRKW01hBCYGBgAJ999hlyuRy01i2oXgYzw7ZtXL58GUeOHIFSCpZlQSkVJ9u2oZTCqlWrsHz5cnielzQggss71CNJ/SR5b4iI/iypPAgCWJaF++67r6Fz45133okaa1bnOhhjoJTCwYMH462v0VabgCjzYQB7awvrpCMix3GcGSSMfqlUwooVK/Dll1/Gd/RKBaO/p6amsGbNGly4cAG2bbds/kn9NnCKxNaR0JcJdQlKpVIb13iN6iyAiNqiCpXlQggYY9Db24t8Pp/IuDEGUkqcOnUKY2NjcF23oeCNwMxwXbehK01rnUZ0rAsRtTPzRGVhEgE3hW7tKgKike7p6YkFSxIWAL766quYoPkSAKAZt1gjBESkiKgDQBUBdbQSUVdWS7fccguA7FV9ZGRenurrBiKq8xEk2VXifhlhyZIlWR0AAMbHx1sU7caAiOqETyKgkNVIe3smPwCAK1euAGh9778BqNMtaQpkBjaUahz3iDzB/9fAzItq8+oICBe/VDSzGDVasf+3QERXavOSJJ3KamRqKrMYwNVpMp9D0HXCdG1GywRMTk6mlkVzfunSpS3KdWPAzHXCJ02BS1mNXLx4sWFHK1asaEmwGwVm/rY2r25FY+bLSRehaHS/+eYbAMnzPDL5VatWVdWZL5oJqjYIqKrw8jZRV1CbwcxTKJ+fq6K90cluZGQEc3NzcF237i4Q/X/dunVob29HqVSClHLeRHie1/BGKaWEZVlJRZE/Mwh1q0ISAR4zf01EP8TViwQAwLZtnDt3Dl9//TVWr15dR4AQAsyM7u5urF+/HidOnEi7oDQFIQRKpRI2bdqE5557LvX+IYTAgQMHcPz48STnqAEgjDF/qL0IJRIAgI0xv5VS/hDlS4QdEgOlFKanpzE4OIi+vr5EgbTWUEph27Zt+OSTT+Z1HxBCQGuNzZs34/HHH8/87ZtvvpnmoIk6T4wUpU2sj5I8QhEOHz4cP3ioReTG3rFjBzo6OtKcFE0hspx77rkHWmuUSiVoreMUeYZKpRLOnDkTP6iqgSEiGGP+PamPRAKMMf+ZtBBGo/vxxx/j0qVLifM7fL+Drq4u7Nq1C57nNXV6rBMsNP/bb78dDzzwAIQQsG0bUso4CSGglMLFixcxOjoKy7KSrE2FzpQvWiFgDMA4yuYftxjdzcfHx/HBBx/EpCQJr7XGrl27sGnTJkxNTcG2M1/QVIGIoJRCEATYs2cP2traYIyps6Ro5R8cHMT09HRSH0FIwHFjTOMTXCVs2/5V6BKv8gzn83kWQvDdd9+dGQiN8sfGxnjdunWx1zbNQxxFmSP3OQDesWNHqke4Mv+pp55Kc4vPhp7s7AUkCVLKP2kUGXr33Xdj93QWCd9++y1v3749jvxIKWMy29raOJ/Ps+M4TERx+QsvvMBBEKQGXqL80dFRvummm9i27SRiI5d45g03DeQ4zunQCnStFSiluLe3ly9fvtyUJTAzf/TRR7x9+3bu7u5my7JiQiLr6Ovr42effZY//fTTuE5awDUiPYo6JYx+yXVdbdv2v2YqmVWolPpLy7J+w+WXV25NGaanp/HMM8/gjTfegO/7aQeR2IUebZnff/89zp49i++++w5BEKBQKGDZsmW47bbb4nmcFhitLDt58iQ2btyYds6YIyLX87wfa60/z9IzFUQkXdcdb/Q+4NVXX2Xmq2HrNETPZRr9Jis0HtUvFot85513shAiKSKkw/cBIzTfK6lS6s/T3ghEQU0hBL/99tuxaTZ6IRLF+iJCsuZ6JSKz932ft2zZkhUOi4KiW+alfGQItm1/ErKa+EYoXGh4//79VcK28jAqCxFZzMwTExP88MMPNwqJ+67rjhNR8hxqFUKIm7PeCUWWgHDrunDhQhUR1/JKLHouU2lNAwMDvGrVqizlK0f//gVRPoJSamvWO8HKp3LLly/n/fv386VLl+pGsvJNYGT+tXm1GBwc5CeffJKFEExEaWYfb9mO4/y6Wb1aWiBs2/6VlHI3N3gpWiqVEAQBenp68MQTT2Dr1q246667UCg0tx0bY3D69GkcO3YM/f39OHbsGDzPQy6XQ3iuT6yG8AG153mdxpiZZvpqdYUk27bfkVI+lUVC9FZ4dnY2Pir39vZi7dq18Vvhzs5O5PPl6sViEZOTkzh//jxOnz6NoaEhDA8Po1gsAgBc14WUMssnYAB44bb3I6316aYValr1q8oJpdQ/K6WeySIh/G0seDMBzko4jgPLssDMjZwhQdiX8n3/3iAIBpvuBNf+vQDZtr1HSvl3fNWNnnnli9xa0bbMCbfIKL8yNUB0QDO+76/XWn/ZsiKtVqiEUuonSqnDKN8q51DzwdN1hIdytFcYY477vv9TY0ymMzcN84pgBEHwsed5HcaYfyEiF2XlvTAtNAzKJIOI7LD/n3med/+1Kg8s7Fdjdyql/lEIsbnCdOdw9TuiVsmOvhiLwvQq9PgYrfVerfU/GWPqAh2tYqFDNySl/JEQ4jkp5S+JSNXM4+gzuixUEVbx3eCnzPwPWutDxpjiggm8UA3VNUzkSinvEEJsAfBTIcSPw/yGdUPSRo0xR40xvzbGHDfGTGABvhOsk3OhG0zrh4hsIlpERF1E9AMi6mFmFRZOMvN3AC4x839z+RviOV7AL0T/iD8iGf8DykQjfFJ0EJ0AAAAASUVORK5CYII="><meta name="viewport" content="width=device-width,initial-scale=1">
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
  const _dt=new Date(g.expiresAt); const edv=_dt.getFullYear()+'-'+String(_dt.getMonth()+1).padStart(2,'0')+'-'+String(_dt.getDate()).padStart(2,'0');
  let h=\`<div class="rowb" style="margin-top:22px"><button onclick="listScreen()">← ALL GALLERIES</button></div><h1 class="title" style="margin:14px 0 4px">\${esc(g.title)}</h1><p class="sub" style="text-align:left">Share link: \${location.origin}/g/\${g.slug} · Password: set by you · until \${new Date(g.expiresAt).toLocaleDateString()}</p>\`;
  h+=\`<div class=\"card\" style="margin-top:16px"><h3>Edit</h3><input class=\"t\" id="et" type="text" value="\${esc(g.title)}"><div class=\"rowb\"><button onclick="saveTitle('\${slug}')">SAVE TITLE</button></div><input class=\"t\" id="ep" type="text" placeholder="New password (min 4 characters)"><div class=\"rowb\"><button onclick="savePw('\${slug}')">CHANGE PASSWORD</button></div><label style="display:block;font-size:11px;letter-spacing:.14em;color:#8a8a8a;margin:14px 0 4px">AVAILABLE UNTIL</label><input class="t" id="edate" type="date" value="\${edv}"><div class="rowb"><button onclick="saveDate('\${slug}')">SAVE DATE</button></div><p id="emsg"></p></div>\`;
  h+=\`<div class="drop" id="drop">Drop photos here, or click to choose<input type="file" id="fi" multiple accept="image/*" style="display:none"></div><div id="up"></div>\`;
  h+=\`<div class="rowb" style="margin-top:10px"><button onclick="renumber('\${slug}')">RENAME ALL FILES TO TITLE + NUMBER</button></div>\`;
  h+='<div class="grid">';
  for(const f of g.files)h+=\`<figure class="tile" draggable="true" data-fid="\${f.id}"><img draggable="false" src="/media/\${slug}/\${f.id}/thumb"><button class=\"pdel\" title=\"Delete this photo\" onclick=\"delF('\${slug}','\${f.id}')\">×</button><figcaption style="font-size:10px;color:#8a8a8a;word-break:break-all;padding-top:4px">\${esc(f.name||'')}</figcaption></figure>\`;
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
      // invoice payment registry (shared between the invoice tool and the receipt tool)
      if (p.startsWith('/api/invoice/reg') || p === '/api/invoice/mark-paid' || p === '/api/invoice/status') {
        const pw = req.headers.get('X-Admin-Password') || '';
        if (!env.ADMIN_PASSWORD || pw !== env.ADMIN_PASSWORD) return json({ error: 'unauthorized' }, 401);
        const regKey = n => 'invreg:' + String(n || '').trim().toUpperCase();
        if (p === '/api/invoice/register' && req.method === 'POST') {
          const body = await req.json().catch(() => ({}));
          if (!body.number || !String(body.number).trim()) return json({ error: 'number required' }, 400);
          const key = regKey(body.number);
          const prev = await env.GALLERIES.get(key);
          const prevObj = prev ? JSON.parse(prev) : {};
          const rec = { number: String(body.number).trim(), total: body.total ?? prevObj.total ?? null, client: body.client || prevObj.client || null, status: prevObj.status || 'unpaid', paidAt: prevObj.paidAt || null, receiptNumber: prevObj.receiptNumber || null, updatedAt: Date.now() };
          await env.GALLERIES.put(key, JSON.stringify(rec));
          return json({ ok: true, status: rec.status });
        }
        if (p === '/api/invoice/mark-paid' && req.method === 'POST') {
          const body = await req.json().catch(() => ({}));
          if (!body.number || !String(body.number).trim()) return json({ error: 'number required' }, 400);
          const key = regKey(body.number);
          const prev = await env.GALLERIES.get(key);
          if (!prev) return json({ ok: true, found: false });
          const rec = JSON.parse(prev);
          rec.status = 'paid';
          rec.paidAt = body.paidAt || new Date().toISOString();
          if (body.receiptNumber) rec.receiptNumber = String(body.receiptNumber);
          rec.updatedAt = Date.now();
          await env.GALLERIES.put(key, JSON.stringify(rec));
          return json({ ok: true, found: true, status: 'paid' });
        }
        if (p === '/api/invoice/status' && req.method === 'GET') {
          const number = url.searchParams.get('number') || '';
          if (!number.trim()) return json({ error: 'number required' }, 400);
          const prev = await env.GALLERIES.get(regKey(number));
          if (!prev) return json({ found: false });
          const rec = JSON.parse(prev);
          return json({ found: true, status: rec.status, paidAt: rec.paidAt, receiptNumber: rec.receiptNumber });
        }
        return json({ error: 'not found' }, 404);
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
