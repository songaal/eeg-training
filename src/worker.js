// 로그인(Google · TOTP 코드) + 설정 클라우드 저장. 비밀값은 Cloudflare 대시보드의 Secret 으로만 받습니다.
//   GOOGLE_CLIENT_ID · ALLOWED_EMAIL(쉼표로 여러 개) · TOTP_SECRET(base32)
import { DurableObject } from 'cloudflare:workers';

const COOKIE = 'mt_sid', TTL = 90 * 86400, MAX_BODY = 200 * 1024;
const enc = new TextEncoder();
const json = (obj, status = 200, headers = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const b64url = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));
const emails = env => String(env.ALLOWED_EMAIL || '').split(',').map(x => x.trim().toLowerCase()).filter(Boolean);
const googleOn = env => !!(env.GOOGLE_CLIENT_ID && emails(env).length);

function base32(s) {
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567', out = []; let bits = 0, v = 0;
  for (const ch of s.toUpperCase().replace(/[^A-Z2-7]/g, '')) { v = (v << 5) | A.indexOf(ch); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
// RFC 6238 (SHA-1 · 6자리 · 30초)
export async function totpAt(secret, counter) {
  const key = await crypto.subtle.importKey('raw', base32(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new DataView(new ArrayBuffer(8)); msg.setUint32(4, counter);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg.buffer)), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}

// Google ID 토큰 검증: 서명(RS256) · 발급자 · 대상 · 만료 · 허용 이메일
export async function verifyGoogle(token, env, fetcher = fetch) {
  const [h, p, sig] = String(token || '').split('.'); if (!sig) return null;
  const head = JSON.parse(new TextDecoder().decode(b64url(h))), c = JSON.parse(new TextDecoder().decode(b64url(p)));
  if (head.alg !== 'RS256') return null;
  const jwks = await (await fetcher('https://www.googleapis.com/oauth2/v3/certs')).json();
  const jwk = jwks.keys.find(k => k.kid === head.kid); if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(sig), enc.encode(h + '.' + p))) return null;
  if (!['accounts.google.com', 'https://accounts.google.com'].includes(c.iss) || c.aud !== env.GOOGLE_CLIENT_ID || !(c.exp * 1000 > Date.now())) return null;
  const email = String(c.email || '').toLowerCase();
  return c.email_verified === true && emails(env).includes(email) ? email : null;
}

// 사용자 한 명(본인)의 데이터 저장소
export class Store extends DurableObject {
  async totp(code, ip) {
    if (!this.env.TOTP_SECRET || !/^\d{6}$/.test(code)) return 'bad';
    // HMAC 을 먼저 모두 계산한 뒤 저장소를 읽고 씁니다(같은 코드 동시 사용 방지)
    const now = Math.floor(Date.now() / 30000); let hit = 0;
    for (const c of [now - 1, now, now + 1]) if (await totpAt(this.env.TOTP_SECRET, c) === code) hit = c;
    const st = this.ctx.storage, t = Date.now(), keys = ['fail:' + ip, 'fail:*'], limit = [5, 30], rec = [];
    for (let i = 0; i < 2; i++) { const r = await st.get(keys[i]); rec[i] = r && r.until > t ? r : { n: 0, until: t + 600000 }; if (rec[i].n >= limit[i]) return 'locked'; }
    if (!hit || hit <= ((await st.get('lastCounter')) || 0)) { for (let i = 0; i < 2; i++) { rec[i].n++; await st.put(keys[i], rec[i]); } return 'bad'; }
    await st.put('lastCounter', hit); await st.delete(keys[0]); return 'ok';
  }
  async addSession(hash, user) {
    const all = await this.ctx.storage.list({ prefix: 's:' });
    for (const [k, v] of all) if (v.exp < Date.now()) await this.ctx.storage.delete(k);
    await this.ctx.storage.put('s:' + hash, { user, exp: Date.now() + TTL * 1000 });
  }
  async session(hash) { const s = await this.ctx.storage.get('s:' + hash); return s && s.exp > Date.now() ? s : null; }
  async dropSession(hash) { await this.ctx.storage.delete('s:' + hash); }
  async getData() { return (await this.ctx.storage.get('data')) || null; }
  async getBase() { return (await this.ctx.storage.get('baseline')) || null; }
  async putBase(value) { if (value) await this.ctx.storage.put('baseline', value); else await this.ctx.storage.delete('baseline'); }
  async putData(values) { const data = { values, ts: Date.now() }; await this.ctx.storage.put('data', data); return data.ts; }
}

async function api(req, env, url) {
  const path = url.pathname.slice(5), store = env.STORE.get(env.STORE.idFromName('owner'));
  const sid = ((req.headers.get('cookie') || '').match(new RegExp('(?:^|; )' + COOKIE + '=([a-f0-9]{64})')) || [])[1];
  const sess = sid ? await store.session(await sha256(sid)) : null;
  // 상태를 바꾸는 요청은 같은 출처의 JSON 만 허용
  if (req.method !== 'GET' && (req.headers.get('origin') !== url.origin || !String(req.headers.get('content-type')).startsWith('application/json'))) return json({ error: '허용되지 않은 요청' }, 403);
  const body = async () => { const t = await req.text(); if (t.length > MAX_BODY) throw new Error('too large'); return JSON.parse(t || '{}'); };
  const cookie = (v, age) => `${COOKIE}=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${url.protocol === 'https:' ? '; Secure' : ''}`;
  const login = async user => {
    const id = hex(crypto.getRandomValues(new Uint8Array(32)));
    await store.addSession(await sha256(id), user);
    return json({ user }, 200, { 'set-cookie': cookie(id, TTL) });
  };
  if (path === 'me' && req.method === 'GET') return json({ user: sess ? sess.user : null, google: googleOn(env) ? env.GOOGLE_CLIENT_ID : null, totp: !!env.TOTP_SECRET });
  if (path === 'login/google' && req.method === 'POST') {
    if (!googleOn(env)) return json({ error: 'Google 로그인이 설정되지 않았습니다' }, 503);
    const user = await verifyGoogle((await body()).credential, env);
    return user ? login(user) : json({ error: '허용된 Google 계정이 아닙니다' }, 401);
  }
  if (path === 'login/totp' && req.method === 'POST') {
    const r = await store.totp(String((await body()).code || '').replace(/\s/g, ''), req.headers.get('cf-connecting-ip') || 'local');
    if (r === 'locked') return json({ error: '시도가 너무 많습니다. 10분 뒤에 다시 해 주세요' }, 429);
    return r === 'ok' ? login('인증 코드') : json({ error: '코드가 맞지 않습니다' }, 401);
  }
  if (path === 'logout' && req.method === 'POST') { if (sid) await store.dropSession(await sha256(sid)); return json({}, 200, { 'set-cookie': cookie('', 0) }); }
  if (path === 'settings') {
    if (!sess) return json({ error: '로그인이 필요합니다' }, 401);
    if (req.method === 'GET') return json({ data: await store.getData() });
    if (req.method === 'PUT') { const v = (await body()).values; if (!v || typeof v !== 'object') return json({ error: '형식 오류' }, 400); return json({ ts: await store.putData(v) }); }
  }
  if (path === 'baseline') {
    if (!sess) return json({ error: '로그인이 필요합니다' }, 401);
    if (req.method === 'GET') return json({ value: await store.getBase() });
    if (req.method === 'PUT') { const v = (await body()).value; if (v !== null && (typeof v !== 'object' || !v.ts)) return json({ error: '형식 오류' }, 400); await store.putBase(v); return json({}); }
  }
  return json({ error: 'not found' }, 404);
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (!url.pathname.startsWith('/api/')) return env.ASSETS.fetch(req);
    try { return await api(req, env, url); } catch (e) { return json({ error: '요청을 처리하지 못했습니다' }, 400); }
  },
};
