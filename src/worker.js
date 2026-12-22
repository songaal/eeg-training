// 로그인(Google · 인증 앱 코드) + 사용자별 설정 저장. 누구나 Google 계정으로 가입할 수 있고, 데이터는 계정마다 분리됩니다.
//   필요한 Secret 은 GOOGLE_CLIENT_ID 하나입니다. 인증 앱 키는 사용자가 앱 설정 화면에서 직접 등록합니다.
import { DurableObject } from 'cloudflare:workers';

const COOKIE = 'mt_sid', TTL = 90 * 86400, MAX_BODY = 200 * 1024, A32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const enc = new TextEncoder();
const json = (obj, status = 200, headers = {}) => new Response(JSON.stringify(obj), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const hex = buf => [...new Uint8Array(buf)].map(b => b.toString(16).padStart(2, '0')).join('');
const sha256 = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const b64url = s => Uint8Array.from(atob(s.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0));

function base32(s) {
  const out = []; let bits = 0, v = 0;
  for (const ch of s.toUpperCase().replace(/[^A-Z2-7]/g, '')) { v = (v << 5) | A32.indexOf(ch); bits += 5; if (bits >= 8) { out.push((v >>> (bits - 8)) & 255); bits -= 8; } }
  return new Uint8Array(out);
}
// RFC 6238 (SHA-1 · 6자리 · 30초)
export async function totpAt(secret, counter) {
  const key = await crypto.subtle.importKey('raw', base32(secret), { name: 'HMAC', hash: 'SHA-1' }, false, ['sign']);
  const msg = new DataView(new ArrayBuffer(8)); msg.setUint32(4, counter);
  const h = new Uint8Array(await crypto.subtle.sign('HMAC', key, msg.buffer)), o = h[19] & 15;
  return String((((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3]) % 1e6).padStart(6, '0');
}

// Google ID 토큰 검증: 서명(RS256) · 발급자 · 대상 · 만료 · 이메일 확인 여부
export async function verifyGoogle(token, env, fetcher = fetch) {
  const [h, p, sig] = String(token || '').split('.'); if (!sig) return null;
  const head = JSON.parse(new TextDecoder().decode(b64url(h))), c = JSON.parse(new TextDecoder().decode(b64url(p)));
  if (head.alg !== 'RS256') return null;
  const jwks = await (await fetcher('https://www.googleapis.com/oauth2/v3/certs')).json();
  const jwk = jwks.keys.find(k => k.kid === head.kid); if (!jwk) return null;
  const key = await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
  if (!await crypto.subtle.verify('RSASSA-PKCS1-v1_5', key, b64url(sig), enc.encode(h + '.' + p))) return null;
  if (!['accounts.google.com', 'https://accounts.google.com'].includes(c.iss) || c.aud !== env.GOOGLE_CLIENT_ID || !(c.exp * 1000 > Date.now())) return null;
  return c.email_verified === true && c.email ? String(c.email).toLowerCase() : null;
}

// 저장소는 사용자(이메일)마다 하나씩 따로 만들어집니다
export class Store extends DurableObject {
  // key: 'totp'(로그인) 또는 'totpNew'(등록 확인). 실패 제한: IP당 5회·계정당 10회/10분, 하루 30회
  async checkCode(key, code, ip) {
    const st = this.ctx.storage, secret = await st.get(key);
    if (!secret || !/^\d{6}$/.test(code)) return 'bad';
    const now = Math.floor(Date.now() / 30000); let hit = 0;
    for (const c of [now - 1, now, now + 1]) if (await totpAt(secret, c) === code) hit = c;
    const t = Date.now(), keys = ['fail:' + ip, 'fail:*', 'fail:day'], limit = [5, 10, 30], span = [600000, 600000, 86400000], rec = [];
    for (let i = 0; i < 3; i++) { const r = await st.get(keys[i]); rec[i] = r && r.until > t ? r : { n: 0, until: t + span[i] }; if (rec[i].n >= limit[i]) return 'locked'; }
    // 같은 코드를 동시에 두 번 쓰지 못하도록, 마지막 사용값을 읽은 뒤에는 저장소 작업만 이어갑니다
    if (!hit || hit <= ((await st.get('lastCounter')) || 0)) { for (let i = 0; i < 3; i++) { rec[i].n++; await st.put(keys[i], rec[i]); } return 'bad'; }
    await st.put('lastCounter', hit); await st.delete(keys[0]); return 'ok';
  }
  async newTotp(secret) { await this.ctx.storage.put('totpNew', secret); }
  async confirmTotp(code, ip) {
    const r = await this.checkCode('totpNew', code, ip);
    if (r === 'ok') { await this.ctx.storage.put('totp', await this.ctx.storage.get('totpNew')); await this.ctx.storage.delete('totpNew'); }
    return r;
  }
  async dropTotp() { await this.ctx.storage.delete(['totp', 'totpNew']); }
  async hasTotp() { return !!(await this.ctx.storage.get('totp')); }
  async unlock() { await this.ctx.storage.delete(['fail:*', 'fail:day']); }
  async addSession(hash, via) {
    const all = await this.ctx.storage.list({ prefix: 's:' });
    for (const [k, v] of all) if (v.exp < Date.now()) await this.ctx.storage.delete(k);
    await this.ctx.storage.put('s:' + hash, { via, exp: Date.now() + TTL * 1000 });
  }
  async session(hash) { const s = await this.ctx.storage.get('s:' + hash); return s && s.exp > Date.now() ? s : null; }
  async dropSession(hash) { await this.ctx.storage.delete('s:' + hash); }
  async getData() { return (await this.ctx.storage.get('data')) || null; }
  async putData(values) { const data = { values, ts: Date.now() }; await this.ctx.storage.put('data', data); return data.ts; }
  async getBase() { return (await this.ctx.storage.get('baseline')) || null; }
  async putBase(value) { if (value) await this.ctx.storage.put('baseline', value); else await this.ctx.storage.delete('baseline'); }
}

const storeOf = (env, email) => env.STORE.get(env.STORE.idFromName('u:' + email));
const toB64 = s => btoa(String.fromCharCode(...enc.encode(s))).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
const validEmail = s => /^[^\s@]{1,64}@[^\s@]{1,190}$/.test(s);

async function api(req, env, url) {
  const path = url.pathname.slice(5), ip = req.headers.get('cf-connecting-ip') || 'local';
  // 쿠키 = 무작위 토큰 . 이메일. 토큰이 그 이메일의 저장소에 있어야만 로그인으로 인정
  const m = (req.headers.get('cookie') || '').match(new RegExp('(?:^|; )' + COOKIE + '=([a-f0-9]{64})\\.([\\w-]+)'));
  let user = null, store = null, sess = null;
  if (m) {
    const email = new TextDecoder().decode(b64url(m[2])), s = storeOf(env, email);
    sess = await s.session(await sha256(m[1]));
    if (sess) { user = email; store = s; }
  }
  // 상태를 바꾸는 요청은 같은 출처의 JSON 만 허용
  if (req.method !== 'GET' && (req.headers.get('origin') !== url.origin || !String(req.headers.get('content-type')).startsWith('application/json'))) return json({ error: '허용되지 않은 요청' }, 403);
  const body = async () => { const t = await req.text(); if (t.length > MAX_BODY) throw new Error('too large'); return JSON.parse(t || '{}'); };
  const code = v => String(v || '').replace(/\s/g, '');
  const cookie = (v, age) => `${COOKIE}=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${age}${url.protocol === 'https:' ? '; Secure' : ''}`;
  const login = async (email, via) => {
    const id = hex(crypto.getRandomValues(new Uint8Array(32)));
    await storeOf(env, email).addSession(await sha256(id), via);
    return json({ user: email }, 200, { 'set-cookie': cookie(id + '.' + toB64(email), TTL) });
  };
  const codeError = r => r === 'locked' ? json({ error: '시도가 너무 많습니다. 잠시 뒤에 하거나 Google로 로그인해 주세요' }, 429) : json({ error: '이메일 또는 코드가 맞지 않습니다' }, 401);

  if (path === 'me' && req.method === 'GET') return json({ user, via: sess && sess.via, hasTotp: user ? await store.hasTotp() : false, google: env.GOOGLE_CLIENT_ID || null });
  if (path === 'login/google' && req.method === 'POST') {
    if (!env.GOOGLE_CLIENT_ID) return json({ error: 'Google 로그인이 설정되지 않았습니다' }, 503);
    const email = await verifyGoogle((await body()).credential, env);
    if (!email) return json({ error: 'Google 로그인을 확인하지 못했습니다' }, 401);
    await storeOf(env, email).unlock();
    return login(email, 'google');
  }
  if (path === 'login/totp' && req.method === 'POST') {
    const b = await body(), email = String(b.email || '').trim().toLowerCase();
    if (!validEmail(email)) return codeError('bad');
    const r = await storeOf(env, email).checkCode('totp', code(b.code), ip);
    return r === 'ok' ? login(email, 'totp') : codeError(r);
  }
  if (path === 'logout' && req.method === 'POST') { if (user) await store.dropSession(await sha256(m[1])); return json({}, 200, { 'set-cookie': cookie('', 0) }); }
  if (!['settings', 'baseline', 'totp/setup', 'totp/confirm', 'totp/remove'].includes(path)) return json({ error: 'not found' }, 404);
  if (!user) return json({ error: '로그인이 필요합니다' }, 401);

  if (path.startsWith('totp/') && req.method === 'POST') {
    // 인증 앱 등록·해제는 Google로 로그인한 상태에서만
    if (sess.via !== 'google') return json({ error: 'Google로 로그인한 상태에서만 바꿀 수 있습니다' }, 403);
    if (path === 'totp/setup') {
      const secret = [...crypto.getRandomValues(new Uint8Array(32))].map(x => A32[x & 31]).join('');
      await store.newTotp(secret);
      return json({ secret, uri: `otpauth://totp/${encodeURIComponent('Muse:' + user)}?secret=${secret}&issuer=Muse` });
    }
    if (path === 'totp/confirm') { const r = await store.confirmTotp(code((await body()).code), ip); return r === 'ok' ? json({}) : codeError(r); }
    await store.dropTotp(); return json({});
  }
  if (path === 'settings') {
    if (req.method === 'GET') return json({ data: await store.getData() });
    if (req.method === 'PUT') { const v = (await body()).values; if (!v || typeof v !== 'object') return json({ error: '형식 오류' }, 400); return json({ ts: await store.putData(v) }); }
  }
  if (path === 'baseline') {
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
