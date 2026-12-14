/**
 * TAK BSN: Misi Rahsia — Cloudflare Worker + D1 Auth & Cloud Save API
 * Serves static assets via env.ASSETS and handles /api/auth/* and /api/save.
 */

const COOKIE_NAME = 'takbsn_session';
const SESSION_TTL_SEC = 60 * 60 * 24 * 30; // 30 days
const PBKDF2_ITERATIONS = 100000;
const MAX_SAVE_BYTES = 512 * 1024; // 512 KB cap for save JSON

const enc = new TextEncoder();
const dec = new TextDecoder();

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Cache-Control': 'no-store',
      ...headers,
    },
  });
}

function toBase64Url(bytes) {
  const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
  let bin = '';
  for (let i = 0; i < arr.length; i++) bin += String.fromCharCode(arr[i]);
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function fromBase64Url(str) {
  const b64 = str.replace(/-/g, '+').replace(/_/g, '/') + '==='.slice((str.length + 3) % 4);
  const bin = atob(b64);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function constantTimeEqual(a, b) {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

async function hashPassword(password, saltBytes) {
  const keyMaterial = await crypto.subtle.importKey('raw', enc.encode(password), 'PBKDF2', false, ['deriveBits']);
  const derived = await crypto.subtle.deriveBits(
    { name: 'PBKDF2', salt: saltBytes, iterations: PBKDF2_ITERATIONS, hash: 'SHA-256' },
    keyMaterial,
    256
  );
  return new Uint8Array(derived);
}

async function getHmacKey(secret) {
  return crypto.subtle.importKey('raw', enc.encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign', 'verify']);
}

async function signSessionToken(payload, secret) {
  const body = toBase64Url(enc.encode(JSON.stringify(payload)));
  const key = await getHmacKey(secret);
  const sig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  return `${body}.${toBase64Url(sig)}`;
}

async function verifySessionToken(token, secret) {
  if (!token || typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sigStr] = parts;
  let sigBytes;
  try {
    sigBytes = fromBase64Url(sigStr);
  } catch {
    return null;
  }
  const key = await getHmacKey(secret);
  const expectedSig = new Uint8Array(await crypto.subtle.sign('HMAC', key, enc.encode(body)));
  if (!constantTimeEqual(sigBytes, expectedSig)) return null;
  try {
    const payload = JSON.parse(dec.decode(fromBase64Url(body)));
    if (!payload || !payload.uid || !payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

function parseCookies(request) {
  const header = request.headers.get('Cookie') || '';
  const out = {};
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = part.slice(idx + 1).trim();
    if (k) out[k] = v;
  }
  return out;
}

function sessionCookieHeader(token, requestUrl, maxAgeSec) {
  const isHttps = new URL(requestUrl).protocol === 'https:';
  const parts = [
    `${COOKIE_NAME}=${token}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${maxAgeSec}`,
  ];
  if (isHttps) parts.push('Secure');
  return parts.join('; ');
}

function normalizeEmail(raw) {
  return String(raw || '').trim().toLowerCase();
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) && email.length <= 254;
}

async function readJsonBody(request, maxBytes = 16384) {
  const lenHeader = Number(request.headers.get('Content-Length') || 0);
  if (lenHeader > maxBytes) return { error: 'Payload terlalu besar.', status: 413 };
  const text = await request.text();
  if (text.length > maxBytes) return { error: 'Payload terlalu besar.', status: 413 };
  try {
    return { data: JSON.parse(text) };
  } catch {
    return { error: 'Format JSON tidak sah.', status: 400 };
  }
}

async function getSessionUser(request, env) {
  const secret = env.SESSION_SECRET;
  if (!secret) return null;
  const cookies = parseCookies(request);
  const token = cookies[COOKIE_NAME];
  const payload = await verifySessionToken(token, secret);
  if (!payload) return null;
  return { id: payload.uid, email: payload.email };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const { pathname } = url;

    if (!pathname.startsWith('/api/')) {
      return env.ASSETS.fetch(request);
    }

    if (!env.SESSION_SECRET) {
      console.error(JSON.stringify({ event: 'missing_session_secret' }));
      return json({ error: 'Konfigurasi pelayan tidak lengkap (SESSION_SECRET).' }, 500);
    }

    try {
      if (pathname === '/api/auth/me' && request.method === 'GET') {
        const user = await getSessionUser(request, env);
        return json({ user });
      }

      if (pathname === '/api/auth/register' && request.method === 'POST') {
        const parsed = await readJsonBody(request);
        if (parsed.error) return json({ error: parsed.error }, parsed.status);

        const email = normalizeEmail(parsed.data?.email);
        const password = String(parsed.data?.password || '');

        if (!isValidEmail(email)) return json({ error: 'Masukkan alamat emel yang sah.' }, 400);
        if (password.length < 6 || password.length > 128) {
          return json({ error: 'Kata laluan mestilah antara 6 hingga 128 aksara.' }, 400);
        }

        const existing = await env.DB.prepare('SELECT id FROM users WHERE email = ?').bind(email).first();
        if (existing) return json({ error: 'Emel ini sudah didaftarkan. Sila log masuk.' }, 409);

        const userId = crypto.randomUUID();
        const saltBytes = crypto.getRandomValues(new Uint8Array(16));
        const hashBytes = await hashPassword(password, saltBytes);
        const now = Date.now();

        await env.DB.prepare(
          'INSERT INTO users (id, email, password_hash, password_salt, created_at) VALUES (?, ?, ?, ?, ?)'
        )
          .bind(userId, email, toBase64Url(hashBytes), toBase64Url(saltBytes), now)
          .run();

        const token = await signSessionToken(
          { uid: userId, email, exp: now + SESSION_TTL_SEC * 1000 },
          env.SESSION_SECRET
        );

        console.log(JSON.stringify({ event: 'auth_register', uid: userId }));
        return json(
          { user: { id: userId, email } },
          201,
          { 'Set-Cookie': sessionCookieHeader(token, request.url, SESSION_TTL_SEC) }
        );
      }

      if (pathname === '/api/auth/login' && request.method === 'POST') {
        const parsed = await readJsonBody(request);
        if (parsed.error) return json({ error: parsed.error }, parsed.status);

        const email = normalizeEmail(parsed.data?.email);
        const password = String(parsed.data?.password || '');
        if (!isValidEmail(email) || !password) {
          return json({ error: 'Emel atau kata laluan salah.' }, 400);
        }

        const user = await env.DB.prepare(
          'SELECT id, email, password_hash, password_salt FROM users WHERE email = ?'
        )
          .bind(email)
          .first();

        if (!user) return json({ error: 'Emel atau kata laluan salah.' }, 401);

        const saltBytes = fromBase64Url(user.password_salt);
        const expectedHash = fromBase64Url(user.password_hash);
        const actualHash = await hashPassword(password, saltBytes);
        if (!constantTimeEqual(actualHash, expectedHash)) {
          return json({ error: 'Emel atau kata laluan salah.' }, 401);
        }

        const token = await signSessionToken(
          { uid: user.id, email: user.email, exp: Date.now() + SESSION_TTL_SEC * 1000 },
          env.SESSION_SECRET
        );

        console.log(JSON.stringify({ event: 'auth_login', uid: user.id }));
        return json(
          { user: { id: user.id, email: user.email } },
          200,
          { 'Set-Cookie': sessionCookieHeader(token, request.url, SESSION_TTL_SEC) }
        );
      }

      if (pathname === '/api/auth/logout' && request.method === 'POST') {
        return json(
          { ok: true },
          200,
          { 'Set-Cookie': sessionCookieHeader('', request.url, 0) }
        );
      }

      if (pathname === '/api/save' && request.method === 'GET') {
        const user = await getSessionUser(request, env);
        if (!user) return json({ error: 'Sila log masuk dahulu.' }, 401);

        const row = await env.DB.prepare(
          'SELECT save_data, academy_done, updated_at FROM saves WHERE user_id = ?'
        )
          .bind(user.id)
          .first();

        if (!row) return json({ saveData: null, academyDone: false, updatedAt: null });

        let saveData = null;
        try {
          saveData = JSON.parse(row.save_data);
        } catch {
          saveData = null;
        }
        return json({
          saveData,
          academyDone: Boolean(row.academy_done),
          updatedAt: row.updated_at,
        });
      }

      if (pathname === '/api/save' && request.method === 'PUT') {
        const user = await getSessionUser(request, env);
        if (!user) return json({ error: 'Sila log masuk dahulu.' }, 401);

        const parsed = await readJsonBody(request, MAX_SAVE_BYTES);
        if (parsed.error) return json({ error: parsed.error }, parsed.status);

        const saveData = parsed.data?.saveData;
        if (!saveData || typeof saveData !== 'object' || Array.isArray(saveData)) {
          return json({ error: 'Data simpanan tidak sah.' }, 400);
        }

        const academyDone = parsed.data?.academyDone ? 1 : 0;
        const now = Number(saveData.saved) || Date.now();
        const serialized = JSON.stringify(saveData);

        await env.DB.prepare(
          `INSERT INTO saves (user_id, save_data, academy_done, updated_at)
           VALUES (?, ?, ?, ?)
           ON CONFLICT(user_id) DO UPDATE SET
             save_data = excluded.save_data,
             academy_done = excluded.academy_done,
             updated_at = excluded.updated_at`
        )
          .bind(user.id, serialized, academyDone, now)
          .run();

        return json({ ok: true, updatedAt: now });
      }

      return json({ error: 'Laluan API tidak ditemui.' }, 404);
    } catch (err) {
      console.error(JSON.stringify({ event: 'api_error', path: pathname, message: err?.message || String(err) }));
      return json({ error: 'Ralat pelayan dalaman.' }, 500);
    }
  },
};
