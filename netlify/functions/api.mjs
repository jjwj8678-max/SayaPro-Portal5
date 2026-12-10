import crypto from 'crypto';

const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'SayaAdmin2026';
const GH_TOKEN = process.env.GH_TOKEN || '';
const GH_REPO = process.env.GH_REPO || 'jjwj8678-max/SayaPro-Portal5';
const GH_FILE = 'data/subscriptions.json';
const SESSION_SECRET = crypto.createHash('sha256').update(ADMIN_PASSWORD + ':saya-pro-session-v1').digest();

const PLAN_MAP = {
  M1: { label: 'شهري (30 يوم)', days: 30 },
  M3: { label: '3 أشهر (90 يوم)', days: 90 },
  Y1: { label: 'سنوي (365 يوم)', days: 365 },
  LT: { label: 'مدى الحياة', days: 0 }
};

const CORS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization',
  'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
  'Cache-Control': 'no-store'
};

function jsonRes(status, obj) {
  return new Response(JSON.stringify(obj), { status, headers: CORS });
}

function makeToken() {
  const exp = Date.now() + 7 * 86400000;
  const payload = String(exp);
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('hex');
  return `${payload}.${sig}`;
}

function verifyToken(req) {
  const auth = req.headers.get('authorization') || '';
  const tok = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const parts = tok.split('.');
  if (parts.length !== 2) return false;
  const exp = Number(parts[0]);
  if (!Number.isFinite(exp) || Date.now() > exp) return false;
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(parts[0]).digest('hex');
  const a = Buffer.from(parts[1]);
  const b = Buffer.from(expected);
  return a.length === b.length && crypto.timingSafeEqual(a, b);
}


async function loadGhJson(filePath, fallbackObj) {
  if (!GH_TOKEN) return { data: fallbackObj, sha: null, noToken: true };
  const url = `https://api.github.com/repos/${GH_REPO}/contents/${filePath}`;
  const r = await fetch(url, {
    headers: {
      Authorization: `Bearer ${GH_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'SayaProPortal/2.0'
    }
  });
  if (r.status === 404) return { data: fallbackObj, sha: null };
  if (!r.ok) throw new Error('GitHub read error ' + r.status);
  const j = await r.json();
  const decoded = Buffer.from(j.content || '', 'base64').toString('utf8');
  try {
    return { data: JSON.parse(decoded || 'null') || fallbackObj, sha: j.sha };
  } catch {
    return { data: fallbackObj, sha: j.sha };
  }
}

async function saveGhJson(filePath, dataObj, sha, msg) {
  if (!GH_TOKEN) throw new Error('Missing GH_TOKEN');
  const url = `https://api.github.com/repos/${GH_REPO}/contents/${filePath}`;
  const content = Buffer.from(JSON.stringify(dataObj, null, 2), 'utf8').toString('base64');
  const body = { message: msg || 'update ' + filePath, content };
  if (sha) body.sha = sha;
  const r = await fetch(url, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${GH_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      'User-Agent': 'SayaProPortal/2.0'
    },
    body: JSON.stringify(body)
  });
  if (!r.ok) throw new Error('GitHub write error ' + r.status);
}

function hashAccountKey(rawKey) {
  const norm = String(rawKey || '').trim().toLowerCase();
  if (!norm || norm === 'guest') return '';
  return crypto.createHash('sha256').update('saya-cloud-v1:' + norm).digest('hex').slice(0, 32);
}

async function loadDb() {
  if (!GH_TOKEN) return { db: { keys: [] }, sha: null, noToken: true };
  const url = `https://api.github.com/repos/${GH_REPO}/contents/${GH_FILE}`;
  const r = await fetch(url, {
    headers: {
      Authorization: `Bearer ${GH_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'User-Agent': 'SayaProPortal/1.0'
    }
  });
  if (r.status === 404) return { db: { keys: [] }, sha: null };
  if (!r.ok) throw new Error('GitHub read error ' + r.status);
  const j = await r.json();
  const decoded = Buffer.from(j.content || '', 'base64').toString('utf8');
  const parsed = JSON.parse(decoded || '{"keys":[]}');
  return { db: Array.isArray(parsed.keys) ? parsed : { keys: [] }, sha: j.sha };
}

async function saveDb(db, sha, msg) {
  if (!GH_TOKEN) throw new Error('Missing GH_TOKEN');
  const url = `https://api.github.com/repos/${GH_REPO}/contents/${GH_FILE}`;
  const content = Buffer.from(JSON.stringify(db, null, 2), 'utf8').toString('base64');
  const body = { message: msg || 'update subscriptions', content };
  if (sha) body.sha = sha;
  const r = await fetch(url, {
    method: 'PUT',
    headers: {
      Authorization: `Bearer ${GH_TOKEN}`,
      Accept: 'application/vnd.github+json',
      'Content-Type': 'application/json',
      'User-Agent': 'SayaProPortal/1.0'
    },
    body: JSON.stringify(body)
  });
  if (!r.ok) throw new Error('GitHub write error ' + r.status);
}

function randChars(len, alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789') {
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

function generateMemberId(existing) {
  for (let i = 0; i < 30; i++) {
    const id = 'ID-' + String(crypto.randomInt(100000, 999999));
    if (!existing.has(id)) return id;
  }
  return 'ID-' + randChars(6, '0123456789');
}

function computeStatus(rec) {
  if (rec.revoked) return 'revoked';
  if (!rec.activatedAt) return 'unused';
  if (rec.expiresAt && Date.now() > new Date(rec.expiresAt).getTime()) return 'expired';
  return 'active';
}

function enrich(rec) {
  const status = computeStatus(rec);
  let remainingDays = null;
  if (status === 'active') {
    remainingDays = !rec.expiresAt ? -1 : Math.max(0, Math.ceil((new Date(rec.expiresAt).getTime() - Date.now()) / 86400000));
  }
  return { ...rec, status, remainingDays };
}

export default async (req) => {
  try {
    if (req.method === 'OPTIONS') return new Response(null, { status: 204, headers: CORS });

    const u = new URL(req.url);
    const subPath = u.pathname.replace(/^\/(\.netlify\/functions\/api|api)/, '') || '/';

    if (subPath === '/health' && req.method === 'GET') {
      return jsonRes(200, { ok: true, service: 'SayaProPortal-Netlify', configured: !!GH_TOKEN });
    }

    if (subPath === '/admin/login' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const pass = String(body.password || '');
      const a = Buffer.from(pass);
      const b = Buffer.from(ADMIN_PASSWORD);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return jsonRes(401, { ok: false, message: 'كلمة مرور لوحة التحكم غير صحيحة' });
      }
      return jsonRes(200, { ok: true, token: makeToken() });
    }

    if (subPath === '/activate' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const code = String(body.code || '').trim().toUpperCase().replace(/\s+/g, '');
      const deviceId = String(body.deviceId || '').trim().slice(0, 128);
      const userEmail = String(body.email || '').trim().slice(0, 120);
      if (!code) return jsonRes(400, { ok: false, message: 'أدخل كود التفعيل أولاً' });

      const { db, sha } = await loadDb();
      const rec = db.keys.find(k => k.code === code);
      if (!rec) return jsonRes(404, { ok: false, message: 'كود التفعيل غير موجود — تواصل مع @Sayaier' });
      if (rec.revoked) return jsonRes(403, { ok: false, message: 'تم إيقاف هذا الاشتراك من قبل المطور' });

      const now = Date.now();
      if (rec.activatedAt) {
        if (rec.deviceId && deviceId && rec.deviceId !== deviceId) {
          return jsonRes(409, { ok: false, message: 'هذا الكود مستخدم مسبقاً على جهاز آخر' });
        }
        if (rec.expiresAt && now > new Date(rec.expiresAt).getTime()) {
          return jsonRes(403, { ok: false, message: 'انتهت صلاحية هذا الاشتراك — تواصل مع @Sayaier للتجديد' });
        }
        if (!rec.deviceId && deviceId) rec.deviceId = deviceId;
        if (userEmail) rec.userEmail = userEmail;
        rec.lastCheckAt = new Date(now).toISOString();
        await saveDb(db, sha, `re-verify ${rec.memberId}`);
        const en = enrich(rec);
        return jsonRes(200, {
          ok: true, alreadyActive: true, memberId: rec.memberId, plan: rec.plan, planLabel: rec.planLabel,
          days: rec.days, activatedAt: rec.activatedAt, expiresAt: rec.expiresAt, remainingDays: en.remainingDays,
          message: `مرحباً بعودتك! اشتراكك (${rec.planLabel}) نشط ومفعّل.`
        });
      }

      rec.activatedAt = new Date(now).toISOString();
      rec.expiresAt = rec.days > 0 ? new Date(now + rec.days * 86400000).toISOString() : null;
      rec.deviceId = deviceId || '';
      rec.userEmail = userEmail || '';
      rec.lastCheckAt = rec.activatedAt;
      await saveDb(db, sha, `activate ${rec.memberId}`);
      const en = enrich(rec);
      return jsonRes(200, {
        ok: true, justActivated: true, memberId: rec.memberId, plan: rec.plan, planLabel: rec.planLabel,
        days: rec.days, activatedAt: rec.activatedAt, expiresAt: rec.expiresAt, remainingDays: en.remainingDays,
        message: `تم تفعيل اشتراكك بنجاح لمدة ${rec.planLabel}!`
      });
    }

    if (subPath === '/verify' && req.method === 'POST') {
      const body = await req.json().catch(() => ({}));
      const memberId = String(body.memberId || '').trim().toUpperCase();
      const deviceId = String(body.deviceId || '').trim().slice(0, 128);
      if (!memberId) return jsonRes(400, { ok: false, active: false });

      const { db } = await loadDb();
      const rec = db.keys.find(k => k.memberId === memberId);
      if (!rec) return jsonRes(200, { ok: true, active: false, status: 'not_found' });
      if (rec.deviceId && deviceId && rec.deviceId !== deviceId) {
        return jsonRes(200, { ok: true, active: false, status: 'device_mismatch' });
      }
      const en = enrich(rec);
      return jsonRes(200, {
        ok: true, active: en.status === 'active', status: en.status,
        memberId: rec.memberId, plan: rec.plan, planLabel: rec.planLabel,
        expiresAt: rec.expiresAt, remainingDays: en.remainingDays
      });
    }

    if (subPath.startsWith('/admin/')) {
      if (!verifyToken(req)) return jsonRes(401, { ok: false, message: 'غير مصرح — سجل الدخول أولاً' });

      if (subPath === '/admin/keys' && req.method === 'GET') {
        const q = (u.searchParams.get('q') || '').trim().toLowerCase();
        const filter = (u.searchParams.get('status') || 'all').trim().toLowerCase();
        const { db, noToken } = await loadDb();
        if (noToken) return jsonRes(500, { ok: false, message: 'أضف متغير GH_TOKEN في إعدادات Netlify أولاً' });
        const all = db.keys.map(enrich);
        const stats = {
          total: all.length,
          active: all.filter(x => x.status === 'active').length,
          unused: all.filter(x => x.status === 'unused').length,
          expired: all.filter(x => x.status === 'expired').length,
          revoked: all.filter(x => x.status === 'revoked').length
        };
        let items = filter === 'all' ? all : all.filter(x => x.status === filter);
        if (q) {
          items = items.filter(x =>
            (x.memberId || '').toLowerCase().includes(q) ||
            (x.code || '').toLowerCase().includes(q) ||
            (x.customerName || '').toLowerCase().includes(q) ||
            (x.customerTelegram || '').toLowerCase().includes(q) ||
            (x.userEmail || '').toLowerCase().includes(q) ||
            (x.notes || '').toLowerCase().includes(q)
          );
        }
        items.sort((a, b) => new Date(b.createdAt).getTime() - new Date(a.createdAt).getTime());
        return jsonRes(200, { ok: true, stats, items });
      }

      if (subPath === '/admin/keys' && req.method === 'POST') {
        const body = await req.json().catch(() => ({}));
        const plan = String(body.plan || 'M1').toUpperCase();
        const customDays = parseInt(body.customDays || '0', 10);
        const customerName = String(body.customerName || '').trim().slice(0, 80);
        const customerTelegram = String(body.customerTelegram || '').trim().slice(0, 60);
        const notes = String(body.notes || '').trim().slice(0, 200);

        let days, planLabel, planCode;
        if (plan === 'CUSTOM' && customDays > 0) { days = customDays; planLabel = `${customDays} يوم`; planCode = `D${customDays}`; }
        else if (PLAN_MAP[plan]) { days = PLAN_MAP[plan].days; planLabel = PLAN_MAP[plan].label; planCode = plan; }
        else return jsonRes(400, { ok: false, message: 'الباقة غير صالحة' });

        const { db, sha } = await loadDb();
        const existing = new Set(db.keys.map(k => k.memberId));
        const memberId = generateMemberId(existing);
        const rec = {
          id: crypto.randomUUID(),
          code: `SAYA-${planCode}-${randChars(4)}-${randChars(4)}`,
          memberId, plan: planCode, planLabel, days,
          customerName, customerTelegram, notes,
          userEmail: '', deviceId: '', revoked: false,
          createdAt: new Date().toISOString(), activatedAt: null, expiresAt: null, lastCheckAt: null
        };
        db.keys.push(rec);
        await saveDb(db, sha, `create ${memberId}`);
        return jsonRes(201, { ok: true, created: [enrich(rec)] });
      }

      const m = subPath.match(/^\/admin\/keys\/([^/]+)(?:\/(toggle|extend|unbind))?$/);
      if (m) {
        const keyId = m[1], action = m[2] || '';
        const { db, sha } = await loadDb();
        const idx = db.keys.findIndex(k => k.id === keyId || k.memberId === keyId);
        if (idx === -1) return jsonRes(404, { ok: false, message: 'الاشتراك غير موجود' });
        const rec = db.keys[idx];

        if (req.method === 'DELETE' && !action) {
          db.keys.splice(idx, 1);
          await saveDb(db, sha, `delete ${rec.memberId}`);
          return jsonRes(200, { ok: true });
        }
        if (req.method === 'PATCH' && action === 'toggle') {
          rec.revoked = !rec.revoked;
          await saveDb(db, sha, `toggle ${rec.memberId}`);
          return jsonRes(200, { ok: true, item: enrich(rec) });
        }
        if (req.method === 'PATCH' && action === 'unbind') {
          rec.deviceId = '';
          await saveDb(db, sha, `unbind ${rec.memberId}`);
          return jsonRes(200, { ok: true, item: enrich(rec) });
        }
        if (req.method === 'PATCH' && action === 'extend') {
          const body = await req.json().catch(() => ({}));
          const addDays = Math.max(1, parseInt(body.days || '30', 10));
          const base = rec.expiresAt ? Math.max(Date.now(), new Date(rec.expiresAt).getTime()) : Date.now();
          if (!rec.activatedAt) rec.activatedAt = new Date().toISOString();
          rec.expiresAt = new Date(base + addDays * 86400000).toISOString();
          rec.days = (rec.days || 0) + addDays;
          rec.revoked = false;
          await saveDb(db, sha, `extend ${rec.memberId}`);
          return jsonRes(200, { ok: true, item: enrich(rec) });
        }
      }
    }


    // === PUBLIC: FAMILY NOTIFICATIONS FEED ===
    if (subPath === '/notifications' && req.method === 'GET') {
      const { data } = await loadGhJson('data/notifications.json', { items: [] });
      const items = Array.isArray(data.items) ? data.items.slice(0, 30) : [];
      return jsonRes(200, { ok: true, notifications: items });
    }

    // === PUBLIC: CLOUD ACCOUNT SYNC (SAVE & LOAD) ===
    if (subPath === '/cloud/save' && req.method === 'POST') {
      const rawText = await req.text();
      if (rawText.length > 480000) {
        return jsonRes(413, { ok: false, message: 'حجم النسخة السحابية كبير جداً' });
      }
      let body = {};
      try { body = JSON.parse(rawText || '{}'); } catch { return jsonRes(400, { ok: false, message: 'JSON غير صالح' }); }
      const h = hashAccountKey(body.accountKey);
      if (!h) return jsonRes(400, { ok: false, message: 'مفتاح الحساب مطلوب للمزامنة السحابية' });

      const filePath = `data/cloud_users/${h}.json`;
      const { sha } = await loadGhJson(filePath, {});
      const profile = {
        accountKey: String(body.accountKey || '').trim().slice(0, 120),
        displayName: String(body.displayName || '').trim().slice(0, 80),
        avatar: String(body.avatar || '').slice(0, 180000),
        favorites: Array.isArray(body.favorites) ? body.favorites.slice(0, 120) : [],
        playlists: Array.isArray(body.playlists) ? body.playlists.slice(0, 40) : [],
        updatedAt: new Date().toISOString()
      };
      await saveGhJson(filePath, profile, sha, `cloud sync ${h.slice(0, 8)}`);
      return jsonRes(200, { ok: true, updatedAt: profile.updatedAt });
    }

    if (subPath === '/cloud/load' && req.method === 'GET') {
      const acct = u.searchParams.get('account') || '';
      const h = hashAccountKey(acct);
      if (!h) return jsonRes(400, { ok: false, message: 'مفتاح الحساب مطلوب' });
      const filePath = `data/cloud_users/${h}.json`;
      const { data, sha } = await loadGhJson(filePath, null);
      if (!sha || !data) return jsonRes(200, { ok: true, found: false });
      return jsonRes(200, { ok: true, found: true, profile: data });
    }

    // === ADMIN: SEND / DELETE FAMILY NOTIFICATIONS ===
    if (subPath === '/admin/notifications' && req.method === 'POST') {
      if (!verifyToken(req)) return jsonRes(401, { ok: false, message: 'غير مصرح' });
      const body = await req.json().catch(() => ({}));
      const title = String(body.title || '').trim().slice(0, 100);
      const text = String(body.body || '').trim().slice(0, 400);
      if (!title || !text) return jsonRes(400, { ok: false, message: 'اكتب عنوان ونص الإشعار' });

      const { data, sha } = await loadGhJson('data/notifications.json', { items: [] });
      const items = Array.isArray(data.items) ? data.items : [];
      const item = {
        id: 'n_' + Date.now() + '_' + randChars(4),
        title,
        body: text,
        createdAt: new Date().toISOString()
      };
      items.unshift(item);
      await saveGhJson('data/notifications.json', { items: items.slice(0, 30) }, sha, `notify: ${title.slice(0, 24)}`);
      return jsonRes(201, { ok: true, item });
    }

    const nm = subPath.match(/^\/admin\/notifications\/([^/]+)$/);
    if (nm && req.method === 'DELETE') {
      if (!verifyToken(req)) return jsonRes(401, { ok: false, message: 'غير مصرح' });
      const targetId = nm[1];
      const { data, sha } = await loadGhJson('data/notifications.json', { items: [] });
      const items = Array.isArray(data.items) ? data.items : [];
      const next = items.filter(x => x.id !== targetId);
      await saveGhJson('data/notifications.json', { items: next }, sha, `delete notif ${targetId}`);
      return jsonRes(200, { ok: true });
    }

    return jsonRes(404, { ok: false, message: 'Not Found' });
  } catch (err) {
    return jsonRes(500, { ok: false, message: String(err && err.message ? err.message : 'Server error') });
  }
};
