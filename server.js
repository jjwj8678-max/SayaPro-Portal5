/**
 * Saya Music Pro — Live Subscription Portal & API Server
 * Zero external dependencies (Pure Node.js >= 18) — Instant deploy on Render, Railway, Koyeb, Replit, or VPS.
 *
 * Environment Variables:
 *   PORT            (default: 3000)
 *   ADMIN_PASSWORD  (default: SayaAdmin2026)
 *   DATA_DIR        (default: ./data)
 */

const http = require('http');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { URL } = require('url');

const PORT = parseInt(process.env.PORT || '3000', 10);
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || 'SayaAdmin2026';
const DATA_DIR = path.resolve(process.env.DATA_DIR || path.join(__dirname, 'data'));
const DB_FILE = path.join(DATA_DIR, 'subscriptions.json');
const PUBLIC_DIR = path.join(__dirname, 'public');

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

const PLAN_MAP = {
  M1: { label: 'شهري (30 يوم)', days: 30 },
  M3: { label: '3 أشهر (90 يوم)', days: 90 },
  Y1: { label: 'سنوي (365 يوم)', days: 365 },
  LT: { label: 'مدى الحياة', days: 0 }
};

// Active admin tokens (in-memory, rotated on restart)
const adminSessions = new Map();

function loadDb() {
  try {
    if (!fs.existsSync(DB_FILE)) return { keys: [] };
    const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
    if (!parsed || !Array.isArray(parsed.keys)) return { keys: [] };
    return parsed;
  } catch (e) {
    return { keys: [] };
  }
}

function saveDb(db) {
  const tmp = DB_FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
  fs.renameSync(tmp, DB_FILE);
}

function randChars(len, alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789') {
  const bytes = crypto.randomBytes(len);
  let out = '';
  for (let i = 0; i < len; i++) out += alphabet[bytes[i] % alphabet.length];
  return out;
}

function generateActivationCode(planCode) {
  return `SAYA-${planCode}-${randChars(4)}-${randChars(4)}`;
}

function generateMemberId(existingIds) {
  for (let i = 0; i < 30; i++) {
    const id = 'ID-' + String(crypto.randomInt(100000, 999999));
    if (!existingIds.has(id)) return id;
  }
  return 'ID-' + randChars(6, '0123456789');
}

function computeStatus(rec) {
  if (rec.revoked) return 'revoked';
  if (!rec.activatedAt) return 'unused';
  if (rec.expiresAt && Date.now() > new Date(rec.expiresAt).getTime()) return 'expired';
  return 'active';
}

function enrichRecord(rec) {
  const status = computeStatus(rec);
  let remainingDays = null;
  if (status === 'active') {
    if (!rec.expiresAt) remainingDays = -1; // lifetime
    else remainingDays = Math.max(0, Math.ceil((new Date(rec.expiresAt).getTime() - Date.now()) / 86400000));
  }
  return { ...rec, status, remainingDays };
}

function sendJson(res, statusCode, obj) {
  const body = JSON.stringify(obj);
  res.writeHead(statusCode, {
    'Content-Type': 'application/json; charset=utf-8',
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, Authorization',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Cache-Control': 'no-store'
  });
  res.end(body);
}

function readJsonBody(req) {
  return new Promise((resolve, reject) => {
    let raw = '';
    req.on('data', chunk => {
      raw += chunk;
      if (raw.length > 256 * 1024) {
        reject(new Error('Body too large'));
        req.destroy();
      }
    });
    req.on('end', () => {
      if (!raw.trim()) return resolve({});
      try { resolve(JSON.parse(raw)); }
      catch (e) { reject(new Error('Invalid JSON')); }
    });
    req.on('error', reject);
  });
}

function isAdmin(req) {
  const auth = req.headers.authorization || '';
  const tok = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!tok) return false;
  const exp = adminSessions.get(tok);
  if (!exp || Date.now() > exp) {
    adminSessions.delete(tok);
    return false;
  }
  return true;
}

const server = http.createServer(async (req, res) => {
  try {
    if (req.method === 'OPTIONS') {
      res.writeHead(204, {
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Allow-Headers': 'Content-Type, Authorization',
        'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS'
      });
      return res.end();
    }

    const parsedUrl = new URL(req.url, `http://${req.headers.host || 'localhost'}`);
    const pathname = parsedUrl.pathname;

    // --- PUBLIC HEALTH CHECK ---
    if (pathname === '/api/health' && req.method === 'GET') {
      return sendJson(res, 200, { ok: true, service: 'SayaProPortal', time: new Date().toISOString() });
    }

    // --- ADMIN LOGIN ---
    if (pathname === '/api/admin/login' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const pass = String(body.password || '');
      const a = Buffer.from(pass);
      const b = Buffer.from(ADMIN_PASSWORD);
      if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
        return sendJson(res, 401, { ok: false, message: 'كلمة مرور لوحة التحكم غير صحيحة' });
      }
      const token = crypto.randomBytes(32).toString('hex');
      adminSessions.set(token, Date.now() + 7 * 86400000);
      return sendJson(res, 200, { ok: true, token });
    }

    // --- PUBLIC APP API: ACTIVATE KEY (called by Saya Music Android app) ---
    if (pathname === '/api/activate' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const code = String(body.code || '').trim().toUpperCase().replace(/\s+/g, '');
      const deviceId = String(body.deviceId || '').trim().slice(0, 128);
      const userEmail = String(body.email || '').trim().slice(0, 120);

      if (!code) return sendJson(res, 400, { ok: false, message: 'أدخل كود التفعيل أولاً' });

      const db = loadDb();
      const rec = db.keys.find(k => k.code === code);
      if (!rec) return sendJson(res, 404, { ok: false, message: 'كود التفعيل غير موجود — تواصل مع @Sayaier' });
      if (rec.revoked) return sendJson(res, 403, { ok: false, message: 'تم إيقاف هذا الاشتراك من قبل المطور' });

      const now = Date.now();
      if (rec.activatedAt) {
        // Already activated: allow re-login on the SAME device, block sharing on another device
        if (rec.deviceId && deviceId && rec.deviceId !== deviceId) {
          return sendJson(res, 409, { ok: false, message: 'هذا الكود مستخدم مسبقاً على جهاز آخر' });
        }
        if (rec.expiresAt && now > new Date(rec.expiresAt).getTime()) {
          return sendJson(res, 403, { ok: false, message: 'انتهت صلاحية هذا الاشتراك — تواصل مع @Sayaier للتجديد' });
        }
        if (!rec.deviceId && deviceId) rec.deviceId = deviceId;
        if (userEmail) rec.userEmail = userEmail;
        rec.lastCheckAt = new Date(now).toISOString();
        saveDb(db);
        const enriched = enrichRecord(rec);
        return sendJson(res, 200, {
          ok: true,
          alreadyActive: true,
          memberId: rec.memberId,
          plan: rec.plan,
          planLabel: rec.planLabel,
          days: rec.days,
          activatedAt: rec.activatedAt,
          expiresAt: rec.expiresAt,
          remainingDays: enriched.remainingDays,
          message: `مرحباً بعودتك! اشتراكك (${rec.planLabel}) نشط ومفعّل.`
        });
      }

      // First-time activation!
      rec.activatedAt = new Date(now).toISOString();
      rec.expiresAt = rec.days > 0 ? new Date(now + rec.days * 86400000).toISOString() : null;
      rec.deviceId = deviceId || '';
      rec.userEmail = userEmail || '';
      rec.lastCheckAt = rec.activatedAt;
      saveDb(db);

      const enriched = enrichRecord(rec);
      return sendJson(res, 200, {
        ok: true,
        justActivated: true,
        memberId: rec.memberId,
        plan: rec.plan,
        planLabel: rec.planLabel,
        days: rec.days,
        activatedAt: rec.activatedAt,
        expiresAt: rec.expiresAt,
        remainingDays: enriched.remainingDays,
        message: `تم تفعيل اشتراكك بنجاح لمدة ${rec.planLabel}!`
      });
    }

    // --- PUBLIC APP API: VERIFY EXISTING SUBSCRIPTION ---
    if (pathname === '/api/verify' && req.method === 'POST') {
      const body = await readJsonBody(req);
      const memberId = String(body.memberId || '').trim().toUpperCase();
      const deviceId = String(body.deviceId || '').trim().slice(0, 128);
      if (!memberId) return sendJson(res, 400, { ok: false, active: false });

      const db = loadDb();
      const rec = db.keys.find(k => k.memberId === memberId);
      if (!rec) return sendJson(res, 200, { ok: true, active: false, status: 'not_found' });
      if (rec.deviceId && deviceId && rec.deviceId !== deviceId) {
        return sendJson(res, 200, { ok: true, active: false, status: 'device_mismatch' });
      }
      rec.lastCheckAt = new Date().toISOString();
      saveDb(db);
      const enriched = enrichRecord(rec);
      return sendJson(res, 200, {
        ok: true,
        active: enriched.status === 'active',
        status: enriched.status,
        memberId: rec.memberId,
        plan: rec.plan,
        planLabel: rec.planLabel,
        expiresAt: rec.expiresAt,
        remainingDays: enriched.remainingDays
      });
    }

    // --- ADMIN PROTECTED ROUTES ---
    if (pathname.startsWith('/api/admin/')) {
      if (!isAdmin(req)) return sendJson(res, 401, { ok: false, message: 'غير مصرح — سجل الدخول أولاً' });

      // List & Search Keys
      if (pathname === '/api/admin/keys' && req.method === 'GET') {
        const q = (parsedUrl.searchParams.get('q') || '').trim().toLowerCase();
        const filter = (parsedUrl.searchParams.get('status') || 'all').trim().toLowerCase();
        const db = loadDb();
        const all = db.keys.map(enrichRecord);

        const stats = {
          total: all.length,
          active: all.filter(x => x.status === 'active').length,
          unused: all.filter(x => x.status === 'unused').length,
          expired: all.filter(x => x.status === 'expired').length,
          revoked: all.filter(x => x.status === 'revoked').length
        };

        let items = all;
        if (filter !== 'all') items = items.filter(x => x.status === filter);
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
        return sendJson(res, 200, { ok: true, stats, items });
      }

      // Generate New Key(s)
      if (pathname === '/api/admin/keys' && req.method === 'POST') {
        const body = await readJsonBody(req);
        const plan = String(body.plan || 'M1').toUpperCase();
        const customDays = parseInt(body.customDays || '0', 10);
        const customerName = String(body.customerName || '').trim().slice(0, 80);
        const customerTelegram = String(body.customerTelegram || '').trim().slice(0, 60);
        const notes = String(body.notes || '').trim().slice(0, 200);
        const count = Math.min(20, Math.max(1, parseInt(body.count || '1', 10)));

        let days, planLabel, planCode;
        if (plan === 'CUSTOM' && customDays > 0) {
          days = customDays;
          planLabel = `${customDays} يوم`;
          planCode = `D${customDays}`;
        } else if (PLAN_MAP[plan]) {
          days = PLAN_MAP[plan].days;
          planLabel = PLAN_MAP[plan].label;
          planCode = plan;
        } else {
          return sendJson(res, 400, { ok: false, message: 'الباقة غير صالحة' });
        }

        const db = loadDb();
        const existingIds = new Set(db.keys.map(k => k.memberId));
        const created = [];
        for (let i = 0; i < count; i++) {
          const memberId = generateMemberId(existingIds);
          existingIds.add(memberId);
          const rec = {
            id: crypto.randomUUID(),
            code: generateActivationCode(planCode),
            memberId,
            plan: planCode,
            planLabel,
            days,
            customerName,
            customerTelegram,
            notes,
            userEmail: '',
            deviceId: '',
            revoked: false,
            createdAt: new Date().toISOString(),
            activatedAt: null,
            expiresAt: null,
            lastCheckAt: null
          };
          db.keys.push(rec);
          created.push(enrichRecord(rec));
        }
        saveDb(db);
        return sendJson(res, 201, { ok: true, created });
      }

      // Single-key actions: /api/admin/keys/:id/(toggle|extend|unbind) or DELETE /api/admin/keys/:id
      const m = pathname.match(/^\/api\/admin\/keys\/([^/]+)(?:\/(toggle|extend|unbind))?$/);
      if (m) {
        const keyId = m[1];
        const action = m[2] || '';
        const db = loadDb();
        const idx = db.keys.findIndex(k => k.id === keyId || k.memberId === keyId);
        if (idx === -1) return sendJson(res, 404, { ok: false, message: 'الاشتراك غير موجود' });
        const rec = db.keys[idx];

        if (req.method === 'DELETE' && !action) {
          db.keys.splice(idx, 1);
          saveDb(db);
          return sendJson(res, 200, { ok: true });
        }
        if (req.method === 'PATCH' && action === 'toggle') {
          rec.revoked = !rec.revoked;
          saveDb(db);
          return sendJson(res, 200, { ok: true, item: enrichRecord(rec) });
        }
        if (req.method === 'PATCH' && action === 'unbind') {
          rec.deviceId = '';
          saveDb(db);
          return sendJson(res, 200, { ok: true, item: enrichRecord(rec) });
        }
        if (req.method === 'PATCH' && action === 'extend') {
          const body = await readJsonBody(req);
          const addDays = Math.max(1, parseInt(body.days || '30', 10));
          const base = rec.expiresAt ? Math.max(Date.now(), new Date(rec.expiresAt).getTime()) : Date.now();
          if (!rec.activatedAt) rec.activatedAt = new Date().toISOString();
          rec.expiresAt = new Date(base + addDays * 86400000).toISOString();
          rec.days = (rec.days || 0) + addDays;
          rec.revoked = false;
          saveDb(db);
          return sendJson(res, 200, { ok: true, item: enrichRecord(rec) });
        }
      }
    }

    // --- SERVE FRONTEND ---
    if (req.method === 'GET') {
      const filePath = pathname === '/' ? path.join(PUBLIC_DIR, 'index.html') : path.join(PUBLIC_DIR, path.normalize(pathname));
      if (filePath.startsWith(PUBLIC_DIR) && fs.existsSync(filePath) && fs.statSync(filePath).isFile()) {
        const ext = path.extname(filePath);
        const mime = ext === '.html' ? 'text/html; charset=utf-8' : ext === '.js' ? 'application/javascript' : ext === '.css' ? 'text/css' : 'application/octet-stream';
        res.writeHead(200, { 'Content-Type': mime });
        return fs.createReadStream(filePath).pipe(res);
      }
    }

    sendJson(res, 404, { ok: false, message: 'Not Found' });
  } catch (err) {
    sendJson(res, 500, { ok: false, message: 'Server error' });
  }
});

server.listen(PORT, () => {
  console.log(`Saya Pro Portal running on http://localhost:${PORT}`);
});
