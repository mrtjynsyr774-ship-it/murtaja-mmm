import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express from 'express';
import type { Request, Response, NextFunction } from 'express';
import 'dotenv/config';

interface ClinicSettings {
  open: string;
  close: string;
  session: number;
  bs: string;
  be: string;
  price: number;
  adv: number;
  off: number[];
  hol: string[];
}

interface StoredAppointment {
  id: string;
  date: string;
  time: string;
  name: string;
  phone: string;
  age?: number | string;
  cond?: string;
  status: 'booked' | 'done' | 'cancelled';
  paid: boolean;
  price: number;
  src: 'app' | 'web';
  t: number;
  ticketToken?: string;
}

interface FAQ {
  id: string;
  q: string;
  a: string;
}

interface AdminCred {
  salt: string;
  hash: string;
}

interface ServerStore {
  s: ClinicSettings;
  appts: StoredAppointment[];
  qas: FAQ[];
  adminCred?: AdminCred;
}

const DEFAULT_STORE: ServerStore = {
  s: {
    open: '17:00',
    close: '23:00',
    session: 30,
    bs: '',
    be: '',
    price: 5000,
    adv: 30,
    off: [5],
    hol: [],
  },
  appts: [],
  qas: [
    {
      id: 'q1',
      q: 'هل زراعة الأسنان مؤلمة؟',
      a: 'لا، تتم تحت تخدير موضعي كامل وبأدوات دقيقة تضمن راحتك التامة.',
    },
    {
      id: 'q2',
      q: 'كم تستغرق جلسة الفحص الأولية؟',
      a: 'تستغرق الجلسة عادة 30 دقيقة وتشمل الفحص الكامل والتشخيص وخطة العلاج.',
    },
  ],
};

const DATA_DIR = path.resolve(process.cwd(), 'data');
const DATA_FILE = path.resolve(DATA_DIR, 'clinic-store.json');
const SESSION_SECRET =
  process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

function loadServerStore(): ServerStore {
  try {
    if (fs.existsSync(DATA_FILE)) {
      const raw = JSON.parse(fs.readFileSync(DATA_FILE, 'utf8'));
      return {
        s: { ...DEFAULT_STORE.s, ...(raw.s || {}) },
        appts: Array.isArray(raw.appts) ? raw.appts : [],
        qas: Array.isArray(raw.qas) ? raw.qas : DEFAULT_STORE.qas,
        adminCred: raw.adminCred,
      };
    }
  } catch {
    // ignore corrupt disk read and reinitialize defaults
  }
  return structuredClone(DEFAULT_STORE);
}

function persistStore(store: ServerStore): void {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  const tmpFile = `${DATA_FILE}.tmp`;
  fs.writeFileSync(tmpFile, JSON.stringify(store, null, 2), 'utf8');
  fs.renameSync(tmpFile, DATA_FILE);
}

let store: ServerStore = loadServerStore();
const sseClients = new Set<Response>();

function broadcastSync(): void {
  const payload = `event: sync\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`;
  for (const res of sseClients) {
    try {
      res.write(payload);
    } catch {
      sseClients.delete(res);
    }
  }
}

// Date & Slot helpers (matching real clinic clock in Asia/Baghdad)
const CLINIC_TIMEZONE = process.env.CLINIC_TIMEZONE || 'Asia/Baghdad';
const pad = (n: number): string => String(n).padStart(2, '0');
const toMin = (t: string): number => {
  const [a, b] = t.split(':').map(Number);
  return a * 60 + b;
};
const fromMin = (m: number): string => `${pad(Math.floor(m / 60))}:${pad(m % 60)}`;
const parseDateStr = (s: string): Date => {
  const [y, m, d] = s.split('-').map(Number);
  return new Date(y, m - 1, d);
};
const addDaysStr = (dateStr: string, days: number): string => {
  const d = parseDateStr(dateStr);
  d.setDate(d.getDate() + days);
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
};

function getClinicClock(nowMs = Date.now()) {
  const parts = new Intl.DateTimeFormat('en-CA', {
    timeZone: CLINIC_TIMEZONE,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).formatToParts(new Date(nowMs));
  const map: Record<string, string> = {};
  for (const p of parts) {
    if (p.type !== 'literal') map[p.type] = p.value;
  }
  const hourNum = Number(map.hour) % 24;
  const minNum = Number(map.minute);
  return {
    dateStr: `${map.year}-${map.month}-${map.day}`,
    minutes: hourNum * 60 + minNum,
    seconds: Number(map.second),
  };
}

function isOffDay(s: ClinicSettings, dateStr: string): boolean {
  return s.off.includes(parseDateStr(dateStr).getDay()) || s.hol.includes(dateStr);
}

function allSlots(s: ClinicSettings, dateStr: string): string[] {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(dateStr) || isOffDay(s, dateStr)) return [];
  const { open, close, session: n, bs, be } = s;
  const out: string[] = [];
  for (let m = toMin(open); m + n <= toMin(close); m += n) {
    if (bs && be && m < toMin(be) && m + n > toMin(bs)) continue;
    out.push(fromMin(m));
  }
  return out;
}

function normalizePhone(raw: unknown): string {
  return String(raw || '')
    .replace(/[٠-٩]/g, (d) => String('٠١٢٣٤٥٦٧٨٩'.indexOf(d)))
    .replace(/\D/g, '')
    .replace(/^964/, '0');
}

function safeEqualStr(a: string, b: string): boolean {
  const bufA = Buffer.from(a, 'utf8');
  const bufB = Buffer.from(b, 'utf8');
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function hashPasscode(passcode: string, saltHex: string): string {
  return crypto.scryptSync(passcode, saltHex, 64).toString('hex');
}

function issueAdminToken(): string {
  const exp = Date.now() + 1000 * 60 * 60 * 12; // 12 hours
  const body = Buffer.from(JSON.stringify({ role: 'admin', exp })).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

function verifyAdminToken(token: string): boolean {
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  if (!safeEqualStr(sig, expected)) return false;
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    return parsed.role === 'admin' && typeof parsed.exp === 'number' && parsed.exp > Date.now();
  } catch {
    return false;
  }
}

function requireAdmin(req: Request, res: Response, next: NextFunction): void {
  const auth = req.headers.authorization || '';
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  if (!token || !verifyAdminToken(token)) {
    res.status(401).json({ err: 'يرجى تسجيل الدخول بصلاحية الطبيب' });
    return;
  }
  next();
}

function getPublicPayload() {
  return {
    s: store.s,
    qas: store.qas,
    serverNowMs: Date.now(),
    timeZone: CLINIC_TIMEZONE,
    // Public slot occupancy only — zero patient names/phones exposed!
    slots: store.appts
      .filter((a) => a.status !== 'cancelled')
      .map((a) => ({
        id: a.id,
        date: a.date,
        time: a.time,
        status: a.status,
        t: a.t,
      })),
  };
}

function createAppointment(
  body: Record<string, unknown>,
  src: 'web' | 'app',
): { appt?: StoredAppointment; err?: string; status?: number } {
  const date = String(body.date || '').trim();
  const time = String(body.time || '').trim();
  const name = String(body.name || '').trim();
  const phone = normalizePhone(body.phone);
  const ageRaw = body.age !== undefined && body.age !== null ? String(body.age).trim() : '';
  const ageNum = ageRaw ? Number(ageRaw) : 0;
  const cond = String(body.cond || '').trim().slice(0, 80);

  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^\d{2}:\d{2}$/.test(time)) {
    return { err: 'التاريخ أو الوقت غير صالح', status: 400 };
  }
  if (name.length < 3 || name.length > 80) {
    return { err: 'اكتب الاسم الكامل', status: 400 };
  }
  if (!/^07[3-9]\d{8}$/.test(phone)) {
    return { err: 'رقم الهاتف غير صحيح (07xxxxxxxxx)', status: 400 };
  }
  if (ageRaw && (!Number.isFinite(ageNum) || ageNum < 1 || ageNum > 120)) {
    return { err: 'العمر يجب أن يكون بين 1 و 120', status: 400 };
  }

  const validDaySlots = allSlots(store.s, date);
  if (!validDaySlots.includes(time)) {
    return { err: 'هذا الموعد غير متاح ضمن أوقات الدوام', status: 400 };
  }

  // Real-clock enforcement: lock any slot whose date or time has already passed
  const clock = getClinicClock();
  const maxDate = addDaysStr(clock.dateStr, store.s.adv);
  if (date < clock.dateStr) {
    return { err: 'لا يمكن الحجز في تاريخ ماضٍ', status: 409 };
  }
  if (date > maxDate) {
    return { err: 'التاريخ خارج فترة الحجز المسبق', status: 400 };
  }
  if (date === clock.dateStr && toMin(time) <= clock.minutes) {
    return { err: 'انتهى وقت هذا الموعد وأصبح في الماضي، اختر موعداً قادماً', status: 409 };
  }

  const id = `${date}_${time}`;
  const slotTaken = store.appts.some(
    (a) => a.id === id && a.status !== 'cancelled',
  );
  if (slotTaken) {
    return { err: 'هذا الموعد محجوز بالفعل، اختر موعداً آخر', status: 409 };
  }

  const duplicatePhone = store.appts.some(
    (a) => a.date === date && a.phone === phone && a.status !== 'cancelled',
  );
  if (duplicatePhone) {
    return { err: 'هذا الرقم لديه حجز في نفس اليوم', status: 409 };
  }

  const appt: StoredAppointment = {
    id,
    date,
    time,
    name,
    phone,
    age: ageNum || '',
    cond,
    status: 'booked',
    paid: false,
    price: store.s.price,
    src,
    t: Date.now(),
    ticketToken: crypto.randomBytes(16).toString('hex'),
  };

  store.appts = [...store.appts.filter((x) => x.id !== id), appt];
  persistStore(store);
  broadcastSync();
  return { appt };
}

async function startServer() {
  const app = express();
  app.use(express.json({ limit: '256kb' }));

  // Allow standalone Android WebView / mobile app clients to connect directly when configured with server URL
  app.use('/api', (req, res, next) => {
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'GET,POST,PUT,PATCH,DELETE,OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type, Authorization');
    if (req.method === 'OPTIONS') {
      res.status(204).end();
      return;
    }
    next();
  });

  // Live SSE sync endpoint
  app.get('/api/clinic/events', (req, res) => {
    res.setHeader('Content-Type', 'text/event-stream');
    res.setHeader('Cache-Control', 'no-cache');
    res.setHeader('Connection', 'keep-alive');
    res.flushHeaders?.();
    res.write(`event: connected\ndata: ${JSON.stringify({ ts: Date.now() })}\n\n`);
    sseClients.add(res);

    const keepAlive = setInterval(() => {
      try {
        res.write(': ping\n\n');
      } catch {
        clearInterval(keepAlive);
        sseClients.delete(res);
      }
    }, 25000);

    req.on('close', () => {
      clearInterval(keepAlive);
      sseClients.delete(res);
    });
  });

  // Real Clinic Clock endpoint
  app.get('/api/clinic/time', (_req, res) => {
    const nowMs = Date.now();
    const clock = getClinicClock(nowMs);
    res.json({
      serverNowMs: nowMs,
      timeZone: CLINIC_TIMEZONE,
      date: clock.dateStr,
      minutes: clock.minutes,
    });
  });

  // Public Clinic State (settings, FAQs, locked slot occupancy — zero PII)
  app.get('/api/clinic/public', (_req, res) => {
    res.json(getPublicPayload());
  });

  // Public Booking
  app.post('/api/clinic/book', (req, res) => {
    const result = createAppointment(req.body || {}, 'web');
    if (result.err || !result.appt) {
      res.status(result.status || 400).json({ err: result.err || 'تعذر إتمام الحجز' });
      return;
    }
    const a = result.appt;
    res.status(201).json({
      ok: {
        id: a.id,
        date: a.date,
        time: a.time,
        cond: a.cond || '',
        token: a.ticketToken,
      },
      publicState: getPublicPayload(),
    });
  });

  // Patient Ticket / Queue Lookup (token-authenticated for the ticket holder)
  app.get('/api/clinic/ticket/:id', (req, res) => {
    const id = String(req.params.id || '');
    const token = String(req.query.token || '');
    const appt = store.appts.find((a) => a.id === id);
    if (!appt || !appt.ticketToken || !token || !safeEqualStr(appt.ticketToken, token)) {
      res.status(404).json({ err: 'التذكرة غير موجودة أو انتهت صلاحيتها' });
      return;
    }

    const dayActive = store.appts
      .filter((a) => a.date === appt.date && a.status !== 'cancelled')
      .sort((a, b) => a.time.localeCompare(b.time));
    const idx = dayActive.findIndex((a) => a.id === appt.id);
    const aheadList = idx >= 0
      ? dayActive
          .slice(0, idx)
          .filter((a) => a.status !== 'done')
          .map((a) => a.time)
      : [];

    res.json({
      ticket: {
        id: appt.id,
        date: appt.date,
        time: appt.time,
        name: appt.name,
        cond: appt.cond || '',
        status: appt.status,
      },
      queue: {
        seq: idx >= 0 ? idx + 1 : 0,
        ahead: aheadList.length,
        aheadTimes: aheadList,
        totalDay: dayActive.length,
      },
      session: store.s.session,
    });
  });

  // Patient Ticket Cancel (token-authenticated)
  app.post('/api/clinic/ticket/:id/cancel', (req, res) => {
    const id = String(req.params.id || '');
    const token = String((req.body || {}).token || '');
    const appt = store.appts.find((a) => a.id === id);
    if (!appt || !appt.ticketToken || !token || !safeEqualStr(appt.ticketToken, token)) {
      res.status(403).json({ err: 'غير مصرح بإلغاء هذه التذكرة' });
      return;
    }
    appt.status = 'cancelled';
    persistStore(store);
    broadcastSync();
    res.json({ ok: true, publicState: getPublicPayload() });
  });

  // Admin Auth Status
  app.get('/api/admin/auth-status', (_req, res) => {
    const hasEnvPasscode = Boolean((process.env.ADMIN_PASSCODE || '').trim());
    const needsSetup = !hasEnvPasscode && !store.adminCred;
    res.json({ needsSetup });
  });

  // First-Run Admin Claim (only allowed when ADMIN_PASSCODE env is unset and no hash saved yet)
  app.post('/api/admin/claim', (req, res) => {
    const envPass = (process.env.ADMIN_PASSCODE || '').trim();
    if (envPass || store.adminCred) {
      res.status(403).json({ err: 'تم إعداد كلمة مرور الإدارة مسبقاً' });
      return;
    }
    const passcode = String((req.body || {}).passcode || '').trim();
    if (passcode.length < 4 || passcode.length > 64) {
      res.status(400).json({ err: 'كلمة المرور يجب أن تكون 4 أحرف على الأقل' });
      return;
    }
    const salt = crypto.randomBytes(16).toString('hex');
    const hash = hashPasscode(passcode, salt);
    store.adminCred = { salt, hash };
    persistStore(store);
    res.json({ token: issueAdminToken() });
  });

  // Admin Login
  app.post('/api/admin/login', (req, res) => {
    const passcode = String((req.body || {}).passcode || '').trim();
    const envPass = (process.env.ADMIN_PASSCODE || '').trim();

    if (envPass) {
      if (!passcode || !safeEqualStr(passcode, envPass)) {
        res.status(401).json({ err: 'رمز الدخول غير صحيح' });
        return;
      }
      res.json({ token: issueAdminToken() });
      return;
    }

    if (!store.adminCred) {
      res.status(400).json({ err: 'يرجى تعيين رمز الإدارة أولاً', needsSetup: true });
      return;
    }

    const candidateHash = hashPasscode(passcode, store.adminCred.salt);
    if (!safeEqualStr(candidateHash, store.adminCred.hash)) {
      res.status(401).json({ err: 'رمز الدخول غير صحيح' });
      return;
    }

    res.json({ token: issueAdminToken() });
  });

  // Protected Admin Routes
  app.get('/api/admin/state', requireAdmin, (_req, res) => {
    res.json({
      s: store.s,
      qas: store.qas,
      appts: store.appts.map(({ ticketToken: _t, ...rest }) => rest),
    });
  });

  app.post('/api/admin/book', requireAdmin, (req, res) => {
    const result = createAppointment(req.body || {}, 'app');
    if (result.err || !result.appt) {
      res.status(result.status || 400).json({ err: result.err || 'تعذر الحجز' });
      return;
    }
    const { ticketToken: _t, ...clean } = result.appt;
    res.status(201).json({ ok: clean });
  });

  app.patch('/api/admin/appts/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id || '');
    const appt = store.appts.find((a) => a.id === id);
    if (!appt) {
      res.status(404).json({ err: 'الحجز غير موجود' });
      return;
    }
    const body = req.body || {};
    if (body.status === 'booked' || body.status === 'done' || body.status === 'cancelled') {
      appt.status = body.status;
    }
    if (typeof body.paid === 'boolean') {
      appt.paid = body.paid;
    }
    persistStore(store);
    broadcastSync();
    const { ticketToken: _t, ...clean } = appt;
    res.json({ ok: clean });
  });

  app.post('/api/admin/qas', requireAdmin, (req, res) => {
    const q = String((req.body || {}).q || '').trim().slice(0, 300);
    const a = String((req.body || {}).a || '').trim().slice(0, 1200);
    if (!q || !a) {
      res.status(400).json({ err: 'اكتب السؤال والجواب' });
      return;
    }
    const item: FAQ = { id: 'q' + Date.now().toString(36), q, a };
    store.qas = [item, ...store.qas];
    persistStore(store);
    broadcastSync();
    res.status(201).json({ ok: item });
  });

  app.delete('/api/admin/qas/:id', requireAdmin, (req, res) => {
    const id = String(req.params.id || '');
    store.qas = store.qas.filter((item) => item.id !== id);
    persistStore(store);
    broadcastSync();
    res.json({ ok: true });
  });

  app.put('/api/admin/settings', requireAdmin, (req, res) => {
    const incoming = (req.body || {}) as Partial<ClinicSettings>;
    const next: ClinicSettings = {
      open: typeof incoming.open === 'string' && /^\d{2}:\d{2}$/.test(incoming.open)
        ? incoming.open
        : store.s.open,
      close: typeof incoming.close === 'string' && /^\d{2}:\d{2}$/.test(incoming.close)
        ? incoming.close
        : store.s.close,
      session: Number.isFinite(Number(incoming.session))
        ? Math.min(180, Math.max(5, Math.round(Number(incoming.session))))
        : store.s.session,
      bs: typeof incoming.bs === 'string' ? incoming.bs : store.s.bs,
      be: typeof incoming.be === 'string' ? incoming.be : store.s.be,
      price: Number.isFinite(Number(incoming.price))
        ? Math.min(10_000_000, Math.max(0, Math.round(Number(incoming.price))))
        : store.s.price,
      adv: Number.isFinite(Number(incoming.adv))
        ? Math.min(90, Math.max(1, Math.round(Number(incoming.adv))))
        : store.s.adv,
      off: Array.isArray(incoming.off)
        ? incoming.off.filter((n) => Number.isInteger(n) && n >= 0 && n <= 6)
        : store.s.off,
      hol: Array.isArray(incoming.hol)
        ? incoming.hol.filter((d) => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d))
        : store.s.hol,
    };
    if (toMin(next.open) >= toMin(next.close)) {
      res.status(400).json({ err: 'وقت الإغلاق يجب أن يكون بعد وقت الفتح' });
      return;
    }
    store.s = next;
    persistStore(store);
    broadcastSync();
    res.json({ ok: store.s });
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  const PORT = Number(process.env.PORT) || 3000;
  app.listen(PORT, '0.0.0.0', () => {
    console.log(`Clinic server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start clinic server:', err);
  process.exit(1);
});
