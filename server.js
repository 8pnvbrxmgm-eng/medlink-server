'use strict';
/* Medlink — serveur Node.js (Express). Comptes sécurisés, données filtrées par rôle,
   stockage : PostgreSQL (DATABASE_URL) ou fichier JSON (DATA_DIR). */
const express = require('express'), crypto = require('crypto'), fs = require('fs'), path = require('path');
const PORT = +process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
let pool = null;
if (process.env.DATABASE_URL) {
  const { Pool } = require('pg');
  pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: process.env.PGSSL === 'disable' ? false : { rejectUnauthorized: false } });
}
let S = null;                                   // état complet (autoritaire)
const SYNC = ['users','patients','doctors','nurses','services','schedules','appointments','files','notifs','shifts'];
const STATUS = new Set(['confirmed','pending','cancelled','present','consult','done','absent','refused']);
const NK = new Set(['booked','mybook','acc','ref','cx','sent','file','shift','rem24','rem2','arrived']);
const APK = ['id','patientId','doctorId','serviceId','hospitalId','ref','created'];

/* ---------- utilitaires ---------- */
const todayAlg = () => new Date(Date.now() + 3600e3).toISOString().slice(0, 10);   // Algérie = UTC+1
const addDays = (d, n) => { const x = new Date(d + 'T12:00:00Z'); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };
const dayDiff = (a, b) => Math.round((new Date(a + 'T12:00:00Z') - new Date(b + 'T12:00:00Z')) / 864e5);
const sha = p => crypto.createHash('sha256').update('mw:' + p).digest('hex');
const hashPw = pre => { const s = crypto.randomBytes(16).toString('hex'); return s + ':' + crypto.scryptSync(pre, s, 32).toString('hex'); };
const checkPw = (pre, h) => { const [s, x] = String(h).split(':'); if (!s || !x) return false; const a = Buffer.from(x, 'hex'), b = crypto.scryptSync(pre, s, 32); return a.length === b.length && crypto.timingSafeEqual(a, b); };
const same = (a, b, ks) => ks.every(k => JSON.stringify(a[k]) === JSON.stringify(b[k]));
const nrm = x => String(x || '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().replace(/\s+/g, ' ').trim();
const HEX64 = /^[0-9a-f]{64}$/;
const fail = (code, message) => { const e = new Error(message); e.code = code; throw e; };

/* ---------- stockage ---------- */
async function loadDb() {
  if (pool) {
    await pool.query('create table if not exists kv(k text primary key, v jsonb not null)');
    const r = await pool.query("select v from kv where k='db'");
    return r.rows[0] ? r.rows[0].v : null;
  }
  try { return JSON.parse(fs.readFileSync(path.join(DATA_DIR, 'db.json'), 'utf8')); } catch (e) { return null; }
}
let saving = Promise.resolve();
function persist() {
  saving = saving.then(async () => {
    const txt = JSON.stringify(S);
    if (pool) await pool.query("insert into kv(k,v) values('db',$1) on conflict(k) do update set v=excluded.v", [txt]);
    else { fs.mkdirSync(DATA_DIR, { recursive: true }); const f = path.join(DATA_DIR, 'db.json'); fs.writeFileSync(f + '.tmp', txt); fs.renameSync(f + '.tmp', f); }
  }).catch(e => console.error('persist error:', e.message));
  return saving;
}
function initFromSeed() {
  const seed = JSON.parse(fs.readFileSync(path.join(__dirname, 'seed.json'), 'utf8'));
  const n = dayDiff(todayAlg(), seed.seedDate); delete seed.seedDate;
  seed.appointments.forEach(a => a.date = addDays(a.date, n));
  seed.shifts.forEach(x => x.date = addDays(x.date, n));
  const sent = {}; Object.keys(seed.sent || {}).forEach(k => { const [d, i] = k.split(':'); sent[addDays(d, n) + ':' + i] = true; });
  seed.sent = sent; seed.notifs = []; seed.files = [];
  if (process.env.NO_DEMO === '1') {   // démarrage « production » : seulement l'hôpital, les services et l'administration
    seed.doctors = []; seed.schedules = []; seed.patients = []; seed.appointments = []; seed.nurses = []; seed.shifts = []; seed.sent = {};
    seed.users = seed.users.filter(u => u.role === 'admin');
  }
  seed.users.forEach(u => u.pw = hashPw(u.pw));
  if (process.env.ADMIN_PASSWORD) {
    const a = seed.users.find(u => u.role === 'admin'); a.pw = hashPw(sha(process.env.ADMIN_PASSWORD));
    if (process.env.ADMIN_EMAIL) a.email = process.env.ADMIN_EMAIL.toLowerCase().trim();
  }
  seed.meta = { secret: crypto.randomBytes(32).toString('hex'), v: 1, refSeq: Math.max(1100, ...seed.appointments.map(a => +String(a.ref).replace(/\D/g, '') || 0)) };
  return seed;
}

/* ---------- authentification ---------- */
const b64 = o => Buffer.from(JSON.stringify(o)).toString('base64url');
const sign = o => { const b = b64(o); return b + '.' + crypto.createHmac('sha256', S.meta.secret).update(b).digest('base64url'); };
function verify(tok) {
  const [b, sg] = String(tok || '').split('.'); if (!b || !sg) return null;
  const e = crypto.createHmac('sha256', S.meta.secret).update(b).digest('base64url');
  if (e.length !== sg.length || !crypto.timingSafeEqual(Buffer.from(e), Buffer.from(sg))) return null;
  try { const o = JSON.parse(Buffer.from(b, 'base64url').toString()); return o.exp > Date.now() ? o : null; } catch (e2) { return null; }
}
const authUser = req => { const h = req.headers.authorization || ''; const o = h.startsWith('Bearer ') ? verify(h.slice(7)) : null; return o ? S.users.find(u => u.id == o.uid) || null : null; };
const pub = u => ({ id: u.id, email: u.email, role: u.role, name: u.name });
const tries = new Map();
const limited = k => { const now = Date.now(), t = tries.get(k) || { n: 0, t: now }; if (now - t.t > 6e5) { t.n = 0; t.t = now; } tries.set(k, t); return t.n >= 8; };
const bump = k => { const t = tries.get(k); if (t) t.n++; };

/* ---------- vue filtrée selon le rôle ---------- */
const busy = a => ({ id: a.id, doctorId: a.doctorId, serviceId: a.serviceId, hospitalId: a.hospitalId, date: a.date, time: a.time, status: a.status });
function view(u) {
  const v = { hospitals: S.hospitals, services: S.services, doctors: S.doctors, schedules: S.schedules, admins: [], users: [], patients: [], appointments: S.appointments.map(busy), files: [], notifs: [], nurses: [], shifts: [], sent: {} };
  if (!u) return v;
  v.notifs = S.notifs.filter(n => n.uid == u.id);
  if (u.role === 'admin') {
    Object.assign(v, { admins: S.admins, users: S.users.map(pub), patients: S.patients, appointments: S.appointments, files: S.files, nurses: S.nurses, shifts: S.shifts, sent: S.sent });
  } else if (u.role === 'doctor') {
    const d = S.doctors.find(x => x.userId == u.id); v.users = [pub(u)]; if (!d) return v;
    v.appointments = S.appointments.map(a => a.doctorId == d.id ? a : busy(a));
    const mine = S.appointments.filter(a => a.doctorId == d.id), pid = new Set(mine.map(a => a.patientId));
    v.patients = S.patients.filter(p => pid.has(p.id)); v.files = S.files.filter(f => f.doctorId == d.id);
    Object.keys(S.sent).forEach(k => { if (k.endsWith(':' + d.id)) v.sent[k] = S.sent[k]; });
  } else if (u.role === 'patient') {
    const p = S.patients.find(x => x.userId == u.id); v.users = [pub(u)]; if (!p) return v;
    v.patients = [p]; v.appointments = S.appointments.map(a => a.patientId == p.id ? a : busy(a)); v.files = S.files.filter(f => f.patientId == p.id);
  } else if (u.role === 'nurse') {
    const n = S.nurses.find(x => x.userId == u.id); v.users = [pub(u)]; if (n) { v.nurses = [n]; v.shifts = S.shifts.filter(x => x.nurseId == n.id); }
  }
  return v;
}

/* ---------- écriture : autorisations par rôle ---------- */
function allowed(u, c, op, rec, old, T) {
  const myP = () => T.patients.find(p => p.userId == u.id), myD = () => T.doctors.find(d => d.userId == u.id);
  if (u.role === 'admin') {
    if (c === 'users') {
      if (op === 'upd') return false;
      if (op === 'ins') return ['doctor', 'nurse', 'patient'].includes(rec.role) && typeof rec.email === 'string' && HEX64.test(rec.pw || '') && !T.users.some(x => x.email === rec.email.toLowerCase().trim());
      return old.role !== 'admin';
    }
    return true;
  }
  if (c === 'notifs') {
    if (op === 'ins') return NK.has(rec.k) && Array.isArray(rec.p) && rec.p.length < 6 && rec.p.every(x => typeof x === 'string' || typeof x === 'number') && T.users.some(x => x.id == rec.uid);
    return !!old && old.uid == u.id && (op === 'del' || same(old, rec, ['id', 'uid', 'k', 'p', 'at']));
  }
  if (u.role === 'patient') {
    const p = myP(); if (!p) return false;
    if (c === 'appointments') {
      if (op === 'ins') return rec.patientId == p.id && rec.status === 'pending' && T.doctors.some(d => d.id == rec.doctorId && d.serviceId == rec.serviceId && d.hospitalId == rec.hospitalId);
      return op === 'upd' && old.patientId == p.id && same(old, rec, APK) && ((rec.status === old.status && same(old, rec, ['date', 'time'])) || (['pending', 'confirmed'].includes(old.status) && ['pending', 'cancelled'].includes(rec.status)));
    }
    if (c === 'files') {
      if (op === 'ins') return rec.patientId == p.id && typeof rec.data === 'string' && rec.data.length < 2.3e6 && T.appointments.some(a => a.patientId == p.id && a.doctorId == rec.doctorId);
      return op === 'del' && old.patientId == p.id;
    }
    return false;
  }
  if (u.role === 'doctor') {
    const d = myD(); if (!d) return false;
    if (c === 'appointments') return op === 'upd' && old.doctorId == d.id && STATUS.has(rec.status) && same(old, rec, [...APK, 'date', 'time']);
    if (c === 'schedules') return op === 'del' ? old.doctorId == d.id : (op === 'ins' && rec.doctorId == d.id);
    return false;
  }
  return false;
}
function validate(c, r) {
  if (c === 'appointments') {
    if (!/^\d{4}-\d\d-\d\d$/.test(r.date) || !/^\d\d:\d\d$/.test(r.time) || !STATUS.has(r.status)) fail(400, 'invalid');
  }
  if (c === 'schedules' && !(r.day >= 0 && r.day <= 6)) fail(400, 'invalid');
}
function apply(u, body) {
  const T = {}; SYNC.concat(['admins', 'hospitals']).forEach(k => T[k] = S[k].slice());
  const meta = { ...S.meta }, sent = { ...S.sent }, fix = { appointments: {} }, tmpRef = {};
  const ch = (body && body.c) || {};
  for (const c of SYNC) {
    const x = ch[c]; if (!x) continue; const arr = T[c];
    for (const id of (x.del || []).slice(0, 500)) {
      const i = arr.findIndex(r => r.id == id); if (i < 0) continue;
      if (!allowed(u, c, 'del', null, arr[i], T)) { if (process.env.DEBUG_AUTH) console.log('refusé (suppression):', u.role, c, JSON.stringify(arr[i]).slice(0, 200)); fail(403, 'forbidden'); }
      arr.splice(i, 1);
    }
    for (let rec of (x.up || []).slice(0, 500)) {
      if (!rec || typeof rec !== 'object' || typeof rec.id !== 'number' || JSON.stringify(rec).length > 2.6e6) fail(400, 'invalid');
      rec = JSON.parse(JSON.stringify(rec)); delete rec.__proto__;
      const i = arr.findIndex(r => r.id == rec.id), old = i < 0 ? null : arr[i], op = old ? 'upd' : 'ins';
      if (!allowed(u, c, op, rec, old, T)) { if (process.env.DEBUG_AUTH) console.log('refusé:', u.role, c, op, JSON.stringify(rec).slice(0, 220)); fail(403, 'forbidden'); }
      validate(c, rec);
      if (c === 'users') { if (op === 'ins') { rec.email = rec.email.toLowerCase().trim(); rec.pw = hashPw(rec.pw); } else rec.pw = old.pw; }
      if (c === 'appointments') {
        const act = !['cancelled', 'refused'].includes(rec.status);
        if (act && (!old || old.date !== rec.date || old.time !== rec.time || ['cancelled', 'refused'].includes(old.status)) &&
          T.appointments.some(a => a.id != rec.id && a.doctorId == rec.doctorId && a.date === rec.date && a.time === rec.time && !['cancelled', 'refused'].includes(a.status))) fail(409, 'slot');
        if (op === 'ins') { const tmp = rec.ref; rec.ref = 'RDV-' + (++meta.refSeq); tmpRef[tmp] = rec.ref; fix.appointments[rec.id] = { ref: rec.ref }; }
      }
      if (c === 'notifs' && op === 'ins') rec.p = rec.p.map(v => tmpRef[v] || v);
      if (i < 0) arr.push(rec); else arr[i] = rec;
    }
  }
  if (body && body.sent && (Object.keys(body.sent.set || {}).length || (body.sent.del || []).length)) {
    if (u.role !== 'admin') fail(403, 'forbidden');
    Object.keys(body.sent.set || {}).slice(0, 500).forEach(k => { if (/^\d{4}-\d\d-\d\d:\d+$/.test(k)) sent[k] = true; });
    (body.sent.del || []).slice(0, 500).forEach(k => delete sent[k]);
  }
  // notifications de rappel/arrivée créées avant l'attribution de la référence définitive
  T.notifs.forEach(n => { n.p = n.p.map(v => tmpRef[v] || v); });
  const uid = new Set(T.users.map(x => x.id)); T.notifs = T.notifs.filter(n => uid.has(n.uid));
  SYNC.forEach(k => S[k] = T[k]); S.sent = sent; S.meta = { ...meta, v: S.meta.v + 1 };
  return fix;
}

/* ---------- API ---------- */
const app = express();
app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use((req, res, next) => { res.set({ 'X-Content-Type-Options': 'nosniff', 'X-Frame-Options': 'SAMEORIGIN', 'Referrer-Policy': 'strict-origin-when-cross-origin' }); next(); });
app.use(express.json({ limit: '6mb' }));
const ready = (req, res, next) => S ? next() : res.status(503).json({ error: 'starting' });

app.get('/api/health', (req, res) => res.json({ ok: !!S }));
app.get('/api/db', ready, (req, res) => {
  const u = authUser(req);
  res.set('Cache-Control', 'no-store');
  if (req.query.since && +req.query.since === S.meta.v) return res.json({ v: S.meta.v, me: u ? u.id : null, same: true });
  res.json({ v: S.meta.v, me: u ? u.id : null, db: view(u) });
});
app.post('/api/login', ready, (req, res) => {
  const email = String((req.body || {}).email || '').toLowerCase().trim(), pw = String((req.body || {}).pw || '');
  const key = req.ip + '|' + email;
  if (limited(key)) return res.status(429).json({ error: 'rate' });
  const u = S.users.find(x => x.email === email);
  if (!HEX64.test(pw) || !u || !checkPw(pw, u.pw)) { bump(key); return res.status(401).json({ error: 'bad' }); }
  tries.delete(key);
  res.json({ token: sign({ uid: u.id, exp: Date.now() + 7 * 864e5 }), user: pub(u) });
});
app.post('/api/register', ready, (req, res) => {
  const { user, patient } = req.body || {};
  const s2 = (x, n) => String(x == null ? '' : x).trim().slice(0, n);
  if (!user || !patient || typeof user.id !== 'number' || typeof patient.id !== 'number') return res.status(400).json({ error: 'invalid' });
  const email = s2(user.email, 120).toLowerCase();
  if (!/^\S+@\S+\.\S+$/.test(email) || !HEX64.test(user.pw || '')) return res.status(400).json({ error: 'invalid' });
  if (!/^0[567]\d{8}$/.test(s2(patient.phone, 20))) return res.status(400).json({ error: 'invalid' });
  if (S.users.some(x => x.email === email)) return res.status(409).json({ error: 'dup' });
  if (S.users.some(x => x.id == user.id) || S.patients.some(x => x.id == patient.id)) return res.status(409).json({ error: 'conflict' });
  const p = { id: patient.id, userId: user.id, last: s2(patient.last, 60), first: s2(patient.first, 60), wilaya: s2(patient.wilaya, 40), phone: s2(patient.phone, 20), email };
  if (!p.last || !p.first) return res.status(400).json({ error: 'invalid' });
  const u = { id: user.id, email, pw: hashPw(user.pw), role: 'patient', name: p.first + ' ' + p.last };
  S.users = S.users.concat([u]); S.patients = S.patients.concat([p]); S.meta = { ...S.meta, v: S.meta.v + 1 }; persist();
  res.json({ token: sign({ uid: u.id, exp: Date.now() + 7 * 864e5 }), user: pub(u) });
});
app.post('/api/sync', ready, (req, res) => {
  const u = authUser(req); if (!u) return res.status(401).json({ error: 'auth' });
  try { const fix = apply(u, req.body); persist(); res.json({ v: S.meta.v, fix }); }
  catch (e) { if (process.env.DEBUG_AUTH) console.log('sync erreur:', e.code, e.message, JSON.stringify(req.body).slice(0, 600)); res.status(e.code || 500).json({ error: e.code ? e.message : 'server' }); if (!e.code) console.error(e); }
});
app.post('/api/check', ready, (req, res) => {
  const key = 'chk|' + req.ip; if (limited(key)) return res.status(429).json({ error: 'rate' });
  const q = String((req.body || {}).ref || '').replace(/\D/g, ''), n = nrm((req.body || {}).name);
  const a = q && n ? S.appointments.find(x => x.ref === 'RDV-' + q && (p => p && (nrm(p.last) === n || nrm(p.first + ' ' + p.last) === n || nrm(p.last + ' ' + p.first) === n))(S.patients.find(p => p.id == x.patientId))) : null;
  if (!a) { bump(key); return res.status(404).json({ error: 'none' }); }
  const p = S.patients.find(x => x.id == a.patientId);
  res.json({ a: { ref: a.ref, date: a.date, time: a.time, status: a.status, serviceId: a.serviceId, doctorId: a.doctorId, hospitalId: a.hospitalId, pf: p.first, pl: p.last } });
});
app.use('/api', (req, res) => res.status(404).json({ error: 'nf' }));
app.use(express.static(path.join(__dirname, 'public'), { index: 'index.html', maxAge: 0 }));
app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

(async () => {
  S = await loadDb();
  if (!S) { S = initFromSeed(); await persist(); console.log('Base initialisée avec les données de démonstration.'); }
  app.listen(PORT, () => console.log('Medlink prêt sur le port ' + PORT + (pool ? ' (PostgreSQL)' : ' (fichier JSON : ' + DATA_DIR + ')')));
})().catch(e => { console.error(e); process.exit(1); });
