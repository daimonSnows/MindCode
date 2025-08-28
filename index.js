import express from 'express';
import jwt from 'jsonwebtoken';
import bcrypt from 'bcryptjs';
import cors from 'cors';
import multer from 'multer';
import fs from 'fs';
import path from 'path';
import { Low } from 'lowdb';
import { JSONFile } from 'lowdb/node';

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret-change-me';

// DB (LowDB - JSON)
const adapter = new JSONFile('db.json');
const db = new Low(adapter, { users: [], notes: [], images: [], reminders: [] });
await db.read();
if (!db.data) db.data = { users: [], notes: [], images: [], reminders: [] };
await db.write();

// Utils
const now = () => Date.now();
const uid = () => Math.random().toString(36).slice(2) + Date.now().toString(36);

// Middlewares
app.use(cors());
app.use(express.json({ limit: '15mb' }));
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));
app.use('/uploads', express.static('uploads'));

function auth(req, res, next) {
  const h = req.headers.authorization || '';
  const token = h.startsWith('Bearer ') ? h.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'no_token' });
  try {
    req.user = jwt.verify(token, JWT_SECRET);
    next();
  } catch (e) {
    return res.status(401).json({ error: 'bad_token' });
  }
}

// Multer (uploads por usuário)
const storage = multer.diskStorage({
  destination: (req, file, cb) => {
    const dir = path.join('uploads', String(req.user?.id || 'anon'));
    fs.mkdirSync(dir, { recursive: true });
    cb(null, dir);
  },
  filename: (req, file, cb) => {
    const ext = path.extname(file.originalname);
    cb(null, uid() + ext);
  }
});
const upload = multer({ storage });

// ------------------- Auth -------------------
app.post('/api/signup', async (req, res) => {
  const { username, password } = req.body;
  if (!username || !password) return res.status(400).json({ error: 'missing' });
  if (db.data.users.find(u => u.username === username)) return res.status(400).json({ error: 'exists' });
  const passhash = await bcrypt.hash(password, 10);
  const user = { id: uid(), username, passhash, created_at: now() };
  db.data.users.push(user);
  await db.write();
  const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token });
});

app.post('/api/login', async (req, res) => {
  const { username, password } = req.body;
  const user = db.data.users.find(u => u.username === username);
  if (!user) return res.status(401).json({ error: 'invalid' });
  const ok = await bcrypt.compare(password, user.passhash);
  if (!ok) return res.status(401).json({ error: 'invalid' });
  const token = jwt.sign({ id: user.id, username }, JWT_SECRET, { expiresIn: '30d' });
  res.json({ token });
});

// ------------------- Notas -------------------
app.get('/api/notes', auth, async (req, res) => {
  let items = db.data.notes.filter(n => n.user_id === req.user.id);
  // simple text search (optional)
  const q = (req.query.q || '').toLowerCase();
  const category = (req.query.category || '').toLowerCase();
  if (q) items = items.filter(n => JSON.stringify(n).toLowerCase().includes(q));
  if (category) items = items.filter(n => (n.categoria || '').toLowerCase() === category);
  const categories = [...new Set(items.map(n => n.categoria).filter(Boolean))].sort();
  res.json({ items: items.sort((a,b)=> (b.created_at||0)-(a.created_at||0)), categories });
});

app.get('/api/notes/:id', auth, async (req, res) => {
  const note = db.data.notes.find(n => n.id === req.params.id && n.user_id === req.user.id);
  if (!note) return res.status(404).json({ error: 'not_found' });
  const images = db.data.images
    .filter(i => i.user_id === req.user.id && i.note_id === note.id)
    .map(i => ({ id: i.id, url: '/' + i.path.replace(/\\\\/g, '/'), filename: i.filename, mimetype: i.mimetype }));
  res.json({ note, images });
});

app.post('/api/notes', auth, async (req, res) => {
  const id = uid();
  const n = { id, user_id: req.user.id, created_at: now(), updated_at: now(), ...req.body };
  db.data.notes.push(n);
  await db.write();
  res.json({ id });
});

app.put('/api/notes/:id', auth, async (req, res) => {
  const n = db.data.notes.find(n => n.id === req.params.id && n.user_id === req.user.id);
  if (!n) return res.status(404).json({ error: 'not_found' });
  Object.assign(n, req.body, { updated_at: now() });
  await db.write();
  res.json({ ok: true });
});

app.delete('/api/notes/:id', auth, async (req, res) => {
  const id = req.params.id;
  const imgs = db.data.images.filter(i => i.note_id === id && i.user_id === req.user.id);
  imgs.forEach(im => { try { fs.unlinkSync(im.path); } catch {} });
  db.data.images = db.data.images.filter(i => !(i.note_id === id && i.user_id === req.user.id));
  db.data.notes = db.data.notes.filter(n => !(n.id === id && n.user_id === req.user.id));
  await db.write();
  res.json({ ok: true });
});

// ------------------- Imagens -------------------
app.post('/api/notes/:id/images', auth, upload.array('files'), async (req, res) => {
  const id = req.params.id;
  const note = db.data.notes.find(n => n.id === id && n.user_id === req.user.id);
  if (!note) return res.status(404).json({ error: 'not_found' });
  const out = [];
  for (const f of req.files) {
    const rec = { id: uid(), user_id: req.user.id, note_id: id, filename: f.originalname, mimetype: f.mimetype, path: f.path, created_at: now() };
    db.data.images.push(rec);
    out.push({ id: rec.id, url: '/' + f.path.replace(/\\\\/g,'/'), filename: rec.filename, mimetype: rec.mimetype });
  }
  await db.write();
  res.json({ items: out });
});

app.delete('/api/images/:imageId', auth, async (req, res) => {
  const im = db.data.images.find(i => i.id === req.params.imageId && i.user_id === req.user.id);
  if (!im) return res.status(404).json({ error: 'not_found' });
  try { fs.unlinkSync(im.path); } catch {}
  db.data.images = db.data.images.filter(i => i.id !== im.id);
  await db.write();
  res.json({ ok: true });
});

// ------------------- Export/Import -------------------
app.get('/api/export', auth, async (req, res) => {
  const notes = db.data.notes.filter(n => n.user_id === req.user.id);
  const images = db.data.images.filter(i => i.user_id === req.user.id);
  const payload = { notes, images: [] };
  for (const im of images) {
    try { const buf = fs.readFileSync(im.path); payload.images.push({ ...im, data: buf.toString('base64') }); } catch {}
  }
  res.json(payload);
});

app.post('/api/import', auth, async (req, res) => {
  const { notes = [], images = [] } = req.body;
  for (const n of notes) {
    if (!db.data.notes.find(x => x.id === n.id && x.user_id === req.user.id)) {
      db.data.notes.push({ ...n, user_id: req.user.id });
    }
  }
  for (const im of images) {
    try {
      const dir = path.join('uploads', String(req.user.id));
      fs.mkdirSync(dir, { recursive: true });
      const fname = im.id + (im.filename?.match(/\\.[^\\.]+$/)?.[0] || '');
      const p = path.join(dir, fname);
      fs.writeFileSync(p, Buffer.from(im.data, 'base64'));
      if (!db.data.images.find(x => x.id === im.id && x.user_id === req.user.id)) {
        db.data.images.push({ id: im.id, user_id: req.user.id, note_id: im.note_id, filename: im.filename || fname, mimetype: im.mimetype || 'application/octet-stream', path: p, created_at: im.created_at || now() });
      }
    } catch {}
  }
  await db.write();
  res.json({ ok: true });
});

// SPA fallback
app.get('*', (req, res) => res.sendFile(path.resolve('public/index.html')));

app.listen(PORT, () => console.log('MindCode Cloud — API on port', PORT));
