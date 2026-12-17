require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const crypto = require('node:crypto');
const { validateAnimal } = require('./validation');

const app = express();
const PORT = Number(process.env.PORT || 3000);
const SECRET = process.env.JWT_SECRET || crypto.randomBytes(48).toString('hex');
app.use(express.json({ limit: '32kb' }));

const userSchema = new mongoose.Schema({
  username: { type: String, required: true, unique: true },
  passwordHash: { type: String, required: true }
});
const animalSchema = new mongoose.Schema({
  name: { type: String, required: true },
  nameKey: { type: String, required: true, unique: true, select: false },
  species: { type: String, required: true }, breed: { type: String, required: true },
  age: { type: Number, required: true }, sex: { type: String, required: true },
  weight: { type: Number, required: true }, chip: { type: String, default: null },
  note: { type: String, default: '' }, vaccinated: { type: Boolean, required: true },
  adoptable: { type: Boolean, required: true }
}, { timestamps: true, versionKey: false });
animalSchema.index({ chip: 1 }, { unique: true, partialFilterExpression: { chip: { $type: 'string' } } });
const User = mongoose.model('User', userSchema);
const Animal = mongoose.model('Animal', animalSchema);

function auth(req, res, next) {
  try {
    const header = req.get('Authorization') || '';
    if (!header.startsWith('Bearer ')) throw new Error('No token');
    req.user = jwt.verify(header.slice(7), SECRET, { algorithms: ['HS256'] });
    next();
  } catch { res.status(401).json({ message: 'A bejelentkezés szükséges vagy lejárt.' }); }
}
const safe = fn => (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
const publicAnimal = doc => { const result = doc.toObject(); delete result.nameKey; return result; };

app.get('/api/health', (req, res) => res.json({ ok: mongoose.connection.readyState === 1 }));
app.post('/api/login', safe(async (req, res) => {
  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || username.length > 80 || password.length > 200) return res.status(400).json({ message: 'Add meg a felhasználónevet és a jelszót.' });
  const user = await User.findOne({ username: username.trim() });
  if (!user || !(await bcrypt.compare(password, user.passwordHash))) return res.status(401).json({ message: 'Hibás felhasználónév vagy jelszó.' });
  const token = jwt.sign({ sub: String(user._id), username: user.username }, SECRET, { expiresIn: '2h', algorithm: 'HS256' });
  res.json({ token, username: user.username });
}));
app.get('/api/animals', auth, safe(async (req, res) => {
  res.json(await Animal.find().sort({ name: 1 }));
}));
app.post('/api/animals', auth, safe(async (req, res) => {
  const { errors, data } = validateAnimal(req.body);
  if (errors.length) return res.status(400).json({ message: errors.join(' ') });
  const animal = await Animal.create(data);
  res.status(201).json(publicAnimal(animal));
}));
app.put('/api/animals/:id', auth, safe(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ message: 'Érvénytelen azonosító.' });
  const { errors, data } = validateAnimal(req.body);
  if (errors.length) return res.status(400).json({ message: errors.join(' ') });
  const animal = await Animal.findByIdAndUpdate(req.params.id, data, { new: true, runValidators: true });
  if (!animal) return res.status(404).json({ message: 'Az állat nem található.' });
  res.json(publicAnimal(animal));
}));
app.delete('/api/animals/:id', auth, safe(async (req, res) => {
  if (!mongoose.isValidObjectId(req.params.id)) return res.status(400).json({ message: 'Érvénytelen azonosító.' });
  const animal = await Animal.findByIdAndDelete(req.params.id);
  if (!animal) return res.status(404).json({ message: 'Az állat nem található.' });
  res.status(204).end();
}));
app.use((req, res) => res.status(404).json({ message: 'Nem található végpont.' }));
app.use((err, req, res, next) => {
  if (err.code === 11000) return res.status(409).json({ message: err.keyPattern?.chip ? 'Ez a chipszám már szerepel a nyilvántartásban.' : 'Ilyen nevű állat már szerepel a nyilvántartásban.' });
  if (err.type === 'entity.parse.failed') return res.status(400).json({ message: 'Hibás JSON.' });
  if (err.type === 'entity.too.large') return res.status(413).json({ message: 'Túl nagy kérés.' });
  console.error(err);
  res.status(500).json({ message: 'Szerverhiba történt.' });
});

async function start() {
  await mongoose.connect(process.env.MONGO_URI || 'mongodb://127.0.0.1:27017/menhely', { serverSelectionTimeoutMS: 5000 });
  await Promise.all([User.init(), Animal.init()]);
  if (!(await User.exists({ username: 'admin' }))) {
    await User.create({ username: 'admin', passwordHash: await bcrypt.hash(process.env.ADMIN_PASSWORD || 'admin123', 12) });
    if (await Animal.countDocuments() === 0) {
      const samples = [
        { name: 'Bodri', species: 'Kutya', breed: 'Labrador', age: 3, sex: 'Hím', weight: 28.5, vaccinated: true, adoptable: true },
        { name: 'Cirmi', species: 'Macska', breed: 'Európai rövidszőrű', age: 2, sex: 'Nőstény', weight: 4.2, vaccinated: true, adoptable: true },
        { name: 'Hópihe', species: 'Nyúl', breed: 'Házi nyúl', age: 1, sex: 'Nőstény', weight: 1.8, vaccinated: true, adoptable: true },
        { name: 'Morzsi', species: 'Kutya', breed: 'Beagle', age: 5, sex: 'Hím', weight: 13, vaccinated: false, adoptable: false }
      ];
      await Animal.insertMany(samples.map(a => validateAnimal(a).data));
    }
  }
  app.listen(PORT, '127.0.0.1', () => console.log(`Backend: http://127.0.0.1:${PORT} | MongoDB csatlakoztatva.`));
}
start().catch(err => { console.error('Nem sikerült elindítani a backendet. Ellenőrizd a MongoDB szolgáltatást!', err.message); process.exit(1); });
