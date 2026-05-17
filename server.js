const express = require('express');
const cors = require('cors');
const multer = require('multer');
const { CloudinaryStorage } = require('multer-storage-cloudinary');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const db = require('./db');
const cloudinary = require('./cloudinary');
require('dotenv').config();

const app = express();
app.use(cors({
  origin: '*',
  credentials: false
}));
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET || 'lumora_secret_2024_xK9#mP';

const storage = new CloudinaryStorage({
  cloudinary,
  params: { folder: 'lumora_posts', allowed_formats: ['jpeg','png','jpg','gif','webp'] },
});
const upload = multer({ storage });

function authMiddleware(req, res, next) {
  const token = req.headers.authorization?.split(' ')[1];
  if (!token) return res.status(401).json({ error: 'No token' });
  try { req.user = jwt.verify(token, JWT_SECRET); next(); }
  catch { res.status(401).json({ error: 'Invalid token' }); }
}
function adminMiddleware(req, res, next) {
  if (!req.user.is_admin) return res.status(403).json({ error: 'Admins only' });
  next();
}

app.get('/', (req, res) => res.send('Lumora Backend Running!'));

// REGISTER
app.post('/api/register', async (req, res) => {
  try {
    const { real_name, username, email, password } = req.body;
    if (!real_name || !username || !email || !password)
      return res.status(400).json({ error: 'All fields required' });
    const [ex] = await db.query('SELECT id FROM users WHERE email=? OR username=?', [email, username]);
    if (ex.length > 0) return res.status(400).json({ error: 'Email or username already taken' });
    const hash = await bcrypt.hash(password.trim(), 12);
    await db.query(
      'INSERT INTO users (real_name,username,email,password_hash,is_approved,is_admin) VALUES (?,?,?,?,0,0)',
      [real_name, username.trim(), email.trim(), hash]
    );
    res.status(201).json({ message: 'Account created! Waiting for admin approval.' });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Server error' }); }
});

// LOGIN
app.post('/api/login', async (req, res) => {
  try {
    const { email, password } = req.body;
    if (!email || !password) return res.status(400).json({ error: 'Email and password required' });
    const [rows] = await db.query('SELECT * FROM users WHERE email=?', [email.trim()]);
    if (rows.length === 0) return res.status(400).json({ error: 'No account found with this email' });
    const user = rows[0];
    const valid = await bcrypt.compare(password.trim(), user.password_hash);
    if (!valid) return res.status(400).json({ error: 'Incorrect password' });
    if (!user.is_approved) return res.status(403).json({ error: 'Account pending admin approval' });
    const token = jwt.sign(
      { id: user.id, username: user.username, is_admin: user.is_admin },
      JWT_SECRET, { expiresIn: '30d' }
    );
    res.json({ token, user: { id: user.id, username: user.username, real_name: user.real_name, is_admin: user.is_admin } });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Server error' }); }
});

// GET POSTS (public feed)
app.get('/api/posts', async (req, res) => {
  try {
    const [posts] = await db.query(`
      SELECT posts.*, users.username, users.real_name
      FROM posts JOIN users ON posts.user_id = users.id
      WHERE posts.is_approved = 1
      ORDER BY posts.created_at DESC
    `);
    res.json(posts);
  } catch (err) { console.error(err); res.status(500).json({ error: 'Failed to fetch' }); }
});

// CREATE POST (up to 4 images)
app.post('/api/posts', authMiddleware, upload.array('images', 4), async (req, res) => {
  try {
    const content = req.body.caption || req.body.content;
    const imageUrl = req.files?.length > 0 ? JSON.stringify(req.files.map(f => f.path)) : null;
    if (!content) return res.status(400).json({ error: 'Content required' });
    const approved = req.user.is_admin ? 1 : 0;
    await db.query(
      'INSERT INTO posts (user_id,content,image_url,is_approved) VALUES (?,?,?,?)',
      [req.user.id, content, imageUrl, approved]
    );
    res.status(201).json({ message: approved ? 'Post published!' : 'Post submitted for review!' });
  } catch (err) { console.error(err); res.status(500).json({ error: 'Server error' }); }
});

// EDIT POST (owner only)
app.put('/api/posts/:id', authMiddleware, async (req, res) => {
  try {
    const { content } = req.body;
    const [rows] = await db.query('SELECT * FROM posts WHERE id=?', [req.params.id]);
    if (rows.length === 0) return res.status(404).json({ error: 'Post not found' });
    if (rows[0].user_id !== req.user.id && !req.user.is_admin)
      return res.status(403).json({ error: 'Not your post' });
    await db.query('UPDATE posts SET content=? WHERE id=?', [content, req.params.id]);
    res.json({ message: 'Post updated!' });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// DELETE POST (owner or admin)
app.delete('/api/posts/:id', authMiddleware, async (req, res) => {
  try {
    const [rows] = await db.query('SELECT * FROM posts WHERE id=?', [req.params.id]);
    if (rows.length === 0) return res.status(404).json({ error: 'Post not found' });
    if (rows[0].user_id !== req.user.id && !req.user.is_admin)
      return res.status(403).json({ error: 'Not your post' });
    await db.query('DELETE FROM posts WHERE id=?', [req.params.id]);
    res.json({ message: 'Post deleted!' });
  } catch (err) { res.status(500).json({ error: 'Server error' }); }
});

// ADMIN ROUTES
app.get('/api/admin/pending-users', authMiddleware, adminMiddleware, async (req, res) => {
  const [u] = await db.query('SELECT id,real_name,username,email,created_at FROM users WHERE is_approved=0');
  res.json(u);
});
app.put('/api/admin/approve-user/:id', authMiddleware, adminMiddleware, async (req, res) => {
  await db.query('UPDATE users SET is_approved=1 WHERE id=?', [req.params.id]);
  res.json({ message: 'Approved!' });
});
app.delete('/api/admin/reject-user/:id', authMiddleware, adminMiddleware, async (req, res) => {
  await db.query('DELETE FROM users WHERE id=?', [req.params.id]);
  res.json({ message: 'Rejected!' });
});
app.get('/api/admin/pending-posts', authMiddleware, adminMiddleware, async (req, res) => {
  const [p] = await db.query(`
    SELECT posts.*, users.username FROM posts
    JOIN users ON posts.user_id=users.id WHERE posts.is_approved=0
    ORDER BY posts.created_at DESC
  `);
  res.json(p);
});
app.put('/api/admin/approve-post/:id', authMiddleware, adminMiddleware, async (req, res) => {
  await db.query('UPDATE posts SET is_approved=1 WHERE id=?', [req.params.id]);
  res.json({ message: 'Post approved!' });
});
app.delete('/api/admin/reject-post/:id', authMiddleware, adminMiddleware, async (req, res) => {
  await db.query('DELETE FROM posts WHERE id=?', [req.params.id]);
  res.json({ message: 'Post deleted!' });
});

const PORT = process.env.PORT || 5000;
app.listen(PORT, () => console.log(`Lumora backend running on port ${PORT}`));