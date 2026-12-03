
require('dotenv').config();

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const db = require('./db');

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be configured with at least 32 characters');
}

const SECRET = process.env.JWT_SECRET;
const PORT = process.env.PORT || 3001;

const app = express();

app.use(express.json({ limit: '100kb' }));

// AUTH RATE LIMITERS

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: {
    error: 'Too many login attempts. Please try again after 15 minutes.'
  }
});

const registerLimiter = rateLimit({
  windowMs: 60 * 60 * 1000,
  limit: 5,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  skipSuccessfulRequests: true,
  message: {
    error: 'Too many registration attempts. Please try again later.'
  }
});

// UPLOAD CONFIGURATION

const upDir = path.join(__dirname, 'uploads');
fs.mkdirSync(upDir, { recursive: true });

const upload = multer({
  storage: multer.diskStorage({
    destination: upDir,
    filename: (r, f, cb) =>
      cb(
        null,
        Date.now() +
          '-' +
          Math.random().toString(36).slice(2, 8) +
          path.extname(f.originalname).toLowerCase()
      )
  }),
  limits: { fileSize: 3e6, files: 6 },
  fileFilter: (r, f, cb) =>
    cb(
      /^image\/(jpeg|png|webp)$/.test(f.mimetype)
        ? null
        : new Error('Only JPG/PNG/WEBP images allowed')
    )
});

const bad = (m, c = 400) => {
  const e = new Error(m);
  e.status = c;
  throw e;
};

// AUTHENTICATION

const auth = role => (req, res, next) => {
  try {
    const header = req.headers.authorization || '';

    if (!header.startsWith('Bearer ')) {
      return res.status(401).json({ error: 'Please log in' });
    }

    req.user = jwt.verify(header.slice(7), SECRET);
  } catch {
    return res.status(401).json({ error: 'Please log in' });
  }

  if (role && req.user.role !== role) {
    return res.status(403).json({ error: 'Admin access only' });
  }

  next();
};

const sign = u => ({
  token: jwt.sign(
    { id: u.id, role: u.role, name: u.name },
    SECRET,
    { expiresIn: '7d' }
  ),
  user: {
    id: u.id,
    name: u.name,
    email: u.email,
    role: u.role
  }
});

// HELPERS

const HUE = { gold: 45, silver: 210, diamond: 195 };

const prod = p => {
  if (!p) return p;

  let im = JSON.parse(p.images);

  if (!im.length) {
    im = [1, 2, 3].map(
      i => `/ph/${HUE[p.category] || 45}/${encodeURIComponent(p.name)}/${i}`
    );
  }

  return { ...p, images: im };
};

const str = (v, min, max, label) => {
  v = String(v ?? '').trim();

  if (v.length < min || v.length > max) {
    bad(`${label} must be ${min}-${max} characters`);
  }

  return v;
};

const num = (v, label, min = 0) => {
  v = Number(v);

  if (!Number.isFinite(v) || v < min) {
    bad(`${label} is invalid`);
  }

  return v;
};

// Generate a URL-friendly category slug.

const makeSlug = name => {
  const slug = name
    .toLowerCase()
    .normalize('NFD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');

  if (!slug) {
    bad('Category name must contain letters or numbers');
  }

  return slug;
};

// PRODUCT ART

const art = require('./art');
const PH = path.join(__dirname, 'public', 'photos');

fs.mkdirSync(PH, { recursive: true });

app.get('/ph/:hue/:label/:n', (q, r) => {
  const slug = q.params.label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');

  const n = Math.min(3, Math.max(1, parseInt(q.params.n) || 1));

  for (const b of [`${slug}-${n}`, slug]) {
    for (const e of ['jpg', 'jpeg', 'png', 'webp']) {
      const f = path.join(PH, b + '.' + e);

      if (fs.existsSync(f)) {
        return r.set('Cache-Control', 'no-cache').sendFile(f);
      }
    }
  }

  r.set('Cache-Control', 'public,max-age=60')
    .type('svg')
    .send(art(q.params.label, parseInt(q.params.hue) || 45, n));
});

app.use('/uploads', express.static(upDir));
app.use(express.static(path.join(__dirname, 'public')));

// AUTHENTICATION ROUTES

app.post('/api/auth/register', registerLimiter, (q, r) => {
  const name = str(q.body.name, 2, 60, 'Name');
  const email = str(q.body.email, 5, 100, 'Email').toLowerCase();
  const pw = String(q.body.password || '');

  if (!/^\S+@\S+\.\S+$/.test(email)) {
    bad('Enter a valid email');
  }

  if (
    pw.length < 8 ||
    !/\d/.test(pw) ||
    !/[a-zA-Z]/.test(pw)
  ) {
    bad('Password needs 8+ characters with letters and numbers');
  }

  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) {
    bad('Email already registered', 409);
  }

  const id = db.prepare(
    'INSERT INTO users(name,email,password) VALUES(?,?,?)'
  ).run(name, email, bcrypt.hashSync(pw, 10)).lastInsertRowid;

  r.json(sign(db.prepare('SELECT * FROM users WHERE id=?').get(id)));
});

app.post('/api/auth/login', loginLimiter, (q, r) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?')
    .get(String(q.body.email || '').trim().toLowerCase());

  if (!u || !bcrypt.compareSync(String(q.body.password || ''), u.password)) {
    bad('Invalid email or password', 401);
  }

  r.json(sign(u));
});

// CATALOGUE

app.get('/api/categories', (q, r) =>
  r.json(db.prepare('SELECT * FROM categories ORDER BY id').all())
);

app.get('/api/products', (q, r) => {
  let sql = `
    SELECT p.*,c.slug category,c.name category_name
    FROM products p
    JOIN categories c ON c.id=p.category_id
    WHERE 1=1
  `;

  const a = [];

  if (q.query.category) {
    sql += ' AND c.slug=?';
    a.push(q.query.category);
  }

  for (
    const w of String(q.query.q || '')
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 6)
  ) {
    sql += ' AND (p.name LIKE ? OR p.description LIKE ? OR p.material LIKE ? OR c.name LIKE ?)';
    a.push(...Array(4).fill(`%${w}%`));
  }

  if (q.query.min) {
    sql += ' AND p.price>=?';
    a.push(+q.query.min || 0);
  }

  if (q.query.max) {
    sql += ' AND p.price<=?';
    a.push(+q.query.max || 1e12);
  }

  sql += {
    price_asc: ' ORDER BY p.price ASC',
    price_desc: ' ORDER BY p.price DESC',
    name: ' ORDER BY p.name'
  }[q.query.sort] || ' ORDER BY p.id DESC';

  r.json(db.prepare(sql).all(...a).map(prod));
});

app.get('/api/products/:id', (q, r) => {
  const p = db.prepare(`
    SELECT p.*,c.slug category,c.name category_name
    FROM products p
    JOIN categories c ON c.id=p.category_id
    WHERE p.id=?
  `).get(q.params.id);

  if (!p) bad('Product not found', 404);

  r.json(prod(p));
});

// WISHLIST

app.get('/api/wishlist', auth(), (q, r) =>
  r.json(
    db.prepare(`
      SELECT p.*,c.slug category
      FROM wishlist w
      JOIN products p ON p.id=w.product_id
      JOIN categories c ON c.id=p.category_id
      WHERE w.user_id=?
    `).all(q.user.id).map(prod)
  )
);

app.post('/api/wishlist/:id', auth(), (q, r) => {
  if (!db.prepare('SELECT 1 FROM products WHERE id=?').get(q.params.id)) {
    bad('Product not found', 404);
  }

  db.prepare('INSERT OR IGNORE INTO wishlist VALUES(?,?)')
    .run(q.user.id, q.params.id);

  r.json({ ok: true });
});

app.delete('/api/wishlist/:id', auth(), (q, r) => {
  db.prepare('DELETE FROM wishlist WHERE user_id=? AND product_id=?')
    .run(q.user.id, q.params.id);

  r.json({ ok: true });
});

// ORDERS

const withItems = o =>
  o && {
    ...o,
    address: JSON.parse(o.address),
    items: db.prepare('SELECT * FROM order_items WHERE order_id=?').all(o.id)
  };

app.post('/api/orders', auth(), (q, r) => {
  const items = q.body.items;

  if (!Array.isArray(items) || !items.length) {
    bad('Cart is empty');
  }

  const ad = q.body.address || {};

  const address = {
    name: str(ad.name, 2, 60, 'Name'),
    phone: str(ad.phone, 10, 15, 'Phone'),
    line: str(ad.line, 5, 200, 'Address'),
    city: str(ad.city, 2, 60, 'City'),
    pin: str(ad.pin, 4, 10, 'PIN code')
  };

  if (!/^\+?\d{10,14}$/.test(address.phone)) {
    bad('Enter a valid phone number');
  }

  const id = db.transaction(() => {
    let total = 0;

    const rows = items.map(i => {
      const p = db.prepare('SELECT * FROM products WHERE id=?').get(i.id);
      const qty = Math.floor(num(i.qty, 'Quantity', 1));

      if (!p) bad('A product in your cart no longer exists');
      if (p.stock < qty) bad(`Only ${p.stock} left of ${p.name}`);

      total += p.price * qty;

      return { p, qty };
    });

    const oid = db.prepare(
      'INSERT INTO orders(user_id,total,address) VALUES(?,?,?)'
    ).run(q.user.id, total, JSON.stringify(address)).lastInsertRowid;

    for (const { p, qty } of rows) {
      db.prepare(`
        INSERT INTO order_items(order_id,product_id,name,price,qty)
        VALUES(?,?,?,?,?)
      `).run(oid, p.id, p.name, p.price, qty);

      db.prepare('UPDATE products SET stock=stock-? WHERE id=?')
        .run(qty, p.id);
    }

    return oid;
  })();

  r.json(withItems(db.prepare('SELECT * FROM orders WHERE id=?').get(id)));
});

// TEST-MODE PAYMENT
// This is not a real payment gateway.

app.post('/api/orders/:id/pay', auth(), (q, r) => {
  const o = db.prepare(
    'SELECT * FROM orders WHERE id=? AND user_id=?'
  ).get(q.params.id, q.user.id);

  if (!o) bad('Order not found', 404);
  if (o.payment_status === 'Paid') bad('Already paid');

  const card = String(q.body.card || '').replace(/\s/g, '');

  if (!/^\d{16}$/.test(card)) {
    bad('Enter a 16-digit card number');
  }

  if (!/^(0[1-9]|1[0-2])\/\d{2}$/.test(q.body.exp || '')) {
    bad('Expiry must be MM/YY');
  }

  if (!/^\d{3}$/.test(q.body.cvv || '')) {
    bad('CVV must be 3 digits');
  }

  if (card === '4000000000000002') {
    bad('Payment declined by test gateway', 402);
  }

  if (card !== '4242424242424242') {
    bad('Use test card 4242 4242 4242 4242', 402);
  }

  db.prepare(`
    UPDATE orders
    SET payment_status='Paid',status='Confirmed',payment_ref=?
    WHERE id=?
  `).run('TEST-' + Date.now(), o.id);

  r.json(withItems(db.prepare('SELECT * FROM orders WHERE id=?').get(o.id)));
});

app.get('/api/orders', auth(), (q, r) =>
  r.json(
    db.prepare('SELECT * FROM orders WHERE user_id=? ORDER BY id DESC')
      .all(q.user.id).map(withItems)
  )
);

app.get('/api/orders/:id', auth(), (q, r) => {
  const o = db.prepare(
    'SELECT * FROM orders WHERE id=? AND user_id=?'
  ).get(q.params.id, q.user.id);

  if (!o) bad('Order not found', 404);

  r.json(withItems(o));
});

// ADMIN

const A = auth('admin');

const prodBody = q => ({
  category_id: num(q.body.category_id, 'Category', 1),
  name: str(q.body.name, 2, 120, 'Name'),
  description: str(q.body.description, 0, 2000, 'Description'),
  material: str(q.body.material, 0, 80, 'Material'),
  price: num(q.body.price, 'Price'),
  stock: Math.floor(num(q.body.stock, 'Stock'))
});

const imgs = q => {
  let keep = [];

  try {
    keep = JSON.parse(q.body.keep || '[]');
  } catch {}

  keep = keep.filter(x => typeof x === 'string');

  const real = [
    ...(q.files || []).map(f => '/uploads/' + f.filename),
    ...keep.filter(x => !x.startsWith('/ph/'))
  ];

  return real.length ? real : keep;
};

// ADMIN PRODUCTS

app.post('/api/admin/products', A, upload.array('images', 6), (q, r) => {
  const b = prodBody(q);

  if (!db.prepare('SELECT 1 FROM categories WHERE id=?').get(b.category_id)) {
    bad('Unknown category');
  }

  const id = db.prepare(`
    INSERT INTO products(category_id,name,description,material,price,stock,images)
    VALUES(?,?,?,?,?,?,?)
  `).run(
    b.category_id, b.name, b.description, b.material,
    b.price, b.stock, JSON.stringify(imgs(q))
  ).lastInsertRowid;

  r.json({ id });
});

app.put('/api/admin/products/:id', A, upload.array('images', 6), (q, r) => {
  const b = prodBody(q);

  if (!db.prepare('SELECT 1 FROM categories WHERE id=?').get(b.category_id)) {
    bad('Unknown category');
  }

  const x = db.prepare(`
    UPDATE products
    SET category_id=?,name=?,description=?,material=?,price=?,stock=?,images=?
    WHERE id=?
  `).run(
    b.category_id, b.name, b.description, b.material,
    b.price, b.stock, JSON.stringify(imgs(q)), q.params.id
  );

  if (!x.changes) bad('Not found', 404);

  r.json({ ok: true });
});

app.delete('/api/admin/products/:id', A, (q, r) => {
  db.prepare('DELETE FROM products WHERE id=?').run(q.params.id);
  r.json({ ok: true });
});

// ADMIN CATEGORY MANAGEMENT

// Get all categories for the admin area.

app.get('/api/admin/categories', A, (q, r) => {
  const categories = db.prepare(`
    SELECT c.*,
    COUNT(p.id) AS product_count
    FROM categories c
    LEFT JOIN products p ON p.category_id=c.id
    GROUP BY c.id
    ORDER BY c.id
  `).all();

  r.json(categories);
});

// Add a new category.

app.post('/api/admin/categories', A, (q, r) => {
  const name = str(q.body.name, 2, 60, 'Category name');
  const description = str(
    q.body.description,
    0,
    200,
    'Description'
  );

  const slug = makeSlug(name);

  const duplicate = db.prepare(`
    SELECT id FROM categories
    WHERE LOWER(name)=LOWER(?) OR slug=?
  `).get(name, slug);

  if (duplicate) {
    bad('A category with this name already exists', 409);
  }

  const result = db.prepare(`
    INSERT INTO categories(slug,name,description)
    VALUES(?,?,?)
  `).run(slug, name, description);

  const category = db.prepare(
    'SELECT * FROM categories WHERE id=?'
  ).get(result.lastInsertRowid);

  r.status(201).json(category);
});

// Rename an existing category and update its description.
// The existing slug is deliberately preserved.

app.put('/api/admin/categories/:id', A, (q, r) => {
  const id = Number(q.params.id);

  if (!Number.isInteger(id) || id < 1) {
    bad('Invalid category ID');
  }

  const existing = db.prepare(
    'SELECT * FROM categories WHERE id=?'
  ).get(id);

  if (!existing) {
    bad('Category not found', 404);
  }

  const name = str(q.body.name, 2, 60, 'Category name');
  const description = str(
    q.body.description,
    0,
    200,
    'Description'
  );

  const duplicate = db.prepare(`
    SELECT id FROM categories
    WHERE LOWER(name)=LOWER(?) AND id<>?
  `).get(name, id);

  if (duplicate) {
    bad('Another category already uses this name', 409);
  }

  db.prepare(`
    UPDATE categories
    SET name=?,description=?
    WHERE id=?
  `).run(name, description, id);

  r.json({
    ok: true,
    category: db.prepare(
      'SELECT * FROM categories WHERE id=?'
    ).get(id)
  });
});

// Delete a category only when no products are assigned to it.

app.delete('/api/admin/categories/:id', A, (q, r) => {
  const id = Number(q.params.id);

  if (!Number.isInteger(id) || id < 1) {
    bad('Invalid category ID');
  }

  const category = db.prepare(
    'SELECT * FROM categories WHERE id=?'
  ).get(id);

  if (!category) {
    bad('Category not found', 404);
  }

  const usage = db.prepare(`
    SELECT COUNT(*) AS count
    FROM products
    WHERE category_id=?
  `).get(id);

  if (usage.count > 0) {
    bad(
      `Cannot delete "${category.name}" because ${usage.count} product(s) are assigned to it. Move or delete those products first.`,
      409
    );
  }

  db.prepare('DELETE FROM categories WHERE id=?').run(id);

  r.json({
    ok: true,
    message: 'Category deleted successfully'
  });
});

// ADMIN ORDERS

app.get('/api/admin/orders', A, (q, r) =>
  r.json(
    db.prepare(`
      SELECT o.*,u.name customer,u.email
      FROM orders o
      JOIN users u ON u.id=o.user_id
      ORDER BY o.id DESC
    `).all().map(withItems)
  )
);

app.put('/api/admin/orders/:id/status', A, (q, r) => {
  if (!['Pending', 'Confirmed', 'Shipped', 'Delivered', 'Cancelled'].includes(q.body.status)) {
    bad('Invalid status');
  }

  const result = db.prepare(
    'UPDATE orders SET status=? WHERE id=?'
  ).run(q.body.status, q.params.id);

  if (!result.changes) {
    bad('Order not found', 404);
  }

  r.json({ ok: true });
});

// ADMIN CUSTOMERS

app.get('/api/admin/customers', A, (q, r) =>
  r.json(
    db.prepare(`
      SELECT u.id,u.name,u.email,u.created_at,
      COUNT(o.id) orders,
      COALESCE(SUM(CASE WHEN o.payment_status='Paid' THEN o.total END),0) spent
      FROM users u
      LEFT JOIN orders o ON o.user_id=u.id
      WHERE u.role='customer'
      GROUP BY u.id
      ORDER BY u.id DESC
    `).all()
  )
);

// ADMIN REPORTS

app.get('/api/admin/reports', A, (q, r) => {
  const totals = db.prepare(`
    SELECT COUNT(*) orders,
    COALESCE(SUM(CASE WHEN payment_status='Paid' THEN total END),0) revenue
    FROM orders
  `).get();

  const customers = db.prepare(
    "SELECT COUNT(*) n FROM users WHERE role='customer'"
  ).get().n;

  const byCategory = db.prepare(`
    SELECT c.name,
    COALESCE(SUM(CASE WHEN o.payment_status='Paid' THEN i.price*i.qty ELSE 0 END),0) revenue,
    COALESCE(SUM(CASE WHEN o.payment_status='Paid' THEN i.qty ELSE 0 END),0) units
    FROM categories c
    LEFT JOIN products p ON p.category_id=c.id
    LEFT JOIN order_items i ON i.product_id=p.id
    LEFT JOIN orders o ON o.id=i.order_id
    GROUP BY c.id
  `).all();

  const byStatus = db.prepare(
    'SELECT status,COUNT(*) n FROM orders GROUP BY status'
  ).all();

  const top = db.prepare(`
    SELECT i.name,SUM(i.qty) units
    FROM order_items i
    JOIN orders o ON o.id=i.order_id
    WHERE o.payment_status='Paid'
    GROUP BY i.name
    ORDER BY units DESC
    LIMIT 5
  `).all();

  r.json({
    totals,
    customers,
    byCategory,
    byStatus,
    top
  });
});

// UNKNOWN API ROUTES

app.use('/api', (q, r) =>
  r.status(404).json({ error: 'Not found' })
);

// ERROR HANDLING

app.use((e, q, r, n) => {
  if (e.status) {
    return r.status(e.status).json({ error: e.message });
  }

  if (
    e instanceof multer.MulterError ||
    /images allowed/.test(e.message || '')
  ) {
    return r.status(400).json({ error: e.message });
  }

  console.error(e);
  r.status(500).json({ error: 'Server error' });
});

// START SERVER

app.listen(PORT, () => {
  console.log(`Jewellery store running at http://localhost:${PORT}`);
});
