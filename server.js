
require('dotenv').config();

const express = require('express');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const multer = require('multer');
const rateLimit = require('express-rate-limit');
const path = require('path');
const fs = require('fs');
const cloudinary = require('cloudinary').v2;
const db = require('./db');

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be configured with at least 32 characters');
}

const SECRET = process.env.JWT_SECRET;
const PORT = process.env.PORT || 3001;
const app = express();

// CLOUDINARY CONFIGURATION

const cloudinaryValues = [
  process.env.CLOUDINARY_CLOUD_NAME,
  process.env.CLOUDINARY_API_KEY,
  process.env.CLOUDINARY_API_SECRET
];

const cloudinaryConfigured = cloudinaryValues.every(Boolean);
const cloudinaryPartiallyConfigured =
  cloudinaryValues.some(Boolean) && !cloudinaryConfigured;

if (cloudinaryPartiallyConfigured) {
  throw new Error('Please configure all three Cloudinary environment variables');
}

if (cloudinaryConfigured) {
  cloudinary.config({
    cloud_name: process.env.CLOUDINARY_CLOUD_NAME,
    api_key: process.env.CLOUDINARY_API_KEY,
    api_secret: process.env.CLOUDINARY_API_SECRET,
    secure: true
  });

  console.log('Cloudinary image storage enabled');
} else {
  console.log('Cloudinary not configured. Using local image storage.');
}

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

const localStorage = multer.diskStorage({
  destination: upDir,
  filename: (req, file, cb) => {
    cb(
      null,
      Date.now() +
        '-' +
        Math.random().toString(36).slice(2, 8) +
        path.extname(file.originalname).toLowerCase()
    );
  }
});

const upload = multer({
  storage: cloudinaryConfigured
    ? multer.memoryStorage()
    : localStorage,
  limits: {
    fileSize: 3e6,
    files: 6
  },
  fileFilter: (req, file, cb) => {
    if (/^image\/(jpeg|png|webp)$/.test(file.mimetype)) {
      return cb(null, true);
    }

    cb(new Error('Only JPG/PNG/WEBP images allowed'));
  }
});

// UPLOAD IMAGES TO CLOUDINARY

const saveUploadedImages = async (req, res, next) => {
  if (!cloudinaryConfigured || !req.files || !req.files.length) {
    return next();
  }

  try {
    const results = await Promise.all(
      req.files.map(file =>
        new Promise((resolve, reject) => {
          const stream = cloudinary.uploader.upload_stream(
            {
              folder: 'aurelia-jewellers/products',
              resource_type: 'image'
            },
            (error, result) => {
              if (error) {
                return reject(error);
              }

              resolve(result);
            }
          );

          stream.end(file.buffer);
        })
      )
    );

    req.cloudinaryImages = results;

    next();
  } catch (error) {
    next(error);
  }
};

const bad = (message, status = 400) => {
  const error = new Error(message);
  error.status = status;
  throw error;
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

const sign = user => ({
  token: jwt.sign(
    {
      id: user.id,
      role: user.role,
      name: user.name
    },
    SECRET,
    { expiresIn: '7d' }
  ),
  user: {
    id: user.id,
    name: user.name,
    email: user.email,
    role: user.role
  }
});

// HELPERS

const HUE = {
  gold: 45,
  silver: 210,
  diamond: 195
};

const prod = product => {
  if (!product) return product;

  let images = JSON.parse(product.images);

  if (!images.length) {
    images = [1, 2, 3].map(
      i =>
        `/ph/${HUE[product.category] || 45}/${encodeURIComponent(product.name)}/${i}`
    );
  }

  return {
    ...product,
    images
  };
};

const str = (value, min, max, label) => {
  value = String(value ?? '').trim();

  if (value.length < min || value.length > max) {
    bad(`${label} must be ${min}-${max} characters`);
  }

  return value;
};

const num = (value, label, min = 0) => {
  value = Number(value);

  if (!Number.isFinite(value) || value < min) {
    bad(`${label} is invalid`);
  }

  return value;
};

// CATEGORY SLUG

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

app.get('/ph/:hue/:label/:n', (req, res) => {
  const slug = req.params.label
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');

  const n = Math.min(
    3,
    Math.max(1, parseInt(req.params.n) || 1)
  );

  for (const base of [`${slug}-${n}`, slug]) {
    for (const extension of ['jpg', 'jpeg', 'png', 'webp']) {
      const file = path.join(PH, base + '.' + extension);

      if (fs.existsSync(file)) {
        return res
          .set('Cache-Control', 'no-cache')
          .sendFile(file);
      }
    }
  }

  res
    .set('Cache-Control', 'public,max-age=60')
    .type('svg')
    .send(art(req.params.label, parseInt(req.params.hue) || 45, n));
});

app.use('/uploads', express.static(upDir));
app.use(express.static(path.join(__dirname, 'public')));

// AUTHENTICATION ROUTES

app.post('/api/auth/register', registerLimiter, (req, res) => {
  const name = str(req.body.name, 2, 60, 'Name');
  const email = str(req.body.email, 5, 100, 'Email').toLowerCase();
  const password = String(req.body.password || '');

  if (!/^\S+@\S+\.\S+$/.test(email)) {
    bad('Enter a valid email');
  }

  if (
    password.length < 8 ||
    !/\d/.test(password) ||
    !/[a-zA-Z]/.test(password)
  ) {
    bad('Password needs 8+ characters with letters and numbers');
  }

  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) {
    bad('Email already registered', 409);
  }

  const id = db.prepare(
    'INSERT INTO users(name,email,password) VALUES(?,?,?)'
  ).run(name, email, bcrypt.hashSync(password, 10)).lastInsertRowid;

  res.json(sign(db.prepare('SELECT * FROM users WHERE id=?').get(id)));
});

app.post('/api/auth/login', loginLimiter, (req, res) => {
  const user = db.prepare(
    'SELECT * FROM users WHERE email=?'
  ).get(String(req.body.email || '').trim().toLowerCase());

  if (
    !user ||
    !bcrypt.compareSync(String(req.body.password || ''), user.password)
  ) {
    bad('Invalid email or password', 401);
  }

  res.json(sign(user));
});

// CATALOGUE

app.get('/api/categories', (req, res) => {
  res.json(
    db.prepare('SELECT * FROM categories ORDER BY id').all()
  );
});

app.get('/api/products', (req, res) => {
  let sql = `
    SELECT p.*,c.slug category,c.name category_name
    FROM products p
    JOIN categories c ON c.id=p.category_id
    WHERE 1=1
  `;

  const values = [];

  if (req.query.category) {
    sql += ' AND c.slug=?';
    values.push(req.query.category);
  }

  for (
    const word of String(req.query.q || '')
      .trim()
      .split(/\s+/)
      .filter(Boolean)
      .slice(0, 6)
  ) {
    sql += ' AND (p.name LIKE ? OR p.description LIKE ? OR p.material LIKE ? OR c.name LIKE ?)';
    values.push(...Array(4).fill(`%${word}%`));
  }

  if (req.query.min) {
    sql += ' AND p.price>=?';
    values.push(+req.query.min || 0);
  }

  if (req.query.max) {
    sql += ' AND p.price<=?';
    values.push(+req.query.max || 1e12);
  }

  sql += {
    price_asc: ' ORDER BY p.price ASC',
    price_desc: ' ORDER BY p.price DESC',
    name: ' ORDER BY p.name'
  }[req.query.sort] || ' ORDER BY p.id DESC';

  res.json(db.prepare(sql).all(...values).map(prod));
});

app.get('/api/products/:id', (req, res) => {
  const product = db.prepare(`
    SELECT p.*,c.slug category,c.name category_name
    FROM products p
    JOIN categories c ON c.id=p.category_id
    WHERE p.id=?
  `).get(req.params.id);

  if (!product) bad('Product not found', 404);

  res.json(prod(product));
});

// WISHLIST

app.get('/api/wishlist', auth(), (req, res) => {
  res.json(
    db.prepare(`
      SELECT p.*,c.slug category
      FROM wishlist w
      JOIN products p ON p.id=w.product_id
      JOIN categories c ON c.id=p.category_id
      WHERE w.user_id=?
    `).all(req.user.id).map(prod)
  );
});

app.post('/api/wishlist/:id', auth(), (req, res) => {
  if (!db.prepare('SELECT 1 FROM products WHERE id=?').get(req.params.id)) {
    bad('Product not found', 404);
  }

  db.prepare('INSERT OR IGNORE INTO wishlist VALUES(?,?)')
    .run(req.user.id, req.params.id);

  res.json({ ok: true });
});

app.delete('/api/wishlist/:id', auth(), (req, res) => {
  db.prepare('DELETE FROM wishlist WHERE user_id=? AND product_id=?')
    .run(req.user.id, req.params.id);

  res.json({ ok: true });
});

// ORDERS

const withItems = order =>
  order && {
    ...order,
    address: JSON.parse(order.address),
    items: db.prepare(
      'SELECT * FROM order_items WHERE order_id=?'
    ).all(order.id)
  };

app.post('/api/orders', auth(), (req, res) => {
  const items = req.body.items;

  if (!Array.isArray(items) || !items.length) {
    bad('Cart is empty');
  }

  const addressData = req.body.address || {};

  const address = {
    name: str(addressData.name, 2, 60, 'Name'),
    phone: str(addressData.phone, 10, 15, 'Phone'),
    line: str(addressData.line, 5, 200, 'Address'),
    city: str(addressData.city, 2, 60, 'City'),
    pin: str(addressData.pin, 4, 10, 'PIN code')
  };

  if (!/^\+?\d{10,14}$/.test(address.phone)) {
    bad('Enter a valid phone number');
  }

  const id = db.transaction(() => {
    let total = 0;

    const rows = items.map(item => {
      const product = db.prepare(
        'SELECT * FROM products WHERE id=?'
      ).get(item.id);

      const qty = Math.floor(num(item.qty, 'Quantity', 1));

      if (!product) bad('A product in your cart no longer exists');
      if (product.stock < qty) {
        bad(`Only ${product.stock} left of ${product.name}`);
      }

      total += product.price * qty;

      return { product, qty };
    });

    const orderId = db.prepare(
      'INSERT INTO orders(user_id,total,address) VALUES(?,?,?)'
    ).run(req.user.id, total, JSON.stringify(address)).lastInsertRowid;

    for (const { product, qty } of rows) {
      db.prepare(`
        INSERT INTO order_items(order_id,product_id,name,price,qty)
        VALUES(?,?,?,?,?)
      `).run(orderId, product.id, product.name, product.price, qty);

      db.prepare('UPDATE products SET stock=stock-? WHERE id=?')
        .run(qty, product.id);
    }

    return orderId;
  })();

  res.json(
    withItems(db.prepare('SELECT * FROM orders WHERE id=?').get(id))
  );
});

// TEST-MODE PAYMENT
// This is not a real payment gateway.

app.post('/api/orders/:id/pay', auth(), (req, res) => {
  const order = db.prepare(
    'SELECT * FROM orders WHERE id=? AND user_id=?'
  ).get(req.params.id, req.user.id);

  if (!order) bad('Order not found', 404);
  if (order.payment_status === 'Paid') bad('Already paid');

  const card = String(req.body.card || '').replace(/\s/g, '');

  if (!/^\d{16}$/.test(card)) {
    bad('Enter a 16-digit card number');
  }

  if (!/^(0[1-9]|1[0-2])\/\d{2}$/.test(req.body.exp || '')) {
    bad('Expiry must be MM/YY');
  }

  if (!/^\d{3}$/.test(req.body.cvv || '')) {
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
  `).run('TEST-' + Date.now(), order.id);

  res.json(
    withItems(db.prepare('SELECT * FROM orders WHERE id=?').get(order.id))
  );
});

app.get('/api/orders', auth(), (req, res) => {
  res.json(
    db.prepare(
      'SELECT * FROM orders WHERE user_id=? ORDER BY id DESC'
    ).all(req.user.id).map(withItems)
  );
});

app.get('/api/orders/:id', auth(), (req, res) => {
  const order = db.prepare(
    'SELECT * FROM orders WHERE id=? AND user_id=?'
  ).get(req.params.id, req.user.id);

  if (!order) bad('Order not found', 404);

  res.json(withItems(order));
});

// ADMIN

const A = auth('admin');

const prodBody = req => ({
  category_id: num(req.body.category_id, 'Category', 1),
  name: str(req.body.name, 2, 120, 'Name'),
  description: str(req.body.description, 0, 2000, 'Description'),
  material: str(req.body.material, 0, 80, 'Material'),
  price: num(req.body.price, 'Price'),
  stock: Math.floor(num(req.body.stock, 'Stock'))
});

// BUILD PRODUCT IMAGE LIST

const imgs = req => {
  let keep = [];

  try {
    keep = JSON.parse(req.body.keep || '[]');
  } catch {}

  keep = keep.filter(image => typeof image === 'string');

  const uploaded = cloudinaryConfigured
    ? (req.cloudinaryImages || []).map(image => image.secure_url)
    : (req.files || []).map(file => '/uploads/' + file.filename);

  const existing = keep.filter(
    image => !image.startsWith('/ph/')
  );

  const real = [...uploaded, ...existing];

  return real.length ? real : keep;
};

// ADMIN PRODUCTS

app.post(
  '/api/admin/products',
  A,
  upload.array('images', 6),
  saveUploadedImages,
  (req, res) => {
    const body = prodBody(req);

    if (
      !db.prepare('SELECT 1 FROM categories WHERE id=?')
        .get(body.category_id)
    ) {
      bad('Unknown category');
    }

    const id = db.prepare(`
      INSERT INTO products(category_id,name,description,material,price,stock,images)
      VALUES(?,?,?,?,?,?,?)
    `).run(
      body.category_id,
      body.name,
      body.description,
      body.material,
      body.price,
      body.stock,
      JSON.stringify(imgs(req))
    ).lastInsertRowid;

    res.json({ id });
  }
);

app.put(
  '/api/admin/products/:id',
  A,
  upload.array('images', 6),
  saveUploadedImages,
  (req, res) => {
    const body = prodBody(req);

    if (
      !db.prepare('SELECT 1 FROM categories WHERE id=?')
        .get(body.category_id)
    ) {
      bad('Unknown category');
    }

    const result = db.prepare(`
      UPDATE products
      SET category_id=?,name=?,description=?,material=?,price=?,stock=?,images=?
      WHERE id=?
    `).run(
      body.category_id,
      body.name,
      body.description,
      body.material,
      body.price,
      body.stock,
      JSON.stringify(imgs(req)),
      req.params.id
    );

    if (!result.changes) bad('Not found', 404);

    res.json({ ok: true });
  }
);

app.delete('/api/admin/products/:id', A, (req, res) => {
  db.prepare('DELETE FROM products WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

// ADMIN CATEGORY MANAGEMENT

app.get('/api/admin/categories', A, (req, res) => {
  const categories = db.prepare(`
    SELECT c.*,
    COUNT(p.id) AS product_count
    FROM categories c
    LEFT JOIN products p ON p.category_id=c.id
    GROUP BY c.id
    ORDER BY c.id
  `).all();

  res.json(categories);
});

app.post('/api/admin/categories', A, (req, res) => {
  const name = str(req.body.name, 2, 60, 'Category name');

  const description = str(
    req.body.description,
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

  res.status(201).json(category);
});

app.put('/api/admin/categories/:id', A, (req, res) => {
  const id = Number(req.params.id);

  if (!Number.isInteger(id) || id < 1) {
    bad('Invalid category ID');
  }

  const existing = db.prepare(
    'SELECT * FROM categories WHERE id=?'
  ).get(id);

  if (!existing) {
    bad('Category not found', 404);
  }

  const name = str(req.body.name, 2, 60, 'Category name');

  const description = str(
    req.body.description,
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

  res.json({
    ok: true,
    category: db.prepare(
      'SELECT * FROM categories WHERE id=?'
    ).get(id)
  });
});

app.delete('/api/admin/categories/:id', A, (req, res) => {
  const id = Number(req.params.id);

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

  res.json({
    ok: true,
    message: 'Category deleted successfully'
  });
});

// ADMIN ORDERS

app.get('/api/admin/orders', A, (req, res) => {
  res.json(
    db.prepare(`
      SELECT o.*,u.name customer,u.email
      FROM orders o
      JOIN users u ON u.id=o.user_id
      ORDER BY o.id DESC
    `).all().map(withItems)
  );
});

app.put('/api/admin/orders/:id/status', A, (req, res) => {
  if (
    ![
      'Pending',
      'Confirmed',
      'Shipped',
      'Delivered',
      'Cancelled'
    ].includes(req.body.status)
  ) {
    bad('Invalid status');
  }

  const result = db.prepare(
    'UPDATE orders SET status=? WHERE id=?'
  ).run(req.body.status, req.params.id);

  if (!result.changes) {
    bad('Order not found', 404);
  }

  res.json({ ok: true });
});

// ADMIN CUSTOMERS

app.get('/api/admin/customers', A, (req, res) => {
  res.json(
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
  );
});

// ADMIN REPORTS

app.get('/api/admin/reports', A, (req, res) => {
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

  res.json({
    totals,
    customers,
    byCategory,
    byStatus,
    top
  });
});

// UNKNOWN API ROUTES

app.use('/api', (req, res) => {
  res.status(404).json({ error: 'Not found' });
});

// ERROR HANDLING

app.use((error, req, res, next) => {
  if (error.status) {
    return res.status(error.status).json({
      error: error.message
    });
  }

  if (error instanceof multer.MulterError) {
    return res.status(400).json({
      error: error.message
    });
  }

  if (/Only JPG\/PNG\/WEBP images allowed/.test(error.message || '')) {
    return res.status(400).json({
      error: error.message
    });
  }

  if (cloudinaryConfigured && error.http_code) {
    console.error('Cloudinary upload failed:', error);

    return res.status(502).json({
      error: 'Image upload failed. Please try again.'
    });
  }

  console.error(error);

  res.status(500).json({
    error: 'Server error'
  });
});

// START SERVER

app.listen(PORT, () => {
  console.log(`Jewellery store running at http://localhost:${PORT}`);
});
