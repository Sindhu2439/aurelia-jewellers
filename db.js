const {DatabaseSync}=require('node:sqlite'),bcrypt=require('bcryptjs');  // built into Node 22.13+ : no native compile needed
const raw=new DatabaseSync(process.env.DB_FILE||'jewellery.db');raw.exec('PRAGMA foreign_keys=ON');
const db={exec:s=>raw.exec(s),prepare:s=>raw.prepare(s),
 transaction:fn=>(...a)=>{raw.exec('BEGIN');try{const r=fn(...a);raw.exec('COMMIT');return r}catch(e){raw.exec('ROLLBACK');throw e}}};
db.exec(`
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,name TEXT NOT NULL,email TEXT UNIQUE NOT NULL,password TEXT NOT NULL,role TEXT NOT NULL DEFAULT 'customer',created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS categories(id INTEGER PRIMARY KEY,slug TEXT UNIQUE NOT NULL,name TEXT NOT NULL,description TEXT);
CREATE TABLE IF NOT EXISTS products(id INTEGER PRIMARY KEY,category_id INTEGER NOT NULL REFERENCES categories(id),name TEXT NOT NULL,description TEXT,material TEXT,price REAL NOT NULL,stock INTEGER NOT NULL DEFAULT 0,images TEXT NOT NULL DEFAULT '[]',created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS wishlist(user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,product_id INTEGER REFERENCES products(id) ON DELETE CASCADE,PRIMARY KEY(user_id,product_id));
CREATE TABLE IF NOT EXISTS orders(id INTEGER PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id),total REAL NOT NULL,status TEXT NOT NULL DEFAULT 'Pending',payment_status TEXT NOT NULL DEFAULT 'Unpaid',payment_ref TEXT,address TEXT NOT NULL,created_at TEXT DEFAULT CURRENT_TIMESTAMP);
CREATE TABLE IF NOT EXISTS order_items(id INTEGER PRIMARY KEY,order_id INTEGER NOT NULL REFERENCES orders(id) ON DELETE CASCADE,product_id INTEGER REFERENCES products(id) ON DELETE SET NULL,name TEXT NOT NULL,price REAL NOT NULL,qty INTEGER NOT NULL);
`);
if(!db.prepare('SELECT 1 FROM categories').get()){
 const hash=p=>bcrypt.hashSync(p,10);
 db.prepare('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)').run('Store Admin','admin@jewel.test',hash('Admin@123'),'admin');
 db.prepare('INSERT INTO users(name,email,password,role) VALUES(?,?,?,?)').run('Test Customer','customer@jewel.test',hash('Customer@123'),'customer');
 const seed={
  gold:['Gold Ornaments','22K & 24K gold, crafted for generations',45,[['Temple Lakshmi Necklace',185000,'22K Gold'],['Antique Jhumka Earrings',42000,'22K Gold'],['Classic Kada Bangle',96000,'22K Gold'],['Rope Chain 20"',58000,'24K Gold'],['Mangalsutra Set',74000,'22K Gold']]],
  silver:['Silver Ornaments','Pure 925 sterling silver, everyday elegance',210,[['Oxidised Anklet Pair',3200,'925 Silver'],['Filigree Pendant',2800,'925 Silver'],['Charm Bracelet',4500,'925 Silver'],['Pooja Thali Set',12500,'999 Silver'],['Stud Earrings',1500,'925 Silver']]],
  diamond:['Diamond Jewellery','Certified, conflict-free diamonds',195,[['Solitaire Engagement Ring',215000,'18K Gold, 0.5ct VS1'],['Halo Diamond Pendant',68000,'18K White Gold'],['Eternity Band',125000,'Platinum, 1ct total'],['Diamond Tennis Bracelet',310000,'18K Gold, 2ct total'],['Drop Earrings',89000,'18K Rose Gold']]]};
 const ic=db.prepare('INSERT INTO categories(slug,name,description) VALUES(?,?,?)'),ip=db.prepare('INSERT INTO products(category_id,name,description,material,price,stock,images) VALUES(?,?,?,?,?,?,?)');
 for(const[slug,[name,desc,hue,items]]of Object.entries(seed)){
  const cid=ic.run(slug,name,desc).lastInsertRowid;
  for(const[n,p,m]of items)ip.run(cid,n,`${n}: handcrafted in ${m}. Includes authenticity certificate, BIS hallmark and a premium gift box. Free insured shipping.`,m,p,10,JSON.stringify([1,2,3].map(i=>`/ph/${hue}/${encodeURIComponent(n)}/${i}`)));
 }
}
module.exports=db;
