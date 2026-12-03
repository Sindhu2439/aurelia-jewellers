# Aurelia Jewellers – E-commerce (Gold · Silver · Diamond)
Node.js + Express + SQLite (built-in node:sqlite), JWT auth, bcrypt, vanilla-JS responsive SPA.

## Run locally (Node 22.13+ or newer; no C++ build tools needed)
    npm install
    npm start            # http://localhost:3000  (DB + demo data are created automatically)
Env vars: `PORT`, `JWT_SECRET` (**set in production**), `DB_FILE`.

## Test credentials
| Role | Email | Password |
|---|---|---|
| Admin (`/#/admin`) | admin@jewel.test | Admin@123 |
| Customer | customer@jewel.test | Customer@123 |

Test cards: `4242 4242 4242 4242` = success, `4000 0000 0000 0002` = declined (any future expiry, any 3-digit CVV).

## Structure
- `db.js` – schema (users, categories, products, wishlist, orders, order_items) + seed data
- `server.js` – REST API: `/api/auth`, `/api/products`, `/api/wishlist`, `/api/orders`, `/api/admin/*` (admin role enforced)
- `public/index.html` – storefront + admin UI (hash-routed)
- `uploads/` – admin-uploaded product images

## Key behaviour
Prices/totals are recomputed on the server; stock is decremented in a transaction; admin routes require an admin JWT; inputs validated server-side; uploads limited to JPG/PNG/WEBP ≤3 MB.

## Deployment (Render / Railway / any VPS)
1. Push to GitHub. Build: `npm install`. Start: `npm start`.
2. Set `JWT_SECRET`. Attach a persistent disk and point `DB_FILE` to it (e.g. `/data/jewellery.db`), and mount it for `uploads/` too (or move uploads to S3/Cloudinary).
3. Put behind HTTPS. Change the seeded admin password immediately.

## Real gateway (Razorpay/Stripe test mode)
`POST /api/orders/:id/pay` in `server.js` is a built-in test gateway. To use Razorpay: create the gateway order in `POST /api/orders`, open Razorpay Checkout on the client with the test key, then verify the signature server-side in the pay route before marking the order Paid.
