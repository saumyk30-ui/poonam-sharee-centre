import os
import sys
import json
import re
import time
import hmac
import secrets
import sqlite3
import io
import csv
import argparse
from pathlib import Path
from functools import wraps
from datetime import timedelta
from getpass import getpass

from flask import Flask, request, jsonify, session, send_from_directory, abort, send_file
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

BASE = Path(__file__).resolve().parent
DB = BASE / "store.db"
UPLOADS = BASE / "uploads"
ALLOWED = {"png", "jpg", "jpeg", "webp"}

app = Flask(__name__, static_folder=None)
_secret_file = BASE / ".psc_session_secret"
if not _secret_file.exists():
    _secret_file.write_text(secrets.token_hex(48), encoding="utf-8")
app.secret_key = os.environ.get("PSC_SECRET_KEY") or _secret_file.read_text(encoding="utf-8").strip()
app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("PSC_HTTPS", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(hours=8),
    MAX_CONTENT_LENGTH=8 * 1024 * 1024
)

# Simple in-memory login throttling. Use a persistent limiter in production.
login_attempts = {}

def connect():
    db = sqlite3.connect(DB)
    db.row_factory = sqlite3.Row
    return db

def init_db():
    with connect() as db:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            login TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'boss',
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS products (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            code TEXT UNIQUE,
            name TEXT NOT NULL,
            category TEXT NOT NULL,
            description TEXT DEFAULT '',
            price REAL NOT NULL DEFAULT 0,
            stock INTEGER NOT NULL DEFAULT 0,
            image TEXT DEFAULT '',
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            actor TEXT,
            action TEXT NOT NULL,
            detail TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS orders (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            order_no TEXT UNIQUE NOT NULL,
            customer_name TEXT NOT NULL,
            phone TEXT NOT NULL,
            address TEXT DEFAULT '',
            pincode TEXT DEFAULT '',
            items_json TEXT NOT NULL DEFAULT '[]',
            total REAL NOT NULL DEFAULT 0,
            payment_status TEXT NOT NULL DEFAULT 'pending',
            order_status TEXT NOT NULL DEFAULT 'new',
            fulfilment TEXT NOT NULL DEFAULT 'delivery',
            notes TEXT DEFAULT '',
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS suppliers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            phone TEXT DEFAULT '',
            address TEXT DEFAULT '',
            notes TEXT DEFAULT '',
            active INTEGER NOT NULL DEFAULT 1,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS stock_movements (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            product_id INTEGER NOT NULL,
            movement_type TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            before_stock INTEGER NOT NULL,
            after_stock INTEGER NOT NULL,
            reference TEXT DEFAULT '',
            reason TEXT DEFAULT '',
            actor_id INTEGER,
            actor_role TEXT,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY(product_id) REFERENCES products(id)
        );
        CREATE TABLE IF NOT EXISTS purchases (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            purchase_no TEXT UNIQUE NOT NULL,
            supplier_id INTEGER,
            total REAL NOT NULL DEFAULT 0,
            notes TEXT DEFAULT '',
            actor_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS expenses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            expense_date TEXT NOT NULL,
            category TEXT NOT NULL,
            amount REAL NOT NULL,
            description TEXT DEFAULT '',
            actor_id INTEGER,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        CREATE TABLE IF NOT EXISTS customer_notes (
            phone TEXT PRIMARY KEY,
            customer_name TEXT DEFAULT '',
            note TEXT DEFAULT '',
            tags TEXT DEFAULT '',
            updated_by INTEGER,
            updated_at TEXT DEFAULT CURRENT_TIMESTAMP
        );
        """)
        # Safe additive migrations for existing installations.
        cols = {r['name'] for r in db.execute("PRAGMA table_info(users)")}
        if 'display_name' not in cols:
            db.execute("ALTER TABLE users ADD COLUMN display_name TEXT DEFAULT ''")
        audit_cols = {r['name'] for r in db.execute("PRAGMA table_info(audit_log)")}
        if 'actor_id' not in audit_cols:
            db.execute("ALTER TABLE audit_log ADD COLUMN actor_id INTEGER")
        if 'actor_role' not in audit_cols:
            db.execute("ALTER TABLE audit_log ADD COLUMN actor_role TEXT")
        order_cols = {r['name'] for r in db.execute("PRAGMA table_info(orders)")}
        if 'stock_deducted' not in order_cols:
            db.execute("ALTER TABLE orders ADD COLUMN stock_deducted INTEGER NOT NULL DEFAULT 0")
        if 'shipping_charge' not in order_cols:
            db.execute("ALTER TABLE orders ADD COLUMN shipping_charge REAL NOT NULL DEFAULT 0")

def audit(actor, action, detail=""):
    with connect() as db:
        db.execute(
            "INSERT INTO audit_log(actor,action,detail,actor_id,actor_role) VALUES(?,?,?,?,?)",
            (actor, action, detail[:500], session.get("user_id"), session.get("role"))
        )

def csrf_token():
    if "csrf" not in session:
        session["csrf"] = secrets.token_urlsafe(32)
    return session["csrf"]

def login_required(fn):
    @wraps(fn)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return jsonify(error="Login required"), 401
        return fn(*args, **kwargs)
    return wrapper

def boss_required(fn):
    @wraps(fn)
    @login_required
    def wrapper(*args, **kwargs):
        if session.get("role") != "boss":
            return jsonify(error="Boss permission required"), 403
        return fn(*args, **kwargs)
    return wrapper

@app.before_request
def protect_mutations():
    if request.method in ("POST", "PUT", "PATCH", "DELETE"):
        supplied = request.headers.get("X-CSRF-Token", "")
        expected = session.get("csrf", "")
        if not expected or not supplied or not hmac.compare_digest(supplied, expected):
            return jsonify(error="Invalid security token. Refresh and try again."), 403

@app.after_request
def security_headers(response):
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "DENY"
    response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    response.headers["Cache-Control"] = "no-store" if request.path.startswith("/api/") else "no-cache"
    return response

@app.get("/")
def home():
    return send_from_directory(BASE, "index.html")

@app.get("/admin.html")
def admin_page():
    return send_from_directory(BASE, "admin.html")

@app.get("/assets/<path:filename>")
def assets(filename):
    return send_from_directory(BASE / "assets", filename)

@app.get("/uploads/<path:filename>")
def uploaded_file(filename):
    return send_from_directory(UPLOADS, filename)

@app.get("/api/auth/csrf")
def get_csrf():
    return jsonify(csrfToken=csrf_token())

@app.get("/api/auth/me")
def auth_me():
    if not session.get("user_id"):
        return jsonify(authenticated=False)
    return jsonify(
        authenticated=True,
        login=session.get("login"),
        role=session.get("role"),
        csrfToken=csrf_token()
    )

@app.post("/api/auth/login")
def auth_login():
    ip = request.remote_addr or "unknown"
    now = time.time()
    record = login_attempts.get(ip, [])
    record = [t for t in record if now - t < 900]
    login_attempts[ip] = record

    if len(record) >= 5:
        return jsonify(error="Too many attempts. Wait 15 minutes."), 429

    data = request.get_json(silent=True) or {}
    login = str(data.get("login", "")).strip()
    password = str(data.get("password", ""))

    with connect() as db:
        user = db.execute(
            "SELECT * FROM users WHERE login=? AND active=1", (login,)
        ).fetchone()

    if not user or not check_password_hash(user["password_hash"], password):
        record.append(now)
        login_attempts[ip] = record
        return jsonify(error="Incorrect login or password."), 401

    login_attempts[ip] = []
    session.clear()
    session.permanent = True
    session["user_id"] = user["id"]
    session["login"] = user["login"]
    session["role"] = user["role"]
    session["csrf"] = secrets.token_urlsafe(32)
    audit(user["login"], "login")
    return jsonify(
        success=True, login=user["login"], role=user["role"],
        csrfToken=session["csrf"]
    )

@app.post("/api/auth/logout")
@login_required
def auth_logout():
    audit(session.get("login", ""), "logout")
    session.clear()
    return jsonify(success=True)

@app.get("/api/settings")
@boss_required
def get_settings():
    with connect() as db:
        rows = db.execute("SELECT key,value FROM settings").fetchall()
    return jsonify({r["key"]: json.loads(r["value"]) for r in rows})

@app.put("/api/settings")
@boss_required
def save_settings():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify(error="Invalid settings data"), 400

    allowed = {"upi", "payment", "delivery", "store", "homepage"}
    with connect() as db:
        for key, value in data.items():
            if key not in allowed:
                continue
            db.execute("""
                INSERT INTO settings(key,value,updated_at)
                VALUES(?,?,CURRENT_TIMESTAMP)
                ON CONFLICT(key) DO UPDATE SET
                value=excluded.value, updated_at=CURRENT_TIMESTAMP
            """, (key, json.dumps(value)))
    audit(session["login"], "settings_updated", ",".join(data.keys()))
    return jsonify(success=True)

def save_image(file, folder):
    if not file or not file.filename:
        return None, "Choose an image first."
    ext = file.filename.rsplit(".", 1)[-1].lower() if "." in file.filename else ""
    if ext not in ALLOWED:
        return None, "Only JPG, PNG and WEBP images are allowed."
    data = file.read()
    if not data or len(data) > 8 * 1024 * 1024:
        return None, "Image must be smaller than 8 MB."
    signatures = {
        "jpg": data.startswith(b"\xff\xd8\xff"),
        "jpeg": data.startswith(b"\xff\xd8\xff"),
        "png": data.startswith(b"\x89PNG\r\n\x1a\n"),
        "webp": len(data) > 12 and data[:4] == b"RIFF" and data[8:12] == b"WEBP"
    }
    if not signatures.get(ext, False):
        return None, "File content does not match its image extension."
    folder_path = UPLOADS / folder
    folder_path.mkdir(parents=True, exist_ok=True)
    filename = secrets.token_hex(16) + "." + ext
    path = folder_path / secure_filename(filename)
    path.write_bytes(data)
    return f"{folder}/{path.name}", None

@app.post("/api/upload/qr")
@boss_required
def upload_qr():
    path, error = save_image(request.files.get("file"), "qr")
    if error:
        return jsonify(error=error), 400
    with connect() as db:
        db.execute("""
            INSERT INTO settings(key,value,updated_at)
            VALUES('qr_image',?,CURRENT_TIMESTAMP)
            ON CONFLICT(key) DO UPDATE SET
            value=excluded.value, updated_at=CURRENT_TIMESTAMP
        """, (json.dumps(path),))
    audit(session["login"], "qr_uploaded")
    return jsonify(success=True, image="/uploads/" + path)

@app.post("/api/upload/hero/<int:index>")
@boss_required
def upload_hero(index):
    if index < 0 or index > 3:
        return jsonify(error="Invalid slide number"), 400
    path, error = save_image(request.files.get("file"), "hero")
    if error:
        return jsonify(error=error), 400
    key = f"hero_photo_{index}"
    with connect() as db:
        db.execute("""
            INSERT INTO settings(key,value,updated_at)
            VALUES(?,?,CURRENT_TIMESTAMP)
            ON CONFLICT(key) DO UPDATE SET
            value=excluded.value, updated_at=CURRENT_TIMESTAMP
        """, (key, json.dumps(path)))
    audit(session["login"], "hero_photo_uploaded", str(index))
    return jsonify(success=True, image="/uploads/" + path)

@app.get("/api/store/config")
def public_store_config():
    # Only public storefront settings are returned; never expose secrets or internal settings.
    with connect() as db:
        rows = db.execute("SELECT key,value FROM settings WHERE key IN ('homepage','upi','payment','delivery','qr_image','hero_photo_0','hero_photo_1','hero_photo_2','hero_photo_3','store')").fetchall()
    data = {r["key"]: json.loads(r["value"]) for r in rows}
    return jsonify(data)

@app.post("/api/store/order")
def public_store_order():
    data = request.get_json(silent=True) or {}
    name = str(data.get("customer_name", "")).strip()[:120]
    phone = re.sub(r"\D", "", str(data.get("phone", "")))[:15]
    fulfilment = str(data.get("fulfilment", "delivery"))
    address = str(data.get("address", "")).strip()[:500]
    pincode = re.sub(r"\D", "", str(data.get("pincode", "")))[:6]
    items = data.get("items")
    if len(name) < 2 or len(phone) < 10:
        return jsonify(error="Valid customer name and 10-digit phone are required."), 400
    if fulfilment not in {"delivery", "pickup"}:
        return jsonify(error="Choose delivery or store pickup."), 400
    if fulfilment == "delivery" and (len(pincode) != 6 or len(address) < 8):
        return jsonify(error="Delivery ke liye 6-digit PIN code aur poora address zaroori hai."), 400
    delivery_charge=0.0
    if fulfilment == "delivery":
        with connect() as db:
            row=db.execute("SELECT value FROM settings WHERE key='delivery'").fetchone()
        delivery_cfg=json.loads(row['value']) if row else {}
        allowed_pins=delivery_cfg.get('serviceablePincodes',[])
        if allowed_pins and pincode not in [str(x).strip() for x in allowed_pins]:
            return jsonify(error="This PIN code is not currently listed for delivery. Please contact the store or choose pickup."), 400
        try:
            delivery_charge=max(0.0,float(delivery_cfg.get('deliveryCharge',0) or 0))
            free_above=float(delivery_cfg.get('freeShippingAbove',0) or 0)
        except (TypeError,ValueError):
            delivery_charge=0.0; free_above=0.0
    if not isinstance(items, list) or not items or len(items) > 30:
        return jsonify(error="Your cart is empty or contains too many items."), 400
    clean=[]
    total=0.0
    with connect() as db:
        for item in items:
            try:
                pid=int(item.get("id")); qty=int(item.get("qty"))
            except (TypeError, ValueError, AttributeError):
                return jsonify(error="Invalid cart item."), 400
            if qty < 1 or qty > 20:
                return jsonify(error="Each item quantity must be between 1 and 20."), 400
            product=db.execute("SELECT id,name,price,stock,active FROM products WHERE id=?",(pid,)).fetchone()
            if not product or not product["active"] or product["stock"] < qty:
                return jsonify(error="A product is unavailable or has insufficient stock. Please refresh your cart."), 409
            line=round(float(product["price"])*qty,2); total+=line
            clean.append({"id":pid,"name":product["name"],"price":float(product["price"]),"qty":qty,"line_total":line})
        if fulfilment == 'delivery' and 'free_above' in locals() and free_above>0 and total>=free_above: delivery_charge=0.0
        final_total=round(total+delivery_charge,2)
        order_no='PSC-'+time.strftime('%y%m%d')+'-'+secrets.token_hex(3).upper()
        cur=db.execute("INSERT INTO orders(order_no,customer_name,phone,address,pincode,items_json,total,shipping_charge,payment_status,order_status,fulfilment,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
          (order_no,name,phone,address,pincode,json.dumps(clean),final_total,delivery_charge,'pending','new',fulfilment,'Website order request; prepaid only. Stock is checked again when payment is marked paid.'))
    return jsonify(success=True,order_no=order_no,total=final_total,shipping_charge=delivery_charge,message="Order request received. Payment is pending; contact the store to confirm prepaid payment."),201

@app.get("/api/store/products")
def public_store_products():
    with connect() as db:
        rows=db.execute("SELECT id,code,name,category,description,price,stock,image FROM products WHERE active=1 AND stock>0 ORDER BY id DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/products")
@login_required
def list_products():
    archived = request.args.get("archived") == "1"
    if archived and session.get("role") != "boss":
        return jsonify(error="Boss permission required"), 403
    with connect() as db:
        rows = db.execute(
            "SELECT * FROM products WHERE active=? ORDER BY id DESC",
            (0 if archived else 1,)
        ).fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/products")
@login_required
def create_product():
    data = request.get_json(silent=True) or {}
    name = str(data.get("name", "")).strip()
    category = str(data.get("category", "")).strip()
    if not name or not category:
        return jsonify(error="Product name and category are required."), 400
    try:
        price = float(data.get("price", 0))
        stock = int(data.get("stock", 0))
        if price < 0 or stock < 0:
            raise ValueError()
    except (TypeError, ValueError):
        return jsonify(error="Invalid price or stock."), 400
    try:
        with connect() as db:
            cur = db.execute("""
                INSERT INTO products(code,name,category,description,price,stock)
                VALUES(?,?,?,?,?,?)
            """, (
                str(data.get("code", "")).strip() or None,
                name, category, str(data.get("description", ""))[:3000],
                price, stock
            ))
            product_id = cur.lastrowid
    except sqlite3.IntegrityError:
        return jsonify(error="Product code already exists."), 409
    audit(session["login"], "product_created", name)
    return jsonify(success=True, id=product_id), 201

@app.put("/api/products/<int:product_id>")
@login_required
def update_product(product_id):
    data = request.get_json(silent=True) or {}
    allowed = {"code", "name", "category", "description", "price", "stock"}
    if session.get("role") == "boss":
        allowed.add("active")
    fields = {k: v for k, v in data.items() if k in allowed}
    if not fields:
        return jsonify(error="No valid fields supplied."), 400
    if "price" in fields:
        fields["price"] = float(fields["price"])
        if fields["price"] < 0:
            return jsonify(error="Price cannot be negative."), 400
    if "stock" in fields:
        fields["stock"] = int(fields["stock"])
        if fields["stock"] < 0:
            return jsonify(error="Stock cannot be negative."), 400
    sql = ", ".join(f"{key}=?" for key in fields)
    with connect() as db:
        cur = db.execute(
            f"UPDATE products SET {sql},updated_at=CURRENT_TIMESTAMP WHERE id=?",
            list(fields.values()) + [product_id]
        )
    if not cur.rowcount:
        return jsonify(error="Product not found."), 404
    audit(session["login"], "product_updated", str(product_id))
    return jsonify(success=True)

@app.delete("/api/products/<int:product_id>")
@boss_required
def delete_product(product_id):
    with connect() as db:
        cur = db.execute("UPDATE products SET active=0 WHERE id=?", (product_id,))
    if not cur.rowcount:
        return jsonify(error="Product not found."), 404
    audit(session["login"], "product_archived", str(product_id))
    return jsonify(success=True, message="Product archived, not permanently deleted.")



@app.post("/api/auth/change-password")
@login_required
def change_boss_password():
    data = request.get_json(silent=True) or {}
    current = str(data.get("currentPassword", ""))
    new_password = str(data.get("newPassword", ""))
    if not 4 <= len(new_password) <= 18:
        return jsonify(error="New password must be 4 to 18 characters."), 400
    with connect() as db:
        user = db.execute(
            "SELECT password_hash FROM users WHERE id=?",
            (session["user_id"],)
        ).fetchone()
        if not user or not check_password_hash(user["password_hash"], current):
            return jsonify(error="Current password is incorrect."), 401
        db.execute(
            "UPDATE users SET password_hash=? WHERE id=?",
            (generate_password_hash(new_password), session["user_id"])
        )
    audit(session["login"], "password_changed")
    return jsonify(success=True, message="Password changed. Please sign in again.")

@app.post("/api/upload/product")
@login_required
def upload_product_image():
    product_id = request.form.get("product_id", type=int)
    if not product_id:
        return jsonify(error="Save the product before uploading its photo."), 400
    path, error = save_image(request.files.get("file"), "products")
    if error:
        return jsonify(error=error), 400
    with connect() as db:
        cur = db.execute(
            "UPDATE products SET image=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",
            (path, product_id)
        )
    if not cur.rowcount:
        return jsonify(error="Product not found."), 404
    audit(session["login"], "product_image_uploaded", str(product_id))
    return jsonify(success=True, image="/uploads/" + path)


@app.get("/api/dashboard")
@boss_required
def dashboard_data():
    with connect() as db:
        product_count = db.execute("SELECT COUNT(*) FROM products WHERE active=1").fetchone()[0]
        low_stock = db.execute("SELECT COUNT(*) FROM products WHERE active=1 AND stock<=5").fetchone()[0]
        order_count = db.execute("SELECT COUNT(*) FROM orders").fetchone()[0]
        customer_count = db.execute("SELECT COUNT(DISTINCT phone) FROM orders").fetchone()[0]
        paid_total = db.execute("SELECT COALESCE(SUM(total),0) FROM orders WHERE payment_status='paid'").fetchone()[0]
    return jsonify(products=product_count, lowStock=low_stock, orders=order_count,
                   customers=customer_count, paidSales=round(paid_total,2))

@app.get("/api/employees")
@boss_required
def employees_list():
    with connect() as db:
        rows=db.execute("SELECT id,login,display_name,active,created_at FROM users WHERE role='employee' ORDER BY id DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/employees")
@boss_required
def employees_create():
    data=request.get_json(silent=True) or {}
    name=str(data.get('name','')).strip()[:100]
    login=str(data.get('login','')).strip()[:80]
    password=str(data.get('password',''))
    if len(name)<2 or len(login)<4 or not 8<=len(password)<=128:
        return jsonify(error='Name, username (4+ chars) and password (8+ chars) are required.'),400
    try:
        with connect() as db:
            cur=db.execute("INSERT INTO users(login,password_hash,role,active,display_name) VALUES(?,?, 'employee',1,?)",
                           (login,generate_password_hash(password),name))
    except sqlite3.IntegrityError:
        return jsonify(error='This username already exists.'),409
    audit(session['login'],'employee_created',login)
    return jsonify(success=True,id=cur.lastrowid),201

@app.put("/api/employees/<int:user_id>")
@boss_required
def employees_update(user_id):
    data=request.get_json(silent=True) or {}
    fields={}
    if 'name' in data:
        name=str(data['name']).strip()[:100]
        if len(name)<2:return jsonify(error='Employee name is required.'),400
        fields['display_name']=name
    if 'active' in data: fields['active']=1 if data['active'] else 0
    if 'password' in data:
        password=str(data['password'])
        if not 8<=len(password)<=128:return jsonify(error='Password must be at least 8 characters.'),400
        fields['password_hash']=generate_password_hash(password)
    if not fields:return jsonify(error='No changes supplied.'),400
    sql=','.join(f'{k}=?' for k in fields)
    with connect() as db:
        cur=db.execute(f"UPDATE users SET {sql} WHERE id=? AND role='employee'",list(fields.values())+[user_id])
    if not cur.rowcount:return jsonify(error='Employee not found.'),404
    audit(session['login'],'employee_updated',str(user_id))
    return jsonify(success=True)

@app.get("/api/activity")
@login_required
def activity_list():
    # Boss sees employee events only. Employees see only their own events. Boss events never leak.
    with connect() as db:
        if session.get('role')=='boss':
            rows=db.execute("SELECT id,actor,action,detail,created_at FROM audit_log WHERE actor_role='employee' ORDER BY id DESC LIMIT 200").fetchall()
        else:
            rows=db.execute("SELECT id,actor,action,detail,created_at FROM audit_log WHERE actor_id=? AND actor_role='employee' ORDER BY id DESC LIMIT 100",(session['user_id'],)).fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/orders")
@boss_required
def orders_list():
    with connect() as db:
        rows=db.execute("SELECT * FROM orders ORDER BY id DESC LIMIT 500").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/orders")
@boss_required
def orders_create():
    data=request.get_json(silent=True) or {}
    name=str(data.get('customer_name','')).strip()[:120]
    phone=str(data.get('phone','')).strip()[:20]
    if not name or len(phone)<10:return jsonify(error='Customer name and valid phone are required.'),400
    try:
        total=float(data.get('total',0))
        if total<0:raise ValueError()
    except (TypeError,ValueError):return jsonify(error='Invalid total.'),400
    import uuid
    order_no='PSC-'+time.strftime('%y%m%d')+'-'+secrets.token_hex(3).upper()
    with connect() as db:
        cur=db.execute("INSERT INTO orders(order_no,customer_name,phone,address,pincode,items_json,total,payment_status,order_status,fulfilment,notes) VALUES(?,?,?,?,?,?,?,?,?,?,?)",
          (order_no,name,phone,str(data.get('address',''))[:500],str(data.get('pincode',''))[:10],json.dumps(data.get('items',[])),total,'pending','new',str(data.get('fulfilment','delivery')),'Manual entry'))
    audit(session['login'],'order_created',order_no)
    return jsonify(success=True,id=cur.lastrowid,order_no=order_no),201

@app.put("/api/orders/<int:order_id>")
@boss_required
def orders_update(order_id):
    data=request.get_json(silent=True) or {}
    allowed={'payment_status','order_status','fulfilment','notes'}
    fields={k:str(v)[:500] for k,v in data.items() if k in allowed}
    if 'payment_status' in fields and fields['payment_status'] not in {'pending','paid','failed','refunded'}:return jsonify(error='Invalid payment status.'),400
    if 'order_status' in fields and fields['order_status'] not in {'new','confirmed','packed','dispatched','delivered','cancelled','ready_for_pickup','picked_up'}:return jsonify(error='Invalid order status.'),400
    if not fields:return jsonify(error='No valid changes.'),400
    try:
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            order=db.execute('SELECT * FROM orders WHERE id=?',(order_id,)).fetchone()
            if not order:return jsonify(error='Order not found.'),404
            deducted=int(order['stock_deducted'] or 0)
            next_payment=fields.get('payment_status',order['payment_status'])
            next_status=fields.get('order_status',order['order_status'])
            items=json.loads(order['items_json'] or '[]')
            if next_payment=='paid' and not deducted:
                for item in items:
                    p=db.execute('SELECT stock FROM products WHERE id=?',(int(item['id']),)).fetchone()
                    qty=int(item['qty'])
                    if not p or int(p['stock'])<qty:
                        return jsonify(error='Insufficient stock to mark this order paid. Check inventory first.'),409
                for item in items:
                    db.execute('UPDATE products SET stock=stock-?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(int(item['qty']),int(item['id'])))
                deducted=1
            if (next_status=='cancelled' or next_payment=='refunded') and deducted:
                for item in items:
                    db.execute('UPDATE products SET stock=stock+?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(int(item['qty']),int(item['id'])))
                deducted=0
            sql=','.join(f'{k}=?' for k in fields)
            db.execute(f"UPDATE orders SET {sql},stock_deducted=?,updated_at=CURRENT_TIMESTAMP WHERE id=?",list(fields.values())+[deducted,order_id])
    except (ValueError,KeyError,TypeError):
        return jsonify(error='Order item data is invalid; contact support before changing stock.'),400
    audit(session['login'],'order_updated',str(order_id))
    return jsonify(success=True,stockDeducted=bool(deducted))

@app.get("/api/customers")
@boss_required
def customers_list():
    with connect() as db:
        rows=db.execute("SELECT o.phone,MAX(o.customer_name) name,MAX(o.address) address,COUNT(*) orders,MAX(o.created_at) last_order,SUM(o.total) total_value,COALESCE(n.note,'') note,COALESCE(n.tags,'') tags FROM orders o LEFT JOIN customer_notes n ON n.phone=o.phone GROUP BY o.phone ORDER BY last_order DESC").fetchall()
    return jsonify([dict(r) for r in rows])

@app.get("/api/reports")
@boss_required
def reports_data():
    with connect() as db:
        sales=db.execute("SELECT date(created_at) day,COUNT(*) orders,COALESCE(SUM(total),0) total FROM orders WHERE payment_status='paid' AND created_at >= date('now','-30 day') GROUP BY date(created_at) ORDER BY day DESC").fetchall()
        status=db.execute("SELECT payment_status,COUNT(*) count,COALESCE(SUM(total),0) total FROM orders GROUP BY payment_status").fetchall()
        low=db.execute("SELECT id,name,category,stock,price FROM products WHERE active=1 AND stock<=5 ORDER BY stock ASC,name LIMIT 100").fetchall()
        inv=db.execute("SELECT COUNT(*) products,COALESCE(SUM(stock),0) units,COALESCE(SUM(stock*price),0) retail_value FROM products WHERE active=1").fetchone()
    return jsonify(daily=[dict(r) for r in sales],payments=[dict(r) for r in status],lowStock=[dict(r) for r in low],inventory=dict(inv))


# ---------------- BOSS OPERATIONS: STOCK, SUPPLIERS, EXPENSES, EXPORTS ----------------
@app.get("/api/stock/movements")
@boss_required
def stock_movements_list():
    with connect() as db:
        rows = db.execute("""SELECT m.*,p.name product_name,p.code product_code
            FROM stock_movements m JOIN products p ON p.id=m.product_id
            ORDER BY m.id DESC LIMIT 300""").fetchall()
    return jsonify([dict(r) for r in rows])

@app.post("/api/stock/adjust")
@boss_required
def stock_adjust():
    data = request.get_json(silent=True) or {}
    try:
        pid=int(data.get('product_id')); delta=int(data.get('quantity'))
    except (TypeError,ValueError):
        return jsonify(error='Product and whole-number quantity are required.'),400
    reason=str(data.get('reason','')).strip()[:300]
    if delta == 0 or not reason:
        return jsonify(error='Quantity change and reason are required.'),400
    with connect() as db:
        db.execute('BEGIN IMMEDIATE')
        p=db.execute('SELECT id,stock FROM products WHERE id=? AND active=1',(pid,)).fetchone()
        if not p: return jsonify(error='Active product not found.'),404
        before=int(p['stock']); after=before+delta
        if after<0: return jsonify(error='Stock cannot become negative.'),409
        db.execute('UPDATE products SET stock=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(after,pid))
        db.execute('INSERT INTO stock_movements(product_id,movement_type,quantity,before_stock,after_stock,reason,actor_id,actor_role) VALUES(?,?,?,?,?,?,?,?)',
          (pid,'adjustment',delta,before,after,reason,session['user_id'],session['role']))
    audit(session['login'],'stock_adjusted',f'product={pid}; change={delta}; reason={reason}')
    return jsonify(success=True,before=before,after=after)

@app.get('/api/suppliers')
@boss_required
def suppliers_list():
    with connect() as db:
        rows=db.execute('SELECT * FROM suppliers ORDER BY active DESC,name COLLATE NOCASE').fetchall()
    return jsonify([dict(r) for r in rows])

@app.post('/api/suppliers')
@boss_required
def suppliers_create():
    data=request.get_json(silent=True) or {}
    name=str(data.get('name','')).strip()[:120]
    phone=re.sub(r'[^0-9+ -]','',str(data.get('phone','')))[:25]
    address=str(data.get('address','')).strip()[:400]
    notes=str(data.get('notes','')).strip()[:500]
    if len(name)<2: return jsonify(error='Supplier name is required.'),400
    with connect() as db:
        cur=db.execute('INSERT INTO suppliers(name,phone,address,notes) VALUES(?,?,?,?)',(name,phone,address,notes))
    audit(session['login'],'supplier_created',name)
    return jsonify(success=True,id=cur.lastrowid),201

@app.put('/api/suppliers/<int:supplier_id>')
@boss_required
def suppliers_update(supplier_id):
    data=request.get_json(silent=True) or {}
    allowed={'name','phone','address','notes','active'}
    fields={k:v for k,v in data.items() if k in allowed}
    if 'name' in fields:
        fields['name']=str(fields['name']).strip()[:120]
        if len(fields['name'])<2:return jsonify(error='Supplier name is required.'),400
    for k in ('phone','address','notes'):
        if k in fields: fields[k]=str(fields[k]).strip()[:500]
    if 'active' in fields: fields['active']=1 if fields['active'] else 0
    if not fields:return jsonify(error='No valid changes supplied.'),400
    sql=','.join(f'{k}=?' for k in fields)
    with connect() as db: cur=db.execute(f'UPDATE suppliers SET {sql} WHERE id=?',list(fields.values())+[supplier_id])
    if not cur.rowcount:return jsonify(error='Supplier not found.'),404
    audit(session['login'],'supplier_updated',str(supplier_id))
    return jsonify(success=True)

@app.post('/api/purchases')
@boss_required
def purchase_receive():
    data=request.get_json(silent=True) or {}
    try: supplier_id=int(data.get('supplier_id'))
    except (TypeError,ValueError): return jsonify(error='Choose a supplier.'),400
    items=data.get('items')
    if not isinstance(items,list) or not items or len(items)>100:return jsonify(error='Add at least one purchase item.'),400
    notes=str(data.get('notes','')).strip()[:500]
    import secrets as _secrets, time as _time
    purchase_no='PUR-'+_time.strftime('%y%m%d')+'-'+_secrets.token_hex(3).upper()
    total=0.0; clean=[]
    try:
        with connect() as db:
            db.execute('BEGIN IMMEDIATE')
            sup=db.execute('SELECT id FROM suppliers WHERE id=? AND active=1',(supplier_id,)).fetchone()
            if not sup:return jsonify(error='Active supplier not found.'),404
            for item in items:
                pid=int(item.get('product_id')); qty=int(item.get('quantity')); cost=float(item.get('unit_cost'))
                if qty<1 or qty>100000 or cost<0: raise ValueError()
                p=db.execute('SELECT id,name,stock FROM products WHERE id=? AND active=1',(pid,)).fetchone()
                if not p:return jsonify(error='A selected product is not active.'),404
                line=round(qty*cost,2); total+=line; clean.append((p,qty,cost,line))
            cur=db.execute('INSERT INTO purchases(purchase_no,supplier_id,total,notes,actor_id) VALUES(?,?,?,?,?)',(purchase_no,supplier_id,round(total,2),notes,session['user_id']))
            for p,qty,cost,line in clean:
                before=int(p['stock']); after=before+qty
                db.execute('UPDATE products SET stock=?,updated_at=CURRENT_TIMESTAMP WHERE id=?',(after,p['id']))
                db.execute('INSERT INTO stock_movements(product_id,movement_type,quantity,before_stock,after_stock,reference,reason,actor_id,actor_role) VALUES(?,?,?,?,?,?,?,?,?)',
                  (p['id'],'purchase',qty,before,after,purchase_no,f'Supplier purchase at unit cost {cost:.2f}',session['user_id'],'boss'))
    except (TypeError,ValueError): return jsonify(error='Invalid product, quantity or unit cost.'),400
    audit(session['login'],'purchase_received',f'{purchase_no}; total={total:.2f}')
    return jsonify(success=True,purchase_no=purchase_no,total=round(total,2)),201

@app.get('/api/expenses')
@boss_required
def expenses_list():
    with connect() as db:
        rows=db.execute('SELECT * FROM expenses ORDER BY expense_date DESC,id DESC LIMIT 500').fetchall()
        total=db.execute("SELECT COALESCE(SUM(amount),0) FROM expenses WHERE expense_date>=date('now','start of month')").fetchone()[0]
    return jsonify(items=[dict(r) for r in rows],month_total=round(total,2))

@app.post('/api/expenses')
@boss_required
def expenses_create():
    data=request.get_json(silent=True) or {}
    category=str(data.get('category','')).strip()[:80]
    description=str(data.get('description','')).strip()[:400]
    day=str(data.get('expense_date','')).strip()
    try:
        amount=round(float(data.get('amount')),2)
        import datetime as _dt; _dt.date.fromisoformat(day)
        if amount<=0 or amount>100000000: raise ValueError()
    except (TypeError,ValueError): return jsonify(error='Enter a valid date and positive amount.'),400
    if not category:return jsonify(error='Expense category is required.'),400
    with connect() as db:
        cur=db.execute('INSERT INTO expenses(expense_date,category,amount,description,actor_id) VALUES(?,?,?,?,?)',(day,category,amount,description,session['user_id']))
    audit(session['login'],'expense_created',f'{category}; {amount:.2f}')
    return jsonify(success=True,id=cur.lastrowid),201

@app.delete('/api/expenses/<int:expense_id>')
@boss_required
def expenses_delete(expense_id):
    with connect() as db: cur=db.execute('DELETE FROM expenses WHERE id=?',(expense_id,))
    if not cur.rowcount:return jsonify(error='Expense not found.'),404
    audit(session['login'],'expense_deleted',str(expense_id))
    return jsonify(success=True)

@app.get('/api/customer-notes/<path:phone>')
@boss_required
def customer_note_get(phone):
    clean=re.sub(r'\D','',phone)[:15]
    with connect() as db: row=db.execute('SELECT * FROM customer_notes WHERE phone=?',(clean,)).fetchone()
    return jsonify(dict(row) if row else {'phone':clean,'customer_name':'','note':'','tags':''})

@app.put('/api/customer-notes/<path:phone>')
@boss_required
def customer_note_save(phone):
    clean=re.sub(r'\D','',phone)[:15]
    data=request.get_json(silent=True) or {}
    name=str(data.get('customer_name','')).strip()[:120]
    note=str(data.get('note','')).strip()[:1000]
    tags=str(data.get('tags','')).strip()[:250]
    if len(clean)<10:return jsonify(error='Valid customer phone is required.'),400
    with connect() as db:
        db.execute('INSERT INTO customer_notes(phone,customer_name,note,tags,updated_by,updated_at) VALUES(?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(phone) DO UPDATE SET customer_name=excluded.customer_name,note=excluded.note,tags=excluded.tags,updated_by=excluded.updated_by,updated_at=CURRENT_TIMESTAMP',(clean,name,note,tags,session['user_id']))
    audit(session['login'],'customer_note_updated',clean)
    return jsonify(success=True)

@app.get('/api/export/<kind>')
@boss_required
def export_csv(kind):
    queries={
      'products':('SELECT id,code,name,category,description,price,stock,active,created_at,updated_at FROM products ORDER BY id DESC',['id','code','name','category','description','price','stock','active','created_at','updated_at']),
      'orders':('SELECT order_no,customer_name,phone,address,pincode,items_json,total,shipping_charge,payment_status,order_status,fulfilment,created_at FROM orders ORDER BY id DESC',['order_no','customer_name','phone','address','pincode','items_json','total','shipping_charge','payment_status','order_status','fulfilment','created_at']),
      'customers':('SELECT phone,MAX(customer_name),MAX(address),COUNT(*),SUM(total),MAX(created_at) FROM orders GROUP BY phone ORDER BY MAX(created_at) DESC',['phone','name','address','orders','total_value','last_order']),
      'expenses':('SELECT expense_date,category,amount,description,created_at FROM expenses ORDER BY expense_date DESC',['expense_date','category','amount','description','created_at']),
      'stock':('SELECT p.name,m.movement_type,m.quantity,m.before_stock,m.after_stock,m.reference,m.reason,m.created_at FROM stock_movements m JOIN products p ON p.id=m.product_id ORDER BY m.id DESC',['product','movement_type','quantity','before_stock','after_stock','reference','reason','created_at'])
    }
    if kind not in queries:return jsonify(error='Unknown export type.'),404
    sql,headers=queries[kind]
    with connect() as db: rows=db.execute(sql).fetchall()
    buff=io.StringIO(newline=''); writer=csv.writer(buff); writer.writerow(headers)
    for row in rows: writer.writerow([row[i] for i in range(len(headers))])
    raw=io.BytesIO(('\ufeff'+buff.getvalue()).encode('utf-8')); raw.seek(0)
    audit(session['login'],'data_exported',kind)
    return send_file(raw,mimetype='text/csv; charset=utf-8',as_attachment=True,download_name=f'psc-{kind}.csv')

@app.get('/api/backup')
@boss_required
def database_backup():
    # SQLite's online backup API produces a consistent snapshot without exposing the live DB file.
    source=connect(); target=sqlite3.connect(':memory:')
    try:
        source.backup(target)
        payload=target.serialize()
    finally:
        target.close(); source.close()
    audit(session['login'],'database_backup_downloaded','SQLite snapshot')
    stream=io.BytesIO(payload); stream.seek(0)
    return send_file(stream,mimetype='application/vnd.sqlite3',as_attachment=True,download_name='poonam-store-backup.db')


@app.get("/api/health")
def health():
    return jsonify(app="Poonam Store Backend", database=DB.exists(), status="ok")

def setup_admin():
    init_db()
    with connect() as db:
        existing = db.execute("SELECT COUNT(*) FROM users").fetchone()[0]
    if existing:
        print("An account already exists. Setup stopped.")
        return
    login = input("Boss login mobile/username: ").strip()
    if len(login) < 4:
        print("Login must contain at least 4 characters.")
        return
    password = input("Create Boss password (4-18 characters): ")
    confirm = input("Enter password again: ")
    if password != confirm:
        print("Passwords did not match.")
        return
    if len(password) < 4 or len(password) > 128:
        print("Password must be 4 to 128 characters.")
        return
    with connect() as db:
        db.execute(
            "INSERT INTO users(login,password_hash,role) VALUES(?,?,?)",
            (login, generate_password_hash(password), "boss")
        )
    print("Boss account created. Password stored as a secure hash.")

if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("command", nargs="?", default="run")
    args = parser.parse_args()

    if args.command == "setup-admin":
        setup_admin()
    else:
        init_db()  # apply safe schema additions before serving existing databases
        print("Poonam Store backend starting on http://127.0.0.1:8001")
        app.run(host="127.0.0.1", port=8001, debug=False)
