import base64
import csv
import difflib
import io
import hashlib
import gzip
import hmac
import json
import math
import os
import re
import secrets
import sqlite3
import threading
import unicodedata
import zipfile
from collections import defaultdict
from datetime import date
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import xml.etree.ElementTree as ET
from xml.sax.saxutils import escape
from urllib.parse import parse_qs, urlparse
import qrcode
from qrcode.image.svg import SvgPathImage

DB_PATH = os.environ.get("DB_PATH", "/data/finanzas.db")
REQUEST_CONTEXT=threading.local()
WEB = Path(__file__).parent / "web"
TYPES = {"Ingreso", "Egreso", "Reintegro", "Transferencia +", "Transferencia -", "Cambio de moneda +", "Cambio de moneda -", "Ajuste +", "Ajuste -", "Rendimiento", "Invertir", "Retirar inversión"}
AUTH_ATTEMPTS=defaultdict(list)
AUTH_ATTEMPTS_LOCK=threading.Lock()

def auth_rate_limited(key,limit=10,window=900):
    now=datetime.utcnow().timestamp()
    with AUTH_ATTEMPTS_LOCK:
        attempts=[t for t in AUTH_ATTEMPTS.get(key,[]) if now-t<window]
        AUTH_ATTEMPTS[key]=attempts
        if len(attempts)>=limit:return True
        attempts.append(now)
    return False


def connect():
    user_id=getattr(REQUEST_CONTEXT,"user_id",None)
    if user_id and int(user_id)>1:
        base=Path(DB_PATH);db_path=base.parent/f"{base.stem}_user_{int(user_id)}{base.suffix}"
    else:db_path=Path(DB_PATH)
    db_path.parent.mkdir(parents=True, exist_ok=True)
    db = sqlite3.connect(db_path, timeout=30)
    db.row_factory = sqlite3.Row
    db.execute("PRAGMA foreign_keys=ON")
    return db


def connect_auth():
    Path(DB_PATH).parent.mkdir(parents=True,exist_ok=True)
    db=sqlite3.connect(DB_PATH,timeout=30);db.row_factory=sqlite3.Row;db.execute("PRAGMA foreign_keys=ON")
    return db


def password_digest(password, salt):
    return hashlib.scrypt(password.encode(), salt=bytes.fromhex(salt), n=2**14, r=8, p=1).hex()


def token_digest(token):
    return hashlib.sha256(token.encode()).hexdigest()


def session_user(token):
    if not token:
        return None
    with connect_auth() as db:
        row=db.execute("SELECT u.id,u.first_name,u.last_name,u.email FROM app_sessions s JOIN app_users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>?",(token_digest(token),datetime.utcnow().isoformat())).fetchone()
        return dict(row) if row else None


def create_session(db, user_id):
    token=secrets.token_urlsafe(32)
    expires=(datetime.utcnow()+timedelta(days=30)).isoformat()
    db.execute("INSERT INTO app_sessions(token_hash,user_id,expires_at) VALUES(?,?,?)",(token_digest(token),user_id,expires))
    return token


def initialize():
    with connect() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=NORMAL")
        existing={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        fresh_accounts="accounts" not in existing
        fresh_catalogs="catalog_items" not in existing
        migrate_old_budgets="budget_items" not in existing and "budgets" in existing
        db.executescript("""
        CREATE TABLE IF NOT EXISTS accounts(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL, institution TEXT NOT NULL DEFAULT '', kind TEXT NOT NULL DEFAULT 'Cuenta', currency TEXT NOT NULL DEFAULT 'ARS', opening REAL NOT NULL DEFAULT 0, include_net_worth INTEGER NOT NULL DEFAULT 1, financial_role TEXT NOT NULL DEFAULT 'General');
        CREATE TABLE IF NOT EXISTS movements(id INTEGER PRIMARY KEY, date TEXT NOT NULL, type TEXT NOT NULL, account_id INTEGER NOT NULL REFERENCES accounts(id), currency TEXT NOT NULL, category TEXT NOT NULL, description TEXT NOT NULL, amount REAL NOT NULL CHECK(amount>0), related_id TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '', investment_id INTEGER REFERENCES investments(id));
        CREATE TABLE IF NOT EXISTS budgets(id INTEGER PRIMARY KEY, month TEXT NOT NULL, category TEXT NOT NULL, amount REAL NOT NULL CHECK(amount>=0), UNIQUE(month,category));
        CREATE TABLE IF NOT EXISTS budget_items(id INTEGER PRIMARY KEY, month TEXT NOT NULL, flow TEXT NOT NULL DEFAULT 'Gasto', category TEXT NOT NULL, reference TEXT NOT NULL DEFAULT '', amount REAL NOT NULL CHECK(amount>=0), currency TEXT NOT NULL DEFAULT 'ARS', UNIQUE(month,flow,category,reference,currency));
        CREATE TABLE IF NOT EXISTS savings_plans(id INTEGER PRIMARY KEY, month TEXT NOT NULL UNIQUE, amount REAL NOT NULL CHECK(amount>=0), currency TEXT NOT NULL DEFAULT 'ARS');
        CREATE TABLE IF NOT EXISTS goals(id INTEGER PRIMARY KEY, name TEXT NOT NULL, target REAL NOT NULL CHECK(target>0), currency TEXT NOT NULL DEFAULT 'ARS', due_date TEXT NOT NULL DEFAULT '', saved REAL NOT NULL DEFAULT 0 CHECK(saved>=0));
        CREATE TABLE IF NOT EXISTS goal_sources(goal_id INTEGER NOT NULL REFERENCES goals(id) ON DELETE CASCADE, source_type TEXT NOT NULL CHECK(source_type IN ('account','investment')), source_id INTEGER NOT NULL, PRIMARY KEY(goal_id,source_type,source_id));
        CREATE TABLE IF NOT EXISTS investments(id INTEGER PRIMARY KEY, name TEXT NOT NULL, kind TEXT NOT NULL, ticker TEXT NOT NULL DEFAULT '', broker TEXT NOT NULL DEFAULT '', currency TEXT NOT NULL DEFAULT 'ARS', units REAL NOT NULL DEFAULT 0, price REAL NOT NULL DEFAULT 0, price_date TEXT NOT NULL DEFAULT '', manual_value REAL NOT NULL DEFAULT 0, principal REAL NOT NULL DEFAULT 0, term_days INTEGER NOT NULL DEFAULT 0, annual_rate REAL NOT NULL DEFAULT 0, start_date TEXT NOT NULL DEFAULT '', maturity_date TEXT NOT NULL DEFAULT '', invested REAL NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS investment_valuations(id INTEGER PRIMARY KEY, investment_id INTEGER NOT NULL REFERENCES investments(id) ON DELETE CASCADE, date TEXT NOT NULL, value REAL NOT NULL, units REAL NOT NULL DEFAULT 0, price REAL NOT NULL DEFAULT 0, note TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS investment_ops(id INTEGER PRIMARY KEY, date TEXT NOT NULL, investment_id INTEGER NOT NULL REFERENCES investments(id), operation TEXT NOT NULL, units REAL NOT NULL DEFAULT 0, price REAL NOT NULL DEFAULT 0, amount REAL NOT NULL CHECK(amount>0), fee REAL NOT NULL DEFAULT 0, account_id INTEGER REFERENCES accounts(id), notes TEXT NOT NULL DEFAULT '');
        CREATE TABLE IF NOT EXISTS catalog_items(id INTEGER PRIMARY KEY, kind TEXT NOT NULL, name TEXT NOT NULL, UNIQUE(kind,name));
        CREATE TABLE IF NOT EXISTS movement_link_rules(id INTEGER PRIMARY KEY, movement_type TEXT NOT NULL UNIQUE, target_type TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, required INTEGER NOT NULL DEFAULT 1);
        CREATE TABLE IF NOT EXISTS app_users(id INTEGER PRIMARY KEY, first_name TEXT NOT NULL, last_name TEXT NOT NULL, email TEXT NOT NULL UNIQUE COLLATE NOCASE, password_hash TEXT NOT NULL, password_salt TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);
        CREATE TABLE IF NOT EXISTS pending_registrations(email TEXT PRIMARY KEY COLLATE NOCASE, first_name TEXT NOT NULL, last_name TEXT NOT NULL, password_hash TEXT NOT NULL, password_salt TEXT NOT NULL, code_hash TEXT NOT NULL, code_salt TEXT NOT NULL, expires_at TEXT NOT NULL, last_sent TEXT NOT NULL, attempts INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS app_sessions(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES app_users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS password_resets(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES app_users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS qr_logins(token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES app_users(id) ON DELETE CASCADE, expires_at TEXT NOT NULL, used INTEGER NOT NULL DEFAULT 0);
        CREATE TABLE IF NOT EXISTS app_migrations(name TEXT PRIMARY KEY);
        """)
        opcols={r[1] for r in db.execute("PRAGMA table_info(investment_ops)")}
        for col,definition in (("before_state","TEXT NOT NULL DEFAULT ''"),("valuation_id","INTEGER"),("movement_id","INTEGER")):
            if col not in opcols: db.execute(f"ALTER TABLE investment_ops ADD COLUMN {col} {definition}")
        user_columns={row[1] for row in db.execute("PRAGMA table_info(app_users)")}
        if "verified" not in user_columns:
            db.execute("ALTER TABLE app_users ADD COLUMN verified INTEGER NOT NULL DEFAULT 0")
            db.execute("UPDATE app_users SET verified=1")
        columns={row[1] for row in db.execute("PRAGMA table_info(investments)")}
        for name,definition in (("manual_value","REAL NOT NULL DEFAULT 0"),("principal","REAL NOT NULL DEFAULT 0"),("term_days","INTEGER NOT NULL DEFAULT 0"),("annual_rate","REAL NOT NULL DEFAULT 0"),("start_date","TEXT NOT NULL DEFAULT ''"),("maturity_date","TEXT NOT NULL DEFAULT ''"),("invested","REAL NOT NULL DEFAULT 0")):
            if name not in columns: db.execute(f"ALTER TABLE investments ADD COLUMN {name} {definition}")
        account_columns={row[1] for row in db.execute("PRAGMA table_info(accounts)")}
        if "financial_role" not in account_columns: db.execute("ALTER TABLE accounts ADD COLUMN financial_role TEXT NOT NULL DEFAULT 'General'")
        movement_columns={row[1] for row in db.execute("PRAGMA table_info(movements)")}
        if "investment_id" not in movement_columns: db.execute("ALTER TABLE movements ADD COLUMN investment_id INTEGER REFERENCES investments(id)")
        db.execute("UPDATE accounts SET financial_role='General' WHERE financial_role='Inversión'")
        budget_columns={row[1] for row in db.execute("PRAGMA table_info(budget_items)")}
        if "flow" not in budget_columns:
            db.execute("ALTER TABLE budget_items RENAME TO budget_items_legacy")
            db.execute("CREATE TABLE budget_items(id INTEGER PRIMARY KEY, month TEXT NOT NULL, flow TEXT NOT NULL DEFAULT 'Gasto', category TEXT NOT NULL, reference TEXT NOT NULL DEFAULT '', amount REAL NOT NULL CHECK(amount>=0), UNIQUE(month,flow,category,reference))")
            db.execute("INSERT INTO budget_items(id,month,flow,category,reference,amount) SELECT id,month,'Gasto',category,reference,amount FROM budget_items_legacy")
            db.execute("DROP TABLE budget_items_legacy")
        budget_columns={row[1] for row in db.execute("PRAGMA table_info(budget_items)")}
        if "currency" not in budget_columns:
            db.execute("ALTER TABLE budget_items RENAME TO budget_items_legacy")
            db.execute("CREATE TABLE budget_items(id INTEGER PRIMARY KEY, month TEXT NOT NULL, flow TEXT NOT NULL DEFAULT 'Gasto', category TEXT NOT NULL, reference TEXT NOT NULL DEFAULT '', amount REAL NOT NULL CHECK(amount>=0), currency TEXT NOT NULL DEFAULT 'ARS', UNIQUE(month,flow,category,reference,currency))")
            db.execute("INSERT INTO budget_items(id,month,flow,category,reference,amount,currency) SELECT id,month,flow,category,reference,amount,'ARS' FROM budget_items_legacy")
            db.execute("DROP TABLE budget_items_legacy")
        if migrate_old_budgets: db.execute("INSERT OR IGNORE INTO budget_items(month,flow,category,reference,amount) SELECT month,'Gasto',category,'',amount FROM budgets")
        db.execute("UPDATE investments SET invested=CASE WHEN principal>0 THEN principal ELSE ROUND(units*price,2) END WHERE invested=0")
        db.execute("UPDATE movements SET type='Ajuste -' WHERE type='Aporte a inversión'")
        db.execute("UPDATE movements SET type='Ajuste +' WHERE type='Retiro de inversión'")
        db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) SELECT id,COALESCE(NULLIF(price_date,''),?),ROUND(units*price,2),units,price,'Valor inicial migrado' FROM investments WHERE units*price>0 AND NOT EXISTS(SELECT 1 FROM investment_valuations v WHERE v.investment_id=investments.id)",(date.today().isoformat(),))
        defaults={"currencies":["ARS","USD","EUR"],"categories":["Sin categoría","Vivienda","Alimentación","Transporte","Servicios","Salud","Ocio","Educación","Salario","Intereses","Inversiones","Transferencia"],"account_types":["Banco","Billetera","Efectivo","Broker","Otro"],"investment_types":["Fondo común de inversión","Plazo fijo","Acción","ETF","CEDEAR","Bono","Criptomoneda","Otro"]}
        if fresh_catalogs:
            for kind,names in defaults.items():
                db.executemany("INSERT OR IGNORE INTO catalog_items(kind,name) VALUES(?,?)",[(kind,name) for name in names])
        db.execute("INSERT OR IGNORE INTO movement_link_rules(movement_type,target_type,enabled,required) VALUES('Reintegro','Egreso',1,1)")
        if fresh_catalogs:
            for kind,table,column in (("currencies","accounts","currency"),("currencies","movements","currency"),("currencies","investments","currency"),("categories","movements","category"),("categories","budgets","category"),("account_types","accounts","kind"),("investment_types","investments","kind")):
                db.execute(f"INSERT OR IGNORE INTO catalog_items(kind,name) SELECT ?,{column} FROM {table} WHERE {column}<>''",(kind,))
        if not db.execute("SELECT 1 FROM app_migrations WHERE name='reference_catalog_v1'").fetchone():
            db.execute("INSERT OR IGNORE INTO catalog_items(kind,name) SELECT 'references',description FROM movements WHERE TRIM(description)<>''")
            db.execute("INSERT OR IGNORE INTO catalog_items(kind,name) SELECT 'references',reference FROM budget_items WHERE TRIM(reference)<>''")
            db.execute("INSERT INTO app_migrations(name) VALUES('reference_catalog_v1')")
        if fresh_accounts:
            db.executemany("INSERT INTO accounts(name,institution,kind,currency,opening) VALUES(?,?,?,?,?)", [("Efectivo", "", "Efectivo", "ARS", 0), ("Cuenta bancaria", "", "Banco", "ARS", 0), ("Billetera virtual", "", "Billetera", "ARS", 0)])


def rows(db, sql, args=()):
    return [dict(r) for r in db.execute(sql, args).fetchall()]


def signed(t, amount):
    return amount if t in ("Ingreso", "Reintegro", "Transferencia +", "Cambio de moneda +", "Ajuste +", "Retirar inversión", "Retiro de inversión", "Rendimiento") else -amount


def is_paired_transfer(t):
    return str(t).startswith(("Transferencia", "Cambio de moneda"))


def bootstrap(period=None):
    today = date.today().isoformat()
    if period and not re.fullmatch(r"\d{4}-(0[1-9]|1[0-2])",str(period)): raise ValueError("El período debe tener formato AAAA-MM válido.")
    month = period if period else today[:7]
    with connect() as db:
        accounts = rows(db, "SELECT * FROM accounts ORDER BY name")
        movements = rows(db, "SELECT m.*,a.name account,i.name investment FROM movements m JOIN accounts a ON a.id=m.account_id LEFT JOIN investments i ON i.id=m.investment_id ORDER BY m.date DESC,m.id DESC")
        balances=defaultdict(float)
        for m in movements: balances[m["account_id"]]+=signed(m["type"],m["amount"])
        for account in accounts: account["balance"] = round(account["opening"]+balances[account["id"]],2)
        month_moves = [m for m in movements if m["date"][:7] == month]
        income = sum(m["amount"] for m in month_moves if m["currency"] == "ARS" and m["type"] == "Ingreso")
        investment_returns = sum(m["amount"] for m in month_moves if m["currency"] == "ARS" and m["type"] == "Rendimiento")
        expenses = sum(m["amount"] for m in month_moves if m["currency"] == "ARS" and m["type"] == "Egreso")
        refunds = sum(m["amount"] for m in month_moves if m["currency"] == "ARS" and m["type"] == "Reintegro")
        investments = rows(db, "SELECT * FROM investments ORDER BY name")
        for inv in investments:
            inv["value"] = investment_value(inv)
            inv["invested"] = round(float(inv["invested"] or 0),2)
            inv["gain"] = round(inv["value"]-inv["invested"],2)
            inv["return_pct"] = round(inv["gain"]/inv["invested"]*100,2) if inv["invested"] else None
            inv["valuations"] = rows(db,"SELECT id,date,value,units,price,note FROM investment_valuations WHERE investment_id=? ORDER BY date DESC,id DESC",(inv["id"],))
            # Derivá la variación de cada punto contra la valuación inmediatamente anterior.
            # Así el listado y el gráfico reciben números calculados incluso para valuaciones antiguas.
            for index,valuation in enumerate(inv["valuations"]):
                previous=inv["valuations"][index+1] if index+1<len(inv["valuations"]) else None
                difference=round(float(valuation["value"])-float(previous["value"]),2) if previous else None
                valuation["difference"]=difference
                valuation["percent"]=round(difference/float(previous["value"])*100,2) if previous and float(previous["value"]) else None
            inv["operations"] = rows(db,"SELECT o.id,o.date,o.investment_id,o.operation,o.units,o.price,o.amount,o.fee,o.account_id,o.notes,COALESCE(a.name,'') account FROM investment_ops o LEFT JOIN accounts a ON a.id=o.account_id WHERE o.investment_id=? ORDER BY o.date DESC,o.id DESC",(inv["id"],))
        budgets = rows(db, "SELECT * FROM budget_items WHERE month=? ORDER BY category,reference", (month,))
        matches_reference=lambda description,reference: str(description or "").strip().casefold()==str(reference or "").strip().casefold()
        budget_history=rows(db,"SELECT * FROM budget_items ORDER BY month,category,reference")
        actual=defaultdict(float);refs=defaultdict(set)
        for b in budget_history:
            if b["reference"]: refs[(b["month"],b["flow"],b["category"],b["currency"])].add(b["reference"].strip().casefold())
        for m in movements:
            flow="Gasto" if m["type"] in ("Egreso","Reintegro") else "Ingreso" if m["type"] in ("Ingreso","Rendimiento") else ""
            if not flow: continue
            key=(m["date"][:7],flow,m["category"],m["currency"]); value=-m["amount"] if m["type"]=="Reintegro" else m["amount"]
            ref=m["description"].strip().casefold()
            if ref in refs[key]: actual[key+(ref,)]+=value
            else: actual[key+('',)]+=value
        for budget in budget_history: budget["spent"]=round(actual[(budget["month"],budget["flow"],budget["category"],budget["currency"],budget["reference"].strip().casefold())],2)
        for budget in budgets: budget["spent"]=round(actual[(month,budget["flow"],budget["category"],budget["currency"],budget["reference"].strip().casefold())],2)
        goals = rows(db, "SELECT * FROM goals ORDER BY id DESC")
        for goal in goals:
            sources=rows(db,"SELECT source_type,source_id FROM goal_sources WHERE goal_id=? ORDER BY source_type,source_id",(goal["id"],))
            goal["sources"]=[{"type":s["source_type"],"id":s["source_id"]} for s in sources]
            if sources:
                value=0
                for source in sources:
                    if source["source_type"]=="account":
                        account=next((a for a in accounts if a["id"]==source["source_id"] and a["currency"]==goal["currency"]),None)
                        if account:value+=account["balance"]
                    else:
                        inv=next((i for i in investments if i["id"]==source["source_id"] and i["currency"]==goal["currency"]),None)
                        if inv:value+=inv["value"]
                goal["saved"]=round(value,2)
        savings_plans=rows(db,"SELECT * FROM savings_plans WHERE month=?",(month,))
        savings_plans_history=rows(db,"SELECT * FROM savings_plans ORDER BY month")
        catalogs={kind:rows(db,"SELECT id,name FROM catalog_items WHERE kind=? ORDER BY name",(kind,)) for kind in ("currencies","categories","account_types","investment_types","references")}
        link_rules=rows(db,"SELECT movement_type,target_type,enabled,required FROM movement_link_rules ORDER BY movement_type")
        return {"today": today, "month": month, "accounts": accounts, "movements": movements, "income": round(income,2), "investment_returns":round(investment_returns,2), "expenses": round(expenses,2), "refunds": round(refunds,2), "spending": round(expenses-refunds,2), "budgets": budgets, "budget_history":budget_history, "savings_plans":savings_plans, "savings_plans_history":savings_plans_history, "goals": goals, "investments": investments, "catalogs":catalogs, "link_rules":link_rules}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        safe=(fmt % args).split("?",1)[0]
        print("%s - %s" % (self.address_string(), safe))

    def end_headers(self):
        self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("X-Frame-Options","DENY")
        self.send_header("Referrer-Policy","strict-origin-when-cross-origin")
        self.send_header("Permissions-Policy","camera=(), microphone=(), geolocation=()")
        self.send_header("Content-Security-Policy","default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'")
        super().end_headers()

    def send_json(self, data, status=200):
        body = json.dumps(data, ensure_ascii=False).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        cookie=getattr(self,"auth_cookie",None)
        if cookie:
            self.send_header("Set-Cookie",cookie)
            self.auth_cookie=None
        self.end_headers()
        self.wfile.write(body)

    def current_user(self):
        cookies={part.strip().split("=",1)[0]:part.strip().split("=",1)[1] for part in self.headers.get("Cookie","").split(";") if "=" in part}
        return session_user(cookies.get("ft_session"))

    def require_login(self):
        user=self.current_user()
        if user:
            REQUEST_CONTEXT.user_id=user["id"]
            return True
        self.send_json({"error":"Iniciá sesión para continuar."},401)
        return False

    def session_cookie(self,token,max_age=2592000):
        secure="; Secure" if self.headers.get("X-Forwarded-Proto")=="https" else ""
        self.auth_cookie=f"ft_session={token}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure}"

    def auth_post(self,path,data):
        ip=self.client_address[0]
        rate_key=f"{ip}:{path}:{str(data.get('email','')).strip().lower()}"
        if path in ("/api/auth/login","/api/auth/register","/api/auth/recovery") and auth_rate_limited(rate_key,5 if path.endswith(("register","recovery")) else 10):
            return self.send_json({"error":"Demasiados intentos. Esperá unos minutos y reintentá."},429)
        if path=="/api/auth/register":
            if self.current_user():return self.send_json({"error":"Cerrá sesión antes de crear otro usuario."},409)
            if os.environ.get("ALLOW_REGISTRATION","true").lower() not in ("1","true","yes","on"):
                with connect_auth() as auth:
                    if auth.execute("SELECT 1 FROM app_users LIMIT 1").fetchone():return self.send_json({"error":"El registro de usuarios está desactivado."},403)
            first=str(data.get("first_name","")).strip();last=str(data.get("last_name","")).strip();email=str(data.get("email","")).strip().lower();password=str(data.get("password",""))
            if not first or not last or not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):raise ValueError("Completá nombre, apellido y un correo válido.")
            if len(password)<8:raise ValueError("La contraseña debe tener al menos 8 caracteres.")
            salt=secrets.token_hex(16)
            with connect_auth() as db:
                try:cursor=db.execute("INSERT INTO app_users(first_name,last_name,email,password_hash,password_salt,verified) VALUES(?,?,?,?,?,1)",(first,last,email,password_digest(password,salt),salt))
                except sqlite3.IntegrityError:return self.send_json({"error":"Ya existe un usuario con ese correo."},409)
                user_id=cursor.lastrowid;token=create_session(db,user_id);db.execute("DELETE FROM pending_registrations WHERE email=? COLLATE NOCASE",(email,))
            REQUEST_CONTEXT.user_id=user_id
            if user_id>1:initialize()
            self.session_cookie(token)
            return self.send_json({"ok":True,"user":{"id":user_id,"first_name":first,"last_name":last,"email":email}},201)
        if path=="/api/auth/login":
            email=str(data.get("email","")).strip().lower();password=str(data.get("password", ""))
            with connect_auth() as db:
                row=db.execute("SELECT * FROM app_users WHERE email=? COLLATE NOCASE",(email,)).fetchone()
                valid=bool(row and row["verified"] and hmac.compare_digest(password_digest(password,row["password_salt"]),row["password_hash"]))
                if not valid: return self.send_json({"error":"Correo o contraseña incorrectos."},401)
                token=create_session(db,row["id"])
            self.session_cookie(token)
            return self.send_json({"ok":True},200)
        if path=="/api/auth/change-password":
            if not self.require_login():return
            user=self.current_user();old=str(data.get("current_password",""));new=str(data.get("new_password",""))
            if len(new)<8:raise ValueError("La nueva contraseña debe tener al menos 8 caracteres.")
            with connect_auth() as db:
                row=db.execute("SELECT password_hash,password_salt FROM app_users WHERE id=?",(user["id"],)).fetchone()
                if not row or not hmac.compare_digest(password_digest(old,row["password_salt"]),row["password_hash"]):return self.send_json({"error":"La contraseña actual no es correcta."},400)
                salt=secrets.token_hex(16);current=self.headers.get("Cookie","");session=next((part.strip().split("=",1)[1] for part in current.split(";") if part.strip().startswith("ft_session=")),"")
                db.execute("UPDATE app_users SET password_hash=?,password_salt=? WHERE id=?",(password_digest(new,salt),salt,user["id"]))
                db.execute("DELETE FROM app_sessions WHERE user_id=? AND token_hash<>?",(user["id"],token_digest(session)))
            return self.send_json({"ok":True,"message":"Contraseña actualizada."})
        if path=="/api/auth/logout":
            user=self.current_user()
            cookies={part.strip().split("=",1)[0]:part.strip().split("=",1)[1] for part in self.headers.get("Cookie","").split(";") if "=" in part}
            with connect_auth() as db:
                if cookies.get("ft_session"):db.execute("DELETE FROM app_sessions WHERE token_hash=?",(token_digest(cookies["ft_session"]),))
            self.session_cookie("",0)
            return self.send_json({"ok":True},200)
        if path=="/api/auth/recovery":
            email=str(data.get("email","")).strip().lower();password=str(data.get("password",""))
            if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+",email):raise ValueError("Ingresá un correo válido.")
            if len(password)<8:raise ValueError("La contraseña debe tener al menos 8 caracteres.")
            with connect_auth() as db:
                user=db.execute("SELECT id FROM app_users WHERE email=? COLLATE NOCASE",(email,)).fetchone()
                if not user:return self.send_json({"error":"No encontramos una cuenta con ese correo."},404)
                salt=secrets.token_hex(16);db.execute("UPDATE app_users SET password_hash=?,password_salt=? WHERE id=?",(password_digest(password,salt),salt,user["id"]))
                db.execute("DELETE FROM app_sessions WHERE user_id=?",(user["id"],));db.execute("DELETE FROM password_resets WHERE user_id=?",(user["id"],))
            return self.send_json({"ok":True,"message":"Contraseña actualizada. Ya podés iniciar sesión."})
        if path=="/api/auth/qr":
            if not self.require_login():return
            user=self.current_user();token=secrets.token_urlsafe(24);expires=(datetime.utcnow()+timedelta(minutes=2)).isoformat()
            with connect_auth() as db:db.execute("INSERT INTO qr_logins(token_hash,user_id,expires_at) VALUES(?,?,?)",(token_digest(token),user["id"],expires))
            base=os.environ.get("BASE_URL","http://localhost:8080").rstrip("/");url=f"{base}/?pair={token}"
            return self.send_json({"url":url,"expires_in":120})
        if path=="/api/auth/qr/claim":
            token=str(data.get("token", ""))
            with connect_auth() as db:
                row=db.execute("SELECT user_id FROM qr_logins WHERE token_hash=? AND expires_at>? AND used=0",(token_digest(token),datetime.utcnow().isoformat())).fetchone()
                if not row:return self.send_json({"error":"El QR venció o ya fue utilizado. Generá uno nuevo."},400)
                db.execute("UPDATE qr_logins SET used=1 WHERE token_hash=?",(token_digest(token),));session=create_session(db,row["user_id"])
            self.session_cookie(session)
            return self.send_json({"ok":True})
        return False

    def body(self):
        n = int(self.headers.get("Content-Length", "0"))
        if n > 16_000_000:
            raise ValueError("Solicitud demasiado grande")
        return json.loads(self.rfile.read(n) or b"{}")

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/api/health":
            return self.send_json({"status":"ok"})
        if path=="/api/auth/status":
            user=self.current_user()
            with connect_auth() as db:setup=db.execute("SELECT 1 FROM app_users LIMIT 1").fetchone() is None
            return self.send_json({"authenticated":bool(user),"setup_required":setup,"user":user})
        if path=="/api/auth/qr.svg":
            query=parse_qs(urlparse(self.path).query);token=query.get("token",[""])[0]
            with connect_auth() as db: valid=db.execute("SELECT 1 FROM qr_logins WHERE token_hash=? AND expires_at>? AND used=0",(token_digest(token),datetime.utcnow().isoformat())).fetchone()
            if not valid:return self.send_json({"error":"El QR venció."},410)
            target=query.get("target",[""])[0]
            if target:
                parsed=urlparse(target)
                if parsed.scheme not in ("http","https") or not parsed.netloc or parsed.path not in ("/","") or parsed.username or parsed.password:return self.send_json({"error":"La dirección del QR no es válida."},400)
                url=target.rstrip("/")+"/?pair="+token
            else:
                base=os.environ.get("BASE_URL","http://localhost:8080").rstrip("/");url=f"{base}/?pair={token}"
            image=qrcode.make(url,image_factory=SvgPathImage);output=io.BytesIO();image.save(output);body=output.getvalue()
            self.send_response(200);self.send_header("Content-Type","image/svg+xml");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(body)));self.end_headers();self.wfile.write(body);return
        if path not in ("/",) and path.startswith("/api/") and path not in ("/api/auth/status",):
            if not self.require_login():return
        elif path=="/api/bootstrap" or path=="/api/export.xlsx":
            if not self.require_login():return
        if path == "/api/bootstrap":
            period=parse_qs(urlparse(self.path).query).get("period",[None])[0]
            try:return self.send_json(bootstrap(period))
            except ValueError as exc:return self.send_json({"error":str(exc)},400)
        if path == "/api/export.xlsx":
            payload=export_workbook()
            self.send_response(200)
            self.send_header("Content-Type","application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
            self.send_header("Content-Disposition","attachment; filename=finanzas_personales.xlsx")
            self.send_header("Content-Length",str(len(payload)))
            self.end_headers(); self.wfile.write(payload); return
        candidate = (WEB / ("index.html" if path == "/" else path.lstrip("/"))).resolve()
        if not candidate.is_relative_to(WEB.resolve()) or not candidate.is_file():
            return self.send_json({"error":"No encontrado"}, 404)
        content_type = {".html":"text/html; charset=utf-8", ".js":"text/javascript; charset=utf-8", ".css":"text/css; charset=utf-8", ".json":"application/manifest+json", ".svg":"image/svg+xml"}.get(candidate.suffix, "application/octet-stream")
        body = candidate.read_bytes()
        etag='"'+hashlib.sha256(body).hexdigest()[:24]+'"'
        if self.headers.get("If-None-Match")==etag:
            self.send_response(304);self.send_header("ETag",etag);self.end_headers();return
        compressed="gzip" in self.headers.get("Accept-Encoding","").lower() and len(body)>512
        if compressed: body=gzip.compress(body)
        self.send_response(200)
        self.send_header("Content-Type", content_type)
        self.send_header("ETag",etag)
        self.send_header("Cache-Control","no-cache" if candidate.suffix==".html" else "public, max-age=3600")
        self.send_header("Vary","Accept-Encoding")
        if compressed:self.send_header("Content-Encoding","gzip")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            data = self.body()
            if path.startswith("/api/auth/"):
                result=self.auth_post(path,data)
                if result is not False:return result
            if not self.require_login():return
            if path in ("/api/import/inspect","/api/import/dictionaries","/api/import/preview","/api/import/commit","/api/import/rejected.xlsx"):
                raw=decode_upload(data)
                sheets=read_workbook(raw,data.get("filename","archivo.xlsx"))
                if path=="/api/import/inspect": return self.send_json(inspect_workbook(sheets))
                if data.get("entity") and data["entity"]!="Movimientos":
                    if path in ("/api/import/preview","/api/import/commit","/api/import/rejected.xlsx"):
                        result=import_entity_sheet(sheets,data,commit=path=="/api/import/commit")
                        if path=="/api/import/rejected.xlsx":
                            payload=export_rejected_rows(sheets,data.get("sheet"),data.get("mapping",{}),result["errors"])
                            self.send_response(200);self.send_header("Content-Type","application/vnd.openxmlformats-officedocument.spreadsheetml.sheet");self.send_header("Content-Disposition","attachment; filename=filas_no_importadas.xlsx");self.send_header("Content-Length",str(len(payload)));self.end_headers();self.wfile.write(payload);return
                        if path=="/api/import/commit": result["data"]=bootstrap()
                        return self.send_json(result,201 if path=="/api/import/commit" else 200)
                if path=="/api/import/dictionaries": return self.send_json(inspect_import_catalogs(sheets,data.get("sheet"),data.get("mapping",{})))
                normalized,errors,meta=validate_import(sheets,data.get("sheet"),data.get("mapping",{}),data.get("catalog_mapping",{}),data.get("create_catalogs",{}))
                if path=="/api/import/rejected.xlsx":
                    payload=export_rejected_rows(sheets,data.get("sheet"),data.get("mapping",{}),errors)
                    self.send_response(200)
                    self.send_header("Content-Type","application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
                    self.send_header("Content-Disposition","attachment; filename=movimientos_no_importados.xlsx")
                    self.send_header("Content-Length",str(len(payload)))
                    self.end_headers(); self.wfile.write(payload); return
                if path=="/api/import/preview": return self.send_json({"total":meta["total"],"valid":max(0,meta["total"]-len({e["row"] for e in errors})),"errors":errors,"rows":preview_rows(normalized,errors)})
                rejected={e["row"] for e in errors}
                valid=sum(1 for rec in normalized if rec["_row"] not in rejected)
                if not valid: return self.send_json({"error":"No hay filas válidas para importar.","errors":errors},400)
                count=commit_import(normalized,data.get("create_catalogs",{}),rejected,bool(data.get("investment_snapshot")))
                return self.send_json({"imported":count,"data":bootstrap()},201)
            if path=="/api/movements/bulk-delete":
                count=self.bulk_delete(data.get("ids",[]))
                return self.send_json({"deleted":count,"data":bootstrap()})
            if path=="/api/movements/bulk-category":
                count=self.bulk_category(data.get("ids",[]),data.get("category",""))
                return self.send_json({"updated":count,"data":bootstrap()})
            if path=="/api/movements/bulk-account":
                count=self.bulk_account(data.get("ids",[]),data.get("account_id"))
                return self.send_json({"updated":count,"data":bootstrap()})
            if path=="/api/movements/bulk-type":
                count=self.bulk_type(data.get("ids",[]),data.get("type",""))
                return self.send_json({"updated":count,"data":bootstrap()})
            if path=="/api/budgets/duplicate-next":
                source=str(data.get("month",date.today().isoformat()[:7]))
                try: first=date.fromisoformat(source+"-01")
                except ValueError: raise ValueError("El mes de origen no es válido.")
                next_first=(first.replace(day=28)+timedelta(days=4)).replace(day=1);next_month=next_first.strftime("%Y-%m")
                with connect() as db:
                    source_budgets=rows(db,"SELECT flow,category,reference,amount,currency FROM budget_items WHERE month=?",(source,));budget_copied=0
                    for budget in source_budgets:
                        budget_copied+=db.execute("INSERT OR IGNORE INTO budget_items(month,flow,category,reference,amount,currency) VALUES(?,?,?,?,?,?)",(next_month,budget["flow"],budget["category"],budget["reference"],budget["amount"],budget["currency"])).rowcount
                    source_saving=db.execute("SELECT amount,currency FROM savings_plans WHERE month=?",(source,)).fetchone();saving_copied=0
                    if source_saving:saving_copied=db.execute("INSERT OR IGNORE INTO savings_plans(month,amount,currency) VALUES(?,?,?)",(next_month,source_saving["amount"],source_saving["currency"])).rowcount
                copied=budget_copied+saving_copied
                return self.send_json({"copied":copied,"budgets_copied":budget_copied,"savings_copied":saving_copied,"skipped":len(source_budgets)-budget_copied+(1-saving_copied if source_saving else 0),"next_month":next_month})
            valuation_result=None
            with connect() as db:
                if path == "/api/accounts":
                    name = required(data, "name")
                    ensure_catalog(db,"account_types",data.get("kind","Banco")); ensure_catalog(db,"currencies",data.get("currency","ARS"))
                    role=account_financial_role(data.get("financial_role","General"))
                    db.execute("INSERT INTO accounts(name,institution,kind,currency,opening,financial_role) VALUES(?,?,?,?,?,?)", (name, data.get("institution",""), data.get("kind","Banco"), data.get("currency","ARS"), number(data.get("opening",0),"saldo inicial", allow_zero=True,allow_negative=True),role))
                elif re.fullmatch(r"/api/accounts/\d+/adjust",path):
                    adjust_account(db,int(path.split("/")[3]),data)
                elif path.startswith("/api/catalogs/"):
                    catalog_kind=path.removeprefix("/api/catalogs/")
                    if catalog_kind not in ("currencies","categories","account_types","investment_types","references"): raise ValueError("Nomenclador inválido.")
                    name=required(data,"name").strip()
                    if catalog_kind=="currencies": name=name.upper()
                    db.execute("INSERT INTO catalog_items(kind,name) VALUES(?,?)",(catalog_kind,name))
                elif path == "/api/movements":
                    create_movement(db, data)
                elif path == "/api/transfers":
                    transfer(db, data)
                elif path == "/api/currency-exchanges":
                    currency_exchange(db,data)
                elif path == "/api/budgets":
                    category=required(data,"category"); month=required(data,"month")[:7]
                    ensure_catalog(db,"categories",category)
                    flow=budget_flow(data.get("flow","Gasto"))
                    currency=data.get("currency","ARS");ensure_catalog(db,"currencies",currency);db.execute("INSERT INTO budget_items(month,flow,category,reference,amount,currency) VALUES(?,?,?,?,?,?) ON CONFLICT(month,flow,category,reference,currency) DO UPDATE SET amount=excluded.amount", (month,flow,category,str(data.get("reference","")).strip(),number(data.get("amount"),"presupuesto",allow_zero=True),currency))
                elif path == "/api/goals":
                    ensure_catalog(db,"currencies",data.get("currency","ARS"))
                    cur=db.execute("INSERT INTO goals(name,target,currency,due_date,saved) VALUES(?,?,?,?,?)", (required(data,"name"), number(data.get("target"),"meta"), data.get("currency","ARS"), validate_optional_date(data.get("due_date",""),"vencimiento"), number(data.get("saved",0),"ahorro asignado",allow_zero=True)))
                    save_goal_sources(db,cur.lastrowid,data)
                elif path=="/api/savings-plans":
                    month=required(data,"month")[:7];validate_month(month);currency=data.get("currency","ARS");ensure_catalog(db,"currencies",currency)
                    db.execute("INSERT INTO savings_plans(month,amount,currency) VALUES(?,?,?) ON CONFLICT(month) DO UPDATE SET amount=excluded.amount,currency=excluded.currency",(month,number(data.get("amount"),"ahorro mensual",allow_zero=True),currency))
                elif path == "/api/investments":
                    create_investment(db,data)
                elif re.fullmatch(r"/api/investments/\d+/valuation",path):
                    valuation_result=update_investment_valuation(db,int(path.split("/")[3]),data)
                elif path == "/api/investment-ops":
                    create_investment_op(db, data)
                else:
                    return self.send_json({"error":"Ruta no encontrada"}, 404)
            self.send_json((bootstrap() | valuation_result) if valuation_result else bootstrap(), 201)
        except (ValueError, sqlite3.IntegrityError, KeyError, TypeError, OverflowError) as exc:
            self.send_json({"error":str(exc)}, 400)
        except sqlite3.OperationalError:
            self.send_json({"error":"La base de datos está ocupada. Esperá un momento y reintentá."},503)
        except Exception:
            self.send_json({"error":"Ocurrió un error interno. Intentá nuevamente."},500)

    def do_DELETE(self):
        if not self.require_login():return
        path = urlparse(self.path).path.strip("/").split("/")
        if len(path)==3 and path[:2]==["api","investment-ops"] and path[2].isdigit():
            try:
                with connect() as db: reverse_latest_investment_op(db,int(path[2]))
                return self.send_json(bootstrap())
            except (ValueError,sqlite3.IntegrityError) as exc:return self.send_json({"error":str(exc)},400)
        tables={"movements":"movements", "budgets":"budget_items", "savings-plans":"savings_plans", "goals":"goals", "investments":"investments", "accounts":"accounts"}
        if len(path)==4 and path[:2]==["api","catalogs"] and path[2] in ("currencies","categories","account_types","investment_types","references") and path[3].isdigit():
            self.delete_catalog(path[2],int(path[3])); return
        if len(path)!=3 or path[0]!="api" or path[1] not in tables or not path[2].isdigit():
            return self.send_json({"error":"Ruta no encontrada"}, 404)
        try:
            with connect() as db:
                if path[1] == "movements":
                    movement=db.execute("SELECT type,related_id,investment_id,amount,date FROM movements WHERE id=?",(int(path[2]),)).fetchone()
                    if movement and is_paired_transfer(movement["type"]) and movement["related_id"]:
                        db.execute("DELETE FROM movements WHERE related_id=?",(movement["related_id"],))
                    else:
                        if db.execute("SELECT 1 FROM movements WHERE related_id=? LIMIT 1",(path[2],)).fetchone():
                            return self.send_json({"error":"No se puede eliminar: otro movimiento está vinculado a este registro."},400)
                        if movement and movement["investment_id"]:
                            delta=-(float(movement["amount"]) if movement["type"]=="Invertir" else -float(movement["amount"]))
                            adjust_investment_by_cash(db,int(movement["investment_id"]),delta,date.today().isoformat(),"Reversión de movimiento eliminado")
                        db.execute("DELETE FROM movements WHERE id=?",(int(path[2]),))
                elif path[1]=="investments":
                    investment_id=int(path[2])
                    if not db.execute("SELECT 1 FROM investments WHERE id=?",(investment_id,)).fetchone(): return self.send_json({"error":"No se encontró la inversión."},404)
                    # Investment cash movements are part of the instrument lifecycle.
                    # Removing them restores the cash account balance because balances
                    # are derived from the movement ledger.
                    db.execute("DELETE FROM movements WHERE investment_id=?",(investment_id,))
                    db.execute("DELETE FROM movements WHERE id IN (SELECT movement_id FROM investment_ops WHERE investment_id=? AND movement_id IS NOT NULL)",(investment_id,))
                    db.execute("DELETE FROM investment_ops WHERE investment_id=?",(investment_id,))
                    db.execute("DELETE FROM investment_valuations WHERE investment_id=?",(investment_id,))
                    db.execute("DELETE FROM investments WHERE id=?",(investment_id,))
                else:
                    db.execute(f"DELETE FROM {tables[path[1]]} WHERE id=?", (int(path[2]),))
            self.send_json(bootstrap())
        except sqlite3.IntegrityError as exc:
            self.send_json({"error":"No se puede eliminar porque hay operaciones relacionadas."}, 400)

    def bulk_delete(self,raw_ids):
        try: ids={int(value) for value in raw_ids}
        except (TypeError,ValueError): raise ValueError("La selección de movimientos no es válida.")
        if not ids or len(ids)>1000: raise ValueError("Seleccioná entre 1 y 1000 movimientos.")
        with connect() as db:
            placeholders=','.join('?' for _ in ids)
            selected=rows(db,f"SELECT id,type,related_id,investment_id,amount FROM movements WHERE id IN ({placeholders})",tuple(ids))
            if not selected: raise ValueError("No se encontraron los movimientos seleccionados.")
            actual={m["id"] for m in selected}
            for movement in selected:
                if is_paired_transfer(movement["type"]) and movement["related_id"]:
                    actual.update(r[0] for r in db.execute("SELECT id FROM movements WHERE related_id=?",(movement["related_id"],)).fetchall())
            actual_placeholders=','.join('?' for _ in actual)
            refs=db.execute(f"SELECT id FROM movements WHERE related_id IN ({actual_placeholders}) AND id NOT IN ({actual_placeholders}) LIMIT 1",(*actual,*actual)).fetchone()
            if refs: raise ValueError("La selección incluye un egreso vinculado a un reintegro. Seleccioná también el reintegro o quitá ese egreso.")
            for movement in selected:
                if movement["investment_id"]:
                    delta=-(float(movement["amount"]) if movement["type"]=="Invertir" else -float(movement["amount"]))
                    adjust_investment_by_cash(db,int(movement["investment_id"]),delta,date.today().isoformat(),"Reversión de movimiento eliminado")
            db.execute(f"DELETE FROM movements WHERE id IN ({actual_placeholders})",tuple(actual))
            return len(actual)

    def bulk_category(self,raw_ids,raw_category):
        try: ids={int(value) for value in raw_ids}
        except (TypeError,ValueError): raise ValueError("La selección de movimientos no es válida.")
        if not ids or len(ids)>1000: raise ValueError("Seleccioná entre 1 y 1000 movimientos.")
        category=str(raw_category or "").strip()
        if not category: raise ValueError("Elegí una categoría para aplicar.")
        with connect() as db:
            placeholders=','.join('?' for _ in ids)
            found=db.execute(f"SELECT COUNT(*) FROM movements WHERE id IN ({placeholders})",tuple(ids)).fetchone()[0]
            if found!=len(ids): raise ValueError("No se encontraron todos los movimientos seleccionados.")
            ensure_catalog(db,"categories",category)
            updated=db.execute(f"UPDATE movements SET category=? WHERE id IN ({placeholders})",(category,*ids)).rowcount
            return updated

    def bulk_account(self,raw_ids,raw_account):
        try: ids={int(value) for value in raw_ids};account_id=int(raw_account)
        except (TypeError,ValueError): raise ValueError("La selección o la cuenta no son válidas.")
        if not ids or len(ids)>1000: raise ValueError("Seleccioná entre 1 y 1000 movimientos.")
        with connect() as db:
            account=db.execute("SELECT id,currency FROM accounts WHERE id=?",(account_id,)).fetchone()
            if not account: raise ValueError("Elegí una cuenta válida.")
            marks=','.join('?' for _ in ids);selected=rows(db,f"SELECT id,type,currency FROM movements WHERE id IN ({marks})",tuple(ids))
            if len(selected)!=len(ids): raise ValueError("No se encontraron todos los movimientos seleccionados.")
            if any(is_paired_transfer(m["type"]) for m in selected): raise ValueError("No se puede cambiar masivamente la cuenta de una transferencia o cambio de moneda vinculado.")
            if any(m["currency"]!=account["currency"] for m in selected): raise ValueError("La cuenta elegida debe usar la misma moneda que todos los movimientos seleccionados.")
            return db.execute(f"UPDATE movements SET account_id=? WHERE id IN ({marks})",(account_id,*ids)).rowcount

    def bulk_type(self,raw_ids,raw_type):
        try: ids={int(value) for value in raw_ids}
        except (TypeError,ValueError): raise ValueError("La selección de movimientos no es válida.")
        kind=str(raw_type or "").strip();allowed=TYPES-{"Reintegro","Transferencia +","Transferencia -","Cambio de moneda +","Cambio de moneda -","Aporte a inversión","Retiro de inversión","Invertir","Retirar inversión"}
        if kind not in allowed: raise ValueError("El tipo elegido no se puede aplicar en lote; elegí un tipo que no requiera vínculo.")
        if not ids or len(ids)>1000: raise ValueError("Seleccioná entre 1 y 1000 movimientos.")
        with connect() as db:
            marks=','.join('?' for _ in ids);selected=rows(db,f"SELECT id,type,related_id,investment_id FROM movements WHERE id IN ({marks})",tuple(ids))
            if len(selected)!=len(ids): raise ValueError("No se encontraron todos los movimientos seleccionados.")
            if any(is_paired_transfer(m["type"]) for m in selected): raise ValueError("No se puede cambiar masivamente el tipo de una transferencia o cambio de moneda vinculado.")
            if any(m["investment_id"] for m in selected): raise ValueError("No se puede cambiar el tipo de movimientos vinculados a inversiones en lote; primero corregilos individualmente.")
            for movement in selected:
                if movement["type"]=="Egreso" and db.execute("SELECT 1 FROM movements WHERE related_id=? LIMIT 1",(str(movement["id"]),)).fetchone(): raise ValueError("La selección incluye un egreso vinculado a un reintegro. Conservá su tipo o quitá primero el vínculo.")
            marks=','.join('?' for _ in ids)
            return db.execute(f"UPDATE movements SET type=?,related_id='' WHERE id IN ({marks})",(kind,*ids)).rowcount

    def do_PUT(self):
        if not self.require_login():return
        path=urlparse(self.path).path.strip("/").split("/")
        if len(path)==3 and path[:2]==["api","investment-ops"] and path[2].isdigit():
            try:
                data=self.body()
                with connect() as db:
                    old=reverse_latest_investment_op(db,int(path[2]));data["investment_id"]=old["investment_id"];create_investment_op(db,data)
                return self.send_json(bootstrap())
            except (ValueError,sqlite3.IntegrityError,KeyError,TypeError) as exc:return self.send_json({"error":str(exc)},400)
        if len(path)==3 and path[:2]==["api","savings-plans"] and path[2].isdigit():
            try:
                data=self.body();month=required(data,"month")[:7];validate_month(month);currency=data.get("currency","ARS")
                with connect() as db:
                    ensure_catalog(db,"currencies",currency);cur=db.execute("UPDATE savings_plans SET month=?,amount=?,currency=? WHERE id=?",(month,number(data.get("amount"),"ahorro mensual",allow_zero=True),currency,int(path[2])))
                    if not cur.rowcount:return self.send_json({"error":"No se encontró el plan de ahorro."},404)
                return self.send_json(bootstrap(month))
            except (ValueError,sqlite3.IntegrityError) as exc:return self.send_json({"error":str(exc)},400)
        if len(path)==3 and path[0:2]==["api","budgets"] and path[2].isdigit():
            try:
                data=self.body();month=required(data,"month")[:7];category=required(data,"category")
                with connect() as db:
                    currency=data.get("currency","ARS");ensure_catalog(db,"currencies",currency);ensure_catalog(db,"categories",category);flow=budget_flow(data.get("flow","Gasto"));cur=db.execute("UPDATE budget_items SET month=?,flow=?,category=?,reference=?,amount=?,currency=? WHERE id=?",(month,flow,category,str(data.get("reference","")).strip(),number(data.get("amount"),"presupuesto",allow_zero=True),currency,int(path[2])))
                    if not cur.rowcount:return self.send_json({"error":"No se encontró el presupuesto."},404)
                return self.send_json(bootstrap())
            except (ValueError,sqlite3.IntegrityError) as exc:return self.send_json({"error":str(exc)},400)
        if len(path)==3 and path[0:2]==["api","goals"] and path[2].isdigit():
            try:
                data=self.body()
                with connect() as db:
                    ensure_catalog(db,"currencies",data.get("currency","ARS"));goal_id=int(path[2]);cur=db.execute("UPDATE goals SET name=?,target=?,currency=?,due_date=?,saved=? WHERE id=?",(required(data,"name"),number(data.get("target"),"meta"),data.get("currency","ARS"),validate_optional_date(data.get("due_date",""),"vencimiento"),number(data.get("saved",0),"ahorro asignado",allow_zero=True),goal_id))
                    if not cur.rowcount:return self.send_json({"error":"No se encontró el objetivo."},404)
                    save_goal_sources(db,goal_id,data)
                return self.send_json(bootstrap())
            except (ValueError,sqlite3.IntegrityError) as exc:return self.send_json({"error":str(exc)},400)
        if len(path)==3 and path[:2]==["api","investments"] and path[2].isdigit():
            try:
                with connect() as db: update_investment(db,int(path[2]),self.body())
                return self.send_json(bootstrap())
            except (ValueError,sqlite3.IntegrityError) as exc: return self.send_json({"error":str(exc)},400)
        if len(path)==3 and path[:2]==["api","movements"] and path[2].isdigit():
            try:
                with connect() as db: update_movement(db,int(path[2]),self.body())
                return self.send_json(bootstrap())
            except (ValueError,sqlite3.IntegrityError) as exc: return self.send_json({"error":str(exc)},400)
        if len(path)==4 and path[:2]==["api","catalogs"] and path[2] in ("currencies","categories","account_types","investment_types","references") and path[3].isdigit():
            self.update_catalog(path[2],int(path[3])); return
        if len(path)==3 and path[:2]==["api","link-rules"] and path[2]=="Reintegro":
            data=self.body()
            with connect() as db:
                db.execute("UPDATE movement_link_rules SET enabled=?,required=? WHERE movement_type='Reintegro'",(1 if data.get("enabled") else 0,1 if data.get("required") else 0))
            return self.send_json(bootstrap())
        if len(path)!=3 or path[:2]!=["api","accounts"] or not path[2].isdigit(): return self.send_json({"error":"Ruta no encontrada"},404)
        try:
            data=self.body(); account_id=int(path[2])
            with connect() as db:
                current=db.execute("SELECT * FROM accounts WHERE id=?",(account_id,)).fetchone()
                if not current: return self.send_json({"error":"No se encontró la cuenta."},404)
                currency=data.get("currency",current["currency"]); kind=data.get("kind",current["kind"]);financial_role=account_financial_role(data.get("financial_role",current["financial_role"]))
                ensure_catalog(db,"account_types",kind); ensure_catalog(db,"currencies",currency)
                if currency!=current["currency"] and (db.execute("SELECT 1 FROM movements WHERE account_id=? LIMIT 1",(account_id,)).fetchone() or db.execute("SELECT 1 FROM investment_ops WHERE account_id=? LIMIT 1",(account_id,)).fetchone()):
                    raise ValueError("No podés cambiar la moneda de una cuenta que ya tiene operaciones.")
                db.execute("UPDATE accounts SET name=?,institution=?,kind=?,currency=?,opening=?,financial_role=? WHERE id=?",(required(data,"name"),data.get("institution",""),kind,currency,number(data.get("opening",0),"saldo inicial",allow_zero=True,allow_negative=True),financial_role,account_id))
                if data.get("balance") not in (None,""):
                    adjust_account(db,account_id,{"balance":data["balance"],"description":data.get("adjustment_description") or "Ajuste de saldo"})
            self.send_json(bootstrap())
        except (ValueError,sqlite3.IntegrityError) as exc: self.send_json({"error":str(exc)},400)

    def update_catalog(self,kind,item_id):
        try:
            data=self.body()
            with connect() as db:
                current=db.execute("SELECT name FROM catalog_items WHERE id=? AND kind=?",(item_id,kind)).fetchone()
                if not current: return self.send_json({"error":"No se encontró el elemento."},404)
                old=current["name"]; name=required(data,"name")
                if kind=="currencies": name=name.upper()
                duplicate=None
                candidates=rows(db,"SELECT id,name FROM catalog_items WHERE kind=? AND id<>?",(kind,item_id)) if kind=="references" else []
                if kind=="references": duplicate=next((candidate for candidate in candidates if normalize_label(candidate["name"])==normalize_label(name)),None)
                else: duplicate=db.execute("SELECT id,name FROM catalog_items WHERE kind=? AND lower(trim(name))=lower(trim(?)) AND id<>?",(kind,name,item_id)).fetchone()
                if duplicate and kind!="references": raise ValueError("Ya existe un valor con ese nombre.")
                if duplicate and not data.get("merge"): raise ValueError("Ya existe una referencia con ese nombre; confirmá la fusión.")
                if kind=="references":
                    target=duplicate["name"] if duplicate else name
                    db.execute("UPDATE movements SET description=? WHERE description=?",(target,old))
                    old_items=rows(db,"SELECT id,month,flow,category,amount,currency FROM budget_items WHERE reference=?",(old,))
                    for line in old_items:
                        existing=db.execute("SELECT id,amount FROM budget_items WHERE month=? AND flow=? AND category=? AND currency=? AND reference=? AND id<>?",(line["month"],line["flow"],line["category"],line["currency"],target,line["id"])).fetchone()
                        if existing:
                            db.execute("UPDATE budget_items SET amount=amount+? WHERE id=?",(line["amount"],existing["id"]))
                            db.execute("DELETE FROM budget_items WHERE id=?",(line["id"],))
                        else: db.execute("UPDATE budget_items SET reference=? WHERE id=?",(target,line["id"]))
                    if duplicate: db.execute("DELETE FROM catalog_items WHERE id=?",(item_id,))
                    else: db.execute("UPDATE catalog_items SET name=? WHERE id=?",(name,item_id))
                elif kind=="currencies":
                    for table in ("accounts","movements","investments","goals","budget_items","savings_plans"):
                        db.execute(f"UPDATE {table} SET currency=? WHERE currency=?",(name,old))
                elif kind=="categories":
                    db.execute("UPDATE movements SET category=? WHERE category=?",(name,old))
                    db.execute("UPDATE budgets SET category=? WHERE category=?",(name,old))
                    db.execute("UPDATE budget_items SET category=? WHERE category=?",(name,old))
                elif kind=="account_types":
                    db.execute("UPDATE accounts SET kind=? WHERE kind=?",(name,old))
                else:
                    db.execute("UPDATE investments SET kind=? WHERE kind=?",(name,old))
                if kind!="references": db.execute("UPDATE catalog_items SET name=? WHERE id=?",(name,item_id))
            self.send_json(bootstrap())
        except (ValueError,sqlite3.IntegrityError) as exc:
            self.send_json({"error":str(exc)},400)

    def delete_catalog(self,kind,item_id):
        with connect() as db:
            item=db.execute("SELECT name FROM catalog_items WHERE id=? AND kind=?",(item_id,kind)).fetchone()
            if not item: return self.send_json({"error":"No se encontró el elemento."},404)
            name=item["name"]
            if kind=="references":
                # La referencia es un catálogo de sugerencias: eliminarla no modifica el historial.
                old_items=rows(db,"SELECT id,month,flow,category,amount,currency FROM budget_items WHERE reference=?",(name,))
                for line in old_items:
                    existing=db.execute("SELECT id FROM budget_items WHERE month=? AND flow=? AND category=? AND currency=? AND reference='' AND id<>?",(line["month"],line["flow"],line["category"],line["currency"],line["id"])).fetchone()
                    if existing:
                        db.execute("UPDATE budget_items SET amount=amount+? WHERE id=?",(line["amount"],existing["id"]))
                        db.execute("DELETE FROM budget_items WHERE id=?",(line["id"],))
                    else: db.execute("UPDATE budget_items SET reference='' WHERE id=?",(line["id"],))
                db.execute("DELETE FROM catalog_items WHERE id=?",(item_id,))
                self.send_json({"deleted":True});return
            if kind=="currencies":
                in_use=db.execute("SELECT EXISTS(SELECT 1 FROM accounts WHERE currency=?) OR EXISTS(SELECT 1 FROM movements WHERE currency=?) OR EXISTS(SELECT 1 FROM investments WHERE currency=?) OR EXISTS(SELECT 1 FROM goals WHERE currency=?) OR EXISTS(SELECT 1 FROM budget_items WHERE currency=?) OR EXISTS(SELECT 1 FROM savings_plans WHERE currency=?)",(name,name,name,name,name,name)).fetchone()[0]
            elif kind=="categories":
                in_use=db.execute("SELECT EXISTS(SELECT 1 FROM movements WHERE category=?) OR EXISTS(SELECT 1 FROM budgets WHERE category=?) OR EXISTS(SELECT 1 FROM budget_items WHERE category=?)",(name,name,name)).fetchone()[0]
            elif kind=="account_types":
                in_use=db.execute("SELECT EXISTS(SELECT 1 FROM accounts WHERE kind=?)",(name,)).fetchone()[0]
            else:
                in_use=db.execute("SELECT EXISTS(SELECT 1 FROM investments WHERE kind=?)",(name,)).fetchone()[0]
            if in_use: return self.send_json({"error":"No se puede eliminar: este valor está en uso."},400)
            db.execute("DELETE FROM catalog_items WHERE id=?",(item_id,))
        self.send_json(bootstrap())


def decode_upload(data):
    encoded=data.get("file_base64","")
    if not encoded: raise ValueError("Seleccioná un archivo Excel o CSV.")
    try: raw=base64.b64decode(encoded,validate=True)
    except Exception as exc: raise ValueError("No se pudo leer el archivo cargado.") from exc
    if len(raw)>10_000_000: raise ValueError("El archivo no puede superar 10 MB.")
    return raw


def read_workbook(raw,filename):
    if filename.lower().endswith(".csv"):
        try: text=raw.decode("utf-8-sig")
        except UnicodeDecodeError: text=raw.decode("cp1252")
        sample=text[:4096]
        try: dialect=csv.Sniffer().sniff(sample,delimiters=",;\t")
        except csv.Error: dialect=csv.excel
        data=list(csv.reader(io.StringIO(text),dialect))
        return [{"name":"CSV","rows":[{"number":i+1,"cells":row} for i,row in enumerate(data)]}]
    try: archive=zipfile.ZipFile(io.BytesIO(raw))
    except zipfile.BadZipFile as exc: raise ValueError("El archivo no parece un Excel .xlsx válido.") from exc
    ns={"m":"http://schemas.openxmlformats.org/spreadsheetml/2006/main","r":"http://schemas.openxmlformats.org/officeDocument/2006/relationships","p":"http://schemas.openxmlformats.org/package/2006/relationships"}
    try:
        strings=[]
        if "xl/sharedStrings.xml" in archive.namelist():
            root=ET.fromstring(archive.read("xl/sharedStrings.xml"))
            strings=["".join(t.text or "" for t in node.findall(".//m:t",ns)) for node in root.findall("m:si",ns)]
        workbook=ET.fromstring(archive.read("xl/workbook.xml")); rels=ET.fromstring(archive.read("xl/_rels/workbook.xml.rels"))
        targets={r.attrib["Id"]:r.attrib["Target"] for r in rels.findall("p:Relationship",ns)}
        sheets=[]
        for sheet in workbook.findall("m:sheets/m:sheet",ns):
            rid=sheet.attrib.get("{"+ns["r"]+"}id"); target=targets.get(rid,"").lstrip("/")
            if not target.startswith("xl/"): target="xl/"+target
            root=ET.fromstring(archive.read(target)); parsed=[]
            for row in root.findall(".//m:sheetData/m:row",ns):
                cells=[]
                for cell in row.findall("m:c",ns):
                    ref=cell.attrib.get("r",""); col=re.match(r"[A-Z]+",ref)
                    index=0
                    if col:
                        for char in col.group(): index=index*26+ord(char)-64
                        index-=1
                    while len(cells)<=index: cells.append("")
                    value=cell.find("m:v",ns); text=value.text if value is not None and value.text else ""
                    if cell.attrib.get("t")=="s" and text: text=strings[int(text)]
                    elif cell.attrib.get("t")=="inlineStr": text="".join(t.text or "" for t in cell.findall(".//m:t",ns))
                    elif cell.attrib.get("t")=="b": text="Sí" if text=="1" else "No"
                    cells[index]=text
                parsed.append({"number":int(row.attrib.get("r",len(parsed)+1)),"cells":cells})
            sheets.append({"name":sheet.attrib.get("name","Hoja"),"rows":parsed})
        if not sheets: raise ValueError("El libro Excel no tiene hojas con datos.")
        return sheets
    except (KeyError,ET.ParseError,ValueError,IndexError) as exc:
        if isinstance(exc,ValueError) and str(exc): raise
        raise ValueError("No se pudo interpretar el libro Excel.") from exc


FIELD_ALIASES={
    "date":{"fecha","date","fecha operacion","fecha movimiento"},
    "type":{"tipo","type","tipo movimiento","movimiento"},
    "account":{"cuenta","account","cuenta afectada"},
    "currency":{"moneda","currency","divisa"},
    "category":{"categoria","category","rubro"},
    "description":{"referencia","descripcion","description","concepto","detalle"},
    "amount":{"monto","importe","amount","valor"},
    "source_id":{"id","id movimiento","movement id","id del movimiento"},
    "related_id":{"id relacionado","movimiento relacionado","related id","id de movimiento relacionado"},
    "notes":{"notas","notes","observaciones"},
    "investment":{"instrumento","inversion","investment","instrumento de inversion"},
}
FIELD_LABELS={"date":"Fecha","type":"Tipo","account":"Cuenta","currency":"Moneda","category":"Categoría","description":"Descripción / referencia","amount":"Monto","related_id":"Movimiento relacionado","investment":"Instrumento de inversión","notes":"Notas"}


def normalize_text(value):
    import unicodedata
    return "".join(c for c in unicodedata.normalize("NFD",str(value or "").strip().lower()) if unicodedata.category(c)!="Mn")


def detect_header(sheet):
    best=None
    entity_labels={normalize_text(label) for _,_,_,fields in ENTITY_IMPORTS.values() for _,label,_ in fields}
    for pos,row in enumerate(sheet["rows"][:15]):
        cells=row["cells"]; found={}
        for i,value in enumerate(cells):
            key=normalize_text(value)
            for field,aliases in FIELD_ALIASES.items():
                if key in aliases: found[field]=i
        score=len(found)+sum(1 for value in cells if normalize_text(value) in entity_labels)
        if best is None or score>best[0]: best=(score,pos,found)
    score,pos,found=best or (0,0,{})
    headers=sheet["rows"][pos]["cells"] if sheet["rows"] else []
    columns=[{"index":i,"name":str(value).strip() or f"Columna {i+1}"} for i,value in enumerate(headers)]
    preview=[{"number":r["number"],"cells":r["cells"]} for r in sheet["rows"][pos+1:pos+6]]
    return {"name":sheet["name"],"header_row":pos,"columns":columns,"suggested":found,"preview":preview,"data_rows":max(0,len(sheet["rows"])-pos-1)}


def inspect_workbook(sheets):
    inspected=[detect_header(sheet) for sheet in sheets]
    names={normalize_text(name):name for name in ("Movimientos",*ENTITY_IMPORTS)}
    for sheet in inspected: sheet["entity"]=names.get(normalize_text(sheet["name"]))
    entities={name:[{"key":key,"label":label,"required":typ.endswith("!")} for key,label,typ in spec[3]] for name,spec in ENTITY_IMPORTS.items()}
    return {"sheets":inspected,"entities":entities}


def excel_date(value):
    if isinstance(value,str) and re.fullmatch(r"\d{8}",value.strip()):
        try:return datetime.strptime(value.strip(),"%Y%m%d").date().isoformat()
        except ValueError:raise ValueError("fecha inválida")
    if isinstance(value,(int,float)) or (isinstance(value,str) and re.fullmatch(r"\d+(\.\d+)?",value.strip())):
        serial=float(value)
        if 20000<serial<100000: return (datetime(1899,12,30)+timedelta(days=serial)).date().isoformat()
    text=str(value or "").strip()
    try: return datetime.fromisoformat(text.replace("Z","+00:00")).date().isoformat()
    except ValueError: pass
    for fmt in ("%d/%m/%Y","%d/%m/%y","%d-%m-%Y","%d-%m-%y","%d.%m.%Y","%d.%m.%y","%Y-%m-%d","%Y-%m-%d %H:%M:%S","%Y/%m/%d","%Y/%m/%d %H:%M:%S","%Y%m%d","%m/%d/%Y","%m-%d-%Y"):
        try: return datetime.strptime(text,fmt).date().isoformat()
        except ValueError: pass
    raise ValueError("fecha inválida")


def excel_amount(value):
    if isinstance(value,(int,float)): amount=float(value)
    else:
        text=str(value or "").strip().replace("−","-").replace("\u00a0","").replace(" ","")
        parenthesized=text.startswith("(") and text.endswith(")")
        if parenthesized: text=text[1:-1]
        text=re.sub(r"(?i)(ARS|USD|EUR|[$€£])","",text).strip()
        negative=parenthesized or text.startswith("-") or text.endswith("-")
        if text.startswith(("-","+")): text=text[1:]
        if text.endswith(("-","+")): text=text[:-1]
        if not text or not re.fullmatch(r"\d[\d.,]*",text): raise ValueError("monto inválido")
        commas=text.count(","); dots=text.count(".")
        if commas and dots:
            decimal="," if text.rfind(",")>text.rfind(".") else "."
            thousands="." if decimal=="," else ","
            text=text.replace(thousands,"").replace(decimal,".")
        elif commas or dots:
            separator="," if commas else "."
            parts=text.split(separator)
            if len(parts)>2:
                if all(len(group)==3 for group in parts[1:]): text="".join(parts)
                elif all(group.isdigit() for group in parts): text="".join(parts[:-1])+"."+parts[-1]
                else: raise ValueError("monto inválido")
            elif len(parts)==2:
                left,right=parts
                if not left or not right: raise ValueError("monto inválido")
                if len(right)==3 and len(left)<=3 and left!="0": text=left+right
                else: text=left+"."+right
        amount=float(text)
        if negative: amount=-amount
    if not math.isfinite(amount) or amount==0: raise ValueError("monto debe ser distinto de cero")
    # El sentido contable lo determina el tipo de movimiento; el Excel puede tener signos mixtos.
    return abs(amount)


def import_column_values(sheets,sheet_name,mapping):
    sheet=next((s for s in sheets if s["name"]==sheet_name),None)
    if not sheet: raise ValueError("Elegí una hoja válida del archivo.")
    info=detect_header(sheet); header=info["header_row"]
    values={"accounts":[],"categories":[],"currencies":[]}
    for kind,field in (("accounts","account"),("categories","category"),("currencies","currency")):
        idx=mapping.get(field)
        if idx in (None,""): continue
        try: idx=int(idx)
        except (TypeError,ValueError): raise ValueError("Revisá las columnas seleccionadas.")
        distinct={}
        for row in sheet["rows"][header+1:]:
            if idx<len(row["cells"]):
                raw=str(row["cells"][idx] or "").strip()
                if raw: distinct.setdefault(normalize_text(raw),raw)
        values[kind]=list(distinct.values())
    return values


def suggest_catalog(kind,source,existing):
    exact={normalize_text(name):name for name in existing}
    normalized=normalize_text(source)
    if normalized in exact: return exact[normalized]
    if kind=="currencies":
        aliases={"peso":"ARS","pesos":"ARS","ars$":"ARS","$":"ARS","dolar":"USD","dolares":"USD","u$s":"USD","us$":"USD","euro":"EUR","euros":"EUR"}
        candidate=aliases.get(normalized)
        if candidate and candidate in existing: return candidate
    matches=difflib.get_close_matches(normalized,list(exact.keys()),n=1,cutoff=0.62)
    return exact[matches[0]] if matches else ""


def inspect_import_catalogs(sheets,sheet_name,mapping):
    values=import_column_values(sheets,sheet_name,mapping)
    with connect() as db:
        options={kind:[x["name"] for x in rows(db,"SELECT name FROM catalog_items WHERE kind=? ORDER BY name",(kind,))] for kind in ("categories","currencies")}
        options["accounts"]=[x["name"] for x in rows(db,"SELECT name FROM accounts ORDER BY name")]
    return {kind:[{"source":source,"suggested":suggest_catalog(kind,source,options[kind])} for source in sources] for kind,sources in values.items()} | {"options":options}


def resolve_import_catalog(kind,source,existing,mapping,created):
    source_key=next((key for key in mapping if normalize_text(key)==normalize_text(source)),None)
    target=mapping.get(source_key,source) if source_key is not None else source
    canonical=existing.get(normalize_text(target))
    if canonical: return canonical
    for name in created:
        if normalize_text(name)==normalize_text(target): return str(name).strip().upper() if kind=="currencies" else str(name).strip()
    return ""


def validate_import(sheets,sheet_name,mapping,catalog_mapping=None,create_catalogs=None):
    catalog_mapping=catalog_mapping or {}; create_catalogs=create_catalogs or {}
    sheet=next((s for s in sheets if s["name"]==sheet_name),None)
    if not sheet: raise ValueError("Elegí una hoja válida del archivo.")
    info=detect_header(sheet); header=info["header_row"]
    required_fields=("date","type","account","description","amount")
    for key in required_fields:
        if mapping.get(key) in (None,""): raise ValueError(f"Asigná una columna para {FIELD_LABELS[key]}.")
    try: colmap={key:int(value) for key,value in mapping.items() if value not in (None,"")}
    except (TypeError,ValueError): raise ValueError("Revisá las columnas seleccionadas.")
    with connect() as db:
        accounts=rows(db,"SELECT id,name,currency FROM accounts")
        investments=rows(db,"SELECT id,name,currency FROM investments")
        currencies={normalize_text(x["name"]):x["name"] for x in rows(db,"SELECT name FROM catalog_items WHERE kind='currencies'")}
        categories={normalize_text(x["name"]):x["name"] for x in rows(db,"SELECT name FROM catalog_items WHERE kind='categories'")}
        old_moves=rows(db,"SELECT id,type,currency,description FROM movements")
        rule=db.execute("SELECT target_type,enabled,required FROM movement_link_rules WHERE movement_type='Reintegro'").fetchone()
    account_map={normalize_text(a["name"]):a for a in accounts}
    investment_map={normalize_text(i["name"]):i for i in investments}
    errors=[]; parsed=[]; total=0
    def get(cells,key):
        idx=colmap.get(key)
        return cells[idx] if idx is not None and idx<len(cells) else ""
    for raw_row in sheet["rows"][header+1:]:
        cells=raw_row["cells"]
        if not any(str(x).strip() for x in cells): continue
        total+=1; problems=[]; rec={"_row":raw_row["number"],"_related_raw":str(get(cells,"related_id") or "").strip(),"_source_id":str(get(cells,"source_id") or "").strip()}
        try: rec["date"]=excel_date(get(cells,"date"))
        except (ValueError,TypeError): problems.append("Fecha inválida.")
        rec["type"]=str(get(cells,"type") or "").strip()
        if rec["type"] not in TYPES: problems.append("Tipo desconocido; usá uno de los tipos contables de la app.")
        raw_account=str(get(cells,"account") or "").strip()
        account_name=resolve_import_catalog("accounts",raw_account,{key:value["name"] for key,value in account_map.items()},catalog_mapping.get("accounts",{}),[])
        account=account_map.get(normalize_text(account_name)) if account_name else None
        if not account: problems.append("La cuenta no coincide con una cuenta existente; revisá el macheo de cuentas.")
        else: rec["account_id"]=account["id"]
        raw_currency=str(get(cells,"currency") or (account["currency"] if account else "ARS")).strip().upper()
        rec["currency"]=resolve_import_catalog("currencies",raw_currency,currencies,catalog_mapping.get("currencies",{}),create_catalogs.get("currencies",[]))
        if not rec["currency"]: problems.append("La moneda no existe en Configuración.")
        elif account and rec["currency"]!=account["currency"]: problems.append("La moneda no coincide con la moneda base de la cuenta.")
        raw_category=str(get(cells,"category") or "Sin categoría").strip()
        rec["category"]=resolve_import_catalog("categories",raw_category,categories,catalog_mapping.get("categories",{}),create_catalogs.get("categories",[]))
        if not rec["category"]: problems.append("La categoría no existe en Configuración.")
        rec["description"]=str(get(cells,"description") or "").strip()
        if not rec["description"]: problems.append("Falta la descripción / referencia.")
        try: rec["amount"]=excel_amount(get(cells,"amount"))
        except (ValueError,TypeError,OverflowError): problems.append("Monto inválido.")
        rec["notes"]=str(get(cells,"notes") or "").strip()
        rec["investment_id"]=None
        if rec["type"] in ("Invertir","Retirar inversión"):
            instrument=investment_map.get(normalize_text(get(cells,"investment")))
            if not instrument: problems.append("Falta o no coincide el instrumento de inversión.")
            elif account and instrument["currency"]!=account["currency"]: problems.append("La moneda del instrumento no coincide con la cuenta.")
            else: rec["investment_id"]=instrument["id"]
        rec["related_id"]=""
        if problems: errors.append({"row":rec["_row"],"errors":problems})
        else: parsed.append(rec)
    # Resolve reintegro references by app movement ID or an unambiguous description.
    parsed_expenses={}
    for i,rec in enumerate(parsed):
        if rec["type"]=="Egreso": parsed_expenses.setdefault((normalize_text(rec["description"]),rec["currency"]),[]).append(i)
    external_expenses={}
    for i,rec in enumerate(parsed):
        source=rec.get("_source_id","")
        if source and rec["type"]=="Egreso": external_expenses.setdefault(source,[]).append(i)
    for rec in parsed:
        if rec["type"]!="Reintegro": continue
        raw=rec["_related_raw"]
        if not rule or not rule["enabled"]:
            if raw: errors.append({"row":rec["_row"],"errors":["El vínculo está desactivado en Configuración."]})
            continue
        if not raw:
            if rule["required"]: errors.append({"row":rec["_row"],"errors":["Falta el egreso relacionado."]})
            continue
        candidates=[]
        if raw in external_expenses:
            candidates=[{"row":i} for i in external_expenses[raw]]
        if raw.isdigit():
            if not candidates: candidates += [{"existing":m["id"]} for m in old_moves if m["id"]==int(raw) and m["type"]==rule["target_type"] and m["currency"]==rec["currency"]]
        if not candidates: candidates += [{"existing":m["id"]} for m in old_moves if normalize_text(m["description"])==normalize_text(raw) and m["type"]==rule["target_type"] and m["currency"]==rec["currency"]]
        if not candidates: candidates += [{"row":i} for i in parsed_expenses.get((normalize_text(raw),rec["currency"]),[])]
        # Deduplicate when an ID also matches its description.
        candidates=list({(next(iter(c)),next(iter(c.values()))):c for c in candidates}.values())
        if len(candidates)!=1: errors.append({"row":rec["_row"],"errors":["No se encontró un egreso único que coincida con el valor de ID relacionado."]})
        else: rec["_target"]=candidates[0]
    # Imported transfers and currency exchanges must contain both linked legs.
    transfer_groups={}
    for i,rec in enumerate(parsed):
        if is_paired_transfer(rec["type"]):
            key=rec["_related_raw"]
            if not key: errors.append({"row":rec["_row"],"errors":["La transferencia o cambio requiere el mismo ID relacionado en sus dos filas."]})
            else: transfer_groups.setdefault(key,[]).append((i,rec))
    for key,group in transfer_groups.items():
        legs=[r for _,r in group]
        if any(r["type"].startswith("Cambio de moneda") for r in legs):
            valid=len(legs)==2 and {r["type"] for r in legs}=={"Cambio de moneda -","Cambio de moneda +"} and legs[0]["account_id"]!=legs[1]["account_id"] and legs[0]["currency"]!=legs[1]["currency"]
        else:
            valid=len(legs)==2 and {r["type"] for r in legs}=={"Transferencia -","Transferencia +"} and legs[0]["account_id"]!=legs[1]["account_id"] and legs[0]["currency"]==legs[1]["currency"] and abs(legs[0]["amount"]-legs[1]["amount"])<0.005
        if not valid:
            for _,rec in group: errors.append({"row":rec["_row"],"errors":["La operación vinculada debe incluir dos cuentas distintas y sus patas de transferencia o cambio completas."]})
    return parsed,errors,{"total":total}


def preview_rows(parsed,errors):
    bad={e["row"]:" ".join(e["errors"]) for e in errors}
    return [{"row":r["_row"],"date":r.get("date",""),"type":r.get("type",""),"account_id":r.get("account_id"),"currency":r.get("currency",""),"category":r.get("category",""),"description":r.get("description",""),"amount":r.get("amount"),"error":bad.get(r["_row"],"")} for r in parsed[:100]]


def export_rejected_rows(sheets,sheet_name,mapping,errors):
    sheet=next((s for s in sheets if s["name"]==sheet_name),None)
    if not sheet: raise ValueError("Elegí una hoja válida del archivo.")
    info=detect_header(sheet); header=info["header_row"]
    by_row={}
    for error in errors: by_row.setdefault(error["row"],[]).extend(error["errors"])
    source_headers=sheet["rows"][header]["cells"] if sheet["rows"] else []
    headers=[*source_headers,"Errores de importación"]
    rejected=[]
    for row in sheet["rows"][header+1:]:
        if row["number"] in by_row:
            cells=list(row["cells"])
            cells.extend([""]*max(0,len(source_headers)-len(cells)))
            rejected.append([row["number"],*cells[:len(source_headers)]," ".join(dict.fromkeys(by_row[row["number"]]))])
    return make_xlsx({"Filas no importadas":[["Fila original",*headers],*rejected]})


def commit_import(parsed,create_catalogs=None,skip_rows=None,investment_snapshot=False):
    create_catalogs=create_catalogs or {}
    skip_rows=set(skip_rows or ())
    ids={}; transfer_pairs={}; imported=0
    for i,rec in enumerate(parsed):
        if rec["_row"] not in skip_rows and is_paired_transfer(rec["type"]): transfer_pairs.setdefault(rec["_related_raw"],[]).append((i,rec))
    with connect() as db:
        used_categories={rec["category"] for rec in parsed if rec["_row"] not in skip_rows}
        used_currencies={rec["currency"] for rec in parsed if rec["_row"] not in skip_rows}
        for kind in ("categories","currencies"):
            for raw_name in create_catalogs.get(kind,[]):
                name=str(raw_name).strip().upper() if kind=="currencies" else str(raw_name).strip()
                if name and name in (used_currencies if kind=="currencies" else used_categories): db.execute("INSERT OR IGNORE INTO catalog_items(kind,name) VALUES(?,?)",(kind,name))
        ordered=sorted(enumerate(parsed),key=lambda x:(x[1]["type"]!="Egreso",x[1]["_row"]))
        done_transfers=set()
        for index,rec in ordered:
            if rec["_row"] in skip_rows: continue
            if is_paired_transfer(rec["type"]):
                key=rec["_related_raw"]
                if key in done_transfers: continue
                done_transfers.add(key); pair=transfer_pairs[key]; prefix="IMP-FX-" if rec["type"].startswith("Cambio de moneda") else "IMP-TR-"; link=prefix+os.urandom(8).hex()
                for _,leg in pair:
                    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes) VALUES(?,?,?,?,?,?,?,?,?)",(leg["date"],leg["type"],leg["account_id"],leg["currency"],leg["category"],leg["description"],leg["amount"],link,leg["notes"]))
                    imported+=1
                continue
            target=rec.get("_target")
            related=""
            if target:
                related=str(target["existing"]) if "existing" in target else str(ids[target["row"]])
            if investment_snapshot and rec.get("investment_id"):
                db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes,investment_id) VALUES(?,?,?,?,?,?,?,?,?,?)",(rec["date"],rec["type"],rec["account_id"],rec["currency"],rec["category"],rec["description"],rec["amount"],related,rec["notes"],rec["investment_id"]))
            else:
                create_movement(db,rec,related=related)
            ids[index]=db.execute("SELECT last_insert_rowid()").fetchone()[0]
            imported+=1
    return imported


ENTITY_IMPORTS = {
    "Monedas": ("catalog_items", "currencies", ["name"], [("name","Nombre","text!")]),
    "Categorías": ("catalog_items", "categories", ["name"], [("name","Nombre","text!")]),
    "Referencias": ("catalog_items", "references", ["name"], [("name","Nombre","text!")]),
    "Tipos de cuenta": ("catalog_items", "account_types", ["name"], [("name","Nombre","text!")]),
    "Tipos de inversión": ("catalog_items", "investment_types", ["name"], [("name","Nombre","text!")]),
    "Cuentas": ("accounts", None, ["name"], [("name","Nombre","text!"),("institution","Institución","text"),("kind","Tipo","text"),("currency","Moneda","currency!"),("opening","Saldo inicial","signed"),("include_net_worth","Incluir en patrimonio","bool"),("financial_role","Uso financiero","text")]),
    "Presupuestos": ("budget_items", None, ["month","flow","category","reference","currency"], [("month","Mes","month!"),("flow","Flujo","text!"),("category","Categoría","text!"),("reference","Referencia","text"),("amount","Presupuesto","nonneg!"),("currency","Moneda","currency!")]),
    "Planes de ahorro": ("savings_plans", None, ["month"], [("month","Mes","month!"),("amount","Monto","nonneg!"),("currency","Moneda","currency!")]),
    "Objetivos": ("goals", None, ["name"], [("name","Objetivo","text!"),("target","Meta","positive!"),("currency","Moneda","currency!"),("due_date","Fecha objetivo","date"),("saved","Ahorro asignado","nonneg")]),
    "Fuentes de objetivos": ("goal_sources", None, ["goal_id","source_type","source_id"], [("goal_id","Objetivo","goal!"),("source_type","Tipo","text!"),("source_id","Fuente","source!")]),
    "Inversiones": ("investments", None, ["name","currency"], [("name","Instrumento","text!"),("kind","Tipo","text!"),("ticker","Ticker","text"),("broker","Broker","text"),("currency","Moneda","currency!"),("units","Unidades","nonneg"),("price","Precio","nonneg"),("price_date","Fecha valuación","date"),("manual_value","Valor manual","nonneg"),("principal","Capital","nonneg"),("term_days","Días","integer"),("annual_rate","Tasa anual","nonneg"),("start_date","Fecha inicio","date"),("maturity_date","Vencimiento","date"),("invested","Invertido","nonneg")]),
    "Valuaciones inversión": ("investment_valuations", None, ["investment_id","date","value","units","price","note"], [("investment_id","Instrumento","investment!"),("date","Fecha","date!"),("value","Valor","nonneg!"),("units","Unidades","nonneg"),("price","Precio","nonneg"),("note","Nota","text")]),
    "Operaciones inversión": ("investment_ops", None, ["investment_id","date","operation","amount","account_id"], [("investment_id","Instrumento","investment!"),("date","Fecha","date!"),("operation","Operación","text!"),("units","Unidades","nonneg"),("price","Precio","nonneg"),("amount","Importe","positive!"),("fee","Comisión","nonneg"),("account_id","Cuenta","account"),("notes","Notas","text")]),
}

def import_entity_sheet(sheets,data,commit=False):
    entity=data.get("entity"); spec=ENTITY_IMPORTS.get(entity)
    if not spec: raise ValueError("Elegí un tipo de dato válido.")
    table,kind,identity,fields=spec
    sheet=next((s for s in sheets if s["name"]==data.get("sheet")),None)
    if not sheet: raise ValueError("Elegí una hoja válida.")
    mapping=data.get("mapping") or {}; header=detect_header(sheet)["header_row"]
    try: mapping={key:int(value) for key,value in mapping.items() if value not in (None,"")}
    except (ValueError,TypeError): raise ValueError("Revisá las columnas seleccionadas.")
    for key,label,typ in fields:
        if typ.endswith("!") and key not in mapping: raise ValueError(f"Asigná una columna para {label}.")
    errors=[]; preview=[]; imported=0; duplicates=0; total=0
    with connect() as db:
        db.execute("SAVEPOINT entity_import")
        for row in sheet["rows"][header+1:]:
            cells=row["cells"]
            if not any(str(c).strip() for c in cells): continue
            total+=1; db.execute("SAVEPOINT entity_row")
            try:
                values={}
                for key,label,typ in fields:
                    index=mapping.get(key); raw=cells[index] if index is not None and 0<=index<len(cells) else ""
                    text=str(raw if raw is not None else "").strip(); required_field=typ.endswith("!"); typ=typ.rstrip("!")
                    if not text:
                        if required_field: raise ValueError(f"Falta {label}.")
                        if typ in ("nonneg","signed","integer"): values[key]=0
                        elif typ=="bool": values[key]=1
                        elif typ=="account": values[key]=None
                        else: values[key]=""
                        continue
                    if typ in ("nonneg","positive","signed","integer"):
                        try:
                            if isinstance(raw,(float,int)) or re.fullmatch(r"[+-]?\d+(?:\.\d+)?",text): value=float(raw)
                            elif text in ("0","0,00","0.00"): value=0
                            else: value=excel_amount(text)*( -1 if text.startswith("-") or text.startswith("(") else 1)
                        except (ValueError,TypeError,OverflowError): raise ValueError(f"{label} inválido.")
                        if not math.isfinite(value) or (typ!="signed" and value<0) or (typ=="positive" and value<=0): raise ValueError(f"{label} inválido.")
                        if typ=="integer" and value!=int(value): raise ValueError(f"{label} debe ser entero.")
                        values[key]=int(value) if typ=="integer" else value
                    elif typ=="date": values[key]=excel_date(raw)
                    elif typ=="month":
                        value=text[:7] if re.fullmatch(r"\d{4}-\d{2}(?:-\d{2})?",text) else excel_date(raw)[:7]
                        validate_month(value); values[key]=value
                    elif typ=="currency": values[key]=text.upper()
                    elif typ=="bool":
                        if normalize_text(text) not in ("1","0","si","no","true","false"): raise ValueError(f"{label} inválido.")
                        values[key]=int(normalize_text(text) in ("1","si","true"))
                    elif typ in ("account","investment","goal","source"):
                        if typ=="source":
                            values["source_type"]={"cuenta":"account","account":"account","inversion":"investment","investment":"investment"}.get(normalize_text(values.get("source_type","")))
                            if not values["source_type"]: raise ValueError("El tipo de fuente debe ser Cuenta o Inversión.")
                        ref_type=values["source_type"] if typ=="source" else typ
                        ref_table={"account":"accounts","investment":"investments","goal":"goals"}[ref_type]
                        matches=[r["id"] for r in db.execute(f"SELECT id,name FROM {ref_table}") if normalize_text(r["name"])==normalize_text(text)]
                        if len(matches)!=1: raise ValueError(f"{label} no coincide con un único registro existente.")
                        values[key]=matches[0]
                    else: values[key]=text
                if kind=="currencies": values["name"]=values["name"].upper()
                if table=="budget_items": values["flow"]=budget_flow(values["flow"])
                if kind: values["kind"]=kind
                where=" AND ".join(f"{key} IS ?" for key in identity)
                existing=db.execute(f"SELECT 1 FROM {table} WHERE {where}"+(" AND kind=?" if kind else "")+" LIMIT 1",tuple(values.get(k) for k in identity)+((kind,) if kind else ())).fetchone()
                if existing: duplicates+=1
                else:
                    if not kind:
                        if values.get("currency"): ensure_catalog(db,"currencies",values["currency"])
                        if table=="accounts" and values.get("kind"): ensure_catalog(db,"account_types",values["kind"])
                        if table=="investments" and values.get("kind"): ensure_catalog(db,"investment_types",values["kind"])
                        if table=="budget_items": ensure_catalog(db,"categories",values["category"])
                    cols=list(values); marks=",".join("?" for _ in cols)
                    db.execute(f"INSERT INTO {table}({chr(44).join(cols)}) VALUES({marks})",tuple(values[c] for c in cols))
                    if table=="investment_valuations":
                        inv=db.execute("SELECT * FROM investments WHERE id=?",(values["investment_id"],)).fetchone()
                        if values["date"]>str(inv["price_date"] or ""):
                            if investment_uses_units(inv["kind"]):
                                if not values["units"] or not values["price"]: raise ValueError("La valuación nueva requiere unidades y precio.")
                                db.execute("UPDATE investments SET units=?,price=?,price_date=? WHERE id=?",(values["units"],values["price"],values["date"],inv["id"]))
                            else:
                                db.execute("UPDATE investments SET manual_value=?,price_date=? WHERE id=?",(values["value"],values["date"],inv["id"]))
                    imported+=1
                if len(preview)<20: preview.append({"row":row["number"],"values":{k:v for k,v in values.items() if not kind or k!="kind"},"duplicate":bool(existing)})
                db.execute("RELEASE entity_row")
            except (ValueError,TypeError,OverflowError,sqlite3.IntegrityError) as exc:
                db.execute("ROLLBACK TO entity_row");db.execute("RELEASE entity_row")
                errors.append({"row":row["number"],"errors":[str(exc)]})
        if not commit: db.execute("ROLLBACK TO entity_import")
        db.execute("RELEASE entity_import")
    return {"total":total,"valid":imported,"imported":imported,"duplicates":duplicates,"errors":errors,"rows":preview}

def export_workbook():
    with connect() as db:
        sheets={
            "Movimientos":[["ID","Fecha","Tipo","Cuenta","Moneda","Categoría","Referencia","Monto","ID relacionado","Notas","Instrumento"]]+[[m["id"],m["date"],m["type"],m["account"],m["currency"],m["category"],m["description"],m["amount"],m["related_id"],m["notes"],m["investment"] or ""] for m in rows(db,"SELECT m.*,a.name account,i.name investment FROM movements m JOIN accounts a ON a.id=m.account_id LEFT JOIN investments i ON i.id=m.investment_id ORDER BY m.date,m.id")],
            "Cuentas":[["ID","Nombre","Institución","Tipo","Moneda","Saldo inicial","Incluir en patrimonio","Uso financiero"]]+[[a["id"],a["name"],a["institution"],a["kind"],a["currency"],a["opening"],a["include_net_worth"],a["financial_role"]] for a in rows(db,"SELECT * FROM accounts ORDER BY id")],
            "Presupuestos":[["ID","Mes","Flujo","Categoría","Referencia","Presupuesto","Moneda"]]+[[b["id"],b["month"],b["flow"],b["category"],b["reference"],b["amount"],b["currency"]] for b in rows(db,"SELECT * FROM budget_items ORDER BY month,flow,category,reference")],
            "Planes de ahorro":[["ID","Mes","Monto","Moneda"]]+[[p["id"],p["month"],p["amount"],p["currency"]] for p in rows(db,"SELECT * FROM savings_plans ORDER BY month")],
            "Objetivos":[["ID","Objetivo","Meta","Moneda","Fecha objetivo","Ahorro asignado"]]+[[g["id"],g["name"],g["target"],g["currency"],g["due_date"],g["saved"]] for g in rows(db,"SELECT * FROM goals ORDER BY id")],
            "Inversiones":[["ID","Instrumento","Tipo","Ticker","Broker","Moneda","Unidades","Precio","Fecha valuación","Valor manual","Capital","Días","Tasa anual","Fecha inicio","Vencimiento","Invertido"]]+[[i["id"],i["name"],i["kind"],i["ticker"],i["broker"],i["currency"],i["units"],i["price"],i["price_date"],i["manual_value"],i["principal"],i["term_days"],i["annual_rate"],i["start_date"],i["maturity_date"],i["invested"]] for i in rows(db,"SELECT * FROM investments ORDER BY id")],
            "Operaciones inversión":[["ID","Fecha","Instrumento","Operación","Unidades","Precio","Importe","Comisión","Cuenta","Notas"]]+[[o["id"],o["date"],o["instrument"],o["operation"],o["units"],o["price"],o["amount"],o["fee"],o["account"],o["notes"]] for o in rows(db,"SELECT o.*,i.name instrument,COALESCE(a.name,'') account FROM investment_ops o JOIN investments i ON i.id=o.investment_id LEFT JOIN accounts a ON a.id=o.account_id ORDER BY o.date,o.id")],
        }
        sheets["Valuaciones inversión"]=[["ID","Instrumento","Fecha","Valor","Unidades","Precio","Nota"]]+[[v["id"],v["instrument"],v["date"],v["value"],v["units"],v["price"],v["note"]] for v in rows(db,"SELECT v.*,i.name instrument FROM investment_valuations v JOIN investments i ON i.id=v.investment_id ORDER BY v.date,v.id")]
        sheets["Fuentes de objetivos"]=[["Objetivo","Tipo","Fuente"]]+[[s["goal"],"Cuenta" if s["source_type"]=="account" else "Inversión",s["source"]] for s in rows(db,"SELECT g.name goal,s.source_type,CASE WHEN s.source_type='account' THEN a.name ELSE i.name END source FROM goal_sources s JOIN goals g ON g.id=s.goal_id LEFT JOIN accounts a ON s.source_type='account' AND a.id=s.source_id LEFT JOIN investments i ON s.source_type='investment' AND i.id=s.source_id WHERE (s.source_type='account' AND a.id IS NOT NULL) OR (s.source_type='investment' AND i.id IS NOT NULL) ORDER BY g.name")]
        for kind,title in (("currencies","Monedas"),("categories","Categorías"),("references","Referencias"),("account_types","Tipos de cuenta"),("investment_types","Tipos de inversión")):
            sheets[title]=[["ID","Nombre"]]+[[x["id"],x["name"]] for x in rows(db,"SELECT id,name FROM catalog_items WHERE kind=? ORDER BY name",(kind,))]
    return make_xlsx(sheets)


def make_xlsx(sheets):
    main="http://schemas.openxmlformats.org/spreadsheetml/2006/main"; rel="http://schemas.openxmlformats.org/officeDocument/2006/relationships"; pkg="http://schemas.openxmlformats.org/package/2006/relationships"; ct="http://schemas.openxmlformats.org/package/2006/content-types"
    ET.register_namespace("",main); ET.register_namespace("r",rel)
    files={}
    rootrels=ET.Element("Relationships",xmlns=pkg); ET.SubElement(rootrels,"Relationship",Id="rId1",Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument",Target="xl/workbook.xml"); files["_rels/.rels"]=ET.tostring(rootrels,encoding="utf-8",xml_declaration=True)
    wb=ET.Element("{%s}workbook"%main); sheetlist=ET.SubElement(wb,"{%s}sheets"%main)
    relroot=ET.Element("Relationships",xmlns=pkg); types=ET.Element("Types",xmlns=ct); ET.SubElement(types,"Default",Extension="rels",ContentType="application/vnd.openxmlformats-package.relationships+xml"); ET.SubElement(types,"Default",Extension="xml",ContentType="application/xml"); ET.SubElement(types,"Override",PartName="/xl/workbook.xml",ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml")
    for i,(name,table) in enumerate(sheets.items(),1):
        ET.SubElement(sheetlist,"{%s}sheet"%main,name=name,sheetId=str(i),**{"{%s}id"%rel:f"rId{i}"}); ET.SubElement(relroot,"Relationship",Id=f"rId{i}",Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet",Target=f"worksheets/sheet{i}.xml"); ET.SubElement(types,"Override",PartName=f"/xl/worksheets/sheet{i}.xml",ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml")
        ws=ET.Element("{%s}worksheet"%main); sheetdata=ET.SubElement(ws,"{%s}sheetData"%main)
        for rn,row in enumerate(table,1):
            rowel=ET.SubElement(sheetdata,"{%s}row"%main,r=str(rn))
            for ci,value in enumerate(row):
                if value is None: continue
                col=""; n=ci+1
                while n: n,rem=divmod(n-1,26); col=chr(65+rem)+col
                cell=ET.SubElement(rowel,"{%s}c"%main,r=f"{col}{rn}")
                if isinstance(value,(int,float)) and not isinstance(value,bool): ET.SubElement(cell,"{%s}v"%main).text=str(value)
                else:
                    cell.set("t","inlineStr"); inline=ET.SubElement(cell,"{%s}is"%main); txt=ET.SubElement(inline,"{%s}t"%main); txt.text=str(value)
        files[f"xl/worksheets/sheet{i}.xml"]=ET.tostring(ws,encoding="utf-8",xml_declaration=True)
    files["xl/workbook.xml"]=ET.tostring(wb,encoding="utf-8",xml_declaration=True); files["xl/_rels/workbook.xml.rels"]=ET.tostring(relroot,encoding="utf-8",xml_declaration=True); files["[Content_Types].xml"]=ET.tostring(types,encoding="utf-8",xml_declaration=True)
    output=io.BytesIO()
    with zipfile.ZipFile(output,"w",zipfile.ZIP_DEFLATED) as archive:
        for name,content in files.items(): archive.writestr(name,content)
    return output.getvalue()


def required(data, key):
    value = str(data.get(key, "")).strip()
    if not value:
        raise ValueError(f"El campo {key} es obligatorio.")
    return value

def validate_optional_date(value,label):
    if value in (None,""): return ""
    try: return datetime.strptime(str(value),"%Y-%m-%d").date().isoformat()
    except (ValueError,TypeError): raise ValueError(f"La fecha de {label} no es válida.")

def normalize_label(value):
    return "".join(char for char in unicodedata.normalize("NFD",str(value or "").casefold().strip()) if unicodedata.category(char)!="Mn")


def validate_month(value):
    text=str(value or "")
    try: date.fromisoformat(text+"-01")
    except ValueError: raise ValueError("El mes debe tener formato AAAA-MM.")
    if len(text)!=7: raise ValueError("El mes debe tener formato AAAA-MM.")
    return text


def account_financial_role(value):
    role=str(value or "General").strip()
    if role=="Inversión": role="General"
    if role not in ("General","Ahorro"): raise ValueError("Elegí un uso válido para la cuenta.")
    return role

def budget_flow(value):
    flow=str(value or "Gasto").strip()
    if flow not in ("Gasto","Ingreso"): raise ValueError("Elegí si esta partida planifica un gasto o un ingreso.")
    return flow

def save_goal_sources(db,goal_id,data):
    db.execute("DELETE FROM goal_sources WHERE goal_id=?",(goal_id,))
    currency=data.get("currency","ARS")
    for item in data.get("sources",[]):
        source_type=str(item.get("type",""));source_id=int(item.get("id",0))
        if source_type=="account": row=db.execute("SELECT currency FROM accounts WHERE id=?",(source_id,)).fetchone()
        elif source_type=="investment": row=db.execute("SELECT currency FROM investments WHERE id=?",(source_id,)).fetchone()
        else: raise ValueError("Fuente de ahorro inválida.")
        if not row or row["currency"]!=currency: raise ValueError("Cada fuente debe existir y usar la misma moneda que la meta.")
        db.execute("INSERT INTO goal_sources(goal_id,source_type,source_id) VALUES(?,?,?)",(goal_id,source_type,source_id))


def ensure_catalog(db,kind,name):
    if not db.execute("SELECT 1 FROM catalog_items WHERE kind=? AND name=?",(kind,name)).fetchone():
        raise ValueError("Elegí un valor existente en Configuración.")


def update_movement(db,movement_id,data):
    current=db.execute("SELECT * FROM movements WHERE id=?",(movement_id,)).fetchone()
    if not current: raise ValueError("No se encontró el movimiento.")
    account_id=int(data.get("account_id",current["account_id"]))
    account=db.execute("SELECT id,currency FROM accounts WHERE id=?",(account_id,)).fetchone()
    if not account: raise ValueError("Elegí una cuenta válida.")
    movement_date=str(data.get("date",current["date"]))
    try: date.fromisoformat(movement_date)
    except ValueError: raise ValueError("La fecha del movimiento no es válida.")
    amount=number(data.get("amount",current["amount"]),"monto")
    description=str(data.get("description",current["description"])).strip()
    if not description: raise ValueError("La descripción es obligatoria.")
    notes=str(data.get("notes",current["notes"]))
    currency=data.get("currency",current["currency"])
    ensure_catalog(db,"currencies",currency)
    if account["currency"]!=currency: raise ValueError("La moneda debe coincidir con la moneda base de la cuenta.")
    if is_paired_transfer(current["type"]):
        counterpart=db.execute("SELECT * FROM movements WHERE related_id=? AND id<>? AND (type LIKE 'Transferencia%' OR type LIKE 'Cambio de moneda%')",(current["related_id"],movement_id)).fetchall()
        if len(counterpart)!=1: raise ValueError("No se encontró la segunda parte de esta operación vinculada.")
        other=counterpart[0]
        other_account=db.execute("SELECT currency FROM accounts WHERE id=?",(other["account_id"],)).fetchone()
        category=str(data.get("category",current["category"]))
        ensure_catalog(db,"categories",category)
        if current["type"].startswith("Cambio de moneda"):
            expected="Cambio de moneda +" if current["type"]=="Cambio de moneda -" else "Cambio de moneda -"
            if other["type"]!=expected or not other_account or other["account_id"]==account_id or other_account["currency"]==currency:
                raise ValueError("El cambio debe mantener dos cuentas distintas y monedas diferentes.")
            if current["type"]=="Cambio de moneda -":
                notes=exchange_notes(notes,currency,other_account["currency"],amount,other["amount"])
            else:
                notes=exchange_notes(notes,other_account["currency"],currency,other["amount"],amount)
            db.execute("UPDATE movements SET date=?,account_id=?,currency=?,category=?,description=?,amount=?,notes=? WHERE id=?",(movement_date,account_id,currency,category,description,amount,notes,movement_id))
            db.execute("UPDATE movements SET date=?,category=?,description=?,notes=? WHERE id=?",(movement_date,category,description,notes,other["id"]))
            return
        if not other_account or other["type"] not in ("Transferencia +","Transferencia -") or other["account_id"]==account_id or other_account["currency"]!=currency:
            raise ValueError("La transferencia debe conservar dos cuentas distintas con la misma moneda.")
        db.execute("UPDATE movements SET date=?,account_id=?,currency=?,category=?,description=?,amount=?,notes=? WHERE id=?",(movement_date,account_id,currency,category,description,amount,notes,movement_id))
        db.execute("UPDATE movements SET date=?,category=?,description=?,amount=?,notes=? WHERE id=?",(movement_date,category,description,amount,notes,other["id"]))
        return
    kind=str(data.get("type",current["type"]))
    if kind not in TYPES or is_paired_transfer(kind): raise ValueError("Tipo de movimiento inválido.")
    linked=db.execute("SELECT 1 FROM movements WHERE related_id=? LIMIT 1",(str(movement_id),)).fetchone()
    rule=db.execute("SELECT target_type,enabled,required FROM movement_link_rules WHERE movement_type=?",(kind,)).fetchone()
    relation_target=db.execute("SELECT target_type FROM movement_link_rules WHERE movement_type='Reintegro'").fetchone()
    if linked and (not relation_target or kind!=relation_target["target_type"]): raise ValueError("Otro movimiento está relacionado con este egreso; no se puede cambiar su tipo.")
    category=str(data.get("category",current["category"]))
    ensure_catalog(db,"categories",category)
    related_id=str(data.get("related_id",current["related_id"])).strip()
    if kind=="Reintegro" and rule and rule["enabled"]:
        if not related_id and rule["required"]: raise ValueError("Seleccioná el egreso relacionado.")
        if related_id:
            if not related_id.isdigit(): raise ValueError("Seleccioná un movimiento de la lista.")
            expense=db.execute("SELECT id,type,currency FROM movements WHERE id=?",(int(related_id),)).fetchone()
            if not expense or expense["type"]!=rule["target_type"]: raise ValueError("El reintegro debe vincularse a un egreso existente.")
            if expense["currency"]!=currency: raise ValueError("El egreso y el reintegro deben usar la misma moneda.")
    elif kind=="Reintegro" and related_id!=current["related_id"]:
        raise ValueError("El selector de vínculos está desactivado en Configuración.")
    else:
        related_id=""
    new_investment_id=data.get("investment_id") if kind in ("Invertir","Retirar inversión") else None
    if kind in ("Invertir","Retirar inversión"):
        if not new_investment_id: raise ValueError("Elegí un instrumento de inversión.")
        target=db.execute("SELECT id,currency FROM investments WHERE id=?",(int(new_investment_id),)).fetchone()
        if not target or target["currency"]!=currency: raise ValueError("Elegí un instrumento en la misma moneda de la cuenta.")
    old_id=current["investment_id"]
    if old_id or new_investment_id:
        old_delta=(float(current["amount"]) if current["type"]=="Invertir" else -float(current["amount"])) if old_id else 0
        new_delta=(amount if kind=="Invertir" else -amount) if new_investment_id else 0
        if old_id==new_investment_id and old_id:
            adjust_investment_by_cash(db,int(old_id),new_delta-old_delta,movement_date,"Movimiento editado")
        else:
            if old_id: adjust_investment_by_cash(db,int(old_id),-old_delta,movement_date,"Movimiento editado")
            if new_investment_id: adjust_investment_by_cash(db,int(new_investment_id),new_delta,movement_date,"Movimiento editado")
    db.execute("UPDATE movements SET date=?,type=?,account_id=?,currency=?,category=?,description=?,amount=?,related_id=?,notes=?,investment_id=? WHERE id=?",(movement_date,kind,account_id,currency,category,description,amount,related_id,notes,new_investment_id,movement_id))


def number(value, label, allow_zero=False, allow_negative=False):
    try: n=float(str(value).replace(",","."))
    except (TypeError,ValueError): raise ValueError(f"Ingresá un {label} válido.")
    if not math.isfinite(n) or (not allow_negative and (n < 0 if allow_zero else n <= 0)): raise ValueError(f"El {label} debe ser {'un número válido' if allow_negative else 'cero o mayor' if allow_zero else 'mayor que cero'}.")
    return n


def create_movement(db, data, related=""):
    kind=required(data,"type")
    if kind not in TYPES or is_paired_transfer(kind): raise ValueError("Tipo de movimiento inválido.")
    account=int(data.get("account_id",0)); acct=db.execute("SELECT id,currency FROM accounts WHERE id=?",(account,)).fetchone()
    if not acct: raise ValueError("Elegí una cuenta válida.")
    if acct["currency"] != data.get("currency","ARS"): raise ValueError("La moneda debe coincidir con la moneda base de la cuenta.")
    ensure_catalog(db,"currencies",data.get("currency","ARS")); ensure_catalog(db,"categories",data.get("category") or "Sin categoría")
    related_id=related or str(data.get("related_id","")).strip()
    rule=db.execute("SELECT target_type,enabled,required FROM movement_link_rules WHERE movement_type=?",(kind,)).fetchone()
    if rule and rule["enabled"]:
        if not related_id and rule["required"]: raise ValueError("Seleccioná el movimiento original para este reintegro.")
        if related_id:
            if not related_id.isdigit(): raise ValueError("Seleccioná un movimiento de la lista.")
            original=db.execute("SELECT id,type,currency FROM movements WHERE id=?",(int(related_id),)).fetchone()
            if not original or original["type"]!=rule["target_type"]: raise ValueError("El reintegro debe vincularse a un egreso existente.")
            if original["currency"]!=data.get("currency","ARS"): raise ValueError("El egreso y el reintegro deben usar la misma moneda.")
    elif related_id:
        raise ValueError("Este tipo de movimiento no admite vínculos configurados.")
    amount=number(data.get("amount"),"monto")
    try: datetime.strptime(data.get("date",date.today().isoformat()),"%Y-%m-%d")
    except (ValueError,TypeError): raise ValueError("La fecha del movimiento no es válida.")
    investment_id=data.get("investment_id")
    if kind in ("Invertir","Retirar inversión"):
        if not investment_id: raise ValueError("Elegí un instrumento de inversión.")
        instrument=db.execute("SELECT * FROM investments WHERE id=?",(int(investment_id),)).fetchone()
        if not instrument: raise ValueError("Elegí un instrumento válido.")
        if instrument["currency"]!=data.get("currency","ARS"): raise ValueError("La moneda del instrumento y de la cuenta debe coincidir.")
        current_value=investment_value(instrument)
        if kind=="Retirar inversión" and amount>current_value: raise ValueError("El retiro supera el valor actual del instrumento.")
    else: investment_id=None
    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes,investment_id) VALUES(?,?,?,?,?,?,?,?,?,?)", (data.get("date",date.today().isoformat()),kind,account,data.get("currency","ARS"),data.get("category") or "Sin categoría",required(data,"description"),amount,related_id,data.get("notes",""),investment_id))
    if investment_id:
        delta=amount if kind=="Invertir" else -amount
        if investment_uses_units(instrument["kind"]):
            if not instrument["price"]: raise ValueError("Actualizá el precio del instrumento antes de invertir.")
            units=max(0,float(instrument["units"])+delta/float(instrument["price"]))
            value=round(units*float(instrument["price"]),2);price=float(instrument["price"])
            db.execute("UPDATE investments SET units=?,invested=MAX(0,invested+?),price_date=? WHERE id=?",(units,delta,data.get("date",date.today().isoformat()),investment_id))
        else:
            value=max(0,float(instrument["manual_value"])+delta);units=0;price=0
            db.execute("UPDATE investments SET manual_value=?,invested=MAX(0,invested+?),price_date=? WHERE id=?",(value,delta,data.get("date",date.today().isoformat()),investment_id))
        db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) VALUES(?,?,?,?,?,?)",(investment_id,data.get("date",date.today().isoformat()),value,units,price,"Movimiento: "+kind))


def transfer(db, data):
    amount=number(data.get("amount"),"monto")
    ensure_catalog(db,"currencies",data.get("currency","ARS"))
    source=int(data.get("source_id",0)); destination=int(data.get("destination_id",0))
    if source==destination: raise ValueError("Las cuentas de origen y destino deben ser distintas.")
    for account in (source,destination):
        if not db.execute("SELECT 1 FROM accounts WHERE id=?",(account,)).fetchone(): raise ValueError("Elegí cuentas válidas.")
    currencies=[r[0] for r in db.execute("SELECT currency FROM accounts WHERE id IN (?,?) ORDER BY id",(source,destination)).fetchall()]
    if currencies[0] != currencies[1] or currencies[0] != data.get("currency","ARS"): raise ValueError("Una transferencia debe usar cuentas con la misma moneda.")
    link="TR-"+date.today().strftime("%Y%m%d")+"-"+str(abs(hash((source,destination,amount,os.urandom(8)))))
    movement_date=str(data.get("date",date.today().isoformat()))
    try: datetime.strptime(movement_date,"%Y-%m-%d")
    except (ValueError,TypeError): raise ValueError("La fecha de la transferencia no es válida.")
    common=(movement_date,data.get("currency","ARS"),required(data,"description"),amount,link,data.get("notes",""))
    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes) VALUES(?, 'Transferencia -', ?, ?, 'Transferencia', ?, ?, ?, ?)",(common[0],source,common[1],common[2],amount,link,common[5]))
    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes) VALUES(?, 'Transferencia +', ?, ?, 'Transferencia', ?, ?, ?, ?)",(common[0],destination,common[1],common[2],amount,link,common[5]))


def currency_exchange(db,data):
    source=int(data.get("source_id",0)); destination=int(data.get("destination_id",0))
    if source==destination: raise ValueError("Las cuentas de origen y destino deben ser distintas.")
    accounts={a["id"]:a for a in rows(db,"SELECT id,currency FROM accounts WHERE id IN (?,?)",(source,destination))}
    if source not in accounts or destination not in accounts: raise ValueError("Elegí dos cuentas válidas.")
    source_currency=accounts[source]["currency"]; destination_currency=accounts[destination]["currency"]
    if source_currency==destination_currency: raise ValueError("El cambio de moneda requiere cuentas con monedas distintas. Para mover fondos en la misma moneda, usá Transferencia.")
    ensure_catalog(db,"currencies",source_currency); ensure_catalog(db,"currencies",destination_currency)
    source_amount=number(data.get("source_amount"),"monto entregado")
    destination_amount=number(data.get("destination_amount"),"monto recibido")
    movement_date=str(data.get("date",date.today().isoformat()))
    try: date.fromisoformat(movement_date)
    except ValueError: raise ValueError("La fecha del cambio no es válida.")
    description=required(data,"description")
    ensure_catalog(db,"categories","Transferencia")
    user_notes=str(data.get("notes","")).strip()
    notes=exchange_notes(user_notes,source_currency,destination_currency,source_amount,destination_amount)
    link="FX-"+date.today().strftime("%Y%m%d")+"-"+os.urandom(8).hex()
    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes) VALUES(?,?,?,?,?,?,?,?,?)",(movement_date,"Cambio de moneda -",source,source_currency,"Transferencia",description,source_amount,link,notes))
    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes) VALUES(?,?,?,?,?,?,?,?,?)",(movement_date,"Cambio de moneda +",destination,destination_currency,"Transferencia",description,destination_amount,link,notes))


def exchange_notes(user_notes,source_currency,destination_currency,source_amount,destination_amount):
    note=str(user_notes or "").strip()
    for marker in (" · Tipo implícito:","Tipo implícito:"):
        if marker in note:
            note=note.split(marker,1)[0].strip()
            break
    rate_value=f"{source_amount/destination_amount:.8f}".rstrip("0").rstrip(".")
    rate_text=f"Tipo implícito: 1 {destination_currency} = {rate_value} {source_currency}"
    return f"{note} · {rate_text}" if note else rate_text


def adjust_account(db,account_id,data):
    account=db.execute("SELECT * FROM accounts WHERE id=?",(account_id,)).fetchone()
    if not account: raise ValueError("No se encontró la cuenta que querés ajustar.")
    target=number(data.get("balance"),"saldo real",allow_zero=True,allow_negative=True)
    current=account["opening"]+sum(signed(m["type"],m["amount"]) for m in rows(db,"SELECT type,amount FROM movements WHERE account_id=?",(account_id,)))
    difference=round(target-current,2)
    if abs(difference)<0.005: return
    ensure_catalog(db,"categories","Sin categoría")
    movement_type="Ajuste +" if difference>0 else "Ajuste -"
    db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,related_id,notes) VALUES(?,?,?,?,?,?,?,?,?)",(date.today().isoformat(),movement_type,account_id,account["currency"],"Sin categoría",required(data,"description"),abs(difference),"",data.get("notes","")))


def investment_uses_units(kind):
    text=normalize_text(kind)
    return any(word in text for word in ("etf","accion","cedear","bono","cripto","stock"))


def investment_value(inv):
    return round(inv["units"]*inv["price"],2) if investment_uses_units(inv["kind"]) else round(inv["manual_value"],2)

def adjust_investment_by_cash(db,investment_id,delta,when,note):
    inv=db.execute("SELECT * FROM investments WHERE id=?",(investment_id,)).fetchone()
    if not inv: raise ValueError("No se encontró el instrumento asociado.")
    if investment_uses_units(inv["kind"]):
        if not inv["price"]: raise ValueError("Actualizá el precio del instrumento antes de registrar el movimiento.")
        units=max(0,float(inv["units"])+delta/float(inv["price"]));value=round(units*float(inv["price"]),2);price=float(inv["price"])
        db.execute("UPDATE investments SET units=?,invested=MAX(0,invested+?),price_date=? WHERE id=?",(units,delta,when,investment_id))
    else:
        value=max(0,float(inv["manual_value"])+delta);units=0;price=0
        db.execute("UPDATE investments SET manual_value=?,invested=MAX(0,invested+?),price_date=? WHERE id=?",(value,delta,when,investment_id))
    db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) VALUES(?,?,?,?,?,?)",(investment_id,when,value,units,price,note))


def create_investment(db,data):
    name=required(data,"name"); kind=required(data,"kind"); currency=data.get("currency","ARS"); valuation_date=data.get("price_date") or data.get("date") or date.today().isoformat()
    date.fromisoformat(valuation_date); ensure_catalog(db,"investment_types",kind);ensure_catalog(db,"currencies",currency)
    units=number(data.get("units",0),"unidades",allow_zero=True) if investment_uses_units(kind) else 0
    price=number(data.get("price",0),"precio",allow_zero=True) if investment_uses_units(kind) else 0
    value=round(units*price,2) if investment_uses_units(kind) else number(data.get("value",0),"monto actual",allow_zero=True)
    fixed="plazo" in normalize_text(kind)
    principal=number(data.get("principal",0),"monto invertido",allow_zero=True) if fixed else value
    days=int(number(data.get("term_days",0),"cantidad de días",allow_zero=True)) if "plazo" in normalize_text(kind) else 0
    rate=number(data.get("annual_rate",0),"tasa anual",allow_zero=True)
    start=str(data.get("start_date") or valuation_date); maturity=str(data.get("maturity_date") or "")
    if start: date.fromisoformat(start)
    if maturity: date.fromisoformat(maturity)
    if days and not maturity: maturity=(date.fromisoformat(start)+timedelta(days=days)).isoformat()
    contribution=principal if fixed else value
    if contribution>0:
        try: account_id=int(data.get("account_id",0))
        except (TypeError,ValueError): account_id=0
        account=db.execute("SELECT id,currency FROM accounts WHERE id=?",(account_id,)).fetchone()
        if not account: raise ValueError("Elegí la cuenta de origen para registrar el monto invertido.")
        if account["currency"]!=currency: raise ValueError("La cuenta de origen debe usar la misma moneda que la inversión.")
        if investment_uses_units(kind) and price<=0: raise ValueError("Indicá un precio por unidad mayor que cero para registrar la inversión.")
    # Start with no cash-backed value. The initial investment is recorded through
    # the same ledger operation as any later deposit, avoiding a duplicated balance.
    db.execute("INSERT INTO investments(name,kind,ticker,broker,currency,units,price,price_date,manual_value,principal,term_days,annual_rate,start_date,maturity_date,invested) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",(name,kind,data.get("ticker","") if investment_uses_units(kind) else "",data.get("broker",""),currency,0,price,valuation_date,0,principal,days,rate,start,maturity,0))
    inv_id=db.execute("SELECT last_insert_rowid()").fetchone()[0]
    if contribution>0:
        create_movement(db,{"date":valuation_date,"type":"Invertir","account_id":account_id,"currency":currency,"category":"Inversiones","description":f"Inversión inicial: {name}","amount":contribution,"investment_id":inv_id})
        if fixed and value!=contribution:
            db.execute("UPDATE investments SET manual_value=? WHERE id=?",(value,inv_id))
            db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) VALUES(?,?,?,?,?,?)",(inv_id,valuation_date,value,0,0,"Valuación inicial"))
    else:
        # Zero initial capital is allowed and does not require a cash account.
        if not investment_uses_units(kind) and value:
            db.execute("UPDATE investments SET manual_value=? WHERE id=?",(value,inv_id))
        db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) VALUES(?,?,?,?,?,?)",(inv_id,valuation_date,value,0,price,"Valuación inicial"))


def update_investment_valuation(db,investment_id,data):
    inv=db.execute("SELECT * FROM investments WHERE id=?",(investment_id,)).fetchone()
    if not inv: raise ValueError("No se encontró la inversión.")
    valuation_date=str(data.get("date") or date.today().isoformat());date.fromisoformat(valuation_date)
    previous=db.execute("SELECT value FROM investment_valuations WHERE investment_id=? ORDER BY date DESC,id DESC LIMIT 1",(investment_id,)).fetchone()
    old_value=float(previous["value"] if previous else investment_value(inv))
    if investment_uses_units(inv["kind"]):
        units=number(data.get("units",inv["units"]),"unidades",allow_zero=True);price=number(data.get("price",inv["price"]),"precio",allow_zero=True);value=round(units*price,2)
        db.execute("UPDATE investments SET units=?,price=?,price_date=? WHERE id=?",(units,price,valuation_date,investment_id))
    else:
        value=number(data.get("value"),"monto actualizado",allow_zero=True)
        db.execute("UPDATE investments SET manual_value=?,price_date=? WHERE id=?",(value,valuation_date,investment_id))
    delta=round(value-old_value,2);percent=(delta/old_value*100) if old_value else None
    db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) VALUES(?,?,?,?,?,?)",(investment_id,valuation_date,value,units if investment_uses_units(inv["kind"]) else 0,price if investment_uses_units(inv["kind"]) else 0,str(data.get("notes","")).strip()))
    return {"previous_value":old_value,"value":value,"difference":delta,"percent":percent}


def update_investment(db,investment_id,data):
    inv=db.execute("SELECT * FROM investments WHERE id=?",(investment_id,)).fetchone()
    if not inv: raise ValueError("No se encontró la inversión.")
    kind=inv["kind"]; currency=data.get("currency",inv["currency"])
    if currency!=inv["currency"] and db.execute("SELECT 1 FROM investment_valuations WHERE investment_id=? LIMIT 1",(investment_id,)).fetchone():
        raise ValueError("No se puede cambiar la moneda después de registrar valuaciones; eso alteraría la lectura del historial.")
    ensure_catalog(db,"currencies",currency)
    ticker=str(data.get("ticker",inv["ticker"])).strip() if investment_uses_units(kind) else inv["ticker"]
    principal=number(data.get("principal",inv["principal"]),"monto invertido",allow_zero=True) if "plazo" in normalize_text(kind) else inv["principal"]
    term_days=int(number(data.get("term_days",inv["term_days"]),"cantidad de días",allow_zero=True)) if "plazo" in normalize_text(kind) else inv["term_days"]
    annual_rate=number(data.get("annual_rate",inv["annual_rate"]),"tasa anual",allow_zero=True) if "plazo" in normalize_text(kind) else inv["annual_rate"]
    start_date=str(data.get("start_date",inv["start_date"]))
    if start_date: date.fromisoformat(start_date)
    maturity=str(data.get("maturity_date",inv["maturity_date"]))
    if term_days and start_date: maturity=(date.fromisoformat(start_date)+timedelta(days=term_days)).isoformat()
    elif maturity: date.fromisoformat(maturity)
    basis=principal if "plazo" in normalize_text(kind) else inv["invested"]
    db.execute("UPDATE investments SET name=?,ticker=?,broker=?,currency=?,principal=?,term_days=?,annual_rate=?,start_date=?,maturity_date=?,invested=? WHERE id=?",(required(data,"name"),ticker,str(data.get("broker",inv["broker"])).strip(),currency,principal,term_days,annual_rate,start_date,maturity,basis,investment_id))


def create_investment_op(db, data):
    inv_id=int(data.get("investment_id",0)); inv=db.execute("SELECT * FROM investments WHERE id=?",(inv_id,)).fetchone()
    try: datetime.strptime(str(data.get("date",date.today().isoformat())),"%Y-%m-%d")
    except (ValueError,TypeError): raise ValueError("La fecha de la operación no es válida.")
    if not inv: raise ValueError("Elegí una inversión válida.")
    op=required(data,"operation"); valid={"Compra/suscripción","Venta/rescate","Dividendo/distribución","Comisión","Ajuste"}
    if op not in valid: raise ValueError("Tipo de operación de inversión inválido.")
    units=number(data.get("units",0),"unidades",allow_zero=True); price=number(data.get("price",0),"precio",allow_zero=True); amount=number(data.get("amount"),"importe"); fee=number(data.get("fee",0),"comisión",allow_zero=True)
    account_id=int(data.get("account_id",0) or 0) or None
    if account_id:
        account=db.execute("SELECT currency FROM accounts WHERE id=?",(account_id,)).fetchone()
        if not account: raise ValueError("Elegí una cuenta válida.")
        if account["currency"] != inv["currency"]: raise ValueError("La cuenta y el instrumento deben usar la misma moneda.")
    if op=="Venta/rescate" and units>inv["units"]: raise ValueError("La cantidad vendida supera las unidades disponibles.")
    if not account_id: raise ValueError("Elegí la cuenta que recibe o aporta el dinero.")
    before={k:inv[k] for k in ("units","price","price_date","manual_value","principal","term_days","annual_rate","start_date","maturity_date","invested")}
    op_cursor=db.execute("INSERT INTO investment_ops(date,investment_id,operation,units,price,amount,fee,account_id,notes,before_state) VALUES(?,?,?,?,?,?,?,?,?,?)",(data.get("date",date.today().isoformat()),inv_id,op,units,price,amount,fee,account_id,data.get("notes",""),json.dumps(before)))
    delta=units if op=="Compra/suscripción" else -units if op=="Venta/rescate" else 0
    basis=float(inv["invested"] or 0)
    if op in ("Compra/suscripción","Comisión"): basis+=amount+fee
    elif op=="Venta/rescate": basis=max(0,basis-(basis*units/inv["units"] if inv["units"] else min(basis,amount)))
    fixed="plazo" in normalize_text(inv["kind"])
    if op=="Venta/rescate" and not investment_uses_units(inv["kind"]) and amount>float(inv["manual_value"] or 0): raise ValueError("El importe del rescate supera el valor actual del instrumento.")
    term_days=int(number(data.get("term_days",inv["term_days"] or 0),"plazo",allow_zero=True)) if fixed else inv["term_days"]
    maturity=(date.fromisoformat(data.get("date",date.today().isoformat()))+timedelta(days=term_days)).isoformat() if fixed and term_days else inv["maturity_date"]
    if investment_uses_units(inv["kind"]):
        value=max(0,(float(inv["units"] or 0)+delta)*(price or float(inv["price"] or 0)))
        db.execute("UPDATE investments SET units=MAX(0,units+?),price=CASE WHEN ?>0 THEN ? ELSE price END,price_date=?,invested=? WHERE id=?",(delta,price,price,data.get("date",date.today().isoformat()),basis,inv_id))
    else:
        value=max(0,float(inv["manual_value"] or 0)+(amount if op in ("Compra/suscripción","Ajuste") else -amount if op=="Venta/rescate" else 0))
        db.execute("UPDATE investments SET manual_value=?,principal=CASE WHEN ? THEN ? ELSE principal END,term_days=?,annual_rate=?,maturity_date=?,price_date=?,invested=? WHERE id=?",(value,int(fixed),basis,term_days,float(data.get("annual_rate",inv["annual_rate"]) or 0) if fixed else inv["annual_rate"],maturity,data.get("date",date.today().isoformat()),basis,inv_id))
    if fixed and investment_uses_units(inv["kind"]):
        db.execute("UPDATE investments SET term_days=?,annual_rate=?,maturity_date=? WHERE id=?",(term_days,float(data.get("annual_rate",inv["annual_rate"]) or 0),maturity,inv_id))
    valuation_cursor=db.execute("INSERT INTO investment_valuations(investment_id,date,value,units,price,note) VALUES(?,?,?,?,?,?)",(inv_id,data.get("date",date.today().isoformat()),value,float(inv["units"] or 0)+delta if investment_uses_units(inv["kind"]) else 0,price if investment_uses_units(inv["kind"]) else 0,op))
    movement_id=None
    if account_id and op in ("Compra/suscripción","Venta/rescate","Dividendo/distribución","Comisión"):
        typ={"Compra/suscripción":"Ajuste -","Venta/rescate":"Ajuste +","Dividendo/distribución":"Rendimiento","Comisión":"Egreso"}[op]
        amt=amount+fee if op in ("Compra/suscripción","Comisión") else amount-fee if op=="Venta/rescate" else amount
        if amt<=0: raise ValueError("El importe neto debe ser mayor que cero.")
        movement_id=db.execute("INSERT INTO movements(date,type,account_id,currency,category,description,amount,notes) VALUES(?,?,?,?,?,?,?,?)",(data.get("date",date.today().isoformat()),typ,account_id,inv["currency"],"Inversiones",f"{op}: {inv['name']}",amt,data.get("notes",""))).lastrowid
    db.execute("UPDATE investment_ops SET valuation_id=?,movement_id=? WHERE id=?",(valuation_cursor.lastrowid,movement_id,op_cursor.lastrowid))

def reverse_latest_investment_op(db,op_id):
    op=db.execute("SELECT * FROM investment_ops WHERE id=?",(op_id,)).fetchone()
    if not op: raise ValueError("No se encontró la operación.")
    latest=db.execute("SELECT id FROM investment_ops WHERE investment_id=? ORDER BY id DESC LIMIT 1",(op["investment_id"],)).fetchone()
    if not latest or latest["id"]!=op_id: raise ValueError("Solo podés corregir la última operación del instrumento para conservar el historial coherente.")
    if not op["before_state"]: raise ValueError("Esta operación antigua no tiene datos suficientes para revertirse automáticamente.")
    before=json.loads(op["before_state"])
    db.execute("UPDATE investments SET units=?,price=?,price_date=?,manual_value=?,principal=?,term_days=?,annual_rate=?,start_date=?,maturity_date=?,invested=? WHERE id=?",(before["units"],before["price"],before["price_date"],before["manual_value"],before["principal"],before["term_days"],before["annual_rate"],before["start_date"],before["maturity_date"],before["invested"],op["investment_id"]))
    if op["movement_id"]: db.execute("DELETE FROM movements WHERE id=?",(op["movement_id"],))
    if op["valuation_id"]: db.execute("DELETE FROM investment_valuations WHERE id=?",(op["valuation_id"],))
    db.execute("DELETE FROM investment_ops WHERE id=?",(op_id,))
    return op


if __name__ == "__main__":
    initialize()
    with connect_auth() as auth: user_ids=[r[0] for r in auth.execute("SELECT id FROM app_users WHERE id>1")]
    for user_id in user_ids:
        REQUEST_CONTEXT.user_id=user_id
        initialize()
    REQUEST_CONTEXT.user_id=None
    server=ThreadingHTTPServer(("0.0.0.0",int(os.environ.get("PORT","8080"))),Handler)
    print("Mis Finanzas disponible en http://localhost:8080",flush=True)
    server.serve_forever()
