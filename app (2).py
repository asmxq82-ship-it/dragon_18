import os
import re
import sqlite3
import time
import secrets
from pathlib import Path
from contextlib import contextmanager

from fastapi import FastAPI, Request, HTTPException, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.sessions import SessionMiddleware
from itsdangerous import URLSafeSerializer, BadSignature
from pydantic import BaseModel, Field
from pwdlib import PasswordHash

BASE_DIR = Path(__file__).resolve().parent
DATA_DIR = Path(os.getenv("DATA_DIR", str(BASE_DIR / "data")))
DATA_DIR.mkdir(parents=True, exist_ok=True)
DB_PATH = DATA_DIR / "dragon.sqlite3"

SECRET_KEY = os.getenv("SECRET_KEY", "")
if len(SECRET_KEY) < 32:
    raise RuntimeError(
        "أضف SECRET_KEY عشوائياً بطول 32 حرفاً أو أكثر في متغيرات الاستضافة."
    )

app = FastAPI(title="Dragon Accounts")
app.add_middleware(
    SessionMiddleware,
    secret_key=SECRET_KEY,
    session_cookie="dragon_session",
    max_age=60 * 60 * 24 * 30,
    same_site="lax",
    https_only=True,
)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

password_hasher = PasswordHash.recommended()
device_signer = URLSafeSerializer(SECRET_KEY, salt="dragon-device-v1")
rate_log = {}

@contextmanager
def database():
    conn = sqlite3.connect(DB_PATH, timeout=25)
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()

def init_db():
    with database() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT NOT NULL UNIQUE COLLATE NOCASE,
                login_email TEXT NOT NULL UNIQUE COLLATE NOCASE,
                password_hash TEXT NOT NULL,
                device_key TEXT NOT NULL,
                created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
        """)
        conn.execute("CREATE INDEX IF NOT EXISTS idx_users_device ON users(device_key)")
init_db()

class SignupBody(BaseModel):
    username: str = Field(min_length=3, max_length=24, pattern=r"^[A-Za-z0-9_]+$")
    password: str = Field(min_length=10, max_length=128)

class LoginBody(BaseModel):
    login_email: str = Field(min_length=5, max_length=80)
    password: str = Field(min_length=1, max_length=128)

def rate_limit(request: Request, action: str, limit=15, seconds=300):
    ip = request.client.host if request.client else "unknown"
    key = f"{action}:{ip}"
    now = time.time()
    events = [x for x in rate_log.get(key, []) if now - x < seconds]
    if len(events) >= limit:
        raise HTTPException(429, "محاولات كثيرة. انتظر قليلاً ثم حاول مرة أخرى.")
    events.append(now)
    rate_log[key] = events

def get_device_key(request: Request):
    token = request.cookies.get("dragon_device", "")
    try:
        value = device_signer.loads(token)
        if isinstance(value, str) and len(value) >= 20:
            return value
    except BadSignature:
        pass
    return None

def ensure_device(response: Response, device_key: str):
    token = device_signer.dumps(device_key)
    response.set_cookie(
        "dragon_device", token, max_age=60*60*24*365,
        httponly=True, secure=True, samesite="lax", path="/"
    )

def get_current_user(request: Request):
    user_id = request.session.get("user_id")
    if not user_id:
        return None
    with database() as conn:
        row = conn.execute(
            "SELECT id, username, login_email, created_at FROM users WHERE id=?",
            (user_id,)
        ).fetchone()
    if row is None:
        request.session.clear()
        return None
    return dict(row)

@app.get("/")
def index():
    return FileResponse(BASE_DIR / "static" / "index.html")

@app.get("/api/me")
def me(request: Request):
    user = get_current_user(request)
    return {"logged_in": bool(user), "user": user}

@app.post("/api/signup")
def signup(data: SignupBody, request: Request, response: Response):
    rate_limit(request, "signup", limit=8)
    username = data.username.strip().lower()
    if len(username) < 3:
        raise HTTPException(400, "اسم الحساب يجب أن يكون 3 أحرف على الأقل.")
    if not re.search(r"[A-Za-z]", data.password) or not re.search(r"\d", data.password):
        raise HTTPException(400, "كلمة المرور يجب أن تحتوي حرفاً ورقماً على الأقل.")
    device_key = get_device_key(request)
    if not device_key:
        device_key = secrets.token_urlsafe(32)
    login_email = f"{username}@protection.hedgehog"
    hashed = password_hasher.hash(data.password)
    try:
        with database() as conn:
            count = conn.execute(
                "SELECT COUNT(*) AS n FROM users WHERE device_key=?", (device_key,)
            ).fetchone()["n"]
            if count >= 3:
                raise HTTPException(403, "وصلت إلى الحد الأقصى: 3 حسابات على هذا المتصفح.")
            cur = conn.execute(
                "INSERT INTO users(username, login_email, password_hash, device_key) VALUES(?,?,?,?)",
                (username, login_email, hashed, device_key)
            )
            user_id = cur.lastrowid
    except sqlite3.IntegrityError:
        raise HTTPException(409, "اسم الحساب مستخدم مسبقاً. جرّب اسماً آخر.")
    request.session.clear()
    request.session["user_id"] = user_id
    ensure_device(response, device_key)
    return {"ok": True, "user": {"id": user_id, "username": username, "login_email": login_email}}

@app.post("/api/login")
def login(data: LoginBody, request: Request):
    rate_limit(request, "login", limit=20)
    login_email = data.login_email.strip().lower()
    if not re.fullmatch(r"[a-z0-9_]{3,24}@protection\.hedgehog", login_email):
        raise HTTPException(400, "اكتب اسم الحساب كاملاً مثل name@protection.hedgehog.")
    with database() as conn:
        row = conn.execute(
            "SELECT id, username, login_email, password_hash, created_at FROM users WHERE login_email=?",
            (login_email,)
        ).fetchone()
    if row is None or not password_hasher.verify(data.password, row["password_hash"]):
        raise HTTPException(401, "اسم الحساب أو كلمة المرور غير صحيحة.")
    request.session.clear()
    request.session["user_id"] = row["id"]
    return {"ok": True, "user": {
        "id": row["id"], "username": row["username"],
        "login_email": row["login_email"], "created_at": row["created_at"]
    }}

@app.post("/api/logout")
def logout(request: Request):
    request.session.clear()
    return {"ok": True}

@app.get("/health")
def health():
    return {"status": "ok", "service": "Dragon"}
