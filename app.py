from collections import defaultdict, deque
from contextlib import contextmanager
import datetime as dt
import hashlib
import hmac
import os
import re
import secrets
import sqlite3
import struct
import threading
import time
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken, MultiFernet
from fastapi import FastAPI, Header, HTTPException, Request
from pydantic import BaseModel, Field

# ---------- 1. CONFIG & KEYS ----------
# Live (Render) par zaroori env vars:
#   MASTER_KEY, BLIND_KEY, OTP_SECRET, ADMIN_API_KEY, MANAGER_API_KEY, SUPPORT_API_KEY, TRUST_PROXY=1
# Optional:
#   KEY_PEPPER           (nahi diya to MASTER_KEY se apne aap ban jata hai)
#   MASTER_KEY_OLD       (key rotation ke liye purani key(s), comma se alag)
#   TRUSTED_PROXY_HOPS   (default 1)
#   DATAKAVACH_DB_PATH   (persistent disk ka path, jaise /var/data/datakavach.db)
DB_PATH = os.getenv("DATAKAVACH_DB_PATH", "datakavach.db")
TRUST_PROXY = os.getenv("TRUST_PROXY") == "1"
TRUSTED_HOPS = max(1, int(os.getenv("TRUSTED_PROXY_HOPS", "1")))
DEV_MODE = os.getenv("DEV_MODE") == "1"
TEST_MODE = os.getenv("DATAKAVACH_TEST_MODE") == "1"
ALLOW_DOCS = DEV_MODE or TEST_MODE
ON_RENDER = bool(os.getenv("RENDER"))

if ALLOW_DOCS and ON_RENDER:
    raise RuntimeError("DEV_MODE/TEST_MODE live server par allowed nahi hai")

if ON_RENDER and not DB_PATH.startswith("/var/data"):
    print("WARNING: DB Render ki temporary disk par hai; restart par data (customers + vault) mit jayega.")


def _need(name: str, dev_default: Optional[str] = None, min_len: int = 16) -> str:
    val = os.getenv(name, "").strip()
    if not val:
        if ALLOW_DOCS and dev_default is not None:
            return dev_default
        raise RuntimeError(f"{name} environment variable set nahi hai")
    if not ALLOW_DOCS and len(val) < min_len:
        raise RuntimeError(f"{name} bahut chhota hai (kam se kam {min_len} characters)")
    return val


if ALLOW_DOCS and not os.getenv("MASTER_KEY"):
    MASTER_KEY = Fernet.generate_key().decode()
else:
    MASTER_KEY = _need("MASTER_KEY", min_len=32)

try:
    _fernets = [Fernet(MASTER_KEY.encode())]
    for _old in os.getenv("MASTER_KEY_OLD", "").split(","):
        if _old.strip():
            _fernets.append(Fernet(_old.strip().encode()))
    cipher = MultiFernet(_fernets)  # naya data pehli key se encrypt hota hai, purana sab se decrypt
except Exception as exc:
    raise RuntimeError("MASTER_KEY / MASTER_KEY_OLD valid Fernet key honi chahiye") from exc

BLIND_KEY = _need("BLIND_KEY", "dev-blind-key-change-me").encode()
OTP_SECRET = _need("OTP_SECRET", "dev-otp-secret-change-me").encode()

_pepper_env = os.getenv("KEY_PEPPER", "").strip()
if _pepper_env:
    if not ALLOW_DOCS and len(_pepper_env) < 16:
        raise RuntimeError("KEY_PEPPER bahut chhota hai (kam se kam 16 characters)")
    KEY_PEPPER = _pepper_env.encode()
else:
    KEY_PEPPER = hmac.new(MASTER_KEY.encode(), b"datakavach-key-pepper-v1", hashlib.sha256).digest()

API_KEYS = {
    "admin": _need("ADMIN_API_KEY", "dev-admin-key-1234"),
    "manager": _need("MANAGER_API_KEY", "dev-manager-key-1234"),
    "support": _need("SUPPORT_API_KEY", "dev-support-key-1234"),
}
if len(set(API_KEYS.values())) != 3:
    raise RuntimeError("Admin, manager aur support API keys alag-alag honi chahiye")

RATE_LIMIT_PER_MIN = int(os.getenv("RATE_LIMIT_PER_MINUTE", "120"))

app = FastAPI(
    title="DataKavach Secure Gateway",
    docs_url="/docs" if ALLOW_DOCS else None,
    redoc_url=None,
    openapi_url="/openapi.json" if ALLOW_DOCS else None,
) 

 from fastapi.middleware.cors import CORSMiddleware

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# ---------- 2. DATABASE ----------
_db_lock = threading.Lock()


def now_utc() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()


@contextmanager
def db_conn():
    with _db_lock:
        conn = sqlite3.connect(DB_PATH, timeout=15)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        finally:
            conn.close()


def init_db() -> None:
    with db_conn() as db:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS customers (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                key_hash TEXT UNIQUE NOT NULL,
                status TEXT NOT NULL,
                created_at TEXT NOT NULL
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS vault (
                token TEXT PRIMARY KEY,
                customer_id TEXT NOT NULL,
                encrypted_value TEXT NOT NULL,
                blind_index TEXT NOT NULL,
                data_type TEXT NOT NULL,
                masked_preview TEXT NOT NULL,
                created_at TEXT NOT NULL,
                deleted_at TEXT,
                FOREIGN KEY (customer_id) REFERENCES customers(id)
            )
            """
        )
        db.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                actor TEXT NOT NULL,
                customer_id TEXT,
                action TEXT NOT NULL,
                token_fingerprint TEXT,
                ip TEXT,
                created_at TEXT NOT NULL
            )
            """
        )


init_db()

# ---------- 3. SECURITY HELPERS ----------
_rl_lock = threading.Lock()
_hits: dict = defaultdict(deque)
_fails: dict = defaultdict(deque)
_otp_fails: deque = deque()          # global (IP se independent) - spoofing se bypass nahi hota
_otp_state = {"last_counter": 0}      # global replay guard
MAX_TRACKED = 10000


def _prune(store: dict, now_s: float, window: int) -> None:
    if len(store) <= MAX_TRACKED:
        return
    for k in list(store.keys()):
        q = store[k]
        while q and q[0] < now_s - window:
            q.popleft()
        if not q:
            del store[k]
    if len(store) > MAX_TRACKED:      # phir bhi bhara ho to sabse purani entries hatao
        for k in list(store.keys())[: len(store) - MAX_TRACKED]:
            del store[k]


def hash_secret_key(key: str) -> str:
    return hmac.new(KEY_PEPPER, key.encode(), hashlib.sha256).hexdigest()


def token_fp(token: Optional[str]) -> Optional[str]:
    if not token:
        return None
    return hashlib.sha256(token.encode()).hexdigest()[:16]


def client_ip(request: Request) -> str:
    if TRUST_PROXY:
        xff = request.headers.get("x-forwarded-for")
        if xff:
            parts = [p.strip() for p in xff.split(",") if p.strip()]
            # Left-most entry client bhej sakta hai (spoof). Trusted proxy ki lagayi entry
            # right-most hoti hai, isliye wahi lete hain.
            if len(parts) >= TRUSTED_HOPS:
                return parts[-TRUSTED_HOPS]
    return request.client.host if request.client else "unknown"


def rate_limit(identity: str, limit: int = RATE_LIMIT_PER_MIN, window: int = 60) -> None:
    now_s = time.time()
    with _rl_lock:
        _prune(_hits, now_s, window)
        q = _hits[identity]
        while q and q[0] < now_s - window:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(status_code=429, detail="Rate limit exceeded")
        q.append(now_s)


def check_lockout(identity: str, max_fails: int = 5, window: int = 300) -> None:
    now_s = time.time()
    with _rl_lock:
        q = _fails[identity]
        while q and q[0] < now_s - window:
            q.popleft()
        if len(q) >= max_fails:
            raise HTTPException(status_code=429, detail="Too many failed attempts; try again later")


def record_fail(identity: str) -> None:
    with _rl_lock:
        _prune(_fails, time.time(), 300)
        _fails[identity].append(time.time())


def check_otp_lockout(max_fails: int = 10, window: int = 300) -> None:
    now_s = time.time()
    with _rl_lock:
        while _otp_fails and _otp_fails[0] < now_s - window:
            _otp_fails.popleft()
        if len(_otp_fails) >= max_fails:
            raise HTTPException(status_code=429, detail="Too many failed OTP attempts; try again later")


def record_otp_fail() -> None:
    with _rl_lock:
        _otp_fails.append(time.time())


def audit(actor: str, action: str, customer_id: Optional[str] = None, token: Optional[str] = None, ip: str = "") -> None:
    with db_conn() as db:
        db.execute(
            """
            INSERT INTO audit_log (actor, customer_id, action, token_fingerprint, ip, created_at)
            VALUES (?, ?, ?, ?, ?, ?)
            """,
            (actor, customer_id, action, token_fp(token), ip, now_utc()),
        )


def _totp_at(counter: int) -> str:
    digest = hmac.new(OTP_SECRET, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return str(code).zfill(6)


def otp_ok(otp: str) -> bool:
    if not re.fullmatch(r"\d{6}", otp):
        return False
    step = int(time.time() // 30)
    with _rl_lock:
        last_c = _otp_state["last_counter"]
        for c in (step - 1, step, step + 1):
            if c > last_c and hmac.compare_digest(otp, _totp_at(c)):
                _otp_state["last_counter"] = c   # ek OTP poore system me sirf ek baar
                return True
    return False


def get_staff_role(api_key: Optional[str]) -> Optional[str]:
    if not api_key:
        return None
    matched = None
    for role, key in API_KEYS.items():
        if hmac.compare_digest(api_key.encode(), key.encode()):
            matched = role
    return matched


def get_active_customer(api_key: Optional[str]) -> Optional[dict]:
    if not api_key or not api_key.startswith("dk_live_"):
        return None
    h = hash_secret_key(api_key)
    with db_conn() as db:
        row = db.execute(
            "SELECT id, name, status FROM customers WHERE key_hash = ?",
            (h,),
        ).fetchone()
    if not row or row["status"] != "active":
        return None
    return dict(row)


def require_staff(request: Request, api_key: Optional[str], allowed_roles: tuple) -> tuple:
    ip = client_ip(request)
    rate_limit(f"ip:{ip}")
    check_lockout(f"ip:{ip}")
    role = get_staff_role(api_key)
    if role is None:
        record_fail(f"ip:{ip}")
        audit("UNKNOWN", "BAD_API_KEY", ip=ip)
        raise HTTPException(status_code=401, detail="Invalid or missing staff API key")
    if role not in allowed_roles:
        audit(role.upper(), "FORBIDDEN", ip=ip)
        raise HTTPException(status_code=403, detail="Role not permitted for this action")
    return role, ip


# ---------- 4. VALIDATION & FORMATTING ----------
ALLOWED_TYPES = {"email", "phone", "aadhaar", "pan", "text"}


def normalize(value: str, kind: str) -> str:
    value = value.strip()
    if kind in ("phone", "aadhaar"):
        return re.sub(r"\D", "", value)
    if kind == "email":
        return value.lower()
    if kind == "pan":
        return value.upper()
    return value


def validate(value: str, kind: str) -> None:
    if kind not in ALLOWED_TYPES:
        raise HTTPException(status_code=422, detail="data_type must be email, phone, aadhaar, pan, or text")
    if not value or len(value) > 4096:
        raise HTTPException(status_code=422, detail="value must be 1-4096 characters")
    if kind == "email" and not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value):
        raise HTTPException(status_code=422, detail="Invalid email format")
    if kind == "phone" and not re.fullmatch(r"[0-9]{7,15}", value):
        raise HTTPException(status_code=422, detail="Invalid phone format")
    if kind == "aadhaar" and not re.fullmatch(r"[2-9][0-9]{11}", value):
        raise HTTPException(status_code=422, detail="Aadhaar 12 digit ka hona chahiye")
    if kind == "pan" and not re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", value):
        raise HTTPException(status_code=422, detail="Invalid PAN format")


def blind_index(customer_id: str, value: str, kind: str) -> str:
    msg = f"{customer_id}:{kind}:{value}".encode()
    return hmac.new(BLIND_KEY, msg, hashlib.sha256).hexdigest()


def mask_value(value: str, kind: str) -> str:
    if kind == "email" and "@" in value:
        local, domain = value.rsplit("@", 1)
        return (local[:1] + "***@" + domain) if local else "***@" + domain
    if kind == "phone":
        digits = re.sub(r"\D", "", value)
        return "*" * max(0, len(digits) - 4) + digits[-4:]
    if kind == "aadhaar" and len(value) == 12:
        return "XXXX XXXX " + value[-4:]
    if kind == "pan" and len(value) == 10:
        return value[:5] + "XXXX" + value[-1:]
    return "********"


# ---------- 5. MODELS ----------
class CreateCustomerReq(BaseModel):
    name: str = Field(min_length=2, max_length=120)


class ProtectReq(BaseModel):
    value: str = Field(min_length=1, max_length=4096)
    data_type: str = Field(default="text", max_length=16)


class RevealReq(BaseModel):
    token: str = Field(min_length=10, max_length=128)
    customer_id: Optional[str] = Field(default=None, max_length=64)
    otp: str = Field(min_length=6, max_length=6)
    full_access: bool = False


class DeleteReq(BaseModel):
    token: str = Field(min_length=10, max_length=128)
    customer_id: Optional[str] = Field(default=None, max_length=64)
    reason: str = Field(default="User request", max_length=200)


# ---------- 6. ENDPOINTS ----------
@app.get("/health")
def health():
    return {"status": "ok"}


@app.get("/")
def home():
    return {"product": "DataKavach Gateway", "status": "running"}


@app.post("/admin/customers")
def create_customer(req: CreateCustomerReq, request: Request, x_api_key: Optional[str] = Header(None)):
    role, ip = require_staff(request, x_api_key, ("admin",))
    cid = "cus_" + secrets.token_hex(12)
    secret_key = "dk_live_" + secrets.token_urlsafe(24)
    clean_name = req.name.strip()
    with db_conn() as db:
        db.execute(
            "INSERT INTO customers (id, name, key_hash, status, created_at) VALUES (?, ?, ?, 'active', ?)",
            (cid, clean_name, hash_secret_key(secret_key), now_utc()),
        )
    audit(role.upper(), "CREATE_CUSTOMER", customer_id=cid, ip=ip)
    return {
        "customer_id": cid,
        "name": clean_name,
        "api_key": secret_key,
        "warning": "Copy now; this key is not stored in recoverable form.",
    }


@app.get("/admin/customers")
def list_customers(request: Request, x_api_key: Optional[str] = Header(None)):
    _, ip = require_staff(request, x_api_key, ("admin",))
    with db_conn() as db:
        rows = db.execute("SELECT id, name, status, created_at FROM customers ORDER BY created_at DESC").fetchall()
    return {"customers": [dict(r) for r in rows]}


@app.post("/admin/customers/{cid}/disable")
def disable_customer(cid: str, request: Request, x_api_key: Optional[str] = Header(None)):
    role, ip = require_staff(request, x_api_key, ("admin",))
    with db_conn() as db:
        cur = db.execute("UPDATE customers SET status = 'disabled' WHERE id = ?", (cid,))
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Customer not found")
    audit(role.upper(), "DISABLE_CUSTOMER", customer_id=cid, ip=ip)
    return {"customer_id": cid, "status": "disabled"}


@app.post("/v1/protect")
def protect(req: ProtectReq, request: Request, x_api_key: Optional[str] = Header(None)):
    ip = client_ip(request)
    rate_limit(f"ip:{ip}")
    check_lockout(f"ip:{ip}")

    cust = get_active_customer(x_api_key)
    if cust:
        actor = f"CUSTOMER:{cust['id']}"
        customer_id = cust["id"]
    else:
        role, ip = require_staff(request, x_api_key, ("admin", "manager"))
        actor = role.upper()
        customer_id = f"staff_{role}"
        with db_conn() as db:
            db.execute(
                "INSERT OR IGNORE INTO customers (id, name, key_hash, status, created_at) VALUES (?, ?, ?, 'active', ?)",
                (customer_id, f"Internal {role.title()}", hash_secret_key(f"internal:{role}:{secrets.token_hex(8)}"), now_utc()),
            )

    rate_limit(f"cust:{customer_id}")
    norm_val = normalize(req.value, req.data_type)
    validate(norm_val, req.data_type)

    token = "dkv_" + secrets.token_urlsafe(24)
    encrypted = cipher.encrypt(norm_val.encode()).decode()
    b_index = blind_index(customer_id, norm_val, req.data_type)
    preview = mask_value(norm_val, req.data_type)

    with db_conn() as db:
        db.execute(
            """
            INSERT INTO vault (token, customer_id, encrypted_value, blind_index, data_type, masked_preview, created_at, deleted_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, NULL)
            """,
            (token, customer_id, encrypted, b_index, req.data_type, preview, now_utc()),
        )
    audit(actor, "PROTECT", customer_id=customer_id, token=token, ip=ip)
    return {"token": token, "masked_preview": preview, "data_type": req.data_type}


@app.post("/v1/reveal")
def reveal(req: RevealReq, request: Request, x_api_key: Optional[str] = Header(None)):
    role, ip = require_staff(request, x_api_key, ("admin", "manager", "support"))
    check_otp_lockout()

    if not otp_ok(req.otp):
        record_fail(f"ip:{ip}")
        record_otp_fail()
        audit(role.upper(), "BAD_OTP", customer_id=req.customer_id, token=req.token, ip=ip)
        raise HTTPException(status_code=401, detail="Invalid or expired OTP")

    query = "SELECT customer_id, encrypted_value, data_type FROM vault WHERE token = ? AND deleted_at IS NULL"
    params: list = [req.token]
    if req.customer_id:
        query += " AND customer_id = ?"
        params.append(req.customer_id)

    with db_conn() as db:
        row = db.execute(query, params).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Token not found")

    try:
        plain = cipher.decrypt(row["encrypted_value"].encode()).decode()
    except InvalidToken as exc:
        raise HTTPException(status_code=500, detail="Vault decryption failed") from exc

    if req.full_access:
        if role not in ("admin", "manager"):
            audit(role.upper(), "DENIED_FULL", customer_id=row["customer_id"], token=req.token, ip=ip)
            raise HTTPException(status_code=403, detail="Full access requires manager or admin role")
        audit(role.upper(), "REVEALED_FULL", customer_id=row["customer_id"], token=req.token, ip=ip)
        return {"value": plain, "access": "FULL"}

    audit(role.upper(), "REVEALED_MASKED", customer_id=row["customer_id"], token=req.token, ip=ip)
    return {"masked_value": mask_value(plain, row["data_type"]), "access": "MASKED"}


@app.post("/v1/delete")
def delete_token(req: DeleteReq, request: Request, x_api_key: Optional[str] = Header(None)):
    ip = client_ip(request)
    rate_limit(f"ip:{ip}")
    check_lockout(f"ip:{ip}")

    cust = get_active_customer(x_api_key)
    if cust:
        actor = f"CUSTOMER:{cust['id']}"
        target_cid = cust["id"]
    else:
        role, ip = require_staff(request, x_api_key, ("admin",))
        actor = role.upper()
        target_cid = req.customer_id

    query = "UPDATE vault SET deleted_at = ?, encrypted_value = 'DELETED', blind_index = 'DELETED' WHERE token = ? AND deleted_at IS NULL"
    params: list = [now_utc(), req.token]
    if target_cid:
        query += " AND customer_id = ?"
        params.append(target_cid)

    with db_conn() as db:
        cur = db.execute(query, params)
        if not cur.rowcount:
            raise HTTPException(status_code=404, detail="Token not found")

    audit(actor, f"DELETE:{req.reason}", customer_id=target_cid, token=req.token, ip=ip)
    return {"status": "deleted"}


@app.get("/v1/audit")
def get_audit(request: Request, x_api_key: Optional[str] = Header(None)):
    _, ip = require_staff(request, x_api_key, ("admin",))
    with db_conn() as db:
        rows = db.execute(
            """
            SELECT id, actor, customer_id, action, token_fingerprint, ip, created_at
            FROM audit_log
            ORDER BY id DESC
            LIMIT 100
            """
        ).fetchall()
    return {"audit": [dict(r) for r in rows]}
