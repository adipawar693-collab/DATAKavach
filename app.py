# DataKavach V2.3 - Hardened
#
# LIVE (Render) ke liye Environment Variables (sab zaroori, DEV_MODE mat daalo):
#   MASTER_KEY, BLIND_KEY, OTP_SECRET, ADMIN_API_KEY, MANAGER_API_KEY, SUPPORT_API_KEY
#   TRUST_PROXY=1   (Render/proxy ke peeche ho to)
#
# Fernet key banane ke liye:
#   python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# Baaki secrets ke liye:
#   python -c "import secrets; print(secrets.token_urlsafe(32))"
#
# LOCAL TEST: DEV_MODE=1 uvicorn app:app --reload   (keys: dev-admin / dev-manager / dev-support)
# Start command (Render): uvicorn app:app --host 0.0.0.0 --port $PORT

from fastapi import FastAPI, HTTPException, Header, Request
from pydantic import BaseModel, Field
from cryptography.fernet import Fernet
import secrets, hashlib, hmac, struct, time, datetime, sqlite3, os, re, threading
from collections import defaultdict, deque

DEV_MODE = os.environ.get("DEV_MODE") == "1"
if DEV_MODE and os.environ.get("RENDER"):
    raise RuntimeError("DEV_MODE live server par allowed nahi hai")

app = FastAPI(
    title="DataKavach Gateway V2.3",
    docs_url="/docs" if DEV_MODE else None,      # live me docs band
    redoc_url=None,
    openapi_url="/openapi.json" if DEV_MODE else None,
)

# ---------- 1. KEYS ----------
def _need(name: str, dev_default: str | None = None, min_len: int = 16) -> str:
    v = os.environ.get(name)
    if not v:
        if DEV_MODE and dev_default is not None:
            return dev_default
        raise RuntimeError(f"{name} environment variable set nahi hai")
    if not DEV_MODE and len(v) < min_len:
        raise RuntimeError(f"{name} bahut chhota hai (kam se kam {min_len} characters)")
    return v

if DEV_MODE and not os.environ.get("MASTER_KEY"):
    KEY = Fernet.generate_key()          # sirf memory me, restart par badal jayegi
    print("WARNING: DEV_MODE - temp key, data restart par unreadable ho jayega")
else:
    KEY = _need("MASTER_KEY", min_len=32).encode()
cipher = Fernet(KEY)                      # galat key format par yahin crash

BLIND_KEY = _need("BLIND_KEY", "dev-blind-key").encode()
OTP_SECRET = _need("OTP_SECRET", "dev-otp-secret").encode()

API_KEYS = {
    "admin": _need("ADMIN_API_KEY", "dev-admin"),
    "manager": _need("MANAGER_API_KEY", "dev-manager"),
    "support": _need("SUPPORT_API_KEY", "dev-support"),
}
if len(set(API_KEYS.values())) != 3:
    raise RuntimeError("Teeno API keys alag-alag honi chahiye")

def get_role(api_key: str | None):
    if not api_key:
        return None
    found = None
    for role, key in API_KEYS.items():       # sab compare karo (timing safe)
        if hmac.compare_digest(api_key.encode(), key.encode()):
            found = role
    return found

# ---------- 2. OTP (TOTP, ek OTP sirf ek baar) ----------
def _totp_at(counter: int) -> str:
    h = hmac.new(OTP_SECRET, struct.pack(">Q", counter), hashlib.sha1).digest()
    o = h[-1] & 0x0F
    code = (struct.unpack(">I", h[o:o + 4])[0] & 0x7FFFFFFF) % 1000000
    return str(code).zfill(6)

_last_otp_counter = 0
_otp_lock = threading.Lock()

def otp_ok(otp: str) -> bool:
    global _last_otp_counter
    now = int(time.time() // 30)
    with _otp_lock:
        for c in (now - 1, now, now + 1):
            if c > _last_otp_counter and hmac.compare_digest(otp, _totp_at(c)):
                _last_otp_counter = c        # replay band
                return True
    return False

# ---------- 3. RATE LIMIT + LOCKOUT ----------
_rl_lock = threading.Lock()
_hits = defaultdict(deque)
_fails = defaultdict(deque)

def client_ip(request: Request) -> str:
    if os.environ.get("TRUST_PROXY") == "1":
        xff = request.headers.get("x-forwarded-for")
        if xff:
            return xff.split(",")[0].strip()
    return request.client.host if request.client else "unknown"

def rate_limit(ip: str, limit: int = 60, window: int = 60):
    now = time.time()
    with _rl_lock:
        q = _hits[ip]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= limit:
            raise HTTPException(429, "Bahut zyada requests, thoda ruko")
        q.append(now)

def check_lockout(ip: str, max_fails: int = 5, window: int = 300):
    now = time.time()
    with _rl_lock:
        q = _fails[ip]
        while q and q[0] < now - window:
            q.popleft()
        if len(q) >= max_fails:
            raise HTTPException(429, "Bahut galat koshishein, 5 minute baad try karo")

def record_fail(ip: str):
    with _rl_lock:
        _fails[ip].append(time.time())

# ---------- 4. DATABASE ----------
lock = threading.Lock()
db = sqlite3.connect("vault.db", check_same_thread=False)
db.execute("PRAGMA journal_mode=WAL")
db.execute("CREATE TABLE IF NOT EXISTS tokens(token TEXT PRIMARY KEY, encrypted TEXT, blind_index TEXT, type TEXT, created_at TEXT, deleted INTEGER DEFAULT 0)")
db.execute("CREATE TABLE IF NOT EXISTS audit_log(id INTEGER PRIMARY KEY AUTOINCREMENT, who TEXT, action TEXT, token TEXT, ip TEXT, time TEXT)")
db.commit()

aws_db = sqlite3.connect("aws_dummy.db", check_same_thread=False)
aws_db.execute("CREATE TABLE IF NOT EXISTS aws_data(id INTEGER PRIMARY KEY AUTOINCREMENT, user_name TEXT, token TEXT)")
aws_db.commit()

def now_utc() -> str:
    return datetime.datetime.now(datetime.timezone.utc).isoformat()

def log(who, action, token, ip=""):
    with lock:
        db.execute("INSERT INTO audit_log(who,action,token,ip,time) VALUES(?,?,?,?,?)",
                   (who, action, token, ip, now_utc()))
        db.commit()

# ---------- 5. HELPERS ----------
ALLOWED_TYPES = {"email", "phone", "aadhaar", "pan"}

def normalize(value: str, type: str) -> str:
    value = value.strip()
    if type in ("phone", "aadhaar"):
        return re.sub(r"\D", "", value)
    if type == "pan":
        return value.upper()
    if type == "email":
        return value.lower()
    return value

def valid(value: str, type: str) -> bool:
    if type == "phone":
        return re.fullmatch(r"[6-9]\d{9}", value) is not None
    if type == "aadhaar":
        return re.fullmatch(r"[2-9]\d{11}", value) is not None
    if type == "pan":
        return re.fullmatch(r"[A-Z]{5}[0-9]{4}[A-Z]", value) is not None
    if type == "email":
        return re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", value) is not None and len(value) <= 254
    return False

def blind_index(value: str, type: str) -> str:
    return hmac.new(BLIND_KEY, f"{type}:{value}".encode(), hashlib.sha256).hexdigest()

def mask_data(value: str, type: str) -> str:
    if type == "phone" and len(value) == 10:
        return value[:2] + "X" * 6 + value[-2:]
    if type == "aadhaar" and len(value) == 12:
        return "XXXX XXXX " + value[-4:]
    if type == "pan" and len(value) == 10:
        return value[:5] + "XXXX" + value[-1:]
    if type == "email" and "@" in value:
        name, _, domain = value.rpartition("@")
        return name[:2] + "****@" + domain
    return "****MASKED****"

def new_token(type: str) -> str:
    if type == "email":
        return f"user_{secrets.token_hex(8)}@token.kavach"
    if type == "phone":
        return "9" + "".join(str(secrets.randbelow(10)) for _ in range(9))
    return "TKN_" + secrets.token_hex(12)

# ---------- 6. MODELS ----------
class ProtectReq(BaseModel):
    value: str = Field(max_length=254)
    type: str = Field(default="email", max_length=10)
    user_name: str = Field(default="Test User", max_length=100)

class RevealReq(BaseModel):
    token: str = Field(max_length=100)
    otp: str = Field(max_length=6)
    full_access: bool = False

class DeleteReq(BaseModel):
    token: str = Field(max_length=100)
    reason: str = Field(default="User Request - DPDP Act", max_length=200)

# ---------- 7. ENDPOINTS ----------
def authenticate(request: Request, api_key: str | None, allowed: tuple):
    ip = client_ip(request)
    rate_limit(ip)
    check_lockout(ip)
    role = get_role(api_key)
    if role is None:
        record_fail(ip)
        log("UNKNOWN", "BAD_API_KEY", "-", ip)
        raise HTTPException(401, "Invalid ya missing API key")
    if role not in allowed:
        log(role.upper(), "FORBIDDEN", "-", ip)
        raise HTTPException(403, "Is role ko ye action allowed nahi hai")
    return role, ip

@app.post("/protect")
def protect(req: ProtectReq, request: Request, x_api_key: str = Header(None)):
    role, ip = authenticate(request, x_api_key, ("admin", "manager", "support"))
    if req.type not in ALLOWED_TYPES:
        raise HTTPException(400, "type email/phone/aadhaar/pan me se hona chahiye")
    value = normalize(req.value, req.type)
    if not valid(value, req.type):
        raise HTTPException(400, f"{req.type} ka format galat hai")

    token = new_token(req.type)
    encrypted = cipher.encrypt(value.encode()).decode()
    blind = blind_index(value, req.type)
    with lock:
        db.execute("INSERT INTO tokens VALUES(?,?,?,?,?,0)", (token, encrypted, blind, req.type, now_utc()))
        db.commit()
        aws_db.execute("INSERT INTO aws_data(user_name, token) VALUES(?,?)", (req.user_name, token))
        aws_db.commit()
    log(role.upper(), "PROTECT", token, ip)
    return {
        "token_for_aws": token,
        "masked_preview": mask_data(value, req.type),
        "message": "AWS me Token save ho gaya. Asli data Vault me lock hai.",
    }

@app.post("/reveal")
def reveal(req: RevealReq, request: Request, x_api_key: str = Header(None)):
    role, ip = authenticate(request, x_api_key, ("admin", "manager", "support"))
    if not re.fullmatch(r"\d{6}", req.otp) or not otp_ok(req.otp):
        record_fail(ip)
        log(role.upper(), "BAD_OTP", req.token, ip)
        raise HTTPException(401, "Galat ya purana OTP")
    with lock:
        row = db.execute("SELECT encrypted, type, deleted FROM tokens WHERE token=?", (req.token,)).fetchone()
    if not row or row[2] == 1:
        raise HTTPException(404, "Token nahi mila ya delete ho chuka hai")
    real = cipher.decrypt(row[0].encode()).decode()
    if req.full_access:
        if role not in ("manager", "admin"):
            log(role.upper(), "DENIED_FULL", req.token, ip)
            raise HTTPException(403, "Poora data dekhne ke liye Manager/Admin chahiye")
        log(role.upper(), "REVEALED_FULL", req.token, ip)
        return {"real_value": real, "access": "FULL", "warning": "Audit Log me record ho gaya"}
    log(role.upper(), "REVEALED_MASKED", req.token, ip)
    return {"masked_value": mask_data(real, row[1]), "access": "MASKED"}

@app.post("/delete")
def delete_data(req: DeleteReq, request: Request, x_api_key: str = Header(None)):
    role, ip = authenticate(request, x_api_key, ("admin",))
    with lock:
        row = db.execute("SELECT token FROM tokens WHERE token=? AND deleted=0", (req.token,)).fetchone()
        if not row:
            raise HTTPException(404, "Token nahi mila")
        db.execute("UPDATE tokens SET encrypted='DELETED', blind_index=NULL, deleted=1 WHERE token=?", (req.token,))
        aws_db.execute("DELETE FROM aws_data WHERE token=?", (req.token,))
        db.commit()
        aws_db.commit()
    log("ADMIN", "DELETED: " + req.reason, req.token, ip)
    return {"status": "Deleted", "message": "Vault + AWS dono se delete ho gaya"}

@app.get("/audit")
def audit(request: Request, x_api_key: str = Header(None)):
    role, ip = authenticate(request, x_api_key, ("admin",))
    with lock:
        rows = db.execute("SELECT id,who,action,token,ip,time FROM audit_log ORDER BY id DESC LIMIT 100").fetchall()
    return {"audit": rows}

@app.get("/")
def home():
    return {"product": "DataKavach Gateway", "status": "running"}
