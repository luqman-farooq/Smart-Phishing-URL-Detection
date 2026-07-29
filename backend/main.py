from fastapi import FastAPI, HTTPException, UploadFile, File
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
import joblib, os, sqlite3, hashlib
from datetime import datetime
import hashlib

def hash_password(password: str) -> str:
    return hashlib.sha256(password.encode()).hexdigest()

def verify_password(password: str, hashed: str) -> bool:
    return hashlib.sha256(password.encode()).hexdigest() == hashed



# ================== APP INIT ==================
app = FastAPI(title="SPUDT Backend")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

BASE_DIR = os.path.dirname(os.path.abspath(__file__))


# ================== SCHEMAS ==================
class ScanRequest(BaseModel):
    url: str

class SignupRequest(BaseModel):
    name: str
    email: str
    password: str

class LoginRequest(BaseModel):
    email: str
    password: str

# ================== LOAD MODEL ==================
model = joblib.load(os.path.join(BASE_DIR, "model/phishing_model.pkl"))
vectorizer = joblib.load(os.path.join(BASE_DIR, "model/vectorizer.pkl"))

# ================== DATABASE ==================
DB_PATH = os.path.join(BASE_DIR, "scan_logs.db")

def get_db():
    conn = sqlite3.connect("scan_logs.db", check_same_thread=False)
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn


def init_db():
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
    CREATE TABLE IF NOT EXISTS users (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        name TEXT,
        email TEXT UNIQUE,
        password TEXT,
        role TEXT DEFAULT 'user',
        created_at TEXT
    )
    """)

    cur.execute("""
    CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        user_id INTEGER,
        url TEXT,
        result TEXT,
        confidence REAL,
        rule_score INTEGER,
        created_at TEXT
    )
    """)

    conn.commit()
    conn.close()

init_db()

# ================== TRUSTED DOMAINS ==================
TRUSTED_DOMAINS = [
    "wikipedia.org",
    "google.com",
    "github.com",
    "stackoverflow.com",
    "microsoft.com",
    "apple.com"
]

# ================== RULE BASED ==================
def rule_based_check(url: str):
    score = 0
    u = url.lower()

    suspicious_words = [
        "login", "verify", "update", "secure",
        "auth", "confirm", "account",
        "bin", "do", "php", "js", "tmp", "v1"
    ]

    for w in suspicious_words:
        if w in u:
            score += 1

    if u.count("/") > 6:
        score += 2

    if any(u.endswith(ext) for ext in [".php", ".js", ".exe"]):
        score += 2

    brands = ["paypal","google","facebook","instagram","apple","microsoft"]
    for b in brands:
        if b in u and b not in u.split("/")[2]:
            score += 3

    return score

# ================== FINAL DECISION ==================
def decide_result(ml_pred, prob_mal, rule_score, url):
    u = url.lower()

    for d in TRUSTED_DOMAINS:
        if d in u:
            return "safe"

    if rule_score >= 5:
        return "malicious"

    if rule_score >= 3 and prob_mal >= 0.3:
        return "malicious"

    if prob_mal >= 0.6 or rule_score >= 2:
        return "suspicious"

    return "safe"

# ================== FILE ANALYSIS ==================
def analyze_file(file: UploadFile):
    content = file.file.read()
    size = len(content)
    sha256 = hashlib.sha256(content).hexdigest()
    name = file.filename.lower()

    score = 0
    if name.endswith((".exe",".js",".vbs",".bat")): score += 4
    if name.endswith((".zip",".rar")): score += 2
    if size < 5000: score += 1

    if score >= 5:
        result, severity = "malicious", "high"
    elif score >= 3:
        result, severity = "malicious", "medium"
    else:
        result, severity = "safe", "low"

    return {
        "filename": file.filename,
        "result": result,
        "severity": severity,
        "score": score
    }

# ================== FILE SCAN ==================
@app.post("/scan-file")
def scan_file(user_id: int, file: UploadFile = File(...)):
    a = analyze_file(file)

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scans VALUES (NULL,?,?,?,?,?,?)
    """, (
        user_id,
        a["filename"],
        a["result"],
        0,
        a["score"],
        datetime.utcnow().isoformat()
    ))
    conn.commit()
    conn.close()

    return a

# ================== GUEST URL SCAN ==================
@app.post("/scan-url")
def scan_url(data: ScanRequest):
    X = vectorizer.transform([data.url])
    probs = model.predict_proba(X)[0]

    prob_safe = float(probs[0])
    prob_mal = float(probs[1])
    rule_score = rule_based_check(data.url)

    result = decide_result(1 if prob_mal > 0.5 else 0, prob_mal, rule_score, data.url)

    if result == "malicious":
        confidence = min(0.95, prob_mal + rule_score * 0.05)
    elif result == "suspicious":
        confidence = 0.6
    else:
        confidence = prob_safe

    return {
        "url": data.url,
        "result": result,
        "confidence": round(confidence * 100, 2)
    }

# ================== AUTH ==================
@app.post("/signup")
def signup(data: SignupRequest):
    conn = get_db()
    cur = conn.cursor()

    # 🔍 check email already exists
    cur.execute("SELECT id FROM users WHERE email = ?", (data.email,))
    if cur.fetchone():
        conn.close()
        raise HTTPException(400, "Email already exists")

    # 🔐 hash password
    hashed_password = hash_password(data.password)
    role = "admin" if data.email.strip().lower() == "admin@gmail.com" else "user"




    # ✅ insert user
    cur.execute(
        "INSERT INTO users (name, email, password, role) VALUES (?, ?, ?, ?)",
        (data.name.strip(), data.email.strip().lower(), hashed_password, "user")
    )

    conn.commit()
    conn.close()
    return {"success": True}



@app.post("/login")
def login(data: LoginRequest):
    conn = get_db()
    cur = conn.cursor()

    cur.execute(
        "SELECT id, password, role FROM users WHERE email = ?",
        (data.email.strip().lower(),)
    )
    user = cur.fetchone()
    conn.close()

    if not user:
        raise HTTPException(401, "Invalid credentials")

    if not verify_password(data.password, user[1]):
     raise HTTPException(status_code=401, detail="Invalid credentials")



    return {
        "user_id": user[0],
        "role": user[2]
    }


# ================== AUTH SCAN ==================
@app.post("/scan-auth")
def scan_auth(user_id: int, data: ScanRequest):
    X = vectorizer.transform([data.url])
    probs = model.predict_proba(X)[0]

    prob_safe = float(probs[0])
    prob_mal = float(probs[1])
    rule_score = rule_based_check(data.url)

    result = decide_result(1 if prob_mal > 0.5 else 0, prob_mal, rule_score, data.url)

    if result == "malicious":
        confidence = min(0.95, prob_mal + rule_score * 0.05)
    elif result == "suspicious":
        confidence = 0.6
    else:
        confidence = prob_safe

    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        INSERT INTO scans VALUES (NULL,?,?,?,?,?,?)
    """, (
        user_id,
        data.url,
        result,
        confidence,
        rule_score,
        datetime.utcnow().isoformat()
    ))
    conn.commit()
    conn.close()

    return {"result": result, "confidence": round(confidence * 100, 2)}

# ================== ADMIN USERS ==================
@app.get("/api/admin/users")
def admin_users():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT u.email, COUNT(s.id),
        SUM(CASE WHEN s.result='malicious' THEN 1 ELSE 0 END)
        FROM users u LEFT JOIN scans s ON u.id=s.user_id
        GROUP BY u.id
    """)
    rows = cur.fetchall()
    conn.close()

    return [{
        "email": r[0],
        "total": r[1] or 0,
        "malicious": r[2] or 0,
        "status": "Active" if r[1] else "New"
    } for r in rows]

# ================== USER HISTORY ==================
@app.get("/api/dashboard/history/{user_id}")
def dashboard_history(user_id: int):
    conn = get_db()
    cur = conn.cursor()

    cur.execute("""
        SELECT url, result, confidence, rule_score, created_at
        FROM scans
        WHERE user_id=?
        ORDER BY created_at DESC
    """, (user_id,))

    rows = cur.fetchall()
    conn.close()

    history = []
    for r in rows:
        history.append({
            "url": r[0],
            "category": r[1],  # safe / malicious / suspicious
            "risk": round((r[2] or 0) * 100, 2),
            "severity": (
                "high" if r[3] >= 4 else
                "medium" if r[3] >= 2 else
                "low"
            ),
            "date": r[4]
        })

    return history


# ================== ADMIN SCANS ==================
@app.get("/api/admin/scans")
def admin_scans():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT u.email,s.url,s.result,s.confidence,s.rule_score,s.created_at
        FROM scans s JOIN users u ON u.id=s.user_id
        ORDER BY s.created_at DESC
    """)
    rows = cur.fetchall()
    conn.close()

    return [{
        "user": r[0],
        "target": r[1],
        "result": r[2],
        "confidence": round((r[3] or 0)*100,2),
        "severity": "high" if r[4]>=4 else "medium" if r[4]>=2 else "low",
        "date": r[5]
    } for r in rows]

# ================== ADMIN STATS ==================
@app.get("/api/admin/stats")
def admin_stats():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT COUNT(*) FROM users")
    users = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM scans")
    scans = cur.fetchone()[0]
    cur.execute("SELECT COUNT(*) FROM scans WHERE result='malicious'")
    malicious = cur.fetchone()[0]
    conn.close()
    return {"users":users,"scans":scans,"malicious":malicious}

# ================== ADMIN WEEKLY ==================
@app.get("/api/admin/weekly")
def admin_weekly():
    conn = get_db()
    cur = conn.cursor()
    cur.execute("""
        SELECT strftime('%w',created_at),COUNT(*)
        FROM scans WHERE created_at>=date('now','-6 day')
        GROUP BY 1
    """)
    rows = cur.fetchall()
    conn.close()

    data=[0]*7
    for d,c in rows: data[int(d)]=c

    return {"labels":["Sun","Mon","Tue","Wed","Thu","Fri","Sat"],"counts":data}


# ================== USER DASHBOARD STATS ==================
@app.get("/api/dashboard/stats/{user_id}")
def dashboard_stats(user_id: int):
    conn = get_db()
    cur = conn.cursor()

    cur.execute("SELECT COUNT(*) FROM scans WHERE user_id=?", (user_id,))
    total = cur.fetchone()[0] or 0

    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE user_id=? AND result='malicious'",
        (user_id,)
    )
    malicious = cur.fetchone()[0] or 0

    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE user_id=? AND result='safe'",
        (user_id,)
    )
    safe = cur.fetchone()[0] or 0

    cur.execute(
        "SELECT COUNT(*) FROM scans WHERE user_id=? AND result='suspicious'",
        (user_id,)
    )
    suspicious = cur.fetchone()[0] or 0

    conn.close()

    accuracy = round((safe / total) * 100, 2) if total > 0 else 0

    return {
        "total": total,
        "malicious": malicious,
        "safe": safe,
        "suspicious": suspicious,
        "accuracy": accuracy
    }
# ================== USER WEEKLY SCAN ACTIVITY ==================
@app.get("/api/dashboard/weekly/{user_id}")
def dashboard_weekly(user_id: int):
    conn = get_db()
    cur = conn.cursor()

    # last 7 days (Sun–Sat)
    cur.execute("""
        SELECT strftime('%w', created_at) AS day, COUNT(*)
        FROM scans
        WHERE user_id=?
          AND created_at >= date('now', '-6 day')
        GROUP BY day
    """, (user_id,))

    rows = cur.fetchall()
    conn.close()

    # default 0 for all days
    data = [0, 0, 0, 0, 0, 0, 0]

    for day, count in rows:
        data[int(day)] = count

    return {
        "labels": ["Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat"],
        "counts": data
    }
