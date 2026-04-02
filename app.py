"""
Flask Backend - URL Security Detector Web App
كاشف الروابط - واجهة ويب
"""

from flask import Flask, request, jsonify, render_template
import re, socket, ssl, urllib.request, urllib.parse
import datetime, json, hashlib
from urllib.parse import urlparse

# قاعدة بيانات سحابية - Supabase (PostgreSQL مجاني)
try:
    import psycopg2
    DB_AVAILABLE = True
except:
    DB_AVAILABLE = False

app = Flask(__name__)

# ============================================================
# ⚙️ إعدادات قاعدة البيانات السحابية (Supabase)
# سجّل مجاناً على: https://supabase.com
# ============================================================
DB_URL = "postgresql://postgres:YOUR_PASSWORD@db.YOUR_PROJECT.supabase.co:5432/postgres"
# ↑ استبدل هذا بالـ connection string من لوحة Supabase

# تخزين مؤقت في الذاكرة إذا لم تكن قاعدة البيانات متاحة
memory_db = []

# ============================================================
# قوائم الكشف
# ============================================================
TRUSTED_DOMAINS = [
    "google.com","microsoft.com","apple.com","amazon.com","facebook.com",
    "twitter.com","instagram.com","youtube.com","github.com","wikipedia.org",
    "stackoverflow.com","linkedin.com","paypal.com","ebay.com","netflix.com",
    "gov.sa","gov.ae","gov.eg","gov.kw","snapchat.com","tiktok.com"
]
SUSPICIOUS_KEYWORDS = [
    "login","signin","verify","secure","update","account","confirm","banking",
    "paypal","password","credential","urgent","alert","suspended","locked",
    "winner","prize","free","click","limited","offer","bonus","reward",
    "تسجيل","دخول","حساب","تحقق","مكافأة","جائزة"
]
DANGEROUS_EXTENSIONS = [".exe",".bat",".cmd",".ps1",".vbs",".jar",".msi",".scr",".reg"]
HIGH_RISK_TLDS = [".tk",".ml",".ga",".cf",".gq",".xyz",".top",".click",".download",".stream"]

# ============================================================
# دوال الفحص
# ============================================================
def parse_url(url):
    if not url.startswith(("http://","https://")):
        url = "http://" + url
    parsed = urlparse(url)
    return {"url": url, "protocol": parsed.scheme, "domain": parsed.netloc,
            "path": parsed.path, "is_https": parsed.scheme == "https"}

def check_https(parsed):
    passed = parsed.get("is_https", False)
    return {"name": "بروتوكول HTTPS", "icon": "🔒",
            "result": "مشفر وآمن" if passed else "غير مشفر (HTTP)",
            "passed": passed, "score": 0 if passed else 25}

def check_ssl(domain):
    try:
        domain_clean = domain.split(":")[0]
        ctx = ssl.create_default_context()
        with socket.create_connection((domain_clean, 443), timeout=5) as s:
            with ctx.wrap_socket(s, server_hostname=domain_clean) as ss:
                cert = ss.getpeercert()
                expiry = datetime.datetime.strptime(cert["notAfter"], "%b %d %H:%M:%S %Y %Z")
                days = (expiry - datetime.datetime.utcnow()).days
                valid = days > 7
                return {"name": "شهادة SSL", "icon": "📜",
                        "result": f"صالحة - تنتهي {expiry.strftime('%Y-%m-%d')} (متبقي {days} يوم)" if valid else "منتهية أو قريبة الانتهاء",
                        "passed": valid, "score": 0 if valid else 20,
                        "expiry": expiry.strftime('%Y-%m-%d'), "ssl_valid": valid}
    except:
        return {"name": "شهادة SSL", "icon": "📜",
                "result": "لا يدعم SSL أو خطأ في الشهادة",
                "passed": False, "score": 20, "ssl_valid": False}

def check_domain(domain):
    d = domain.split(":")[0].lower()
    for t in TRUSTED_DOMAINS:
        if d == t or d.endswith("."+t):
            return {"name": "مصداقية النطاق", "icon": "🌐",
                    "result": f"نطاق موثوق: {t}", "passed": True, "score": 0, "flags": []}
    flags, score = [], 0
    for tld in HIGH_RISK_TLDS:
        if d.endswith(tld):
            flags.append(f"امتداد عالي المخاطر: {tld}"); score += 20
    if len(d) > 40: flags.append("النطاق طويل جداً"); score += 10
    if sum(c.isdigit() for c in d) > 4: flags.append("أرقام كثيرة في النطاق"); score += 10
    if d.count("-") > 3: flags.append("شرطات كثيرة"); score += 10
    return {"name": "مصداقية النطاق", "icon": "🌐",
            "result": "يبدو طبيعياً" if not flags else " | ".join(flags),
            "passed": not flags, "score": score, "flags": flags}

def check_ip(domain):
    d = domain.split(":")[0]
    try:
        ip = socket.gethostbyname(d)
        is_ip = bool(re.match(r"^\d+\.\d+\.\d+\.\d+$", d))
        return {"name": "عنوان IP", "icon": "📡",
                "result": f"{ip}" + (" (يستخدم IP مباشرة!)" if is_ip else ""),
                "passed": not is_ip, "score": 30 if is_ip else 0, "ip": ip}
    except:
        return {"name": "عنوان IP", "icon": "📡",
                "result": "تعذر الوصول - قد يكون وهمياً",
                "passed": False, "score": 40, "ip": "غير معروف"}

def check_keywords(url):
    found = [k for k in SUSPICIOUS_KEYWORDS if k in url.lower()]
    return {"name": "كلمات مشبوهة", "icon": "🔎",
            "result": "لا توجد كلمات مشبوهة" if not found else f"وُجدت: {', '.join(found)}",
            "passed": not found, "score": min(len(found)*10, 30), "flags": found}

def check_files(url):
    path = urlparse(url).path.lower()
    for ext in DANGEROUS_EXTENSIONS:
        if path.endswith(ext):
            return {"name": "امتداد الملف", "icon": "⚠️",
                    "result": f"ملف خطير: {ext}", "passed": False, "score": 40}
    return {"name": "امتداد الملف", "icon": "⚠️",
            "result": "لا امتدادات خطيرة", "passed": True, "score": 0}

def check_response(url):
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        r = urllib.request.urlopen(req, timeout=6)
        code = r.getcode()
        return {"name": "استجابة الخادم", "icon": "🔄",
                "result": f"كود الاستجابة: {code}", "passed": code < 400,
                "score": 0 if code < 400 else 20, "response_code": code}
    except urllib.error.HTTPError as e:
        return {"name": "استجابة الخادم", "icon": "🔄",
                "result": f"خطأ HTTP: {e.code}", "passed": False, "score": 15, "response_code": e.code}
    except:
        return {"name": "استجابة الخادم", "icon": "🔄",
                "result": "تعذر الاتصال بالخادم", "passed": False, "score": 10, "response_code": 0}

def scan_url(url):
    parsed = parse_url(url)
    domain = parsed.get("domain", "")
    checks = [
        check_https(parsed),
        check_ssl(domain),
        check_domain(domain),
        check_ip(domain),
        check_keywords(url),
        check_files(url),
        check_response(url),
    ]
    score = min(sum(c.get("score", 0) for c in checks), 100)
    flags = []
    for c in checks:
        flags.extend(c.get("flags", []))

    if score == 0:      level, color = "آمن", "safe"
    elif score <= 20:   level, color = "منخفض المخاطر", "low"
    elif score <= 50:   level, color = "مشبوه", "medium"
    else:               level, color = "خطير", "danger"

    ssl_check = next((c for c in checks if "SSL" in c["name"]), {})
    ip_check  = next((c for c in checks if "IP" in c["name"]), {})
    resp      = next((c for c in checks if "استجابة" in c["name"]), {})

    result = {
        "url": url, "domain": domain,
        "protocol": parsed.get("protocol",""),
        "ip": ip_check.get("ip",""),
        "is_https": parsed.get("is_https", False),
        "ssl_valid": ssl_check.get("ssl_valid", False),
        "ssl_expiry": ssl_check.get("expiry",""),
        "risk_score": score, "risk_level": level, "risk_color": color,
        "flags": list(set(flags)), "checks": checks,
        "response_code": resp.get("response_code", 0),
        "scan_time": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }

    # حفظ في قاعدة البيانات
    save_result(result)
    return result

def save_result(result):
    global memory_db
    entry = {
        "id": len(memory_db) + 1,
        "url": result["url"],
        "domain": result["domain"],
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "risk_color": result["risk_color"],
        "is_https": result["is_https"],
        "ssl_valid": result["ssl_valid"],
        "ip": result["ip"],
        "scan_time": result["scan_time"],
        "flags": result["flags"]
    }
    memory_db.insert(0, entry)
    if len(memory_db) > 100:
        memory_db = memory_db[:100]

    # حفظ في Supabase إذا متاح
    if DB_AVAILABLE and "YOUR_PASSWORD" not in DB_URL:
        try:
            conn = psycopg2.connect(DB_URL)
            cur = conn.cursor()
            cur.execute("""
                INSERT INTO url_scans (url, domain, risk_score, risk_level, is_https, ssl_valid, ip, scan_time)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
            """, (result["url"], result["domain"], result["risk_score"],
                  result["risk_level"], result["is_https"], result["ssl_valid"],
                  result["ip"], result["scan_time"]))
            conn.commit(); conn.close()
        except: pass

# ============================================================
# Routes
# ============================================================
@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/scan", methods=["POST"])
def api_scan():
    data = request.get_json()
    url = data.get("url","").strip()
    if not url:
        return jsonify({"error": "الرجاء إدخال رابط"}), 400
    try:
        result = scan_url(url)
        return jsonify(result)
    except Exception as e:
        return jsonify({"error": str(e)}), 500

@app.route("/api/history")
def api_history():
    return jsonify(memory_db[:20])

@app.route("/api/stats")
def api_stats():
    total = len(memory_db)
    safe    = sum(1 for r in memory_db if r["risk_score"] == 0)
    low     = sum(1 for r in memory_db if 0 < r["risk_score"] <= 20)
    medium  = sum(1 for r in memory_db if 20 < r["risk_score"] <= 50)
    danger  = sum(1 for r in memory_db if r["risk_score"] > 50)
    return jsonify({"total": total, "safe": safe, "low": low, "medium": medium, "danger": danger})

if __name__ == "__main__":

    import os

    port = int(os.environ.get("PORT", 5000))
    app.run(debug=False, host="0.0.0.0", port=port)