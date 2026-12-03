"""
Credit Card Fraud Detection System - simple college prototype.
Back-end: Python standard library only (http.server + sqlite3). No pip install needed.
Run:  python app.py      then open  http://localhost:8000
"""
import hmac
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

BASE = os.path.dirname(os.path.abspath(__file__))
DB = os.path.join(BASE, "fraud.db")
PORT = int(os.environ.get("PORT", "8000"))
ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "admin@123")
HOME_COUNTRY = "India"
INTERNATIONAL_LIMIT = 20000  # international transactions above this amount are flagged

SCHEMA = """
CREATE TABLE IF NOT EXISTS accounts(
    card_number TEXT PRIMARY KEY, account_number TEXT, holder TEXT, phone TEXT,
    home_city TEXT, status TEXT);
CREATE TABLE IF NOT EXISTS watchlist(             -- suspicious cards / merchants / accounts
    id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT, value TEXT, reason TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS transactions(          -- Transaction DB (D1)
    id INTEGER PRIMARY KEY AUTOINCREMENT, card_number TEXT, amount REAL, merchant_id TEXT,
    location TEXT, country TEXT, txn_type TEXT, created TEXT, risk_score INTEGER, reasons TEXT,
    decision TEXT);
CREATE TABLE IF NOT EXISTS alerts(                -- Alerts / Cases DB (D2)
    id INTEGER PRIMARY KEY AUTOINCREMENT, txn_id INTEGER, risk_score INTEGER,
    status TEXT, created TEXT);
CREATE TABLE IF NOT EXISTS trusted(               -- transactions the analyst cleared as false positive
    id INTEGER PRIMARY KEY AUTOINCREMENT, card_number TEXT, merchant_id TEXT, location TEXT,
    country TEXT, max_amount REAL, created TEXT);
CREATE TABLE IF NOT EXISTS notifications(
    id INTEGER PRIMARY KEY AUTOINCREMENT, alert_id INTEGER, card_number TEXT,
    message TEXT, response TEXT, created TEXT);
"""

SAMPLE_CARDS = [
    ("4111111111111111", "ACC1001", "Aarav Sharma", "9876500001", "Kolkata", "ACTIVE"),
    ("4222222222222222", "ACC1002", "Priya Das", "9876500002", "Delhi", "ACTIVE"),
    ("4333333333333333", "ACC1003", "Rohit Mehta", "9876500003", "Mumbai", "ACTIVE"),
    ("4444444444444444", "ACC1004", "Sneha Roy", "9876500004", "Kolkata", "INACTIVE"),
]


def db():
    con = sqlite3.connect(DB)
    con.row_factory = sqlite3.Row
    return con


def now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def init_db(reset=False):
    con = db()
    cols = [r["name"] for r in con.execute("PRAGMA table_info(accounts)")]
    if reset or (cols and "account_number" not in cols):  # old database layout -> start fresh
        for t in ("accounts", "transactions", "alerts", "notifications", "watchlist"):
            con.execute(f"DROP TABLE IF EXISTS {t}")
    con.executescript(SCHEMA)
    if "country" not in [r["name"] for r in con.execute("PRAGMA table_info(transactions)")]:
        con.execute("ALTER TABLE transactions ADD COLUMN country TEXT")  # keep older data
    if con.execute("SELECT COUNT(*) FROM accounts").fetchone()[0] == 0:
        con.executemany("INSERT INTO accounts VALUES (?,?,?,?,?,?)", SAMPLE_CARDS)
    con.commit()
    con.close()


# ---------------------------------------------------------------- 1. Validate
def validate(d):
    for f in ("card_number", "amount", "merchant_id", "location", "country", "txn_type"):
        if str(d.get(f, "")).strip() == "":
            raise ValueError(f"Rejected: missing field '{f}'")
    card = str(d["card_number"]).strip()
    if not re.fullmatch(r"\d{16}", card):
        raise ValueError("Rejected: card number must be 16 digits")
    try:
        amount = float(d["amount"])
    except ValueError:
        raise ValueError("Rejected: amount must be a number")
    if amount <= 0:
        raise ValueError("Rejected: amount must be greater than 0")
    if not re.fullmatch(r"[A-Za-z ]{2,40}", str(d["country"]).strip()):
        raise ValueError("Rejected: country must be letters only")
    if not re.fullmatch(r"[A-Za-z0-9]{3,15}", str(d["merchant_id"]).strip()):
        raise ValueError("Rejected: merchant ID must be 3-15 letters/digits")
    if d["txn_type"] not in ("ONLINE", "POS", "ATM"):
        raise ValueError("Rejected: invalid transaction type")
    return card, amount


# ---------------------------------------------------------------- 2. Detect fraud
def process_txn(d):
    card, amount = validate(d)
    con = db()
    acc = con.execute("SELECT * FROM accounts WHERE card_number=?", (card,)).fetchone()
    if not acc:  # prototype: an unknown card is registered at the "bank" as an active account
        con.execute("INSERT INTO accounts VALUES (?,?,?,?,?,?)",
                    (card, "ACC" + card[-8:], "New cardholder", "", d["location"].strip(), "ACTIVE"))
        acc = con.execute("SELECT * FROM accounts WHERE card_number=?", (card,)).fetchone()
    if acc["status"] != "ACTIVE":
        con.close()
        raise ValueError(f"Rejected: card/account is {acc['status']}")

    location = d["location"].strip()
    history = con.execute(
        "SELECT * FROM transactions WHERE card_number=? ORDER BY id DESC LIMIT 10", (card,)
    ).fetchall()

    score, reasons = 0, []
    # Rule 1: unusual amount
    if history:
        avg = sum(h["amount"] for h in history) / len(history)
        if amount > 3 * avg:
            score += 40
            reasons.append(f"Unusual amount (more than 3x average of {avg:.0f})")
    if amount >= 50000 and not any("Unusual" in r for r in reasons):
        score += 40
        reasons.append("Unusual amount (very high value)")
    # Rule 2: burst of transactions (more than 4 with the same card within 2 minutes)
    two_ago = (datetime.now() - timedelta(minutes=2)).strftime("%Y-%m-%d %H:%M:%S")
    prior = con.execute("SELECT COUNT(*) FROM transactions WHERE card_number=? AND created>=?",
                        (card, two_ago)).fetchone()[0]
    if prior >= 4:
        score += 60
        reasons.append(f"Multiple transactions ({prior + 1} with this card within 2 minutes)")
    # Rule 4: watchlist (suspicious card, merchant or account)
    merchant = d["merchant_id"].strip()
    hit = False
    for kind, value in (("CARD", card), ("MERCHANT", merchant), ("ACCOUNT", acc["account_number"])):
        w = con.execute("SELECT reason FROM watchlist WHERE kind=? AND LOWER(value)=LOWER(?)",
                        (kind, value)).fetchone()
        if w:
            if not hit:
                score += 60
                hit = True
            reasons.append(f"Watchlist match: {kind} {value}" + (f" ({w['reason']})" if w["reason"] else ""))
    # Rule 5: international transaction (country other than the home country)
    country = d["country"].strip()
    international = country.lower() != HOME_COUNTRY.lower()
    if international and amount > INTERNATIONAL_LIMIT:
        score += 40
        reasons.append(f"International transaction above Rs.{INTERNATIONAL_LIMIT:,} ({country})")
    # Rule 3: abrupt location change
    #   - country differs from the card's previous transaction -> stronger flag (+50)
    #   - same country but different city                      -> +30
    last_loc = history[0]["location"] if history else acc["home_city"]
    last_country = (history[0]["country"] if history and history[0]["country"] else HOME_COUNTRY)
    if history and country.lower() != last_country.lower():
        score += 50
        reasons.append(f"Abrupt country change ({last_country} to {country})")
    elif location.lower() != last_loc.lower():
        score += 30
        reasons.append(f"Location mismatch (last known: {last_loc})")

    score = min(score, 100)
    decision = "DECLINE" if score >= 70 else "HOLD_FOR_VERIFICATION" if score >= 30 else "APPROVE"

    # Same transaction already cleared as a false positive -> approve at once (watchlist still wins)
    if decision != "APPROVE" and not hit:
        ok = con.execute(
            "SELECT 1 FROM trusted WHERE card_number=? AND LOWER(merchant_id)=LOWER(?) "
            "AND LOWER(location)=LOWER(?) AND LOWER(country)=LOWER(?) AND ? <= max_amount",
            (card, merchant, location, country, amount)).fetchone()
        if ok:
            decision, score = "APPROVE", 0
            reasons = ["Auto-approved: same transaction was earlier cleared as a false positive"]

    cur = con.execute(
        "INSERT INTO transactions(card_number,amount,merchant_id,location,country,txn_type,created,"
        "risk_score,reasons,decision) VALUES (?,?,?,?,?,?,?,?,?,?)",
        (card, amount, d["merchant_id"].strip(), location, country, d["txn_type"], now(),
         score, "; ".join(reasons), decision))
    txn_id = cur.lastrowid
    if decision != "APPROVE":
        con.execute("INSERT INTO alerts(txn_id,risk_score,status,created) VALUES (?,?,?,?)",
                    (txn_id, score, "PENDING", now()))
    con.commit()
    con.close()
    return {"txn_id": txn_id, "decision": decision, "risk_score": score, "reasons": reasons}


# ---------------------------------------------------------------- 4. Analyst review
def list_alerts():
    con = db()
    rows = con.execute(
        "SELECT a.id, a.risk_score, a.status, a.created, t.card_number, t.amount, t.location, t.decision "
        "FROM alerts a JOIN transactions t ON t.id=a.txn_id "
        "ORDER BY (a.status='PENDING') DESC, a.risk_score DESC, a.id").fetchall()
    con.close()
    return [dict(r) for r in rows]


def alert_detail(aid):
    con = db()
    a = con.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
    if not a:
        con.close()
        raise ValueError("Alert not found")
    t = con.execute("SELECT * FROM transactions WHERE id=?", (a["txn_id"],)).fetchone()
    hist = con.execute(
        "SELECT * FROM transactions WHERE card_number=? AND id!=? ORDER BY id DESC LIMIT 5",
        (t["card_number"], t["id"])).fetchall()
    con.close()
    return {"alert": dict(a), "transaction": dict(t), "history": [dict(h) for h in hist]}


def analyst_decision(aid, decision):
    if decision not in ("CONFIRMED_FRAUD", "FALSE_POSITIVE"):
        raise ValueError("Invalid decision")
    con = db()
    a = con.execute("SELECT * FROM alerts WHERE id=?", (aid,)).fetchone()
    if not a:
        con.close()
        raise ValueError("Alert not found")
    if a["status"] != "PENDING":
        con.close()
        raise ValueError("This case is already closed")
    con.execute("UPDATE alerts SET status=? WHERE id=?", (decision, aid))
    t = con.execute("SELECT * FROM transactions WHERE id=?", (a["txn_id"],)).fetchone()
    if decision == "FALSE_POSITIVE":  # remember it so the same transaction is not held again
        old = con.execute(
            "SELECT * FROM trusted WHERE card_number=? AND LOWER(merchant_id)=LOWER(?) "
            "AND LOWER(location)=LOWER(?) AND LOWER(country)=LOWER(?)",
            (t["card_number"], t["merchant_id"], t["location"], t["country"] or "")).fetchone()
        if old:
            con.execute("UPDATE trusted SET max_amount=? WHERE id=?",
                        (max(old["max_amount"], t["amount"]), old["id"]))
        else:
            con.execute("INSERT INTO trusted(card_number,merchant_id,location,country,max_amount,created) "
                        "VALUES (?,?,?,?,?,?)",
                        (t["card_number"], t["merchant_id"], t["location"], t["country"] or "",
                         t["amount"], now()))
    if decision == "CONFIRMED_FRAUD":  # forward to notification process (5.1)
        msg = (f"SMS: Suspicious transaction of Rs.{t['amount']:.0f} at {t['merchant_id']} "
               f"({t['location']}) on your card ending {t['card_number'][-4:]}. Was this you?")
        con.execute("INSERT INTO notifications(alert_id,card_number,message,response,created) "
                    "VALUES (?,?,?,?,?)", (aid, t["card_number"], msg, None, now()))
    con.commit()
    con.close()
    return {"status": decision}


def report():
    con = db()
    q = lambda sql: con.execute(sql).fetchone()[0]
    r = {
        "total_transactions": q("SELECT COUNT(*) FROM transactions"),
        "approved": q("SELECT COUNT(*) FROM transactions WHERE decision='APPROVE'"),
        "declined": q("SELECT COUNT(*) FROM transactions WHERE decision='DECLINE'"),
        "suspicious": q("SELECT COUNT(*) FROM alerts"),
        "suspicious_amount": q(
            "SELECT COALESCE(SUM(t.amount),0) FROM alerts a JOIN transactions t ON t.id=a.txn_id"),
        "pending": q("SELECT COUNT(*) FROM alerts WHERE status='PENDING'"),
        "confirmed_fraud": q("SELECT COUNT(*) FROM alerts WHERE status='CONFIRMED_FRAUD'"),
        "false_positives": q("SELECT COUNT(*) FROM alerts WHERE status='FALSE_POSITIVE'"),
        "amount_prevented": q(
            "SELECT COALESCE(SUM(t.amount),0) FROM alerts a JOIN transactions t ON t.id=a.txn_id "
            "WHERE a.status='CONFIRMED_FRAUD'"),
    }
    r["transactions"] = [dict(x) for x in con.execute(
        "SELECT * FROM transactions ORDER BY id DESC LIMIT 50").fetchall()]
    con.close()
    return r


# ---------------------------------------------------------------- Watchlist
def list_watchlist():
    con = db()
    rows = [dict(r) for r in con.execute("SELECT * FROM watchlist ORDER BY id DESC").fetchall()]
    con.close()
    return rows


def add_watchlist(d):
    kind = d.get("kind")
    value = str(d.get("value", "")).strip()
    if kind not in ("CARD", "MERCHANT", "ACCOUNT"):
        raise ValueError("Choose Card, Merchant or Account")
    if not value:
        raise ValueError("Enter a value")
    if kind == "CARD" and not re.fullmatch(r"\d{16}", value):
        raise ValueError("Card number must be exactly 16 digits")
    if kind == "MERCHANT" and not re.fullmatch(r"[A-Za-z0-9]{3,15}", value):
        raise ValueError("Merchant ID must be 3-15 letters/digits")
    if kind == "ACCOUNT" and not re.fullmatch(r"(?i)ACC\d{4,8}", value):
        raise ValueError("Account number must look like ACC1001 (ACC + 4-8 digits)")
    con = db()
    if con.execute("SELECT 1 FROM watchlist WHERE kind=? AND LOWER(value)=LOWER(?)",
                   (kind, value)).fetchone():
        con.close()
        raise ValueError("Already on the watchlist")
    con.execute("INSERT INTO watchlist(kind,value,reason,created) VALUES (?,?,?,?)",
                (kind, value, str(d.get("reason", "")).strip(), now()))
    con.commit()
    con.close()
    return {"ok": True}


def remove_watchlist(wid):
    con = db()
    con.execute("DELETE FROM watchlist WHERE id=?", (wid,))
    con.commit()
    con.close()
    return {"ok": True}


# ---------------------------------------------------------------- 5. Notify cardholder
def get_notifications(card):
    con = db()
    rows = con.execute("SELECT * FROM notifications WHERE card_number=? ORDER BY id DESC",
                       (card,)).fetchall()
    con.close()
    return [dict(r) for r in rows]


def respond_notification(nid, response):
    if response not in ("GENUINE", "NOT_GENUINE"):
        raise ValueError("Invalid response")
    con = db()
    n = con.execute("SELECT * FROM notifications WHERE id=?", (nid,)).fetchone()
    if not n:
        con.close()
        raise ValueError("Notification not found")
    if n["response"]:
        con.close()
        raise ValueError("Already answered")
    con.execute("UPDATE notifications SET response=? WHERE id=?", (response, nid))
    blocked = False
    if response == "NOT_GENUINE":  # block-card request sent to bank (5.3)
        con.execute("UPDATE accounts SET status='BLOCKED' WHERE card_number=?", (n["card_number"],))
        blocked = True
    con.commit()
    con.close()
    return {"response": response, "card_blocked": blocked}


# ---------------------------------------------------------------- HTTP server
# ---------------------------------------------------------------- Login / sessions
SESSIONS = {}  # token -> {"role": "admin" | "user", "id": str}   (kept in memory)


def login_admin(d):
    password = str(d.get("password", ""))
    if not hmac.compare_digest(password.encode(), ADMIN_PASSWORD.encode()):
        raise PermissionError("Incorrect admin password")
    token = secrets.token_hex(16)
    SESSIONS[token] = {"role": "admin", "id": "admin"}
    return {"token": token, "role": "admin", "id": "admin"}


def login_user(d):
    uid = str(d.get("user_id", "")).strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,20}", uid):
        raise ValueError("User ID must be 1-20 letters, digits, _ . or -")
    token = secrets.token_hex(16)
    SESSIONS[token] = {"role": "user", "id": uid}
    return {"token": token, "role": "user", "id": uid}


ADMIN_ONLY = (r"/api/alerts(/\d+(/decision)?)?", r"/api/watchlist(/\d+/delete)?", r"/api/report")


class Handler(BaseHTTPRequestHandler):
    def session(self):
        return SESSIONS.get(self.headers.get("X-Token", ""))

    def authorize(self, path):
        """Raise PermissionError unless the caller may use this API path."""
        s = self.session()
        if not s:
            raise PermissionError("Please log in first")
        if any(re.fullmatch(p, path) for p in ADMIN_ONLY) and s["role"] != "admin":
            raise PermissionError("Admin access only")
        if path == "/api/transaction" and s["role"] != "user":
            raise PermissionError("Only users can submit transactions")
        return s

    def send_json(self, data, code=200):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        p = url.path
        try:
            if p == "/":
                with open(os.path.join(BASE, "index.html"), "rb") as f:
                    body = f.read()
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            elif p.startswith("/api/") and not self.authorize(p):
                pass
            elif p == "/api/me":
                self.send_json(self.session())
            elif p == "/api/watchlist":
                self.send_json(list_watchlist())
            elif p == "/api/alerts":
                self.send_json(list_alerts())
            elif re.fullmatch(r"/api/alerts/\d+", p):
                self.send_json(alert_detail(int(p.split("/")[-1])))
            elif p == "/api/report":
                self.send_json(report())
            elif p == "/api/notifications":
                card = parse_qs(url.query).get("card", [""])[0]
                self.send_json(get_notifications(card))
            else:
                self.send_json({"error": "Not found"}, 404)
        except PermissionError as e:
            self.send_json({"error": str(e)}, 401)
        except ValueError as e:
            self.send_json({"error": str(e)}, 400)

    def do_POST(self):
        p = urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length", 0))
            data = json.loads(self.rfile.read(n) or b"{}")
            if p == "/api/login/admin":
                self.send_json(login_admin(data))
            elif p == "/api/login/user":
                self.send_json(login_user(data))
            elif p == "/api/logout":
                SESSIONS.pop(self.headers.get("X-Token", ""), None)
                self.send_json({"ok": True})
            elif p.startswith("/api/") and not self.authorize(p):
                pass
            elif p == "/api/transaction":
                self.send_json(process_txn(data))
            elif re.fullmatch(r"/api/alerts/\d+/decision", p):
                self.send_json(analyst_decision(int(p.split("/")[3]), data.get("decision")))
            elif re.fullmatch(r"/api/notifications/\d+/respond", p):
                self.send_json(respond_notification(int(p.split("/")[3]), data.get("response")))
            elif p == "/api/watchlist":
                self.send_json(add_watchlist(data))
            elif re.fullmatch(r"/api/watchlist/\d+/delete", p):
                self.send_json(remove_watchlist(int(p.split("/")[3])))
            else:
                self.send_json({"error": "Not found"}, 404)
        except PermissionError as e:
            self.send_json({"error": str(e)}, 401)
        except ValueError as e:
            self.send_json({"error": str(e)}, 400)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    init_db()
    print(f"Fraud Detection System running at http://localhost:{PORT}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
