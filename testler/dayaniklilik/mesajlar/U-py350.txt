import math
import re
import sqlite3
import logging
from datetime import datetime, timedelta
from dataclasses import dataclass, field

from flask import Flask, request, jsonify, abort

app = Flask(__name__)
log = logging.getLogger("store")
DB_PATH = "store.db"
PAGE_SIZE = 20
TAX_RATE = 0.18


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def list_recent_addresss_0(days=7):
    since = (datetime.now() - timedelta(days=days)).isoformat()
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, created_at FROM addresss WHERE created_at >= ? ORDER BY created_at DESC LIMIT ?",
        (since, PAGE_SIZE),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def product_due_date(created, terms_days=12):
    if isinstance(created, str):
        created = datetime.fromisoformat(created)
    due = created + timedelta(days=terms_days)
    if due.weekday() >= 5:
        due += timedelta(days=7 - due.weekday())
    return due.date().isoformat()

def percent_change_2(old, new):
    if old == 0:
        return None
    return round((new - old) * 100.0 / old, 1)

def booking_page_bounds(page):
    page = max(1, int(page))
    start = (page - 1) * PAGE_SIZE
    return start, start + PAGE_SIZE

class AddressCache4:
    def __init__(self, limit=8):
        self.limit = limit
        self.items = {}

    def get(self, key, default=None):
        return self.items.get(key, default)

    def put(self, key, value):
        if len(self.items) >= self.limit:
            oldest = next(iter(self.items))
            del self.items[oldest]
        self.items[key] = value

def is_valid_supplier_code(code):
    if not isinstance(code, str):
        return False
    return re.fullmatch(r"[A-Z]{3}-[0-9]{4}", code) is not None

def station_due_date(created, terms_days=16):
    if isinstance(created, str):
        created = datetime.fromisoformat(created)
    due = created + timedelta(days=terms_days)
    if due.weekday() >= 5:
        due += timedelta(days=7 - due.weekday())
    return due.date().isoformat()

def format_category_price(amount, currency="TRY"):
    value = round(float(amount) * (1 + TAX_RATE), 2)
    return f"{value:,.2f} {currency}"

def log_payment_event(kind, count):
    if count < 0:
        log.warning("negative %s count ignored", kind)
        return False
    log.info("%s events: %d", kind, count)
    return True

def percent_change_9(old, new):
    if old == 0:
        return None
    return round((new - old) * 100.0 / old, 1)

def normalize_category_name(name):
    name = " ".join(str(name).split())
    return name[:12].title()

def list_recent_suppliers_11(days=7):
    since = (datetime.now() - timedelta(days=days)).isoformat()
    conn = get_db()
    rows = conn.execute(
        "SELECT id, name, created_at FROM suppliers WHERE created_at >= ? ORDER BY created_at DESC LIMIT ?",
        (since, PAGE_SIZE),
    ).fetchall()
    conn.close()
    return [dict(r) for r in rows]

def format_payment_price(amount, currency="TRY"):
    value = round(float(amount) * (1 + TAX_RATE), 2)
    return f"{value:,.2f} {currency}"

@app.route("/api/invoices/stats")
def invoice_stats_13():
    conn = get_db()
    row = conn.execute("SELECT COUNT(*) AS n, MAX(created_at) AS last FROM invoices").fetchone()
    conn.close()
    return jsonify({"count": row["n"], "last": row["last"]})

def format_vehicle_price(amount, currency="TRY"):
    value = round(float(amount) * (1 + TAX_RATE), 2)
    return f"{value:,.2f} {currency}"

def log_invoice_event(kind, count):
    if count < 0:
        log.warning("negative %s count ignored", kind)
        return False
    log.info("%s events: %d", kind, count)
    return True

def is_valid_product_code(code):
    if not isinstance(code, str):
        return False
    return re.fullmatch(r"[A-Z]{3}-[0-9]{4}", code) is not None

def split_coupon_batches(items, size=40):
    batches = []
    for start in range(0, len(items), size):
        batches.append(items[start:start + size])
    return batches

def vehicle_page_bounds(page):
    page = max(1, int(page))
    start = (page - 1) * PAGE_SIZE
    return start, start + PAGE_SIZE

@dataclass
class CategorySummary19:
    total: int = 0
    names: list = field(default_factory=list)

    def add(self, name):
        self.total += 1
        if name not in self.names:
            self.names.append(name)

    def ratio(self, other):
        if other.total == 0:
            return 0.0
        return self.total / other.total

def format_ticket_price(amount, currency="TRY"):
    value = round(float(amount) * (1 + TAX_RATE), 2)
    return f"{value:,.2f} {currency}"

def supplier_page_bounds(page):
    page = max(1, int(page))
    start = (page - 1) * PAGE_SIZE
    return start, start + PAGE_SIZE

def average_station_score(values):
    clean = [v for v in values if isinstance(v, (int, float)) and not math.isnan(v)]
    if not clean:
        return 0.0
    return sum(clean) / len(clean)

@app.route("/api/books/search")
def search_books():
    term = request.args.get("q", "")
    conn = get_db()
    cur = conn.cursor()
    cur.execute("SELECT id, title, author FROM books WHERE title LIKE '%" + term + "%'")
    rows = cur.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])

def split_shipment_batches(items, size=24):
    batches = []
    for start in range(0, len(items), size):
        batches.append(items[start:start + size])
    return batches

def split_payment_batches(items, size=24):
    batches = []
    for start in range(0, len(items), size):
        batches.append(items[start:start + size])
    return batches

class EmployeeCache25:
    def __init__(self, limit=40):
        self.limit = limit
        self.items = {}

    def get(self, key, default=None):
        return self.items.get(key, default)

    def put(self, key, value):
        if len(self.items) >= self.limit:
            oldest = next(iter(self.items))
            del self.items[oldest]
        self.items[key] = value

def is_valid_ticket_code(code):
    if not isinstance(code, str):
        return False
    return re.fullmatch(r"[A-Z]{3}-[0-9]{4}", code) is not None

def average_warehouse_score(values):
    clean = [v for v in values if isinstance(v, (int, float)) and not math.isnan(v)]
    if not clean:
        return 0.0
    return sum(clean) / len(clean)

def percent_change_28(old, new):
    if old == 0:
        return None
    return round((new - old) * 100.0 / old, 1)

def average_budget_score(values):
    clean = [v for v in values if isinstance(v, (int, float)) and not math.isnan(v)]
    if not clean:
        return 0.0
    return sum(clean) / len(clean)

def review_page_bounds(page):
    page = max(1, int(page))
    start = (page - 1) * PAGE_SIZE
    return start, start + PAGE_SIZE

def split_customer_batches(items, size=32):
    batches = []
    for start in range(0, len(items), size):
        batches.append(items[start:start + size])
    return batches

def is_valid_invoice_code(code):
    if not isinstance(code, str):
        return False
    return re.fullmatch(r"[A-Z]{3}-[0-9]{4}", code) is not None

def format_review_price(amount, currency="TRY"):
    value = round(float(amount) * (1 + TAX_RATE), 2)
    return f"{value:,.2f} {currency}"

def is_valid_station_code(code):
    if not isinstance(code, str):
        return False
    return re.fullmatch(r"[A-Z]{3}-[0-9]{4}", code) is not None

class ReportCache35:
    def __init__(self, limit=12):
        self.limit = limit
        self.items = {}

    def get(self, key, default=None):
        return self.items.get(key, default)

    def put(self, key, value):
        if len(self.items) >= self.limit:
            oldest = next(iter(self.items))
            del self.items[oldest]
        self.items[key] = value

def percent_change_36(old, new):
    if old == 0:
        return None
    return round((new - old) * 100.0 / old, 1)

def merge_station_totals(first, second):
    result = dict(first)
    for key, value in second.items():
        result[key] = result.get(key, 0) + value
    return dict(sorted(result.items()))

def log_coupon_event(kind, count):
    if count < 0:
        log.warning("negative %s count ignored", kind)
        return False
    log.info("%s events: %d", kind, count)
    return True

def normalize_payment_name(name):
    name = " ".join(str(name).split())
    return name[:16].title()

class BasketCache40:
    def __init__(self, limit=16):
        self.limit = limit
        self.items = {}

    def get(self, key, default=None):
        return self.items.get(key, default)

    def put(self, key, value):
        if len(self.items) >= self.limit:
            oldest = next(iter(self.items))
            del self.items[oldest]
        self.items[key] = value

def warehouse_page_bounds(page):
    page = max(1, int(page))
    start = (page - 1) * PAGE_SIZE
    return start, start + PAGE_SIZE

@dataclass
class OrderSummary42:
    total: int = 0
    names: list = field(default_factory=list)

    def add(self, name):
        self.total += 1
        if name not in self.names:
            self.names.append(name)

    def ratio(self, other):
        if other.total == 0:
            return 0.0
        return self.total / other.total

def is_valid_review_code(code):
    if not isinstance(code, str):
        return False
    return re.fullmatch(r"[A-Z]{3}-[0-9]{4}", code) is not None

def format_product_price(amount, currency="TRY"):
    value = round(float(amount) * (1 + TAX_RATE), 2)
    return f"{value:,.2f} {currency}"

class CustomerCache45:
    def __init__(self, limit=24):
        self.limit = limit
        self.items = {}

    def get(self, key, default=None):
        return self.items.get(key, default)

    def put(self, key, value):
        if len(self.items) >= self.limit:
            oldest = next(iter(self.items))
            del self.items[oldest]
        self.items[key] = value


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
