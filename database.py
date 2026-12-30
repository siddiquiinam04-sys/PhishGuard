"SQLite persistence for PhishGuard scan evidence."
import json, sqlite3
from pathlib import Path
DB_NAME=Path(__file__).with_name("phishguard.db")
def get_connection():
    conn=sqlite3.connect(DB_NAME); conn.row_factory=sqlite3.Row; return conn
def create_table():
    with get_connection() as conn:
        conn.execute("""CREATE TABLE IF NOT EXISTS scans (
        id INTEGER PRIMARY KEY AUTOINCREMENT,url TEXT NOT NULL,hostname TEXT,registered_domain TEXT,
        verdict TEXT NOT NULL,explanation TEXT,local_indicators TEXT,vt_url_report TEXT,
        vt_domain_report TEXT,safe_browsing_report TEXT,urlhaus_report TEXT,
        scanned_at TEXT DEFAULT CURRENT_TIMESTAMP)""")
        columns={r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
        additions={"hostname":"TEXT","registered_domain":"TEXT","verdict":"TEXT","explanation":"TEXT",
        "local_indicators":"TEXT","vt_url_report":"TEXT","vt_domain_report":"TEXT",
        "safe_browsing_report":"TEXT","urlhaus_report":"TEXT"}
        for name,kind in additions.items():
            if name not in columns: conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {kind}")
        if "status" in columns: conn.execute("UPDATE scans SET verdict=status WHERE verdict IS NULL AND status IS NOT NULL")
def save_scan(url,analysis,vt_results,safe_result,verdict,urlhaus_result=None):
    values={"url":url,"hostname":analysis.get("hostname"),"registered_domain":analysis.get("registered_domain"),
    "verdict":verdict.get("verdict"),"explanation":verdict.get("explanation"),
    "local_indicators":json.dumps(analysis.get("indicators",[]),ensure_ascii=False),
    "vt_url_report":json.dumps(vt_results.get("url_report",{}),ensure_ascii=False),
    "vt_domain_report":json.dumps(vt_results.get("domain_report",{}),ensure_ascii=False),
    "safe_browsing_report":json.dumps(safe_result,ensure_ascii=False),
    "urlhaus_report":json.dumps(urlhaus_result or {"status":"not_configured"},ensure_ascii=False)}
    with get_connection() as conn:
        columns={r["name"] for r in conn.execute("PRAGMA table_info(scans)")}
        if "score" in columns: values["score"]=0
        if "status" in columns: values["status"]=verdict.get("verdict")
        names=[n for n in values if n in columns]
        conn.execute(f"INSERT INTO scans ({', '.join(names)}) VALUES ({', '.join('?' for _ in names)})",tuple(values[n] for n in names))
def get_scans():
    with get_connection() as conn: return [dict(r) for r in conn.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()]
def delete_scan(scan_id):
    with get_connection() as conn: return conn.execute("DELETE FROM scans WHERE id=?",(scan_id,)).rowcount
