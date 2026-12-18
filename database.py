"""SQLite persistence for PhishGuard scan evidence."""
import json
import sqlite3
from pathlib import Path

DB_NAME = Path(__file__).with_name("phishguard.db")


def get_connection():
    conn = sqlite3.connect(DB_NAME)
    conn.row_factory = sqlite3.Row
    return conn


def create_table():
    with get_connection() as conn:
        conn.execute("""
            CREATE TABLE IF NOT EXISTS scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                url TEXT NOT NULL,
                hostname TEXT,
                registered_domain TEXT,
                verdict TEXT NOT NULL,
                explanation TEXT,
                local_indicators TEXT,
                vt_url_report TEXT,
                vt_domain_report TEXT,
                safe_browsing_report TEXT,
                scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        """)
        # Upgrade older project databases without deleting their old records.
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        additions = {
            "hostname": "TEXT",
            "registered_domain": "TEXT",
            "verdict": "TEXT",
            "explanation": "TEXT",
            "local_indicators": "TEXT",
            "vt_url_report": "TEXT",
            "vt_domain_report": "TEXT",
            "safe_browsing_report": "TEXT",
        }
        for name, kind in additions.items():
            if name not in columns:
                conn.execute(f"ALTER TABLE scans ADD COLUMN {name} {kind}")
        # Preserve legacy status in verdict for old records.
        conn.execute("UPDATE scans SET verdict = status WHERE verdict IS NULL AND status IS NOT NULL")


def save_scan(url, analysis, vt_results, safe_result, verdict):
    values = {
        "url": url,
        "hostname": analysis.get("hostname"),
        "registered_domain": analysis.get("registered_domain"),
        "verdict": verdict.get("verdict"),
        "explanation": verdict.get("explanation"),
        "local_indicators": json.dumps(analysis.get("indicators", []), ensure_ascii=False),
        "vt_url_report": json.dumps(vt_results.get("url_report", {}), ensure_ascii=False),
        "vt_domain_report": json.dumps(vt_results.get("domain_report", {}), ensure_ascii=False),
        "safe_browsing_report": json.dumps(safe_result, ensure_ascii=False),
    }
    with get_connection() as conn:
        columns = {row["name"] for row in conn.execute("PRAGMA table_info(scans)")}
        # Older versions declared score/status as NOT NULL. Populate those legacy
        # columns too so existing databases remain writable after the upgrade.
        if "score" in columns:
            values["score"] = 0
        if "status" in columns:
            values["status"] = verdict.get("verdict")
        names = [name for name in values if name in columns]
        placeholders = ", ".join("?" for _ in names)
        conn.execute(
            f"INSERT INTO scans ({', '.join(names)}) VALUES ({placeholders})",
            tuple(values[name] for name in names),
        )


def get_scans():
    with get_connection() as conn:
        return [dict(row) for row in conn.execute(
            "SELECT * FROM scans ORDER BY id DESC"
        ).fetchall()]


def delete_scan(scan_id):
    with get_connection() as conn:
        cursor = conn.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount
