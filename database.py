"""SQLite persistence for PhishGuard scan evidence."""

import json
import sqlite3
from pathlib import Path


DB_NAME = Path(__file__).with_name("phishguard.db")


def get_connection():
    """Create a SQLite connection that returns rows by column name."""
    connection = sqlite3.connect(DB_NAME)
    connection.row_factory = sqlite3.Row
    return connection


def create_table():
    """Create the scans table and safely migrate older project databases."""
    with get_connection() as connection:
        connection.execute(
            """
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
                urlhaus_report TEXT,
                scanned_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
            """
        )

        columns = {row["name"] for row in connection.execute("PRAGMA table_info(scans)")}
        additions = {
            "hostname": "TEXT",
            "registered_domain": "TEXT",
            "verdict": "TEXT",
            "explanation": "TEXT",
            "local_indicators": "TEXT",
            "vt_url_report": "TEXT",
            "vt_domain_report": "TEXT",
            "safe_browsing_report": "TEXT",
            "urlhaus_report": "TEXT",
        }

        for name, column_type in additions.items():
            if name not in columns:
                connection.execute(f"ALTER TABLE scans ADD COLUMN {name} {column_type}")

        # Preserve old records from schemas that used a status column.
        if "status" in columns:
            connection.execute(
                "UPDATE scans SET verdict = status WHERE verdict IS NULL AND status IS NOT NULL"
            )


def save_scan(url, analysis, vt_results, safe_result, verdict, urlhaus_result=None):
    """Persist the submitted URL, verdict, and provider evidence."""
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
        "urlhaus_report": json.dumps(
            urlhaus_result or {"status": "not_configured"}, ensure_ascii=False
        ),
    }

    with get_connection() as connection:
        columns = {row["name"] for row in connection.execute("PRAGMA table_info(scans)")}

        # Older databases may still require these legacy NOT NULL columns.
        if "score" in columns:
            values["score"] = 0
        if "status" in columns:
            values["status"] = verdict.get("verdict")

        names = [name for name in values if name in columns]
        placeholders = ", ".join("?" for _ in names)
        connection.execute(
            f"INSERT INTO scans ({', '.join(names)}) VALUES ({placeholders})",
            tuple(values[name] for name in names),
        )


def get_scans():
    """Return saved investigations, newest first."""
    with get_connection() as connection:
        rows = connection.execute("SELECT * FROM scans ORDER BY id DESC").fetchall()
        return [dict(row) for row in rows]


def delete_scan(scan_id):
    """Delete one saved investigation by its numeric ID."""
    with get_connection() as connection:
        cursor = connection.execute("DELETE FROM scans WHERE id = ?", (scan_id,))
        return cursor.rowcount
