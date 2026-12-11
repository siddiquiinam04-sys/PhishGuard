
import sqlite3

DB_NAME = "phishguard.db"


def get_connection():
    return sqlite3.connect(DB_NAME)


def create_table():

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute("""
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            score INTEGER NOT NULL,
            status TEXT NOT NULL,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            vt_malicious INTEGER,
            vt_suspicious INTEGER,
            vt_harmless INTEGER,
            vt_undetected INTEGER
        )
    """)

    # Add new columns to existing databases if missing
    cursor.execute("PRAGMA table_info(scans)")
    existing_columns = [
        column[1] for column in cursor.fetchall()
    ]

    new_columns = {
        "vt_malicious": "INTEGER",
        "vt_suspicious": "INTEGER",
        "vt_harmless": "INTEGER",
        "vt_undetected": "INTEGER"
    }

    for column, data_type in new_columns.items():

        if column not in existing_columns:

            cursor.execute(
                f"ALTER TABLE scans ADD COLUMN {column} {data_type}"
            )

    conn.commit()
    conn.close()


def save_scan(url, score, status, vt_result=None):

    conn = get_connection()
    cursor = conn.cursor()

    vt_malicious = None
    vt_suspicious = None
    vt_harmless = None
    vt_undetected = None

    if vt_result and vt_result.get("success"):

        vt_malicious = vt_result.get("malicious", 0)
        vt_suspicious = vt_result.get("suspicious", 0)
        vt_harmless = vt_result.get("harmless", 0)
        vt_undetected = vt_result.get("undetected", 0)

    cursor.execute("""
        INSERT INTO scans (
            url,
            score,
            status,
            vt_malicious,
            vt_suspicious,
            vt_harmless,
            vt_undetected
        )
        VALUES (?, ?, ?, ?, ?, ?, ?)
    """, (
        url,
        score,
        status,
        vt_malicious,
        vt_suspicious,
        vt_harmless,
        vt_undetected
    ))

    conn.commit()
    conn.close()


def get_scans(include_virustotal=False):

    conn = get_connection()
    cursor = conn.cursor()

    if include_virustotal:

        cursor.execute("""
            SELECT
                id,
                url,
                score,
                status,
                scanned_at,
                vt_malicious,
                vt_suspicious,
                vt_harmless,
                vt_undetected
            FROM scans
            ORDER BY id DESC
        """)

    else:

        cursor.execute("""
            SELECT id, url, score, status, scanned_at
            FROM scans
            ORDER BY id DESC
        """)

    records = cursor.fetchall()
    conn.close()

    return records


def delete_scan(scan_id):

    conn = get_connection()
    cursor = conn.cursor()

    cursor.execute(
        "DELETE FROM scans WHERE id = ?",
        (scan_id,)
    )

    conn.commit()

    deleted = cursor.rowcount

    conn.close()

    return deleted

