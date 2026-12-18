import sqlite3
import database


def test_legacy_database_migrates_and_accepts_new_scans(tmp_path, monkeypatch):
    db_path = tmp_path / "legacy.db"
    connection = sqlite3.connect(db_path)
    connection.execute("""
        CREATE TABLE scans (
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
    connection.execute(
        "INSERT INTO scans(url, score, status) VALUES (?, ?, ?)",
        ("https://old.example", 0, "Low Risk"),
    )
    connection.commit()
    connection.close()

    monkeypatch.setattr(database, "DB_NAME", db_path)
    database.create_table()
    assert database.get_scans()[0]["verdict"] == "Low Risk"

    analysis = {"hostname": "example.com", "registered_domain": "example.com", "indicators": []}
    vt = {"url_report": {"status": "not_found"}, "domain_report": {"status": "not_found"}}
    sb = {"status": "not_configured"}
    verdict = {"verdict": "Insufficient Data", "explanation": "test"}
    database.save_scan("https://example.com", analysis, vt, sb, verdict)

    assert len(database.get_scans()) == 2
    assert database.get_scans()[0]["verdict"] == "Insufficient Data"
    assert database.delete_scan(database.get_scans()[0]["id"]) == 1
