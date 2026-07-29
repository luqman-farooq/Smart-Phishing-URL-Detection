import sqlite3

DB_PATH = "scan_logs.db"

conn = sqlite3.connect(DB_PATH)
cur = conn.cursor()

# Check existing columns
cur.execute("PRAGMA table_info(scans)")
columns = [c[1] for c in cur.fetchall()]

if "rule_score" not in columns:
    print("Adding rule_score column...")
    cur.execute("ALTER TABLE scans ADD COLUMN rule_score INTEGER DEFAULT 0")
    conn.commit()
    print("✅ rule_score column added successfully")
else:
    print("ℹ️ rule_score column already exists")

conn.close()
