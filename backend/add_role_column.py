import sqlite3

conn = sqlite3.connect("scan_logs.db")
cur = conn.cursor()

try:
    cur.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
    print("✅ role column added successfully")
except Exception as e:
    print("⚠️", e)

conn.commit()
conn.close()
