"""Create a timestamped SQLite backup before migrations. Never deletes or overwrites the source DB."""
from datetime import datetime
from pathlib import Path
import os
import sqlite3

ROOT = Path(__file__).resolve().parent

def load_env(path):
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = line.split("=", 1)
        os.environ.setdefault(key.strip(), value.strip().strip('"').strip("'"))

load_env(ROOT / ".env")
load_env(ROOT / "backend" / ".env")
if os.environ.get("DB_ENGINE", "sqlite").lower() == "postgres":
    if os.environ.get("POSTGRES_BACKUP_CONFIRMED", "") != "1":
        raise SystemExit("PostgreSQL selected. Run pg_dump successfully, then set POSTGRES_BACKUP_CONFIRMED=1 before setup/migration.")
    print("PostgreSQL backup confirmation supplied; proceeding. Verify your pg_dump file is safely stored.")
    raise SystemExit(0)
raw = os.environ.get("SQLITE_PATH", "db.sqlite3")
p = Path(raw)
if not p.is_absolute():
    p = (ROOT / "backend" / p).resolve()
if not p.exists():
    print(f"No existing SQLite database at {p}; nothing to back up.")
    raise SystemExit(0)
stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
backup = p.with_name(f"{p.stem}.backup_{stamp}{p.suffix}")
try:
    with sqlite3.connect(p, timeout=30) as source:
        with sqlite3.connect(backup, timeout=30) as target:
            source.backup(target)
            integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
    if integrity != "ok":
        raise RuntimeError(f"SQLite integrity_check returned: {integrity}")
except Exception:
    backup.unlink(missing_ok=True)
    raise
if not backup.is_file() or backup.stat().st_size == 0:
    backup.unlink(missing_ok=True)
    raise SystemExit("Database backup verification failed; migration must not proceed.")
print(f"Database backup created and integrity-checked: {backup}")
