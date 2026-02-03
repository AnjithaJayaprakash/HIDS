"""Maintenance CLI helpers.

Provides a small, safe cleanup utility for SQLite event databases.

Usage examples:
- Delete all local needs_review rows:
  python -m ids_runtime.cleanup_events --local --delete-needs-review

- Reject pending BENIGN needs_review rows in admin DB:
  python -m ids_runtime.cleanup_events --admin --reject-benign-needs-review

- Delete all admin needs_review rows:
  python -m ids_runtime.cleanup_events --admin --delete-needs-review
"""

from __future__ import annotations

import argparse
import os
import sqlite3
from pathlib import Path
from typing import Iterable, Tuple


def _repo_root() -> Path:
    # ids_runtime/cleanup_events.py -> repo root
    return Path(__file__).resolve().parents[1]


def _default_local_db_path() -> Path:
    return Path(os.environ.get("LOCAL_EVENTS_DB", str(Path.home() / ".ids_runtime" / "events.db")))


def _default_admin_db_path() -> Path:
    return _repo_root() / "web_admin" / "data" / "admin_events.db"


def _exec(db_path: Path, statements: Iterable[Tuple[str, Tuple[object, ...]]]) -> int:
    if not db_path.exists():
        return 0
    conn = sqlite3.connect(str(db_path))
    try:
        total = 0
        for sql, params in statements:
            cur = conn.execute(sql, params)
            total += int(cur.rowcount or 0)
        conn.commit()
        return total
    finally:
        try:
            conn.close()
        except Exception:
            pass


def _cleanup_local(db_path: Path, *, delete_needs_review: bool, delete_all: bool) -> int:
    if delete_all:
        return _exec(db_path, [("DELETE FROM events", ())])
    if delete_needs_review:
        return _exec(db_path, [("DELETE FROM events WHERE LOWER(event_type)=?", ("needs_review",))])
    return 0


def _cleanup_admin(
    db_path: Path,
    *,
    delete_needs_review: bool,
    delete_all: bool,
    reject_benign_needs_review: bool,
) -> int:
    if delete_all:
        return _exec(db_path, [("DELETE FROM events", ())])

    statements: list[Tuple[str, Tuple[object, ...]]] = []

    if reject_benign_needs_review:
        statements.append(
            (
                """
                UPDATE events
                SET status='rejected',
                    admin_comment=COALESCE(admin_comment, 'Auto-suppressed: BENIGN must never be reviewed.'),
                    decided_at=COALESCE(decided_at, strftime('%s','now'))
                WHERE status='pending'
                  AND LOWER(event_type)='needs_review'
                  AND UPPER(TRIM(COALESCE(anomaly_class, ''))) IN ('BENIGN', 'NORMAL')
                """,
                (),
            )
        )

    if delete_needs_review:
        statements.append(("DELETE FROM events WHERE LOWER(event_type)=?", ("needs_review",)))

    if not statements:
        return 0

    return _exec(db_path, statements)


def main() -> int:
    parser = argparse.ArgumentParser(description="Cleanup local/admin IDS event SQLite DBs")

    parser.add_argument("--local", action="store_true", help="Target local device events DB")
    parser.add_argument("--admin", action="store_true", help="Target admin events DB")

    parser.add_argument(
        "--delete-needs-review",
        action="store_true",
        help="Delete needs_review rows (safer than deleting everything)",
    )
    parser.add_argument("--reject-benign-needs-review", action="store_true", help="Admin-only: auto-reject BENIGN reviews")
    parser.add_argument("--delete-all", action="store_true", help="Delete all events (DANGEROUS)")

    args = parser.parse_args()

    if not (args.local or args.admin):
        parser.error("Select at least one target: --local and/or --admin")

    if not (args.delete_needs_review or args.reject_benign_needs_review or args.delete_all):
        parser.error("Select an action: --delete-needs-review, --reject-benign-needs-review, or --delete-all")

    if args.delete_all and (args.delete_needs_review or args.reject_benign_needs_review):
        parser.error("--delete-all cannot be combined with other actions")

    total = 0

    if args.local:
        local_db = _default_local_db_path()
        changed = _cleanup_local(local_db, delete_needs_review=args.delete_needs_review, delete_all=args.delete_all)
        print(f"Local DB: {local_db} -> changed {changed} rows")
        total += changed

    if args.admin:
        admin_db = _default_admin_db_path()
        changed = _cleanup_admin(
            admin_db,
            delete_needs_review=args.delete_needs_review,
            delete_all=args.delete_all,
            reject_benign_needs_review=args.reject_benign_needs_review,
        )
        print(f"Admin DB:  {admin_db} -> changed {changed} rows")
        total += changed

    print(f"Total changed rows: {total}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
