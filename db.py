"""CampusFlow SQLite database, versioned Python migrations, and VIT Vellore seed script.

Usage:
    python db.py migrate   # Apply pending schema migrations
    python db.py seed      # Insert idempotent VIT Vellore sample data
    python db.py reset     # Delete local DB, migrate, and re-seed
"""

from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import sqlite3
import sys
import threading
import uuid
from typing import Iterator

DEFAULT_DB_PATH = str(Path(__file__).resolve().parent / "campusflow.db")
write_lock = threading.RLock()


def get_db_path() -> str:
    return os.getenv("DATABASE_PATH", DEFAULT_DB_PATH)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def utc_iso(dt: datetime | None = None) -> str:
    target = dt or utc_now()
    if target.tzinfo is None:
        target = target.replace(tzinfo=timezone.utc)
    return target.astimezone(timezone.utc).isoformat()


def parse_utc(value: str) -> datetime:
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        return dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def new_id() -> str:
    return str(uuid.uuid4())


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    digest = hashlib.scrypt(password.encode("utf-8"), salt=salt, n=2**14, r=8, p=1, dklen=64)
    return f"scrypt${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    try:
        scheme, salt_hex, digest_hex = stored_hash.split("$", 2)
        if scheme != "scrypt":
            return False
        derived = hashlib.scrypt(
            password.encode("utf-8"),
            salt=bytes.fromhex(salt_hex),
            n=2**14,
            r=8,
            p=1,
            dklen=64,
        )
        return hmac.compare_digest(derived.hex(), digest_hex)
    except (ValueError, TypeError):
        return False


def generate_ticket_code() -> str:
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    p1 = "".join(secrets.choice(alphabet) for _ in range(4))
    p2 = "".join(secrets.choice(alphabet) for _ in range(4))
    return f"CF-{p1}-{p2}"


def connect(db_path: str | None = None) -> sqlite3.Connection:
    path = db_path or get_db_path()
    conn = sqlite3.connect(path, timeout=15, check_same_thread=False, isolation_level=None)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA busy_timeout = 10000")
    if path != ":memory:":
        conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def atomic_write(conn: sqlite3.Connection) -> Iterator[sqlite3.Connection]:
    """Serialize concurrent writes in-process and inside SQLite via BEGIN IMMEDIATE."""
    with write_lock:
        conn.execute("BEGIN IMMEDIATE")
        try:
            yield conn
            conn.execute("COMMIT")
        except Exception:
            conn.execute("ROLLBACK")
            raise


# Versioned Python migrations (replaces external Alembic/YAML/INI tooling for the MVP).
MIGRATIONS: list[tuple[int, str, str]] = [
    (
        1,
        "initial_schema",
        """
        CREATE TABLE users (
            id TEXT PRIMARY KEY,
            email TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            full_name TEXT NOT NULL,
            role TEXT NOT NULL DEFAULT 'student' CHECK (role IN ('student', 'admin')),
            registration_number TEXT UNIQUE,
            branch TEXT,
            year_of_study INTEGER CHECK (year_of_study IS NULL OR year_of_study BETWEEN 1 AND 6),
            phone TEXT,
            created_at TEXT NOT NULL
        );

        CREATE TABLE organizations (
            id TEXT PRIMARY KEY,
            slug TEXT NOT NULL UNIQUE,
            name TEXT NOT NULL,
            category TEXT NOT NULL CHECK (category IN ('student_chapter', 'technical_club', 'cultural', 'sports', 'community')),
            description TEXT NOT NULL DEFAULT '',
            is_verified INTEGER NOT NULL DEFAULT 0 CHECK (is_verified IN (0, 1)),
            created_at TEXT NOT NULL
        );

        CREATE TABLE organization_members (
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            role TEXT NOT NULL CHECK (role IN ('owner', 'admin', 'volunteer')),
            created_at TEXT NOT NULL,
            PRIMARY KEY (organization_id, user_id)
        );

        CREATE TABLE events (
            id TEXT PRIMARY KEY,
            organization_id TEXT NOT NULL REFERENCES organizations(id) ON DELETE CASCADE,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            category TEXT NOT NULL CHECK (category IN ('workshop', 'hackathon', 'talk', 'competition', 'cultural', 'meetup', 'other')),
            status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'published', 'cancelled', 'completed')),
            mode TEXT NOT NULL DEFAULT 'in_person' CHECK (mode IN ('in_person', 'online', 'hybrid')),
            venue_building TEXT,
            venue_detail TEXT,
            online_url TEXT,
            starts_at TEXT NOT NULL,
            ends_at TEXT NOT NULL,
            capacity INTEGER CHECK (capacity IS NULL OR capacity > 0),
            waitlist_enabled INTEGER NOT NULL DEFAULT 1 CHECK (waitlist_enabled IN (0, 1)),
            fee_inr INTEGER NOT NULL DEFAULT 0 CHECK (fee_inr >= 0),
            tags_json TEXT NOT NULL DEFAULT '[]',
            custom_questions_json TEXT NOT NULL DEFAULT '[]',
            cancellation_reason TEXT,
            created_at TEXT NOT NULL,
            CHECK (ends_at > starts_at)
        );
        CREATE INDEX idx_events_discovery ON events(status, category, starts_at);

        CREATE TABLE saved_events (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, event_id)
        );

        CREATE TABLE registrations (
            id TEXT PRIMARY KEY,
            event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            status TEXT NOT NULL CHECK (status IN ('confirmed', 'waitlisted', 'checked_in', 'cancelled')),
            ticket_code TEXT NOT NULL UNIQUE,
            custom_answers_json TEXT NOT NULL DEFAULT '{}',
            registered_at TEXT NOT NULL,
            waitlisted_at TEXT,
            promoted_at TEXT,
            checked_in_at TEXT,
            cancelled_at TEXT,
            UNIQUE (event_id, user_id)
        );
        CREATE INDEX idx_registrations_event_status ON registrations(event_id, status);
        CREATE INDEX idx_registrations_waitlist ON registrations(event_id, status, waitlisted_at, id);

        CREATE TABLE notifications (
            id TEXT PRIMARY KEY,
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            event_id TEXT REFERENCES events(id) ON DELETE SET NULL,
            kind TEXT NOT NULL,
            message TEXT NOT NULL,
            is_read INTEGER NOT NULL DEFAULT 0 CHECK (is_read IN (0, 1)),
            created_at TEXT NOT NULL
        );

        CREATE TABLE idempotency_keys (
            user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
            scope TEXT NOT NULL,
            key TEXT NOT NULL,
            status_code INTEGER NOT NULL,
            response_json TEXT NOT NULL,
            created_at TEXT NOT NULL,
            PRIMARY KEY (user_id, scope, key)
        );
        """,
    ),
]


def migrate(db_path: str | None = None) -> list[str]:
    conn = connect(db_path)
    applied: list[str] = []
    try:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS schema_migrations (
                version INTEGER PRIMARY KEY,
                name TEXT NOT NULL,
                applied_at TEXT NOT NULL
            )
            """
        )
        done = {
            row["version"]
            for row in conn.execute("SELECT version FROM schema_migrations").fetchall()
        }
        for version, name, sql in MIGRATIONS:
            if version in done:
                continue
            with atomic_write(conn):
                for statement in sql.split(";"):
                    stmt = statement.strip()
                    if stmt:
                        conn.execute(stmt)
                conn.execute(
                    "INSERT INTO schema_migrations (version, name, applied_at) VALUES (?, ?, ?)",
                    (version, name, utc_iso()),
                )
            applied.append(f"{version:03d}_{name}")
        return applied
    finally:
        conn.close()


def _get_or_create_user(conn: sqlite3.Connection, email: str, password: str, **fields) -> str:
    row = conn.execute("SELECT id FROM users WHERE email = ?", (email,)).fetchone()
    if row:
        return row["id"]
    uid = new_id()
    conn.execute(
        """
        INSERT INTO users (id, email, password_hash, full_name, role, registration_number, branch, year_of_study, phone, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            uid,
            email,
            hash_password(password),
            fields["full_name"],
            fields.get("role", "student"),
            fields.get("registration_number"),
            fields.get("branch"),
            fields.get("year_of_study"),
            fields.get("phone"),
            utc_iso(),
        ),
    )
    return uid


def _get_or_create_org(conn: sqlite3.Connection, slug: str, **fields) -> str:
    row = conn.execute("SELECT id FROM organizations WHERE slug = ?", (slug,)).fetchone()
    if row:
        return row["id"]
    oid = new_id()
    conn.execute(
        """
        INSERT INTO organizations (id, slug, name, category, description, is_verified, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (
            oid,
            slug,
            fields["name"],
            fields["category"],
            fields.get("description", ""),
            1 if fields.get("is_verified") else 0,
            utc_iso(),
        ),
    )
    return oid


def _get_or_create_event(conn: sqlite3.Connection, event_id: str, **fields) -> str:
    row = conn.execute("SELECT id FROM events WHERE id = ?", (event_id,)).fetchone()
    if row:
        return row["id"]
    conn.execute(
        """
        INSERT INTO events (
            id, organization_id, title, description, category, status, mode,
            venue_building, venue_detail, online_url, starts_at, ends_at,
            capacity, waitlist_enabled, fee_inr, tags_json, custom_questions_json, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            event_id,
            fields["organization_id"],
            fields["title"],
            fields["description"],
            fields["category"],
            fields["status"],
            fields.get("mode", "in_person"),
            fields.get("venue_building"),
            fields.get("venue_detail"),
            fields.get("online_url"),
            fields["starts_at"],
            fields["ends_at"],
            fields.get("capacity"),
            1 if fields.get("waitlist_enabled", True) else 0,
            fields.get("fee_inr", 0),
            json.dumps(fields.get("tags", [])),
            json.dumps(fields.get("custom_questions", [])),
            utc_iso(),
        ),
    )
    return event_id


def seed(db_path: str | None = None) -> None:
    migrate(db_path)
    conn = connect(db_path)
    now = utc_now()
    try:
        with atomic_write(conn):
            _get_or_create_user(
                conn,
                "swc.admin@vit.ac.in",
                "AdminPassword123!",
                full_name="SWC Admin",
                role="admin",
                branch="Student Welfare",
            )
            aiden = _get_or_create_user(
                conn,
                "aiden.george@vitstudent.ac.in",
                "OrganizerPassword123!",
                full_name="Aiden George",
                registration_number="24BCE0412",
                branch="CSE Core",
                year_of_study=3,
            )
            meera = _get_or_create_user(
                conn,
                "meera.nair@vitstudent.ac.in",
                "VolunteerPassword123!",
                full_name="Meera Nair",
                registration_number="25BIT0198",
                branch="IT",
                year_of_study=2,
            )
            harshil = _get_or_create_user(
                conn,
                "harshil.sharma@vitstudent.ac.in",
                "StudentPassword123!",
                full_name="Harshil Sharma",
                registration_number="26BCE0781",
                branch="CSE (AI & ML)",
                year_of_study=1,
            )
            ananya = _get_or_create_user(
                conn,
                "ananya.iyer@vitstudent.ac.in",
                "StudentPassword123!",
                full_name="Ananya Iyer",
                registration_number="26BEE0114",
                branch="EEE",
                year_of_study=1,
            )

            acm = _get_or_create_org(
                conn,
                "acm-vit",
                name="ACM-VIT",
                category="student_chapter",
                description="Official ACM student chapter at VIT Vellore.",
                is_verified=True,
            )
            gdg = _get_or_create_org(
                conn,
                "gdg-vit",
                name="GDG on Campus VIT",
                category="community",
                description="Developer community for Android, Cloud, and Applied AI.",
                is_verified=True,
            )

            for oid, uid, role in (
                (acm, aiden, "owner"),
                (acm, meera, "volunteer"),
                (gdg, meera, "owner"),
            ):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO organization_members (organization_id, user_id, role, created_at)
                    VALUES (?, ?, ?, ?)
                    """,
                    (oid, uid, role, utc_iso()),
                )

            ev_fastapi = _get_or_create_event(
                conn,
                "fastapi-workshop",
                organization_id=acm,
                title="Build Production APIs with FastAPI",
                description="Hands-on 3-hour backend workshop for first and second year students.",
                category="workshop",
                status="published",
                venue_building="SJT",
                venue_detail="Room 401",
                starts_at=utc_iso(now + timedelta(days=3, hours=10)),
                ends_at=utc_iso(now + timedelta(days=3, hours=13)),
                capacity=60,
                tags=["python", "backend", "beginner"],
                custom_questions=[
                    {"key": "bringing_laptop", "label": "Bringing a laptop?", "type": "boolean", "required": True}
                ],
            )
            ev_llm = _get_or_create_event(
                conn,
                "llm-agents-lab",
                organization_id=gdg,
                title="Applied LLM Agents Lab",
                description="Small-batch hands-on lab capped at 1 seat to showcase waitlists.",
                category="workshop",
                status="published",
                venue_building="TT",
                venue_detail="Room 619",
                starts_at=utc_iso(now + timedelta(days=4, hours=14)),
                ends_at=utc_iso(now + timedelta(days=4, hours=17)),
                capacity=1,
                tags=["ai", "python"],
            )
            _get_or_create_event(
                conn,
                "code2create-2027",
                organization_id=acm,
                title="Code2Create 2027 Hackathon",
                description="VIT Vellore's 36-hour flagship hackathon at Anna Auditorium.",
                category="hackathon",
                status="published",
                venue_building="Anna Auditorium",
                venue_detail="Main Hall",
                starts_at=utc_iso(now + timedelta(days=10, hours=8)),
                ends_at=utc_iso(now + timedelta(days=11, hours=20)),
                capacity=500,
                fee_inr=150,
                tags=["hackathon", "backend", "ai"],
            )
            _get_or_create_event(
                conn,
                "git-internals-draft",
                organization_id=acm,
                title="Git Internals Night (Draft)",
                description="Unpublished draft visible only to ACM-VIT organizers.",
                category="workshop",
                status="draft",
                venue_building="SJT",
                venue_detail="Room 312",
                starts_at=utc_iso(now + timedelta(days=7, hours=17)),
                ends_at=utc_iso(now + timedelta(days=7, hours=19)),
                capacity=40,
                tags=["git", "beginner"],
            )

            # Harshil bookmarks two workshops and registers for FastAPI; LLM lab is full so he is waitlisted.
            for eid in (ev_fastapi, ev_llm):
                conn.execute(
                    "INSERT OR IGNORE INTO saved_events (user_id, event_id, created_at) VALUES (?, ?, ?)",
                    (harshil, eid, utc_iso()),
                )

            seed_regs = [
                (ev_fastapi, harshil, "confirmed", {"bringing_laptop": True}, now - timedelta(hours=12), None),
                (ev_llm, ananya, "confirmed", {}, now - timedelta(hours=10), None),
                (ev_llm, harshil, "waitlisted", {}, now - timedelta(hours=8), now - timedelta(hours=8)),
            ]
            for eid, uid, status, answers, reg_at, wl_at in seed_regs:
                exists = conn.execute(
                    "SELECT 1 FROM registrations WHERE event_id = ? AND user_id = ?",
                    (eid, uid),
                ).fetchone()
                if not exists:
                    conn.execute(
                        """
                        INSERT INTO registrations (
                            id, event_id, user_id, status, ticket_code, custom_answers_json, registered_at, waitlisted_at
                        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (
                            new_id(),
                            eid,
                            uid,
                            status,
                            generate_ticket_code(),
                            json.dumps(answers),
                            utc_iso(reg_at),
                            utc_iso(wl_at) if wl_at else None,
                        ),
                    )
    finally:
        conn.close()


def main() -> None:
    cmd = sys.argv[1] if len(sys.argv) > 1 else "migrate"
    if cmd == "migrate":
        applied = migrate()
        print("Applied migrations:" if applied else "Database already up to date.", applied)
    elif cmd == "seed":
        seed()
        print(f"Seeded {get_db_path()} successfully.")
    elif cmd == "reset":
        path = Path(get_db_path())
        for suffix in ("", "-wal", "-shm"):
            target = Path(str(path) + suffix)
            if target.exists():
                target.unlink()
        migrate()
        seed()
        print(f"Reset, migrated, and seeded {path}.")
    else:
        print("Usage: python db.py [migrate|seed|reset]")
        sys.exit(1)


if __name__ == "__main__":
    main()
