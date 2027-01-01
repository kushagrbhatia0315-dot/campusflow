"""CampusFlow MVP — single-file FastAPI backend for VIT Vellore campus events."""

from contextlib import asynccontextmanager
import csv
from datetime import datetime, timedelta
import io
import json
import os
import re
import sqlite3
from typing import Any, Generator, Literal, Optional

from fastapi import Depends, FastAPI, Header, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
import jwt
from pydantic import BaseModel, Field

import db

# ---------------------------------------------------------------------------
# Configuration (12-factor environment variables)
# ---------------------------------------------------------------------------
JWT_SECRET = os.getenv("JWT_SECRET_KEY", "dev-only-change-me-in-production-32-chars-min")
JWT_ALGORITHM = "HS256"
TOKEN_EXPIRE_HOURS = int(os.getenv("TOKEN_EXPIRE_HOURS", "24"))
ALLOWED_EMAIL_DOMAINS = [
    d.strip().lower().lstrip("@")
    for d in os.getenv("ALLOWED_EMAIL_DOMAINS", "").split(",")
    if d.strip()
]

bearer = HTTPBearer(auto_error=False)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")
_CSV_DANGEROUS = ("=", "+", "-", "@", "\t", "\r")

OrgCategory = Literal["student_chapter", "technical_club", "cultural", "sports", "community"]
OrgRole = Literal["owner", "admin", "volunteer"]
EventCategory = Literal["workshop", "hackathon", "talk", "competition", "cultural", "meetup", "other"]
EventMode = Literal["in_person", "online", "hybrid"]
RegStatus = Literal["confirmed", "waitlisted", "checked_in", "cancelled"]


# ---------------------------------------------------------------------------
# Request Schemas (OpenAPI / Swagger UI automatically generated from these)
# ---------------------------------------------------------------------------
class SignupIn(BaseModel):
    email: str
    password: str = Field(min_length=8, max_length=128)
    full_name: str = Field(min_length=2, max_length=120)
    registration_number: Optional[str] = Field(default=None, max_length=32)
    branch: Optional[str] = Field(default=None, max_length=80)
    year_of_study: Optional[int] = Field(default=None, ge=1, le=6)
    phone: Optional[str] = Field(default=None, max_length=24)


class LoginIn(BaseModel):
    email: str
    password: str


class ProfileUpdateIn(BaseModel):
    full_name: Optional[str] = Field(default=None, min_length=2, max_length=120)
    registration_number: Optional[str] = Field(default=None, max_length=32)
    branch: Optional[str] = Field(default=None, max_length=80)
    year_of_study: Optional[int] = Field(default=None, ge=1, le=6)
    phone: Optional[str] = Field(default=None, max_length=24)


class OrgCreateIn(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    category: OrgCategory = "student_chapter"
    description: str = Field(default="", max_length=1000)


class MemberAddIn(BaseModel):
    email: str
    role: OrgRole = "volunteer"


class VerifyOrgIn(BaseModel):
    is_verified: bool


class CustomQuestion(BaseModel):
    key: str = Field(min_length=2, max_length=48)
    label: str = Field(min_length=2, max_length=200)
    type: Literal["text", "boolean", "select", "number"] = "text"
    required: bool = False
    options: list[str] = Field(default_factory=list)


class EventCreateIn(BaseModel):
    organization_id: str
    title: str = Field(min_length=3, max_length=160)
    description: str = Field(min_length=10, max_length=5000)
    category: EventCategory = "workshop"
    mode: EventMode = "in_person"
    venue_building: Optional[str] = Field(default=None, max_length=80)
    venue_detail: Optional[str] = Field(default=None, max_length=120)
    online_url: Optional[str] = Field(default=None, max_length=500)
    starts_at: datetime
    ends_at: datetime
    capacity: Optional[int] = Field(default=None, gt=0)
    waitlist_enabled: bool = True
    fee_inr: int = Field(default=0, ge=0)
    tags: list[str] = Field(default_factory=list, max_length=10)
    custom_questions: list[CustomQuestion] = Field(default_factory=list, max_length=15)


class EventUpdateIn(BaseModel):
    title: Optional[str] = Field(default=None, min_length=3, max_length=160)
    description: Optional[str] = Field(default=None, min_length=10, max_length=5000)
    venue_building: Optional[str] = Field(default=None, max_length=80)
    venue_detail: Optional[str] = Field(default=None, max_length=120)
    online_url: Optional[str] = Field(default=None, max_length=500)
    starts_at: Optional[datetime] = None
    ends_at: Optional[datetime] = None
    capacity: Optional[int] = Field(default=None, gt=0)
    waitlist_enabled: Optional[bool] = None
    fee_inr: Optional[int] = Field(default=None, ge=0)
    tags: Optional[list[str]] = None


class CancelEventIn(BaseModel):
    reason: str = Field(min_length=3, max_length=300)


class RegisterIn(BaseModel):
    custom_answers: dict[str, Any] = Field(default_factory=dict)


class CheckInIn(BaseModel):
    ticket_code: str = Field(min_length=4, max_length=24)


# ---------------------------------------------------------------------------
# Helpers: auth, DB dependency, serialization, CSV safety, waitlist FIFO
# ---------------------------------------------------------------------------
def get_conn() -> Generator[sqlite3.Connection, None, None]:
    conn = db.connect()
    try:
        yield conn
    finally:
        conn.close()


def _create_token(user_id: str, role: str) -> str:
    now = db.utc_now()
    payload = {
        "sub": user_id,
        "role": role,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(hours=TOKEN_EXPIRE_HOURS)).timestamp()),
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def _decode_user(conn: sqlite3.Connection, token: str) -> dict[str, Any]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail="Invalid or expired token.")
    row = conn.execute(
        "SELECT id, email, full_name, role, registration_number, branch, year_of_study, phone, created_at FROM users WHERE id = ?",
        (payload.get("sub"),),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=401, detail="Account not found.")
    return dict(row)


def current_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    if not creds or creds.scheme.lower() != "bearer":
        raise HTTPException(status_code=401, detail="Authentication required.")
    return _decode_user(conn, creds.credentials)


def optional_user(
    creds: Optional[HTTPAuthorizationCredentials] = Depends(bearer),
    conn: sqlite3.Connection = Depends(get_conn),
) -> Optional[dict[str, Any]]:
    if not creds or creds.scheme.lower() != "bearer":
        return None
    try:
        return _decode_user(conn, creds.credentials)
    except HTTPException:
        return None


def _normalize_email(email: str) -> str:
    cleaned = email.strip().lower()
    if not _EMAIL_RE.match(cleaned):
        raise HTTPException(status_code=422, detail="Invalid email address.")
    return cleaned


def _slugify(text: str) -> str:
    return _SLUG_RE.sub("-", text.lower()).strip("-")[:64] or "org"


def _org_role(conn: sqlite3.Connection, org_id: str, user_id: str) -> Optional[str]:
    row = conn.execute(
        "SELECT role FROM organization_members WHERE organization_id = ? AND user_id = ?",
        (org_id, user_id),
    ).fetchone()
    return row["role"] if row else None


def _require_org_role(
    conn: sqlite3.Connection, org_id: str, user: dict[str, Any], allowed: set[str]
) -> None:
    if user["role"] == "admin":
        return
    role = _org_role(conn, org_id, user["id"])
    if role not in allowed:
        raise HTTPException(status_code=403, detail="Insufficient permissions for this organization.")


def _occupied_count(conn: sqlite3.Connection, event_id: str) -> int:
    row = conn.execute(
        "SELECT COUNT(*) AS c FROM registrations WHERE event_id = ? AND status IN ('confirmed', 'checked_in')",
        (event_id,),
    ).fetchone()
    return int(row["c"])


def _waitlist_position(conn: sqlite3.Connection, event_id: str, reg_id: str, waitlisted_at: str | None) -> Optional[int]:
    if not waitlisted_at:
        return None
    row = conn.execute(
        """
        SELECT COUNT(*) AS ahead FROM registrations
        WHERE event_id = ? AND status = 'waitlisted'
          AND (waitlisted_at < ? OR (waitlisted_at = ? AND id < ?))
        """,
        (event_id, waitlisted_at, waitlisted_at, reg_id),
    ).fetchone()
    return int(row["ahead"]) + 1


def _validate_event_ready(ev: dict[str, Any]) -> None:
    if ev["mode"] in {"in_person", "hybrid"} and not (ev.get("venue_building") or "").strip():
        raise HTTPException(status_code=422, detail="venue_building is required for in-person/hybrid events.")
    if ev["mode"] in {"online", "hybrid"} and not (ev.get("online_url") or "").strip():
        raise HTTPException(status_code=422, detail="online_url is required for online/hybrid events.")
    if db.parse_utc(ev["ends_at"]) <= db.parse_utc(ev["starts_at"]):
        raise HTTPException(status_code=422, detail="ends_at must be strictly after starts_at.")


def _validate_answers(questions: list[dict[str, Any]], answers: dict[str, Any]) -> dict[str, Any]:
    valid_keys = {q["key"] for q in questions}
    unknown = sorted(set(answers.keys()) - valid_keys)
    if unknown:
        raise HTTPException(status_code=422, detail=f"Unknown custom answer keys: {', '.join(unknown)}.")
    cleaned: dict[str, Any] = {}
    for q in questions:
        key, qtype, req, opts = q["key"], q.get("type", "text"), q.get("required", False), q.get("options", [])
        val = answers.get(key)
        if val is None or val == "":
            if req:
                raise HTTPException(status_code=422, detail=f"Answer '{key}' is required.")
            continue
        if qtype == "boolean" and not isinstance(val, bool):
            raise HTTPException(status_code=422, detail=f"Answer '{key}' must be true or false.")
        if qtype == "number" and (isinstance(val, bool) or not isinstance(val, (int, float))):
            raise HTTPException(status_code=422, detail=f"Answer '{key}' must be a number.")
        if qtype == "select" and val not in opts:
            raise HTTPException(status_code=422, detail=f"Answer '{key}' must be one of {opts}.")
        cleaned[key] = val.strip() if isinstance(val, str) else val
    return cleaned


def _promote_waitlist(conn: sqlite3.Connection, event_row: sqlite3.Row, limit: int | None = None) -> int:
    if event_row["status"] != "published":
        return 0
    occupied = _occupied_count(conn, event_row["id"])
    cap = event_row["capacity"]
    available = (limit or 1000) if cap is None else max(0, cap - occupied)
    if limit is not None:
        available = min(available, limit)
    if available <= 0:
        return 0
    candidates = conn.execute(
        """
        SELECT id, user_id, ticket_code FROM registrations
        WHERE event_id = ? AND status = 'waitlisted'
        ORDER BY waitlisted_at ASC, id ASC LIMIT ?
        """,
        (event_row["id"], available),
    ).fetchall()
    now = db.utc_iso()
    for c in candidates:
        conn.execute(
            "UPDATE registrations SET status = 'confirmed', promoted_at = ? WHERE id = ?",
            (now, c["id"]),
        )
        conn.execute(
            "INSERT INTO notifications (id, user_id, event_id, kind, message, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (
                db.new_id(),
                c["user_id"],
                event_row["id"],
                "waitlist_promoted",
                f"A seat opened up for '{event_row['title']}'. Your registration is now confirmed! Ticket: {c['ticket_code']}",
                now,
            ),
        )
    return len(candidates)


def _serialize_event(conn: sqlite3.Connection, row: sqlite3.Row, viewer: Optional[dict[str, Any]] = None) -> dict[str, Any]:
    occupied = _occupied_count(conn, row["id"])
    waitlisted = int(
        conn.execute(
            "SELECT COUNT(*) AS c FROM registrations WHERE event_id = ? AND status = 'waitlisted'",
            (row["id"],),
        ).fetchone()["c"]
    )
    save_count = int(
        conn.execute("SELECT COUNT(*) AS c FROM saved_events WHERE event_id = ?", (row["id"],)).fetchone()["c"]
    )
    is_saved = False
    my_status = None
    if viewer:
        is_saved = bool(
            conn.execute(
                "SELECT 1 FROM saved_events WHERE user_id = ? AND event_id = ?",
                (viewer["id"], row["id"]),
            ).fetchone()
        )
        reg = conn.execute(
            "SELECT status FROM registrations WHERE user_id = ? AND event_id = ?",
            (viewer["id"], row["id"]),
        ).fetchone()
        my_status = reg["status"] if reg else None
    cap = row["capacity"]
    remaining = max(0, cap - occupied) if cap is not None else None
    return {
        "id": row["id"],
        "organization_id": row["organization_id"],
        "organization_name": row["organization_name"],
        "organization_verified": bool(row["organization_verified"]),
        "title": row["title"],
        "description": row["description"],
        "category": row["category"],
        "status": row["status"],
        "mode": row["mode"],
        "venue_building": row["venue_building"],
        "venue_detail": row["venue_detail"],
        "online_url": row["online_url"],
        "starts_at": row["starts_at"],
        "ends_at": row["ends_at"],
        "capacity": cap,
        "confirmed_count": occupied,
        "waitlisted_count": waitlisted,
        "remaining_seats": remaining,
        "waitlist_enabled": bool(row["waitlist_enabled"]),
        "fee_inr": row["fee_inr"],
        "tags": json.loads(row["tags_json"]),
        "custom_questions": json.loads(row["custom_questions_json"]),
        "cancellation_reason": row["cancellation_reason"],
        "save_count": save_count,
        "is_saved": is_saved,
        "my_registration_status": my_status,
        "created_at": row["created_at"],
    }


def _get_event_joined(conn: sqlite3.Connection, event_id: str) -> sqlite3.Row:
    row = conn.execute(
        """
        SELECT e.*, o.name AS organization_name, o.is_verified AS organization_verified
        FROM events e JOIN organizations o ON o.id = e.organization_id
        WHERE e.id = ?
        """,
        (event_id,),
    ).fetchone()
    if not row:
        raise HTTPException(status_code=404, detail="Event not found.")
    return row


def _safe_csv_cell(val: object) -> str:
    text = "" if val is None else str(val)
    return "'" + text if text and text[0] in _CSV_DANGEROUS else text


# ---------------------------------------------------------------------------
# FastAPI App
# ---------------------------------------------------------------------------
@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.migrate()
    yield


app = FastAPI(
    title="CampusFlow MVP API",
    version="1.0.0",
    description="Minimal Python-only backend for VIT Vellore event discovery, bookmarks, registrations, waitlists, and organizer operations.",
    lifespan=lifespan,
)
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.exception_handler(HTTPException)
async def http_error_handler(_request: Request, exc: HTTPException) -> JSONResponse:
    return JSONResponse(status_code=exc.status_code, content={"error": str(exc.detail)})


@app.get("/health", tags=["System"])
def health(conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, str]:
    conn.execute("SELECT 1")
    return {"status": "ok", "database": "sqlite"}


# ---------------------------------------------------------------------------
# Auth & Profile
# ---------------------------------------------------------------------------
@app.post("/auth/signup", status_code=status.HTTP_201_CREATED, tags=["Auth"])
def signup(payload: SignupIn, conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, Any]:
    email = _normalize_email(payload.email)
    if ALLOWED_EMAIL_DOMAINS and email.split("@", 1)[1] not in ALLOWED_EMAIL_DOMAINS:
        raise HTTPException(status_code=403, detail=f"Signup restricted to: {', '.join(ALLOWED_EMAIL_DOMAINS)}.")
    reg_no = payload.registration_number.strip().upper() if payload.registration_number else None
    uid = db.new_id()
    try:
        with db.atomic_write(conn):
            conn.execute(
                """
                INSERT INTO users (id, email, password_hash, full_name, role, registration_number, branch, year_of_study, phone, created_at)
                VALUES (?, ?, ?, ?, 'student', ?, ?, ?, ?, ?)
                """,
                (
                    uid,
                    email,
                    db.hash_password(payload.password),
                    payload.full_name.strip(),
                    reg_no,
                    payload.branch,
                    payload.year_of_study,
                    payload.phone,
                    db.utc_iso(),
                ),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Email or registration number already exists.")
    user = dict(
        conn.execute(
            "SELECT id, email, full_name, role, registration_number, branch, year_of_study, phone, created_at FROM users WHERE id = ?",
            (uid,),
        ).fetchone()
    )
    return {"access_token": _create_token(uid, "student"), "token_type": "bearer", "user": user}


@app.post("/auth/login", tags=["Auth"])
def login(payload: LoginIn, conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, Any]:
    email = _normalize_email(payload.email)
    row = conn.execute("SELECT * FROM users WHERE email = ?", (email,)).fetchone()
    if not row or not db.verify_password(payload.password, row["password_hash"]):
        raise HTTPException(status_code=401, detail="Invalid email or password.")
    user = {k: row[k] for k in ("id", "email", "full_name", "role", "registration_number", "branch", "year_of_study", "phone", "created_at")}
    return {"access_token": _create_token(row["id"], row["role"]), "token_type": "bearer", "user": user}


@app.get("/me", tags=["Me"])
def get_me(user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, Any]:
    memberships = [
        dict(r)
        for r in conn.execute(
            """
            SELECT m.organization_id, o.name AS organization_name, o.slug, m.role
            FROM organization_members m JOIN organizations o ON o.id = m.organization_id
            WHERE m.user_id = ?
            """,
            (user["id"],),
        ).fetchall()
    ]
    return {**user, "memberships": memberships}


@app.patch("/me", tags=["Me"])
def update_me(
    payload: ProfileUpdateIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    updates = payload.model_dump(exclude_unset=True)
    if "registration_number" in updates and updates["registration_number"]:
        updates["registration_number"] = updates["registration_number"].strip().upper()
    if updates:
        cols = ", ".join(f"{k} = ?" for k in updates)
        try:
            with db.atomic_write(conn):
                conn.execute(f"UPDATE users SET {cols} WHERE id = ?", (*updates.values(), user["id"]))
        except sqlite3.IntegrityError:
            raise HTTPException(status_code=409, detail="Registration number already in use.")
    return dict(
        conn.execute(
            "SELECT id, email, full_name, role, registration_number, branch, year_of_study, phone, created_at FROM users WHERE id = ?",
            (user["id"],),
        ).fetchone()
    )


@app.get("/me/saved-events", tags=["Me"])
def my_saved_events(user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT e.*, o.name AS organization_name, o.is_verified AS organization_verified
        FROM saved_events s
        JOIN events e ON e.id = s.event_id
        JOIN organizations o ON o.id = e.organization_id
        WHERE s.user_id = ?
        ORDER BY s.created_at DESC
        """,
        (user["id"],),
    ).fetchall()
    return [_serialize_event(conn, r, user) for r in rows]


@app.get("/me/registrations", tags=["Me"])
def my_registrations(user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> list[dict[str, Any]]:
    rows = conn.execute(
        """
        SELECT r.*, e.title AS event_title, e.starts_at, e.ends_at, e.venue_building, e.venue_detail, e.status AS event_status
        FROM registrations r JOIN events e ON e.id = r.event_id
        WHERE r.user_id = ?
        ORDER BY e.starts_at ASC
        """,
        (user["id"],),
    ).fetchall()
    return [
        {
            "id": r["id"],
            "event_id": r["event_id"],
            "event_title": r["event_title"],
            "event_status": r["event_status"],
            "starts_at": r["starts_at"],
            "ends_at": r["ends_at"],
            "venue_building": r["venue_building"],
            "venue_detail": r["venue_detail"],
            "status": r["status"],
            "ticket_code": r["ticket_code"],
            "waitlist_position": _waitlist_position(conn, r["event_id"], r["id"], r["waitlisted_at"])
            if r["status"] == "waitlisted"
            else None,
            "custom_answers": json.loads(r["custom_answers_json"]),
            "registered_at": r["registered_at"],
            "promoted_at": r["promoted_at"],
            "checked_in_at": r["checked_in_at"],
            "cancelled_at": r["cancelled_at"],
        }
        for r in rows
    ]


@app.get("/me/notifications", tags=["Me"])
def my_notifications(user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> list[dict[str, Any]]:
    rows = conn.execute(
        "SELECT id, event_id, kind, message, is_read, created_at FROM notifications WHERE user_id = ? ORDER BY created_at DESC LIMIT 100",
        (user["id"],),
    ).fetchall()
    return [{**dict(r), "is_read": bool(r["is_read"])} for r in rows]


@app.post("/me/notifications/read-all", tags=["Me"])
def read_all_notifications(user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, int]:
    with db.atomic_write(conn):
        cur = conn.execute("UPDATE notifications SET is_read = 1 WHERE user_id = ? AND is_read = 0", (user["id"],))
    return {"marked_read": cur.rowcount}


# ---------------------------------------------------------------------------
# Organizations (Clubs & Chapters)
# ---------------------------------------------------------------------------
@app.get("/organizations", tags=["Organizations"])
def list_organizations(conn: sqlite3.Connection = Depends(get_conn)) -> list[dict[str, Any]]:
    rows = conn.execute("SELECT * FROM organizations ORDER BY is_verified DESC, name ASC").fetchall()
    return [{**dict(r), "is_verified": bool(r["is_verified"])} for r in rows]


@app.post("/organizations", status_code=status.HTTP_201_CREATED, tags=["Organizations"])
def create_organization(
    payload: OrgCreateIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    base_slug = _slugify(payload.name)
    oid = db.new_id()
    with db.atomic_write(conn):
        slug = base_slug
        n = 2
        while conn.execute("SELECT 1 FROM organizations WHERE slug = ?", (slug,)).fetchone():
            slug = f"{base_slug}-{n}"
            n += 1
        now = db.utc_iso()
        conn.execute(
            "INSERT INTO organizations (id, slug, name, category, description, is_verified, created_at) VALUES (?, ?, ?, ?, ?, 0, ?)",
            (oid, slug, payload.name.strip(), payload.category, payload.description.strip(), now),
        )
        conn.execute(
            "INSERT INTO organization_members (organization_id, user_id, role, created_at) VALUES (?, ?, 'owner', ?)",
            (oid, user["id"], now),
        )
    row = conn.execute("SELECT * FROM organizations WHERE id = ?", (oid,)).fetchone()
    return {**dict(row), "is_verified": bool(row["is_verified"])}


@app.patch("/organizations/{org_id}/verify", tags=["Organizations"])
def verify_organization(
    org_id: str,
    payload: VerifyOrgIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    if user["role"] != "admin":
        raise HTTPException(status_code=403, detail="Only platform admins can verify organizations.")
    with db.atomic_write(conn):
        cur = conn.execute(
            "UPDATE organizations SET is_verified = ? WHERE id = ?",
            (1 if payload.is_verified else 0, org_id),
        )
    if cur.rowcount == 0:
        raise HTTPException(status_code=404, detail="Organization not found.")
    row = conn.execute("SELECT * FROM organizations WHERE id = ?", (org_id,)).fetchone()
    return {**dict(row), "is_verified": bool(row["is_verified"])}


@app.post("/organizations/{org_id}/members", status_code=status.HTTP_201_CREATED, tags=["Organizations"])
def add_member(
    org_id: str,
    payload: MemberAddIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, str]:
    _require_org_role(conn, org_id, user, {"owner"})
    email = _normalize_email(payload.email)
    target = conn.execute("SELECT id, full_name FROM users WHERE email = ?", (email,)).fetchone()
    if not target:
        raise HTTPException(status_code=404, detail="User with that email not found.")
    try:
        with db.atomic_write(conn):
            conn.execute(
                "INSERT INTO organization_members (organization_id, user_id, role, created_at) VALUES (?, ?, ?, ?)",
                (org_id, target["id"], payload.role, db.utc_iso()),
            )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="User is already a member of this organization.")
    return {"organization_id": org_id, "user_id": target["id"], "role": payload.role}


# ---------------------------------------------------------------------------
# Events & Discovery
# ---------------------------------------------------------------------------
@app.get("/events", tags=["Events"])
def discover_events(
    q: Optional[str] = Query(default=None),
    category: Optional[EventCategory] = Query(default=None),
    organization_id: Optional[str] = Query(default=None),
    venue: Optional[str] = Query(default=None),
    tag: Optional[str] = Query(default=None),
    is_free: Optional[bool] = Query(default=None),
    available_only: bool = Query(default=False),
    sort: Literal["soonest", "most_saved"] = Query(default="soonest"),
    viewer: Optional[dict[str, Any]] = Depends(optional_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> list[dict[str, Any]]:
    sql = """
        SELECT e.*, o.name AS organization_name, o.is_verified AS organization_verified
        FROM events e JOIN organizations o ON o.id = e.organization_id
        WHERE e.status = 'published'
    """
    params: list[Any] = []
    if q:
        pat = f"%{q.strip()}%"
        sql += " AND (e.title LIKE ? OR e.description LIKE ? OR o.name LIKE ? OR e.venue_building LIKE ?)"
        params.extend([pat, pat, pat, pat])
    if category:
        sql += " AND e.category = ?"
        params.append(category)
    if organization_id:
        sql += " AND e.organization_id = ?"
        params.append(organization_id)
    if venue:
        sql += " AND e.venue_building LIKE ?"
        params.append(f"%{venue.strip()}%")
    if is_free is True:
        sql += " AND e.fee_inr = 0"
    elif is_free is False:
        sql += " AND e.fee_inr > 0"
    rows = conn.execute(sql, params).fetchall()
    items = [_serialize_event(conn, r, viewer) for r in rows]
    if tag:
        needle = tag.strip().lower()
        items = [i for i in items if needle in [t.lower() for t in i["tags"]]]
    if available_only:
        items = [i for i in items if i["remaining_seats"] is None or i["remaining_seats"] > 0]
    if sort == "most_saved":
        items.sort(key=lambda i: (-i["save_count"], i["starts_at"]))
    else:
        items.sort(key=lambda i: i["starts_at"])
    return items


@app.post("/events", status_code=status.HTTP_201_CREATED, tags=["Events"])
def create_event(
    payload: EventCreateIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    if not conn.execute("SELECT 1 FROM organizations WHERE id = ?", (payload.organization_id,)).fetchone():
        raise HTTPException(status_code=404, detail="Organization not found.")
    _require_org_role(conn, payload.organization_id, user, {"owner", "admin"})
    if payload.ends_at <= payload.starts_at:
        raise HTTPException(status_code=422, detail="ends_at must be strictly after starts_at.")
    q_keys = [q.key for q in payload.custom_questions]
    if len(q_keys) != len(set(q_keys)):
        raise HTTPException(status_code=422, detail="Custom question keys must be unique.")

    eid = db.new_id()
    with db.atomic_write(conn):
        conn.execute(
            """
            INSERT INTO events (
                id, organization_id, title, description, category, status, mode,
                venue_building, venue_detail, online_url, starts_at, ends_at,
                capacity, waitlist_enabled, fee_inr, tags_json, custom_questions_json, created_at
            ) VALUES (?, ?, ?, ?, ?, 'draft', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                eid,
                payload.organization_id,
                payload.title.strip(),
                payload.description.strip(),
                payload.category,
                payload.mode,
                payload.venue_building.strip() if payload.venue_building else None,
                payload.venue_detail.strip() if payload.venue_detail else None,
                payload.online_url.strip() if payload.online_url else None,
                db.utc_iso(payload.starts_at),
                db.utc_iso(payload.ends_at),
                payload.capacity,
                1 if payload.waitlist_enabled else 0,
                payload.fee_inr,
                json.dumps([t.strip().lower() for t in payload.tags if t.strip()]),
                json.dumps([q.model_dump() for q in payload.custom_questions]),
                db.utc_iso(),
            ),
        )
    return _serialize_event(conn, _get_event_joined(conn, eid), user)


@app.get("/events/{event_id}", tags=["Events"])
def get_event(
    event_id: str,
    viewer: Optional[dict[str, Any]] = Depends(optional_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    row = _get_event_joined(conn, event_id)
    if row["status"] == "draft":
        if not viewer or (viewer["role"] != "admin" and _org_role(conn, row["organization_id"], viewer["id"]) is None):
            raise HTTPException(status_code=404, detail="Event not found.")
    return _serialize_event(conn, row, viewer)


@app.patch("/events/{event_id}", tags=["Events"])
def update_event(
    event_id: str,
    payload: EventUpdateIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    updates = payload.model_dump(exclude_unset=True)
    with db.atomic_write(conn):
        row = _get_event_joined(conn, event_id)
        _require_org_role(conn, row["organization_id"], user, {"owner", "admin"})
        if row["status"] in {"cancelled", "completed"}:
            raise HTTPException(status_code=409, detail=f"Cannot edit a {row['status']} event.")

        merged = dict(row)
        for k in ("title", "description", "venue_building", "venue_detail", "online_url", "capacity", "fee_inr"):
            if k in updates:
                merged[k] = updates[k]
        if "starts_at" in updates and updates["starts_at"]:
            merged["starts_at"] = db.utc_iso(updates["starts_at"])
        if "ends_at" in updates and updates["ends_at"]:
            merged["ends_at"] = db.utc_iso(updates["ends_at"])
        if "waitlist_enabled" in updates and updates["waitlist_enabled"] is not None:
            merged["waitlist_enabled"] = 1 if updates["waitlist_enabled"] else 0
        if "tags" in updates and updates["tags"] is not None:
            merged["tags_json"] = json.dumps([t.strip().lower() for t in updates["tags"] if t.strip()])

        if db.parse_utc(merged["ends_at"]) <= db.parse_utc(merged["starts_at"]):
            raise HTTPException(status_code=422, detail="ends_at must be strictly after starts_at.")
        if row["status"] == "published":
            _validate_event_ready(merged)

        occupied = _occupied_count(conn, event_id)
        if merged["capacity"] is not None and merged["capacity"] < occupied:
            raise HTTPException(status_code=409, detail=f"Cannot reduce capacity below {occupied} occupied seats.")

        venue_or_time_changed = any(
            merged[k] != row[k] for k in ("venue_building", "venue_detail", "online_url", "starts_at", "ends_at")
        )
        conn.execute(
            """
            UPDATE events SET title=?, description=?, venue_building=?, venue_detail=?, online_url=?,
                starts_at=?, ends_at=?, capacity=?, waitlist_enabled=?, fee_inr=?, tags_json=?
            WHERE id=?
            """,
            (
                merged["title"],
                merged["description"],
                merged["venue_building"],
                merged["venue_detail"],
                merged["online_url"],
                merged["starts_at"],
                merged["ends_at"],
                merged["capacity"],
                merged["waitlist_enabled"],
                merged["fee_inr"],
                merged["tags_json"],
                event_id,
            ),
        )
        updated_row = _get_event_joined(conn, event_id)
        if row["status"] == "published" and (row["capacity"] is not None and (merged["capacity"] is None or merged["capacity"] > row["capacity"])):
            _promote_waitlist(conn, updated_row)
        if row["status"] == "published" and venue_or_time_changed:
            now = db.utc_iso()
            attendees = conn.execute(
                "SELECT user_id FROM registrations WHERE event_id = ? AND status IN ('confirmed', 'waitlisted', 'checked_in')",
                (event_id,),
            ).fetchall()
            for a in attendees:
                conn.execute(
                    "INSERT INTO notifications (id, user_id, event_id, kind, message, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                    (db.new_id(), a["user_id"], event_id, "event_updated", f"Details updated for '{updated_row['title']}'. Please check the latest venue/time.", now),
                )
    return _serialize_event(conn, _get_event_joined(conn, event_id), user)


@app.post("/events/{event_id}/publish", tags=["Events"])
def publish_event(
    event_id: str,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    with db.atomic_write(conn):
        row = _get_event_joined(conn, event_id)
        _require_org_role(conn, row["organization_id"], user, {"owner", "admin"})
        if row["status"] != "draft":
            raise HTTPException(status_code=409, detail=f"Only draft events can be published (current: {row['status']}).")
        _validate_event_ready(dict(row))
        conn.execute("UPDATE events SET status = 'published' WHERE id = ?", (event_id,))
    return _serialize_event(conn, _get_event_joined(conn, event_id), user)


@app.post("/events/{event_id}/cancel", tags=["Events"])
def cancel_event(
    event_id: str,
    payload: CancelEventIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    with db.atomic_write(conn):
        row = _get_event_joined(conn, event_id)
        _require_org_role(conn, row["organization_id"], user, {"owner", "admin"})
        if row["status"] in {"cancelled", "completed"}:
            raise HTTPException(status_code=409, detail=f"Event is already {row['status']}.")
        conn.execute(
            "UPDATE events SET status = 'cancelled', cancellation_reason = ? WHERE id = ?",
            (payload.reason.strip(), event_id),
        )
        now = db.utc_iso()
        attendees = conn.execute(
            "SELECT user_id FROM registrations WHERE event_id = ? AND status IN ('confirmed', 'waitlisted')",
            (event_id,),
        ).fetchall()
        for a in attendees:
            conn.execute(
                "INSERT INTO notifications (id, user_id, event_id, kind, message, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (db.new_id(), a["user_id"], event_id, "event_cancelled", f"'{row['title']}' was cancelled: {payload.reason.strip()}", now),
            )
    return _serialize_event(conn, _get_event_joined(conn, event_id), user)


@app.put("/events/{event_id}/save", tags=["Events"])
def save_event(event_id: str, user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, Any]:
    row = _get_event_joined(conn, event_id)
    if row["status"] == "draft":
        raise HTTPException(status_code=404, detail="Event not found.")
    with db.atomic_write(conn):
        conn.execute(
            "INSERT OR IGNORE INTO saved_events (user_id, event_id, created_at) VALUES (?, ?, ?)",
            (user["id"], event_id, db.utc_iso()),
        )
    count = int(conn.execute("SELECT COUNT(*) AS c FROM saved_events WHERE event_id = ?", (event_id,)).fetchone()["c"])
    return {"event_id": event_id, "is_saved": True, "save_count": count}


@app.delete("/events/{event_id}/save", tags=["Events"])
def unsave_event(event_id: str, user: dict[str, Any] = Depends(current_user), conn: sqlite3.Connection = Depends(get_conn)) -> dict[str, Any]:
    _get_event_joined(conn, event_id)
    with db.atomic_write(conn):
        conn.execute("DELETE FROM saved_events WHERE user_id = ? AND event_id = ?", (user["id"], event_id))
    count = int(conn.execute("SELECT COUNT(*) AS c FROM saved_events WHERE event_id = ?", (event_id,)).fetchone()["c"])
    return {"event_id": event_id, "is_saved": False, "save_count": count}


# ---------------------------------------------------------------------------
# Registrations, Waitlist FIFO & Organizer Operations
# ---------------------------------------------------------------------------
@app.post("/events/{event_id}/register", tags=["Registrations"])
def register_for_event(
    event_id: str,
    payload: Optional[RegisterIn] = None,
    idempotency_key: Optional[str] = Header(default=None, alias="Idempotency-Key"),
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> JSONResponse:
    req = payload or RegisterIn()
    idem_key = idempotency_key.strip() if idempotency_key else None
    scope = f"register:{event_id}"

    with db.atomic_write(conn):
        if idem_key:
            cached = conn.execute(
                "SELECT status_code, response_json FROM idempotency_keys WHERE user_id = ? AND scope = ? AND key = ?",
                (user["id"], scope, idem_key),
            ).fetchone()
            if cached:
                return JSONResponse(status_code=cached["status_code"], content=json.loads(cached["response_json"]))

        ev = _get_event_joined(conn, event_id)
        if ev["status"] == "draft":
            raise HTTPException(status_code=404, detail="Event not found.")
        if ev["status"] != "published":
            raise HTTPException(status_code=409, detail=f"Cannot register: event is {ev['status']}.")
        if db.parse_utc(ev["ends_at"]) <= db.utc_now():
            raise HTTPException(status_code=409, detail="Cannot register: event has already ended.")

        existing = conn.execute(
            "SELECT * FROM registrations WHERE event_id = ? AND user_id = ?",
            (event_id, user["id"]),
        ).fetchone()
        if existing and existing["status"] != "cancelled":
            raise HTTPException(status_code=409, detail=f"Already registered ({existing['status']}).")

        answers = _validate_answers(json.loads(ev["custom_questions_json"]), req.custom_answers)
        occupied = _occupied_count(conn, event_id)
        now = db.utc_iso()

        if ev["capacity"] is None or occupied < ev["capacity"]:
            new_status, waitlisted_at, code = "confirmed", None, 201
        elif ev["waitlist_enabled"]:
            new_status, waitlisted_at, code = "waitlisted", now, 202
        else:
            raise HTTPException(status_code=409, detail="Event is full and has no waitlist.")

        if existing:
            reg_id = existing["id"]
            ticket_code = existing["ticket_code"]
            conn.execute(
                """
                UPDATE registrations
                SET status=?, custom_answers_json=?, registered_at=?, waitlisted_at=?, promoted_at=NULL, checked_in_at=NULL, cancelled_at=NULL
                WHERE id=?
                """,
                (new_status, json.dumps(answers), now, waitlisted_at, reg_id),
            )
        else:
            reg_id = db.new_id()
            ticket_code = db.generate_ticket_code()
            conn.execute(
                """
                INSERT INTO registrations (id, event_id, user_id, status, ticket_code, custom_answers_json, registered_at, waitlisted_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (reg_id, event_id, user["id"], new_status, ticket_code, json.dumps(answers), now, waitlisted_at),
            )

        msg = (
            f"Registration confirmed for '{ev['title']}'. Ticket code: {ticket_code}"
            if new_status == "confirmed"
            else f"'{ev['title']}' is full. You have been added to the waitlist."
        )
        conn.execute(
            "INSERT INTO notifications (id, user_id, event_id, kind, message, created_at) VALUES (?, ?, ?, ?, ?, ?)",
            (db.new_id(), user["id"], event_id, f"registration_{new_status}", msg, now),
        )

        conflicts = [
            dict(c)
            for c in conn.execute(
                """
                SELECT e.id AS event_id, e.title, e.starts_at, e.ends_at, r.status
                FROM registrations r JOIN events e ON e.id = r.event_id
                WHERE r.user_id = ? AND r.event_id != ?
                  AND r.status IN ('confirmed', 'waitlisted', 'checked_in')
                  AND e.status = 'published'
                  AND e.starts_at < ? AND e.ends_at > ?
                """,
                (user["id"], event_id, ev["ends_at"], ev["starts_at"]),
            ).fetchall()
        ]
        body = {
            "id": reg_id,
            "event_id": event_id,
            "user_id": user["id"],
            "status": new_status,
            "ticket_code": ticket_code,
            "waitlist_position": _waitlist_position(conn, event_id, reg_id, waitlisted_at),
            "custom_answers": answers,
            "registered_at": now,
            "schedule_conflicts": conflicts,
        }
        if idem_key:
            conn.execute(
                "INSERT INTO idempotency_keys (user_id, scope, key, status_code, response_json, created_at) VALUES (?, ?, ?, ?, ?, ?)",
                (user["id"], scope, idem_key, code, json.dumps(body), now),
            )
    return JSONResponse(status_code=code, content=body)


@app.delete("/events/{event_id}/register", tags=["Registrations"])
def cancel_my_registration(
    event_id: str,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    with db.atomic_write(conn):
        ev = _get_event_joined(conn, event_id)
        reg = conn.execute(
            "SELECT * FROM registrations WHERE event_id = ? AND user_id = ?",
            (event_id, user["id"]),
        ).fetchone()
        if not reg:
            raise HTTPException(status_code=404, detail="Registration not found.")
        if reg["status"] == "cancelled":
            raise HTTPException(status_code=409, detail="Registration is already cancelled.")
        if reg["status"] == "checked_in":
            raise HTTPException(status_code=409, detail="Cannot cancel after check-in.")
        prev = reg["status"]
        now = db.utc_iso()
        conn.execute(
            "UPDATE registrations SET status = 'cancelled', waitlisted_at = NULL, cancelled_at = ? WHERE id = ?",
            (now, reg["id"]),
        )
        promoted = _promote_waitlist(conn, ev, limit=1) if prev == "confirmed" else 0
    return {"event_id": event_id, "status": "cancelled", "waitlist_promoted_count": promoted}


@app.get("/events/{event_id}/participants", tags=["Organizer Ops"])
def list_participants(
    event_id: str,
    status_filter: Optional[RegStatus] = Query(default=None, alias="status"),
    q: Optional[str] = Query(default=None),
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> list[dict[str, Any]]:
    ev = _get_event_joined(conn, event_id)
    _require_org_role(conn, ev["organization_id"], user, {"owner", "admin", "volunteer"})
    sql = """
        SELECT r.*, u.full_name, u.email, u.registration_number, u.branch, u.year_of_study, u.phone
        FROM registrations r JOIN users u ON u.id = r.user_id
        WHERE r.event_id = ?
    """
    params: list[Any] = [event_id]
    if status_filter:
        sql += " AND r.status = ?"
        params.append(status_filter)
    if q:
        pat = f"%{q.strip()}%"
        sql += " AND (u.full_name LIKE ? OR u.email LIKE ? OR u.registration_number LIKE ? OR r.ticket_code LIKE ?)"
        params.extend([pat, pat, pat, pat])
    sql += " ORDER BY r.registered_at ASC, r.id ASC"
    rows = conn.execute(sql, params).fetchall()
    return [
        {
            "id": r["id"],
            "user_id": r["user_id"],
            "full_name": r["full_name"],
            "email": r["email"],
            "registration_number": r["registration_number"],
            "branch": r["branch"],
            "year_of_study": r["year_of_study"],
            "phone": r["phone"],
            "status": r["status"],
            "ticket_code": r["ticket_code"],
            "waitlist_position": _waitlist_position(conn, event_id, r["id"], r["waitlisted_at"])
            if r["status"] == "waitlisted"
            else None,
            "custom_answers": json.loads(r["custom_answers_json"]),
            "registered_at": r["registered_at"],
            "checked_in_at": r["checked_in_at"],
        }
        for r in rows
    ]


@app.post("/events/{event_id}/check-in", tags=["Organizer Ops"])
def check_in(
    event_id: str,
    payload: CheckInIn,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    with db.atomic_write(conn):
        ev = _get_event_joined(conn, event_id)
        _require_org_role(conn, ev["organization_id"], user, {"owner", "admin", "volunteer"})
        if ev["status"] == "cancelled":
            raise HTTPException(status_code=409, detail="Cannot check in for a cancelled event.")
        code = payload.ticket_code.strip().upper()
        reg = conn.execute(
            """
            SELECT r.*, u.full_name, u.registration_number
            FROM registrations r JOIN users u ON u.id = r.user_id
            WHERE r.event_id = ? AND r.ticket_code = ?
            """,
            (event_id, code),
        ).fetchone()
        if not reg:
            raise HTTPException(status_code=404, detail="Ticket code not found for this event.")
        if reg["status"] == "checked_in":
            raise HTTPException(status_code=409, detail=f"Already checked in at {reg['checked_in_at']}.")
        if reg["status"] != "confirmed":
            raise HTTPException(status_code=409, detail=f"Only confirmed registrations can check in (current: {reg['status']}).")
        now = db.utc_iso()
        conn.execute("UPDATE registrations SET status = 'checked_in', checked_in_at = ? WHERE id = ?", (now, reg["id"]))
    return {
        "registration_id": reg["id"],
        "full_name": reg["full_name"],
        "registration_number": reg["registration_number"],
        "ticket_code": code,
        "status": "checked_in",
        "checked_in_at": now,
    }


@app.get("/events/{event_id}/stats", tags=["Organizer Ops"])
def event_stats(
    event_id: str,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> dict[str, Any]:
    ev = _get_event_joined(conn, event_id)
    _require_org_role(conn, ev["organization_id"], user, {"owner", "admin", "volunteer"})
    counts = {"confirmed": 0, "checked_in": 0, "waitlisted": 0, "cancelled": 0}
    for row in conn.execute(
        "SELECT status, COUNT(*) AS c FROM registrations WHERE event_id = ? GROUP BY status",
        (event_id,),
    ).fetchall():
        counts[row["status"]] = int(row["c"])
    occupied = counts["confirmed"] + counts["checked_in"]
    saves = int(conn.execute("SELECT COUNT(*) AS c FROM saved_events WHERE event_id = ?", (event_id,)).fetchone()["c"])
    cap = ev["capacity"]
    return {
        "event_id": event_id,
        "title": ev["title"],
        "status": ev["status"],
        "capacity": cap,
        "confirmed_count": counts["confirmed"],
        "checked_in_count": counts["checked_in"],
        "occupied_seats": occupied,
        "remaining_seats": max(0, cap - occupied) if cap is not None else None,
        "waitlisted_count": counts["waitlisted"],
        "cancelled_count": counts["cancelled"],
        "save_count": saves,
        "fill_rate_pct": round((occupied / cap) * 100, 1) if cap else None,
        "attendance_rate_pct": round((counts["checked_in"] / occupied) * 100, 1) if occupied else None,
    }


@app.get("/events/{event_id}/export", tags=["Organizer Ops"])
def export_csv(
    event_id: str,
    user: dict[str, Any] = Depends(current_user),
    conn: sqlite3.Connection = Depends(get_conn),
) -> Response:
    ev = _get_event_joined(conn, event_id)
    # Least privilege: volunteers check in at the door; only owners/admins bulk-export PII.
    _require_org_role(conn, ev["organization_id"], user, {"owner", "admin"})
    questions = [q["key"] for q in json.loads(ev["custom_questions_json"])]
    rows = conn.execute(
        """
        SELECT r.*, u.full_name, u.email, u.registration_number, u.branch, u.year_of_study, u.phone
        FROM registrations r JOIN users u ON u.id = r.user_id
        WHERE r.event_id = ?
        ORDER BY r.registered_at ASC
        """,
        (event_id,),
    ).fetchall()
    buf = io.StringIO()
    writer = csv.writer(buf)
    writer.writerow(
        ["ticket_code", "status", "full_name", "email", "registration_number", "branch", "year_of_study", "phone", "registered_at", "checked_in_at"]
        + [f"q_{k}" for k in questions]
    )
    for r in rows:
        ans = json.loads(r["custom_answers_json"])
        writer.writerow(
            [_safe_csv_cell(r[c]) for c in ("ticket_code", "status", "full_name", "email", "registration_number", "branch", "year_of_study", "phone", "registered_at", "checked_in_at")]
            + [_safe_csv_cell(ans.get(k, "")) for k in questions]
        )
    return Response(
        content=buf.getvalue(),
        media_type="text/csv; charset=utf-8",
        headers={"Content-Disposition": f'attachment; filename="{_slugify(ev["title"])}-participants.csv"'},
    )
