# CampusFlow MVP — Design Document

## 1. Goal & Minimal Architecture

CampusFlow replaces scattered WhatsApp posters, Google Forms, and spreadsheets for VIT Vellore clubs and students. For the MVP, everything is intentionally kept in **Python only** across two runtime modules (`db.py` and `main.py`) and one test module (`test_app.py`), eliminating unnecessary framework/config sprawl while keeping real concurrency safety, migrations, RBAC, and clean API docs.

```mermaid
flowchart LR
    Client["Client / Swagger UI (/docs)"] --> API["main.py (FastAPI)"]
    API --> DBHelper["db.py (sqlite3 + BEGIN IMMEDIATE + migrations)"]
    DBHelper --> SQLite[("campusflow.db (SQLite WAL)")]
```

## 2. Database Schema

Managed by versioned SQL migrations inside `db.py` (`MIGRATIONS` list tracked in `schema_migrations`). Foreign keys (`PRAGMA foreign_keys = ON`) and `CHECK` constraints enforce integrity at the database level.

```mermaid
erDiagram
    USERS ||--o{ ORGANIZATION_MEMBERS : joins
    ORGANIZATIONS ||--o{ ORGANIZATION_MEMBERS : has
    ORGANIZATIONS ||--o{ EVENTS : hosts
    USERS ||--o{ SAVED_EVENTS : saves
    EVENTS ||--o{ SAVED_EVENTS : saved_by
    USERS ||--o{ REGISTRATIONS : submits
    EVENTS ||--o{ REGISTRATIONS : tracks
    USERS ||--o{ NOTIFICATIONS : receives
    USERS ||--o{ IDEMPOTENCY_KEYS : replays
```

### Key Tables & Constraints
- `users`: profile fields (`registration_number`, `branch`, `year_of_study`, `phone`) stored once so students skip retyping them on every Google Form. Platform `role` is `student` or `admin`.
- `organizations` & `organization_members`: separates platform verification (`is_verified`, set only by platform `admin`) from club team RBAC (`owner`, `admin`, `volunteer`). Organizers are regular users who can also attend other clubs' events.
- `events`: `status` (`draft` → `published` → `cancelled`/`completed`), `CHECK (ends_at > starts_at)`, `CHECK (capacity IS NULL OR capacity > 0)`, JSON `tags_json` and typed `custom_questions_json`.
- `registrations`: `UNIQUE (event_id, user_id)` prevents duplicate rows; index `(event_id, status, waitlisted_at, id)` keeps FIFO waitlist ordering fast; unique `CF-XXXX-XXXX` `ticket_code` powers venue check-in.
- `saved_events`: composite PK `(user_id, event_id)` makes bookmarking idempotent.
- `notifications`: persisted in-app updates for confirmations, waitlist promotions, venue/time updates, and cancellations.
- `idempotency_keys`: `PRIMARY KEY (user_id, scope, key)` prevents duplicate submissions on flaky hostel Wi-Fi retries.

## 3. API Surface

| Area | Endpoints | Auth |
| --- | --- | --- |
| System | `GET /health` | Public |
| Auth | `POST /auth/signup`, `POST /auth/login` | Public |
| Me | `GET/PATCH /me`, `GET /me/saved-events`, `GET /me/registrations`, `GET /me/notifications`, `POST /me/notifications/read-all` | Bearer |
| Clubs | `GET /organizations`, `POST /organizations`, `PATCH /organizations/{id}/verify`, `POST /organizations/{id}/members` | Mixed / RBAC |
| Events | `GET /events` (filters: `q`, `category`, `organization_id`, `venue`, `tag`, `is_free`, `available_only`, `sort`), `POST /events`, `GET/PATCH /events/{id}`, `POST /events/{id}/publish`, `POST /events/{id}/cancel`, `PUT/DELETE /events/{id}/save` | Mixed / RBAC |
| Registration & Ops | `POST/DELETE /events/{id}/register`, `GET /events/{id}/participants`, `POST /events/{id}/check-in`, `GET /events/{id}/stats`, `GET /events/{id}/export` | Bearer / RBAC |

## 4. Key Engineering Decisions

1. **Draft Isolation**: unpublished drafts are excluded from `GET /events` and return `404` (not `403`) to non-members so drafts cannot be enumerated.
2. **Atomic Capacity & Waitlists**: `register`, `cancel`, and capacity updates execute inside `db.atomic_write()` (`threading.RLock` + SQLite `BEGIN IMMEDIATE`). When capacity is full and `waitlist_enabled` is true, registrations return `202 Accepted` with a deterministic FIFO `waitlist_position`. Cancelling a confirmed seat or increasing capacity auto-promotes the earliest waitlisted student(s) and notifies them.
3. **Least-Privilege Volunteer Role**: check-in desk volunteers can view participants, stats, and scan ticket codes, while only `owner`/`admin` can edit/publish/cancel events or export student PII CSVs.
4. **CSV Formula-Injection Defense**: cells starting with `=`, `+`, `-`, `@`, `\t`, or `\r` are prefixed with `'` during export so spreadsheets cannot execute embedded formulas.
5. **Typed Custom Questions**: organizers attach simple JSON questions (`text`, `boolean`, `select`, `number`) per event; answers are validated on registration and exported as `q_<key>` CSV columns.
6. **Password Security**: uses Python stdlib `hashlib.scrypt` with random 16-byte per-user salts and constant-time comparison (`hmac.compare_digest`).

## 5. Assumptions & Next Steps Beyond MVP

- **SQLite single-node MVP**: ideal for zero-setup demos and low-to-moderate campus traffic. When scaling across multiple replicas, swap `db.py` to PostgreSQL (`psycopg`) with `SELECT ... FOR UPDATE` on event rows.
- **No external payment/email providers yet**: `fee_inr` is tracked and notifications are persisted in-app; Razorpay webhooks and email/WhatsApp workers can plug into those seams later.
- **UTC storage**: timestamps are stored/returned in ISO-8601 UTC; clients display in IST (`Asia/Kolkata`).
- **Simple JWT auth**: adding DB-backed refresh tokens and logout revocation is the natural next step for long-lived mobile clients.
