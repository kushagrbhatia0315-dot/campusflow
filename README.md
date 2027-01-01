# CampusFlow MVP Backend

A minimal, **Python-only** backend for **CampusFlow** — replacing scattered WhatsApp posters, Google Forms, and spreadsheets for VIT Vellore student chapters, technical clubs, and campus communities.

Built to stay small, readable, and zero-setup: **3 Python files total** (`db.py`, `main.py`, `test_app.py`) with built-in OpenAPI / Swagger UI.

- **Students** (*Harshil*): discover published events with search & filters, bookmark favorites, register in one click (with typed custom questions), get ticket codes, receive schedule conflict warnings, join FIFO waitlists automatically when full, and check in-app notifications.
- **Organizers** (*Aiden*): create clubs with RBAC (`owner`, `admin`, `volunteer`), prepare drafts before publishing, monitor live capacity/stats, check in attendees by ticket code, and export formula-injection-safe CSV rosters.

See [DESIGN.md](./DESIGN.md) for architecture and schema details, and [AI_USE.md](./AI_USE.md) for AI disclosure.

## Files

| File | Purpose |
| --- | --- |
| `db.py` | SQLite setup, versioned Python migrations (`schema_migrations`), `scrypt` password hashing, atomic write lock, and VIT Vellore seed script |
| `main.py` | Complete FastAPI MVP API (auth, clubs/RBAC, events/discovery, bookmarks, registrations/waitlists, check-in, stats, CSV export, notifications) |
| `test_app.py` | Automated Pytest suite covering auth, RBAC, draft isolation, discovery, waitlist FIFO, CSV injection safety, concurrency, idempotency, and migrations |
| `requirements.txt` | Minimal Python dependencies |
| `README.md`, `DESIGN.md`, `AI_USE.md` | Documentation |

## Tech Stack

- **Python 3.12+** + **FastAPI** + **Pydantic v2** (automatic OpenAPI 3.1 + Swagger UI at `/docs`)
- **SQLite (stdlib `sqlite3`, WAL mode, FK constraints)** with versioned Python migrations in `db.py`
- **PyJWT** + **stdlib `hashlib.scrypt`** for auth
- **Pytest** + **FastAPI `TestClient` (`httpx`)** for automated testing

## Quick Start

```powershell
# 1. Activate the virtual environment (or create one with: python -m venv .venv)
.\.venv\Scripts\Activate.ps1
# macOS / Linux: source .venv/bin/activate

# 2. Install dependencies (if not already installed)
pip install -r requirements.txt

# 3. Apply Python migrations & seed VIT Vellore sample data
python db.py migrate
python db.py seed

# 4. Run the API server
uvicorn main:app --reload --port 8000
```

Open:
- **Swagger UI**: http://127.0.0.1:8000/docs
- **ReDoc**: http://127.0.0.1:8000/redoc
- **Health**: http://127.0.0.1:8000/health

> Reset the local database anytime with `python db.py reset`.

## Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `DATABASE_PATH` | `./campusflow.db` | Path to SQLite database file |
| `JWT_SECRET_KEY` | dev placeholder | Secret used to sign HS256 JWT tokens — **change in production** |
| `TOKEN_EXPIRE_HOURS` | `24` | JWT access token lifetime |
| `ALLOWED_EMAIL_DOMAINS` | `""` (allow all) | Optional comma-separated signup allowlist, e.g. `vitstudent.ac.in,vit.ac.in` |

## Demo Seed Accounts

| Persona | Email | Password | Role |
| --- | --- | --- | --- |
| Harshil Sharma (1st year) | `harshil.sharma@vitstudent.ac.in` | `StudentPassword123!` | Student (2 saved, registered for FastAPI, waitlisted on LLM Lab) |
| Aiden George | `aiden.george@vitstudent.ac.in` | `OrganizerPassword123!` | `owner` of **ACM-VIT** |
| Meera Nair | `meera.nair@vitstudent.ac.in` | `VolunteerPassword123!` | `volunteer` of **ACM-VIT**, `owner` of **GDG on Campus VIT** |
| Ananya Iyer | `ananya.iyer@vitstudent.ac.in` | `StudentPassword123!` | Student (holds the 1 seat in LLM Lab) |
| SWC Admin | `swc.admin@vit.ac.in` | `AdminPassword123!` | Platform `admin` (can verify clubs) |

## Run Automated Tests

```powershell
pytest
```

## Deploying (Optional)

Run anywhere Python runs (Render, Railway, Fly.io, or a VPS) using:
```bash
pip install -r requirements.txt && python db.py migrate && uvicorn main:app --host 0.0.0.0 --port $PORT
```
Set `JWT_SECRET_KEY` to a random 32+ character string (e.g. `python -c "import secrets; print(secrets.token_hex(32))"`). For multi-instance scaling, see [DESIGN.md](./DESIGN.md).
