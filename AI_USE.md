# AI Usage Disclosure (`AI_USE.md`)

This file documents where and how AI tooling was used in building this CampusFlow MVP.

## Tool Used
- **Antigravity (Google DeepMind coding assistant)** inside the local workspace.

## How AI Was Used
1. **Architecture & simplification**: Designing the data model, RBAC roles, waitlist/concurrency rules, and simplifying an initial multi-package scaffold down into a minimal Python-only MVP (`db.py`, `main.py`, `test_app.py`).
2. **Implementation**: Writing the SQLite migration/seed runner (`db.py`), FastAPI endpoints and validation logic (`main.py`), and the pytest suite (`test_app.py`).
3. **Documentation**: Drafting `README.md`, `DESIGN.md`, and this `AI_USE.md`.

## Before Submitting
- Review `db.py`, `main.py`, and `DESIGN.md` so you can clearly justify every design tradeoff (SQLite WAL vs Postgres, `BEGIN IMMEDIATE` locking, RBAC least privilege, CSV formula safety, and single-row registration updates).
- Confirm `.env` and `*.db` remain excluded from Git.
