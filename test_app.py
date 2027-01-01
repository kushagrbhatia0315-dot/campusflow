"""Automated pytest suite for the CampusFlow Python-only MVP."""

from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timedelta, timezone
import io
from pathlib import Path

from fastapi.testclient import TestClient
import pytest

import db
import main


def future_iso(days: int = 3, hours: int = 0) -> str:
    return (datetime.now(timezone.utc) + timedelta(days=days, hours=hours)).isoformat()


def auth(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    db_file = tmp_path / "test_campusflow.db"
    monkeypatch.setenv("DATABASE_PATH", str(db_file))
    db.migrate(str(db_file))
    with TestClient(main.app) as c:
        yield c


def signup(
    client: TestClient,
    email: str,
    full_name: str = "Test Student",
    password: str = "StrongPass123!",
    reg_no: str | None = None,
    branch: str = "CSE Core",
    year: int = 1,
) -> dict:
    resp = client.post(
        "/auth/signup",
        json={
            "email": email,
            "password": password,
            "full_name": full_name,
            "registration_number": reg_no,
            "branch": branch,
            "year_of_study": year,
        },
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_auth_profile_and_domain_gate(client: TestClient, monkeypatch: pytest.MonkeyPatch) -> None:
    s = signup(client, "harshil@vitstudent.ac.in", "Harshil Sharma", reg_no="26bce0781")
    assert s["user"]["registration_number"] == "26BCE0781"

    # Duplicate email -> 409
    dup = client.post(
        "/auth/signup",
        json={"email": "harshil@vitstudent.ac.in", "password": "Password123!", "full_name": "Dup"},
    )
    assert dup.status_code == 409

    # Wrong password -> 401
    bad = client.post("/auth/login", json={"email": "harshil@vitstudent.ac.in", "password": "nope"})
    assert bad.status_code == 401

    # Profile update
    upd = client.patch("/me", headers=auth(s["access_token"]), json={"phone": "+91-9999900000"})
    assert upd.status_code == 200 and upd.json()["phone"] == "+91-9999900000"

    # Optional VIT email domain restriction
    monkeypatch.setattr(main, "ALLOWED_EMAIL_DOMAINS", ["vitstudent.ac.in"])
    blocked = client.post(
        "/auth/signup",
        json={"email": "outsider@gmail.com", "password": "Password123!", "full_name": "Outsider"},
    )
    assert blocked.status_code == 403


def test_org_verification_rbac_and_draft_isolation(client: TestClient) -> None:
    aiden = signup(client, "aiden@vitstudent.ac.in", "Aiden George")
    meera = signup(client, "meera@vitstudent.ac.in", "Meera Nair")
    harshil = signup(client, "harshil@vitstudent.ac.in", "Harshil Sharma")

    org = client.post(
        "/organizations",
        headers=auth(aiden["access_token"]),
        json={"name": "ACM-VIT", "category": "student_chapter"},
    ).json()
    assert org["is_verified"] is False

    # Non-admin cannot self-verify
    assert (
        client.patch(
            f"/organizations/{org['id']}/verify",
            headers=auth(aiden["access_token"]),
            json={"is_verified": True},
        ).status_code
        == 403
    )

    # Owner adds volunteer Meera
    add_v = client.post(
        f"/organizations/{org['id']}/members",
        headers=auth(aiden["access_token"]),
        json={"email": "meera@vitstudent.ac.in", "role": "volunteer"},
    )
    assert add_v.status_code == 201

    # Create draft missing venue_building for in-person event
    ev = client.post(
        "/events",
        headers=auth(aiden["access_token"]),
        json={
            "organization_id": org["id"],
            "title": "Rust Workshop",
            "description": "Hands-on Rust workshop for campus developers.",
            "category": "workshop",
            "mode": "in_person",
            "starts_at": future_iso(days=4, hours=10),
            "ends_at": future_iso(days=4, hours=12),
            "capacity": 2,
            "tags": ["rust", "systems"],
        },
    ).json()
    assert ev["status"] == "draft"

    # Draft hidden from public & students, visible to org owner
    assert client.get(f"/events/{ev['id']}").status_code == 404
    assert client.get(f"/events/{ev['id']}", headers=auth(harshil["access_token"])).status_code == 404
    assert client.get(f"/events/{ev['id']}", headers=auth(aiden["access_token"])).status_code == 200
    assert client.get("/events").json() == []

    # Volunteer cannot publish or edit event
    assert client.post(f"/events/{ev['id']}/publish", headers=auth(meera["access_token"])).status_code == 403

    # Cannot publish without venue_building
    assert client.post(f"/events/{ev['id']}/publish", headers=auth(aiden["access_token"])).status_code == 422

    # Add venue and publish
    assert (
        client.patch(
            f"/events/{ev['id']}",
            headers=auth(aiden["access_token"]),
            json={"venue_building": "SJT", "venue_detail": "Room 401"},
        ).status_code
        == 200
    )
    pub = client.post(f"/events/{ev['id']}/publish", headers=auth(aiden["access_token"]))
    assert pub.status_code == 200 and pub.json()["status"] == "published"

    # Discovery filter by tag & venue
    found = client.get("/events?category=workshop&tag=rust&venue=SJT").json()
    assert [e["id"] for e in found] == [ev["id"]]


def test_save_waitlist_fifo_promotion_and_notifications(client: TestClient) -> None:
    owner = signup(client, "owner@vitstudent.ac.in", "Owner")
    students = [signup(client, f"s{i}@vitstudent.ac.in", f"Student {i}") for i in range(4)]

    org = client.post(
        "/organizations",
        headers=auth(owner["access_token"]),
        json={"name": "GDG VIT", "category": "community"},
    ).json()
    ev = client.post(
        "/events",
        headers=auth(owner["access_token"]),
        json={
            "organization_id": org["id"],
            "title": "LLM Agents Lab",
            "description": "Hands-on lab with limited seats for waitlist testing.",
            "venue_building": "TT",
            "starts_at": future_iso(days=5, hours=10),
            "ends_at": future_iso(days=5, hours=12),
            "capacity": 2,
            "waitlist_enabled": True,
        },
    ).json()
    client.post(f"/events/{ev['id']}/publish", headers=auth(owner["access_token"]))

    # Save is idempotent
    client.put(f"/events/{ev['id']}/save", headers=auth(students[0]["access_token"]))
    s_resp = client.put(f"/events/{ev['id']}/save", headers=auth(students[0]["access_token"]))
    assert s_resp.json()["save_count"] == 1
    assert len(client.get("/me/saved-events", headers=auth(students[0]["access_token"])).json()) == 1

    # Register 4 students for 2 seats -> 2 confirmed (201), 2 waitlisted (202)
    r0 = client.post(f"/events/{ev['id']}/register", headers=auth(students[0]["access_token"]))
    r1 = client.post(f"/events/{ev['id']}/register", headers=auth(students[1]["access_token"]))
    r2 = client.post(f"/events/{ev['id']}/register", headers=auth(students[2]["access_token"]))
    r3 = client.post(f"/events/{ev['id']}/register", headers=auth(students[3]["access_token"]))
    assert r0.status_code == 201 and r1.status_code == 201
    assert r2.status_code == 202 and r2.json()["waitlist_position"] == 1
    assert r3.status_code == 202 and r3.json()["waitlist_position"] == 2

    # Duplicate registration -> 409
    assert client.post(f"/events/{ev['id']}/register", headers=auth(students[0]["access_token"])).status_code == 409

    # Student 0 cancels -> Student 2 auto-promoted!
    c0 = client.delete(f"/events/{ev['id']}/register", headers=auth(students[0]["access_token"]))
    assert c0.status_code == 200 and c0.json()["waitlist_promoted_count"] == 1

    s2_regs = client.get("/me/registrations", headers=auth(students[2]["access_token"])).json()
    assert s2_regs[0]["status"] == "confirmed"
    s2_notifs = client.get("/me/notifications", headers=auth(students[2]["access_token"])).json()
    assert any(n["kind"] == "waitlist_promoted" for n in s2_notifs)

    # Expanding capacity to 3 auto-promotes Student 3!
    assert (
        client.patch(
            f"/events/{ev['id']}",
            headers=auth(owner["access_token"]),
            json={"capacity": 3},
        ).status_code
        == 200
    )
    s3_regs = client.get("/me/registrations", headers=auth(students[3]["access_token"])).json()
    assert s3_regs[0]["status"] == "confirmed"


def test_checkin_stats_csv_formula_safety_and_least_privilege(client: TestClient) -> None:
    aiden = signup(client, "aiden@vitstudent.ac.in", "Aiden")
    meera = signup(client, "meera@vitstudent.ac.in", "Meera")
    evil = signup(client, "evil@vitstudent.ac.in", "=SUM(1,2)")

    org = client.post(
        "/organizations",
        headers=auth(aiden["access_token"]),
        json={"name": "IEEE-CS VIT", "category": "student_chapter"},
    ).json()
    client.post(
        f"/organizations/{org['id']}/members",
        headers=auth(aiden["access_token"]),
        json={"email": "meera@vitstudent.ac.in", "role": "volunteer"},
    )
    ev = client.post(
        "/events",
        headers=auth(aiden["access_token"]),
        json={
            "organization_id": org["id"],
            "title": "Cloud Lab",
            "description": "Containers and deployment fundamentals.",
            "venue_building": "Anna Auditorium",
            "starts_at": future_iso(days=6, hours=9),
            "ends_at": future_iso(days=6, hours=12),
            "custom_questions": [{"key": "laptop", "label": "Laptop?", "type": "boolean", "required": True}],
        },
    ).json()
    client.post(f"/events/{ev['id']}/publish", headers=auth(aiden["access_token"]))

    # Missing required custom question -> 422
    assert (
        client.post(f"/events/{ev['id']}/register", headers=auth(evil["access_token"]), json={"custom_answers": {}}).status_code
        == 422
    )
    reg = client.post(
        f"/events/{ev['id']}/register",
        headers=auth(evil["access_token"]),
        json={"custom_answers": {"laptop": True}},
    ).json()

    # Volunteer CAN check in and view participants, CANNOT export PII CSV
    ci = client.post(
        f"/events/{ev['id']}/check-in",
        headers=auth(meera["access_token"]),
        json={"ticket_code": reg["ticket_code"].lower()},
    )
    assert ci.status_code == 200 and ci.json()["status"] == "checked_in"
    assert (
        client.post(
            f"/events/{ev['id']}/check-in",
            headers=auth(meera["access_token"]),
            json={"ticket_code": reg["ticket_code"]},
        ).status_code
        == 409
    )
    assert client.get(f"/events/{ev['id']}/export", headers=auth(meera["access_token"])).status_code == 403

    # Stats accuracy
    stats = client.get(f"/events/{ev['id']}/stats", headers=auth(aiden["access_token"])).json()
    assert stats["checked_in_count"] == 1
    assert stats["attendance_rate_pct"] == 100.0

    # Owner CSV export neutralizes leading "=" formula injection
    csv_resp = client.get(f"/events/{ev['id']}/export", headers=auth(aiden["access_token"]))
    assert csv_resp.status_code == 200
    rows = list(csv.DictReader(io.StringIO(csv_resp.text)))
    assert rows[0]["full_name"].startswith("'")


def test_concurrent_registration_idempotency_and_conflicts(client: TestClient) -> None:
    owner = signup(client, "lead@vitstudent.ac.in", "Lead")
    org = client.post(
        "/organizations",
        headers=auth(owner["access_token"]),
        json={"name": "Robotics", "category": "technical_club"},
    ).json()
    ev1 = client.post(
        "/events",
        headers=auth(owner["access_token"]),
        json={
            "organization_id": org["id"],
            "title": "High-Demand Workshop",
            "description": "Tests atomic locking under simultaneous registrations.",
            "venue_building": "SJT",
            "starts_at": future_iso(days=5, hours=10),
            "ends_at": future_iso(days=5, hours=12),
            "capacity": 3,
        },
    ).json()
    ev2 = client.post(
        "/events",
        headers=auth(owner["access_token"]),
        json={
            "organization_id": org["id"],
            "title": "Overlapping Talk",
            "description": "Overlaps with ev1 to verify conflict warning.",
            "venue_building": "MB",
            "starts_at": future_iso(days=5, hours=11),
            "ends_at": future_iso(days=5, hours=13),
        },
    ).json()
    client.post(f"/events/{ev1['id']}/publish", headers=auth(owner["access_token"]))
    client.post(f"/events/{ev2['id']}/publish", headers=auth(owner["access_token"]))

    racers = [signup(client, f"r{i}@vitstudent.ac.in", f"Racer {i}")["access_token"] for i in range(10)]

    def hit(tok: str) -> tuple[int, dict]:
        r = client.post(f"/events/{ev1['id']}/register", headers=auth(tok))
        return r.status_code, r.json()

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(hit, racers))

    assert sum(1 for c, _ in results if c == 201) == 3
    wl = [b for c, b in results if c == 202]
    assert len(wl) == 7
    assert sorted(w["waitlist_position"] for w in wl) == list(range(1, 8))

    # Idempotency-Key returns same ticket on retry
    idem_student = signup(client, "idem@vitstudent.ac.in", "Idem")
    hdr = {**auth(idem_student["access_token"]), "Idempotency-Key": "wifi-retry-1"}
    p1 = client.post(f"/events/{ev2['id']}/register", headers=hdr)
    p2 = client.post(f"/events/{ev2['id']}/register", headers=hdr)
    assert p1.status_code == p2.status_code == 201
    assert p1.json()["ticket_code"] == p2.json()["ticket_code"]

    # Registering for overlapping ev1 returns a schedule conflict warning
    overlap = client.post(f"/events/{ev1['id']}/register", headers=auth(idem_student["access_token"]))
    assert len(overlap.json()["schedule_conflicts"]) == 1
    assert overlap.json()["schedule_conflicts"][0]["event_id"] == ev2["id"]


def test_python_migrations_and_idempotent_seed(tmp_path: Path) -> None:
    db_file = str(tmp_path / "seed_test.db")
    assert db.migrate(db_file) == ["001_initial_schema"]
    assert db.migrate(db_file) == []
    db.seed(db_file)
    db.seed(db_file)
    conn = db.connect(db_file)
    assert conn.execute("SELECT COUNT(*) FROM organizations").fetchone()[0] == 2
    assert conn.execute("SELECT COUNT(*) FROM events").fetchone()[0] == 4
    conn.close()
