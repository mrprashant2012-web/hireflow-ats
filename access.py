import secrets
import hashlib
import json
import threading
import time

from fastapi import HTTPException

import resume

MAIL_RIGHTS = {"gmailFetch", "gmailView", "gmailImport", "gmailHistory"}
RIGHTS = {
    *MAIL_RIGHTS,
    "view",
    "add",
    "edit",
    "delete",
    "salary",
    "resume",
    "export",
    "projects",
    "assess",
}

UPLOAD_SLOTS = threading.BoundedSemaphore(3)


def require(ok, detail="You do not have access to this action.", status=403):
    if not ok:
        raise HTTPException(status, detail)


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def audit(db, user, action):
    db.execute("INSERT INTO events(actor,action) VALUES(%s,%s)", (user["name"], action))


def current(db, req, optional=False):
    user = db.execute(
        "SELECT u.* FROM sessions s JOIN users u ON s.user_id=u.id WHERE s.token=%s AND u.active=1 AND s.expires>%s",
        (digest(req.cookies.get("hf", "")), time.time()),
    ).fetchone()
    require(optional or user, "Please sign in again.", 401)
    return user


def can(user, key):
    return user["role"] == "Admin" or key in json.loads(user["rights"])


def scope(user, owner):
    return (
        user["role"] == "Admin"
        or owner == user["id"]
        or (user["role"] == "Manager" and owner in json.loads(user["team"]))
    )


def forget_personal_gmail(db, uid):
    # A reset or account reassignment must never hand an existing inbox to a
    # new account holder. Import receipts and candidate records are separate.
    db.execute("DELETE FROM personal_gmail_connections WHERE user_id=%s", (uid,))


def member(db, uid):
    return db.execute("SELECT * FROM users WHERE id=%s", (uid,)).fetchone()


def read_resume(name, data, allow_ocr=True):
    require(
        UPLOAD_SLOTS.acquire(blocking=False),
        "Resume reader is busy. Please retry shortly.",
        429,
    )
    try:
        return resume.read_file(name, data, allow_ocr)
    except Exception:
        raise HTTPException(
            400,
            "Could not read this file. Try an unlocked PDF, DOCX or UTF-8 text file.",
        )
    finally:
        UPLOAD_SLOTS.release()


def password_hash(password, salt=None):
    salt = salt or secrets.token_hex(16)
    return (
        salt
        + ":"
        + hashlib.scrypt(
            password.encode(),
            salt=salt.encode(),
            n=2**15,
            r=8,
            p=2,
            maxmem=64 * 1024**2,
        ).hex()
    )


def matches(password, stored):
    return bool(stored) and secrets.compare_digest(
        password_hash(password, stored.split(":")[0]), stored
    )