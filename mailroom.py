"""Mailbox authentication, recovery and scoped, read-only Gmail intake."""

import hashlib
import imaplib
import json
import os
import re
import secrets
import smtplib
import ssl
import time
from contextlib import contextmanager
from datetime import date
from typing import Literal
from email.message import EmailMessage

from cryptography.fernet import Fernet, InvalidToken
from fastapi import APIRouter, BackgroundTasks, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

import gmail_reader
import resume
from access import (
    forget_personal_gmail,
    audit,
    can,
    scope,
    current,
    digest,
    matches,
    password_hash,
    read_resume,
    require,
    member,
)
from database import connection
from hiring import stamp, check_new_cv, project

mail_router = APIRouter(prefix="/api")
MAIL_ERROR = (
    "Gmail was unavailable. Check the app password and IMAP access, then retry."
)
EMAIL = r"[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,63}"


class Payload(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PasswordProof(Payload):
    password: str = Field(min_length=1, max_length=256)


class Forgot(Payload):
    email: str = Field(min_length=1, max_length=200)


class Reset(Forgot):
    code: str = Field(min_length=1, max_length=100)
    password: str = Field(min_length=10, max_length=256)


MailSource = Literal["shared", "personal"]


def connection_owner(db, request, source, proof=None):
    user = current(db, request)
    require(user["personal_gmail"] if source == "personal" else user["role"] == "Admin")
    if proof is not None:
        require(
            matches(proof, user["password"]),
            "Check your current Hireflow password.",
            400,
        )
    return user


def rate(db, request, kind, email, maximum):
    now = time.time()
    client = request.headers.get("x-vercel-forwarded-for") or (
        request.client.host if request.client else "unknown"
    )
    db.execute("DELETE FROM application_limits WHERE started<%s", (now - 3600,))
    for key, limit in [
        (kind + "-user:" + email, maximum),
        (kind + "-ip:" + client, maximum * 10),
    ]:
        count = db.execute(
            """INSERT INTO application_limits VALUES(%s,%s,1)
         ON CONFLICT(source) DO UPDATE SET n=application_limits.n+1 RETURNING n""",
            (digest(key), now),
        ).fetchone()["n"]
        if count > limit:
            return False
    return True


def mail_config(db):
    return db.execute("SELECT * FROM gmail_connection WHERE id=1").fetchone()


def source_config(db, user, source):
    # Mailbox owners always come from the authenticated session. No team or
    # administrator scope extends to another person's connection.
    if source == "personal":
        require(user["personal_gmail"])
        return db.execute(
            "SELECT * FROM personal_gmail_connections WHERE user_id=%s", (user["id"],)
        ).fetchone()
    return mail_config(db)


def receipt_key(cfg):
    if "user_id" in cfg:
        return digest(f"personal/{cfg['user_id']}/{cfg['email']}")
    return digest(cfg["email"])


def cipher():
    key = os.getenv("HIREFLOW_MAIL_KEY", "").strip()
    require(key, "Set the private mail encryption key in Vercel first.", 503)
    return Fernet(key.encode())


def unlock(cfg):
    return cipher().decrypt(cfg["secret"].encode()).decode()


def smtp_login(address, password, message=None):
    with smtplib.SMTP_SSL(
        "smtp.gmail.com", 465, timeout=10, context=ssl.create_default_context()
    ) as smtp:
        smtp.login(address, password)
        if message is not None:
            smtp.send_message(message, from_addr=address, to_addrs=[str(message["To"])])


def deliver(email, code, revision):
    try:
        with connection() as db:
            cfg = mail_config(db)
            if not cfg or cfg["revision"] != revision or not cfg["sender"]:
                return
        msg = EmailMessage()
        msg["To"] = email
        msg["From"] = cfg["email"]
        msg["Subject"] = "Your Hireflow password reset code"
        msg.set_content(
            "Enter this one-time code in Hireflow to set a new password.\n\n"
            + code
            + "\n\nIt expires in 15 minutes. Never share this code. If you did not request it, ignore this message."
        )
        smtp_login(cfg["email"], unlock(cfg), msg)
    except Exception:
        with connection(True) as db:
            db.execute("DELETE FROM recovery_codes WHERE token=%s", (digest(code),))
            db.execute(
                "UPDATE gmail_connection SET last_error=%s WHERE revision=%s",
                (
                    "Reset email delivery failed. Reconnect Gmail to check your credentials.",
                    revision,
                ),
            )


@mail_router.post("/forgot")
def forgot(data: Forgot, request: Request, background: BackgroundTasks):
    address = data.email.strip().lower()
    with connection(True) as db:
        cfg = mail_config(db)
        available = bool(cfg and cfg["sender"])
        user = db.execute(
            "SELECT * FROM users WHERE email=%s AND active=1", (address,)
        ).fetchone()
        allowed = rate(db, request, "forgot", address, 5)
        now = time.time()
        db.execute("DELETE FROM recovery_codes WHERE expires<%s", (now,))
        if available and user and allowed and re.fullmatch(EMAIL, address):
            recent = db.execute(
                "SELECT 1 FROM recovery_codes WHERE user_id=%s AND kind='email' AND created>%s",
                (user["id"], now - 60),
            ).fetchone()
            if not recent:
                code = secrets.token_hex(6).upper()
                db.execute(
                    "INSERT INTO recovery_codes VALUES(%s,%s,%s,'email',%s)",
                    (digest(code), user["id"], now + 900, now),
                )
                background.add_task(deliver, address, code, cfg["revision"])
    return {"emailEnabled": available}


@mail_router.post("/backup-code")
def backup(data: PasswordProof, request: Request):
    with connection(True) as db:
        user = current(db, request)
        require(
            matches(data.password, user["password"]),
            "Check your current password.",
            400,
        )
        code = secrets.token_hex(16).upper()
        db.execute(
            "DELETE FROM recovery_codes WHERE user_id=%s AND kind='backup'",
            (user["id"],),
        )
        now = time.time()
        db.execute(
            "INSERT INTO recovery_codes VALUES(%s,%s,%s,'backup',%s)",
            (digest(code), user["id"], now + 365 * 86400, now),
        )
        audit(db, user, "Created a one-time backup code")
    return {"code": code}


@mail_router.post("/reset")
def reset(data: Reset, request: Request):
    address = data.email.strip().lower()
    with connection(True) as db:
        allowed = rate(db, request, "reset", address, 12)
        token = digest(re.sub(r"[\s-]", "", data.code).upper())
        user = db.execute(
            """SELECT u.* FROM recovery_codes r JOIN users u ON r.user_id=u.id
            WHERE r.token=%s AND r.expires>%s AND u.active=1 AND u.email=%s""",
            (token, time.time(), address),
        ).fetchone()
        if user and allowed:
            db.execute(
                "UPDATE users SET password=%s WHERE id=%s",
                (password_hash(data.password), user["id"]),
            )
            db.execute("DELETE FROM recovery_codes WHERE user_id=%s", (user["id"],))
            db.execute("DELETE FROM sessions WHERE user_id=%s", (user["id"],))
            db.execute("DELETE FROM attempts WHERE email=%s", (address,))
            forget_personal_gmail(db, user["id"])
            audit(db, user, "Reset password and signed out all devices")
    require(allowed, "Too many attempts. Try again in an hour.", 429)
    require(user, "This code is invalid or has expired.", 400)
    return {"ok": True}


class Connect(PasswordProof):
    email: str = Field(max_length=200)
    appPassword: str = Field(min_length=16, max_length=40)
    sender: bool = False


@contextmanager
def inbox(address, password):
    with imaplib.IMAP4_SSL(
        "imap.gmail.com", 993, ssl_context=ssl.create_default_context(), timeout=10
    ) as box:
        box.login(address, password)
        typ, _ = box.select("INBOX", readonly=True)
        if typ != "OK":
            raise ValueError("Inbox unavailable")
        yield box


@mail_router.get("/gmail")
def settings(request: Request, source: MailSource = "shared"):
    with connection() as db:
        user = current(db, request)
        if source == "shared":
            require(
                can(user, "view")
                and (can(user, "gmailFetch") or can(user, "gmailHistory"))
            )
        cfg = source_config(db, user, source)
        if not cfg:
            return {"connected": False}
        result = {"connected": True}
        root = user["role"] == "Admin"
        if source == "personal":
            result["email"] = cfg["email"]
        elif root:
            result.update(
                email=cfg["email"],
                sender=cfg["sender"],
                error=cfg["last_error"]
                if cfg["last_error"].startswith("Reset email")
                else "",
            )
        if can(user, "gmailHistory"):
            owners = [user["id"]]
            if user["role"] == "Manager":
                owners.extend(json.loads(user["team"]))
            key = receipt_key(cfg)
            # Staff history follows the current owner, including reassignment.
            # Never return deleted records, previous assignments or other teams.
            result["imports"] = db.execute(
                """SELECT m.result,m.created,m.candidate_id,p.config->>'name' AS profile
                   FROM (
                      SELECT result,created,candidate_id,profile FROM mail_imports WHERE mailbox=%s
                      UNION ALL
                      SELECT 'Imported',created,candidate_id,profile FROM gmail_picks WHERE mailbox=%s
                   ) m LEFT JOIN candidates c ON c.id=m.candidate_id
                   LEFT JOIN projects p ON p.id=CASE WHEN %s THEN m.profile ELSE c.project_id END
                   WHERE %s OR (m.result='Imported' AND c.owner=ANY(%s))
                   ORDER BY m.created DESC LIMIT 20""",
                (key, key, root, root, owners),
            ).fetchall()
        return result


@mail_router.post("/gmail/connect")
def connect(data: Connect, request: Request, source: MailSource = "shared"):
    address = data.email.strip().lower()
    pw = data.appPassword.replace(" ", "")
    require(
        re.fullmatch(EMAIL, address) and re.fullmatch("[a-zA-Z0-9]{16}", pw),
        "Enter a valid Gmail address and its 16-character app password.",
        400,
    )
    require(
        source != "personal" or not data.sender,
        "Only the shared inbox can send reset codes.",
        400,
    )
    with connection(True) as db:
        user = connection_owner(db, request, source, data.password)
        cfg = source_config(db, user, source)
        allowed = rate(db, request, "verify-gmail", str(user["id"]), 10)
        require(
            not cfg or cfg["email"] == address,
            "Disconnect the existing mailbox before switching addresses.",
            409,
        )
    require(allowed, "Too many connection attempts. Try again in an hour.", 429)
    encrypted = cipher().encrypt(pw.encode()).decode()
    try:
        with inbox(address, pw):
            pass
        if data.sender:
            smtp_login(address, pw)
    except Exception:
        raise HTTPException(400, MAIL_ERROR) from None
    with connection(True) as db:
        fresh = connection_owner(db, request, source)
        require(
            fresh["id"] == user["id"]
            and fresh["password"] == user["password"]
            and cfg == source_config(db, fresh, source),
            "Settings changed. Try again.",
            409,
        )
        if source == "personal":
            db.execute(
                """INSERT INTO personal_gmail_connections(user_id,email,secret,revision)
                   VALUES(%s,%s,%s,%s)
                   ON CONFLICT(user_id) DO UPDATE SET secret=excluded.secret,revision=excluded.revision""",
                (user["id"], address, encrypted, secrets.token_hex(16)),
            )
            audit(db, user, "Connected a personal Gmail inbox")
            return {"ok": True}
        db.execute(
            """INSERT INTO gmail_connection(id,email,secret,sender,revision) VALUES(1,%s,%s,%s,%s)
            ON CONFLICT(id) DO UPDATE SET secret=excluded.secret,sender=excluded.sender,
            revision=excluded.revision,last_error='',lease=0""",
            (address, encrypted, data.sender, secrets.token_hex(16)),
        )
        audit(
            db,
            user,
            "Connected Gmail and enabled reset emails"
            if data.sender
            else "Connected Gmail for applications",
        )
    return {"ok": True}


@mail_router.post("/gmail/disconnect")
def disconnect(data: PasswordProof, request: Request, source: MailSource = "shared"):
    with connection(True) as db:
        user = connection_owner(db, request, source, data.password)
        if source == "personal":
            forget_personal_gmail(db, user["id"])
            audit(db, user, "Disconnected a personal Gmail inbox")
            return {"ok": True}
        db.execute("DELETE FROM mail_routes")
        db.execute("DELETE FROM gmail_connection")
        db.execute("DELETE FROM recovery_codes WHERE kind='email'")
        audit(db, user, "Disconnected Gmail")
    return {"ok": True}


class Search(Payload):
    start: date
    end: date
    zone: str = Field(default="UTC", min_length=1, max_length=80)
    folder: Literal["inbox", "all"] = "inbox"
    before: int | None = Field(default=None, gt=1, le=4294967295)
    cursor: str | None = Field(default=None, max_length=2048)


class Attachment(Payload):
    token: str = Field(min_length=1, max_length=16384)


class Selection(Attachment):
    profile: int | None = Field(default=None, gt=0, le=2147483647)


def mailbox(db, request, source, right, revision=None):
    user = current(db, request)
    if source == "shared":
        require(can(user, "view") and can(user, "gmailFetch"))
    if right != "gmailFetch":
        require(can(user, "view") and can(user, right))
    if right == "gmailImport":
        require(can(user, "add"))

    cfg = source_config(db, user, source)
    require(cfg, "Connect Gmail first.", 409)
    require(not revision or revision == cfg["revision"], gmail_reader.STALE, 409)
    return user, cfg


@contextmanager
def read_mail(cfg):
    try:
        with inbox(cfg["email"], unlock(cfg)) as box:
            yield box
    except HTTPException:
        raise
    except Exception:
        # IMAP errors can include the actual message data.
        raise HTTPException(502, MAIL_ERROR) from None


def receipts(db, cfg, identities):
    if not identities:
        return {}
    key = receipt_key(cfg)
    return {
        row["attachment"]: row["candidate_id"]
        for row in db.execute(
            """SELECT attachment,candidate_id FROM gmail_picks WHERE mailbox=%s AND attachment=ANY(%s)
        UNION ALL SELECT attachment,candidate_id FROM mail_imports
          WHERE mailbox=%s AND attachment=ANY(%s) AND result='Imported'""",
            (key, identities, key, identities),
        ).fetchall()
    }


# A subject alone never authorizes disclosure of a document. Use it only to
# narrow the files to check, then look for actual CV sections and a contact.
CV_NAME = re.compile(
    r"(?<![a-z])(?:cv|r[eé]sum[eé]|curriculum\s*vit(?:ae|æ)|bio\s*data)(?![a-z])", re.I
)
APPLICATION = re.compile(r"\b(?:applying|application|applicant|referral)\b", re.I)
OTHER_FILE = re.compile(
    r"\b(?:invoice|receipt|passport|payslip|pay\s*slip|salary|bank|tax|contract|statement|offer|nda|confidential|cover\s*letter|certificate|medical|insurance|aadhaar|pan\s*card|transcript|portfolio)\b",
    re.I,
)
CV_SECTIONS = [
    re.compile(
        r"(?im)^[ \t]*(?:(?:technical|key|core|professional)\s+)?(?:skills|competencies|technologies)\b"
    ),
    re.compile(
        r"(?im)^[ \t]*(?:(?:work|professional|total|employment|career)\s+)?(?:experience|history|employment|internships?)\b"
    ),
    re.compile(
        r"(?im)^[ \t]*(?:education(?:al qualifications)?|academics?|qualifications?|degrees?)\b"
    ),
    re.compile(
        r"(?im)^[ \t]*(?:projects?|career objective|professional summary|certifications?)\b"
    ),
]


def likely_application(subject, name):
    label = re.sub(r"[_\-.]+", " ", name)
    subject = subject.replace("_", " ")
    return (
        not OTHER_FILE.search(label)
        and not OTHER_FILE.search(subject)
        and (
            CV_NAME.search(label)
            or CV_NAME.search(subject)
            or APPLICATION.search(subject)
        )
    )


def verified_cv(text, parsed):
    if not (parsed.get("email") or parsed.get("phone")):
        return False
    sample = text[:60000]
    if re.search(
        r"(?im)^[ \t]*(invoice|pay\s*slip|bank statement|employment agreement|offer letter|insurance policy)\b",
        sample,
    ):
        return False
    sections = sum(bool(pattern.search(sample)) for pattern in CV_SECTIONS)
    return sections >= 2 or (
        sections
        and parsed.get("name")
        and (
            resume.DEGREE.search(sample)
            or resume.PERIOD.search(sample)
            or CV_NAME.search(sample[:100])
        )
    )


def staff_results(box, messages, previous):
    """Keep headers private. One result per verified CV, even on mixed messages."""
    result = []
    for message in messages:
        # Large document bundles stay in the admin review workflow.
        if len(message["files"]) > 6:
            continue
        for file in message["files"]:
            pick = file["pick"]
            if (
                file["issue"]
                or pick["identity"] in previous
                or not likely_application(message["subject"], file["name"])
            ):
                continue
            try:
                blob = gmail_reader.read_part(box, pick)
                if not 0 < len(blob) <= resume.LIMIT:
                    continue
                text, _ = read_resume(file["name"], blob)
                parsed = resume.parse(text)
            except HTTPException as exc:
                if exc.status_code in (400, 409):
                    continue
                raise
            except (ValueError, UnicodeError):
                continue
            if not verified_cv(text, parsed):
                continue
            # Bind subsequent actions to the exact checked bytes. Sender details
            # from forwarded or private mail must not become a fallback contact.
            pick.update(
                verified=hashlib.sha256(blob).hexdigest(), sender="", address=""
            )
            result.append(
                dict(
                    sender=gmail_reader.clean(parsed.get("name"), 100) or "Applicant",
                    address=gmail_reader.clean(parsed.get("email"), 254),
                    subject="CV application",
                    received=message["received"],
                    files=[file],
                )
            )
    return result


def seal(key, context, value):
    return key.encrypt(json.dumps([context, value]).encode()).decode()


def unseal(token, context):
    try:
        payload = json.loads(cipher().decrypt(token.encode(), ttl=3600))
    except (InvalidToken, ValueError):
        raise HTTPException(
            409, "This selection has expired. Fetch emails again."
        ) from None
    require(
        isinstance(payload, list) and len(payload) == 2 and payload[0] == context,
        gmail_reader.STALE,
        409,
    )
    return payload[1]


@mail_router.post("/gmail/search")
def find_mail(data: Search, request: Request, source: MailSource = "shared"):
    with connection() as db:
        user, cfg = mailbox(db, request, source, "gmailFetch")
    staff = user["role"] != "Admin"
    begin, until = gmail_reader.date_window(data.start, data.end, data.zone)
    key = cipher()
    page_key = [
        "gmail-page",
        source,
        user["id"],
        cfg["revision"],
        data.folder,
        begin,
        until,
    ]
    before = data.before
    if staff:
        require(before is None)
        before = unseal(data.cursor, page_key) if data.cursor else None
    with read_mail(cfg) as box:
        messages, before, skipped = gmail_reader.search(
            box, data.folder, begin, until, before, staff=staff
        )
        if staff:
            ids = [f["pick"]["identity"] for m in messages for f in m["files"]]
            with connection() as db:
                mailbox(db, request, source, "gmailFetch", cfg["revision"])
                previous = receipts(db, cfg, ids)
            messages = staff_results(box, messages, previous)
    with connection() as db:
        user, _ = mailbox(db, request, source, "gmailFetch", cfg["revision"])
        ids = [f["pick"]["identity"] for m in messages for f in m["files"]]
        previous = receipts(db, cfg, ids)

    output = []
    for message in messages:
        if staff:
            message["files"] = [
                f for f in message["files"] if f["pick"]["identity"] not in previous
            ]
        if not message["files"]:
            continue
        for f in message["files"]:
            pick = f.pop("pick")
            if pick["identity"] in previous:
                f.update(issue="Already imported", candidate=previous[pick["identity"]])
            elif not f["issue"] and (
                can(user, "gmailView") or can(user, "gmailImport")
            ):
                f["token"] = seal(
                    key, ["gmail-cv-v3", source, user["id"], cfg["revision"]], pick
                )
            if staff and not can(user, "gmailView"):
                f["name"] = "CV · " + pick["name"].rsplit(".", 1)[-1].upper()
        output.append(message)
    if staff:
        return dict(
            messages=output,
            cursor=seal(key, page_key, before) if before else None,
            skipped=0,
        )
    return dict(messages=output, before=before, skipped=skipped)


def destination(db, pid, user):
    if pid is None:
        return user["id"], None
    row = project(db, user, pid, active=True)
    profile = row["config"]
    owner = member(db, profile["owner"])
    require(owner and scope(user, owner["id"]))
    require(owner["active"], "Choose a Hiring Profile with an active owner.", 409)
    return owner["id"], profile["name"]


def selection(db, request, source, token, right):
    user, cfg = mailbox(db, request, source, right)
    pick = unseal(token, ["gmail-cv-v3", source, user["id"], cfg["revision"]])
    require(user["role"] == "Admin" or pick.get("verified"))
    return user, cfg, pick


def selected_file(cfg, pick):
    with read_mail(cfg) as box:
        blob = gmail_reader.download(box, pick)
    if pick.get("verified"):
        require(
            pick["verified"] == hashlib.sha256(blob).hexdigest(),
            gmail_reader.STALE,
            409,
        )
    return blob


def available_to_preview(db, user, cfg, pick):
    if user["role"] != "Admin":
        require(
            not receipts(db, cfg, [pick["identity"]]),
            "Already imported. Fetch emails again.",
            409,
        )


@mail_router.post("/gmail/preview")
def preview(data: Attachment, request: Request, source: MailSource = "shared"):
    with connection() as db:
        user, cfg, pick = selection(db, request, source, data.token, "gmailView")
        available_to_preview(db, user, cfg, pick)
    blob = selected_file(cfg, pick)
    text, _ = read_resume(pick["name"], blob)
    require(text.strip(), "This file has no readable text.", 400)
    fields = resume.parse(text)
    with connection(True) as db:
        user, _ = mailbox(db, request, source, "gmailView", cfg["revision"])
        available_to_preview(db, user, cfg, pick)
        audit(db, user, "Previewed a Gmail CV")
        # Full free text can reveal compensation. The normal resume right
        # controls that access independently of the structured CV preview.
        if can(user, "resume"):
            return dict(text=text[:120000])
        allowed = {
            "name",
            "email",
            "phone",
            "location",
            "education",
            "skills",
            "experience",
            "designation",
            "company",
            "linkedin",
        }
        return dict(fields={k: v for k, v in fields.items() if k in allowed})


def already_added(cid):
    return dict(imported=False, result="Already imported", candidate=cid)


@mail_router.post("/gmail/import")
def import_cv(data: Selection, request: Request, source: MailSource = "shared"):
    pid = data.profile
    with connection() as db:
        user, cfg, pick = selection(db, request, source, data.token, "gmailImport")
        destination(db, pid, user)
        identity = pick["identity"]
        previous = receipts(db, cfg, [identity])
        if identity in previous:
            return already_added(
                previous[identity] if user["role"] == "Admin" else None
            )

    blob = selected_file(cfg, pick)
    if not blob or len(blob) > resume.LIMIT:
        return dict(imported=False, result="Empty or over 4 MB")
    name = pick["name"]
    try:
        text, _ = read_resume(name, blob)
        if not text.strip():
            raise ValueError()
        parsed = resume.parse(text)
    except (HTTPException, ValueError) as exc:
        if isinstance(exc, HTTPException) and exc.status_code != 400:
            raise
        return dict(imported=False, result="Unreadable CV")
    if not parsed.get("email") and re.fullmatch(EMAIL, pick["address"]):
        parsed["email"] = pick["address"].lower()
    if not parsed.get("email") and not parsed.get("phone"):
        return dict(imported=False, result="No contact details")
    if not parsed.get("name"):
        parsed["name"] = pick["sender"] or parsed.get("email") or "Check applicant name"
    phone = re.sub(r"\D", "", parsed.get("phone", ""))[-10:]
    address = parsed.get("email", "").casefold()

    # Recheck permissions, revision and uniqueness under the app's write lock.
    # Never hold a database transaction open during IMAP or OCR.
    with connection(True) as db:
        user, _ = mailbox(db, request, source, "gmailImport", cfg["revision"])
        owner, role = destination(db, pid, user)
        previous = receipts(db, cfg, [identity])
        if identity in previous:
            return already_added(
                previous[identity] if user["role"] == "Admin" else None
            )
        duplicate = db.execute(
            """SELECT id,owner FROM candidates WHERE project_id IS NOT DISTINCT FROM %s AND (
                (lower(details::jsonb->>'email')=%s AND %s<>'') OR
                (right(regexp_replace(details::jsonb->>'phone','[^0-9]','','g'),10)=%s AND %s>=9)) LIMIT 1""",
            (pid, address, address, phone, len(phone)),
        ).fetchone()
        if duplicate:
            return dict(
                imported=False,
                result="Existing contact",
                candidate=duplicate["id"] if scope(user, duplicate["owner"]) else None,
            )
        parsed.update(
            position=role
            or parsed.get("position")
            or parsed.get("designation")
            or "General application",
            source="Gmail",
            stage="Unassigned",
        )
        cid = db.execute(
            """INSERT INTO candidates(owner,created,details,filename,document,project_id)
            VALUES(%s,%s,%s,%s,%s,%s) RETURNING id""",
            (owner, stamp(), json.dumps(parsed), name, blob, pid),
        ).fetchone()["id"]
        db.execute(
            """INSERT INTO gmail_picks(mailbox,attachment,profile,created,candidate_id)
                      VALUES(%s,%s,%s,%s,%s)""",
            (receipt_key(cfg), identity, pid, time.time(), cid),
        )
        check_new_cv(db, pid, cid, parsed, text)
        audit(db, user, f"Imported candidate #{cid} from Gmail")
    return dict(imported=True, result="Added", candidate=cid)