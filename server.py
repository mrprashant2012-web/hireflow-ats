import io
import json
import os
import re
import secrets
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, File, Form, HTTPException, Request, Response, UploadFile
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, ConfigDict, Field

import resume
from access import (
    RIGHTS,
    forget_personal_gmail,
    matches,
    password_hash,
    audit,
    can,
    current,
    digest,
    member,
    read_resume,
    require,
    scope,
)
from database import connection
from mailroom import mail_router
from hiring import (
    check_new_cv,
    KINDS,
    check_assignment,
    revoke_pending,
    router,
    workspace,
)

ROOT = Path(__file__).parent.resolve()
app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)

STAGES = [
    "Applied",
    "Unassigned",
    "Shortlisted",
    "In progress",
    "Screening",
    "Interview scheduled",
    "Interviewed",
    "On hold",
    "No show",
    "Selected",
    "Rejected",
    "Offer sent",
    "Offer accepted",
    "Offer declined",
    "Joined",
    "Did not join",
    "Exited",
    "Withdrawn",
    "Closed",
]
FIELDS = set(
    "name email phone location linkedin education experience company previous designation skills currentCtc expectedCtc notice position source interview interviewer mode stage notes".split()
)
SALARY = {"currentCtc", "expectedCtc"}

TTL = 12 * 3600


@app.middleware("http")
async def security(request, call_next):
    if request.method not in ("GET", "HEAD") and (
        request.headers.get("X-Hireflow") != "1"
        or request.headers.get("sec-fetch-site") == "cross-site"
    ):
        return Response(status_code=403)
    if int(request.headers.get("content-length", 0)) > resume.LIMIT + 256 * 1024:
        return Response(
            '{"detail":"File too large. Upload up to 4 MB."}',
            413,
            media_type="application/json",
        )
    response = await call_next(request)
    # FastAPI's validation errors normally echo rejected input values.
    if response.status_code == 422 and request.url.path.rstrip("/") in {
        "/api/gmail/connect",
        "/api/gmail/disconnect",
    }:
        response = Response(
            '{"detail":"Check the mailbox and credentials, then try again."}',
            422,
            media_type="application/json",
        )
    response.headers.update(
        {
            "X-Content-Type-Options": "nosniff",
            "Referrer-Policy": "no-referrer",
            "Content-Security-Policy": "default-src 'self'; style-src 'self' 'unsafe-inline'; object-src 'none'; base-uri 'none'; form-action 'self'",
            "Cache-Control": "no-store"
            if request.url.path.startswith("/api")
            else "no-cache",
        }
    )
    return response


def start_session(db, user, req, res):
    value = secrets.token_urlsafe(32)
    db.execute(
        "DELETE FROM sessions WHERE token=%s OR expires<%s",
        (digest(req.cookies.get("hf", "")), time.time()),
    )
    db.execute(
        "INSERT INTO sessions VALUES(%s,%s,%s)",
        (digest(value), user["id"], time.time() + TTL),
    )
    res.set_cookie(
        "hf",
        value,
        max_age=TTL,
        samesite="lax",
        httponly=True,
        secure=bool(os.environ.get("VERCEL"))
        or req.url.scheme == "https"
        or req.headers.get("x-forwarded-proto") == "https",
    )
    res.delete_cookie("hf_signed_out")


def public(user, full=False):
    data = {k: user[k] for k in ["id", "name", "picture", "role", "active"]}
    if full:
        data.update(
            email=user["email"],
            personalGmail=user["personal_gmail"],
            team=json.loads(user["team"]),
            sample=bool(user["sample"]),
            rights=sorted(RIGHTS)
            if user["role"] == "Admin"
            else json.loads(user["rights"]),
            login=bool(user["password"]),
        )
    return data


def candidate(row, user):
    data = json.loads(row["details"])
    if not can(user, "salary"):
        for k in SALARY:
            data.pop(k, None)
    data["projectId"] = row["project_id"]
    data.update({k: row[k] for k in ["id", "owner", "created", "picture", "revision"]})
    if can(user, "resume"):
        data["filename"] = row["filename"]
    return data


def admin_row(db):
    return db.execute("SELECT * FROM users WHERE role='Admin'").fetchone()


@app.get("/api/state")
def state(request: Request, response: Response):
    with connection() as db:
        admin = admin_row(db)
        user = current(db, request, True)
        if not user:
            if not admin and len(os.environ.get("HIREFLOW_SETUP_KEY", "")) < 32:
                raise HTTPException(
                    503,
                    "Configure a private setup key in Vercel before creating the first admin.",
                )
            return dict(setup=not admin, preview=False)
        root = user["role"] == "Admin"
        people = [
            public(p, root or p["id"] == user["id"])
            for p in db.execute("SELECT * FROM users ORDER BY id")
            if scope(user, p["id"])
        ]
        records = []
        if can(user, "view"):
            records = [
                candidate(r, user)
                for r in db.execute(
                    "SELECT id,owner,created,details,picture,filename,revision,project_id FROM candidates ORDER BY created DESC,id DESC"
                )
                if scope(user, r["owner"])
            ]
        events = (
            [
                dict(
                    e,
                    action=e["action"]
                    .replace("hiring project", "Hiring Profile")
                    .replace("to project #", "to profile #"),
                )
                for e in db.execute("SELECT * FROM events ORDER BY id DESC LIMIT 250")
            ]
            if root
            else []
        )
        projects = workspace(db, user, records) if can(user, "view") else []
        return dict(
            projects=projects,
            me=public(user, True),
            people=people,
            records=records,
            events=events,
            preview=False,
            stages=STAGES,
        )


class Login(BaseModel):
    model_config = ConfigDict(extra="forbid")
    email: str = Field(max_length=200)
    password: str = Field(max_length=256)


class Account(Login):
    name: str = Field(max_length=80)
    currentPassword: str = Field(default="", max_length=256)
    setupKey: str = Field(default="", max_length=256)


def identity(data, need_password):
    data.name = data.name.strip()
    data.email = data.email.strip().lower()
    require(
        data.name and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", data.email),
        "Enter a name and valid email address.",
        400,
    )
    if need_password or data.password:
        require(
            len(data.password) >= 10, "Use a password with at least 10 characters.", 400
        )


@app.post("/api/login")
def login(data: Login, request: Request, response: Response):
    email = data.email.strip().lower()
    with connection(True) as db:
        db.execute("DELETE FROM attempts WHERE at<%s", (time.time() - 300,))
        require(
            db.execute(
                "SELECT count(*) AS n FROM attempts WHERE email=%s", (email,)
            ).fetchone()["n"]
            < 10,
            "Try again in five minutes.",
            429,
        )
        user = db.execute(
            "SELECT * FROM users WHERE email=%s AND active=1", (email,)
        ).fetchone()
        valid = user and matches(data.password, user["password"])
        if valid:
            db.execute("DELETE FROM attempts WHERE email=%s", (email,))
            start_session(db, user, request, response)
            audit(db, user, "Signed in")
        else:
            db.execute("INSERT INTO attempts VALUES(%s,%s)", (email, time.time()))
    require(valid, "Email or password is incorrect.", 401)
    return {"ok": True}


@app.post("/api/logout")
def logout(request: Request, response: Response):
    with connection(True) as db:
        db.execute(
            "DELETE FROM sessions WHERE token=%s",
            (digest(request.cookies.get("hf", "")),),
        )
    response.delete_cookie("hf")
    response.set_cookie("hf_signed_out", "1", httponly=True, samesite="lax")
    return {"ok": True}


@app.post("/api/account")
def account(data: Account, request: Request, response: Response):
    with connection(True) as db:
        admin = admin_row(db)
        if not admin:
            key = os.environ.get("HIREFLOW_SETUP_KEY", "")
            require(
                len(key) >= 32
                and secrets.compare_digest(key.encode(), data.setupKey.encode()),
                "Invalid workspace setup key.",
                403,
            )
            identity(data, True)
            db.execute(
                "INSERT INTO users(name,email,role,password) VALUES(%s,%s,'Admin',%s)",
                (data.name, data.email, password_hash(data.password)),
            )
            user = admin_row(db)
        else:
            user = current(db, request)
            identity(data, False)
            require(
                matches(data.currentPassword, user["password"]),
                "Current password is incorrect.",
                400,
            )
            require(
                not db.execute(
                    "SELECT 1 FROM users WHERE email=%s AND id!=%s",
                    (data.email, user["id"]),
                ).fetchone(),
                "That email is already used.",
                409,
            )
            db.execute(
                "UPDATE users SET name=%s,email=%s,password=%s,sample=0,picture=NULL WHERE id=%s",
                (
                    data.name,
                    data.email,
                    password_hash(data.password) if data.password else user["password"],
                    user["id"],
                ),
            )
            db.execute("DELETE FROM sessions WHERE user_id=%s", (user["id"],))
            if data.email != user["email"]:
                forget_personal_gmail(db, user["id"])
            if data.password or data.email != user["email"]:
                db.execute("DELETE FROM recovery_codes WHERE user_id=%s", (user["id"],))
            user = member(db, user["id"])
        audit(db, user, "Updated account settings")
        start_session(db, user, request, response)
    return {"ok": True}


class TeamMember(Login):
    id: int | None = None
    name: str = Field(max_length=80)
    role: Literal["Manager", "Recruiter"]
    rights: list[str]
    team: list[int]
    active: bool = True
    personalGmail: bool | None = None


@app.post("/api/members")
def update_member(data: TeamMember, request: Request):
    with connection(True) as db:
        user = current(db, request)
        require(user["role"] == "Admin")
        old = member(db, data.id)
        require(
            data.id is None or (old and old["role"] == data.role),
            "Account roles cannot be changed.",
            400,
        )
        identity(data, not old)
        require(
            not db.execute(
                "SELECT 1 FROM users WHERE email=%s AND id!=%s",
                (data.email, data.id or 0),
            ).fetchone(),
            "That email is already used.",
            409,
        )
        require(
            set(data.rights) <= RIGHTS and (not data.rights or "view" in data.rights),
            "Invalid permissions.",
            400,
        )
        rights = set(data.rights)
        personal = data.personalGmail
        if personal is None:
            personal = old["personal_gmail"] if old else True
        searchable = personal or "gmailFetch" in rights
        require(
            ("gmailView" not in rights or searchable)
            and ("gmailImport" not in rights or (searchable and "add" in rights)),
            "Preview and import need a mailbox. Import also requires Add candidates.",
            400,
        )
        if data.team:
            valid = {
                row["id"]
                for row in db.execute("SELECT id FROM users WHERE role='Recruiter'")
            }
            require(
                data.role == "Manager" and set(data.team) <= valid,
                "Only recruiters can be assigned to managers.",
                400,
            )
        password = password_hash(data.password) if data.password else old["password"]
        values = (
            data.name,
            data.email,
            data.role,
            password,
            int(data.active),
            json.dumps(sorted(set(data.rights))),
            json.dumps(sorted(set(data.team))),
            personal,
        )
        if old:
            db.execute(
                "UPDATE users SET name=%s,email=%s,role=%s,password=%s,active=%s,rights=%s,team=%s,personal_gmail=%s,sample=%s WHERE id=%s",
                (*values, 0, data.id),
            )
            invalidate = data.password or not data.active or data.email != old["email"]
            if invalidate or not personal:
                forget_personal_gmail(db, data.id)
            if invalidate:
                db.execute("DELETE FROM recovery_codes WHERE user_id=%s", (data.id,))
                db.execute("DELETE FROM sessions WHERE user_id=%s", (data.id,))
            action = "Updated"
        else:
            data.id = db.execute(
                "INSERT INTO users(name,email,role,password,active,rights,team,personal_gmail) VALUES(%s,%s,%s,%s,%s,%s,%s,%s) RETURNING id",
                values,
            ).fetchone()["id"]
            action = "Created"
        audit(
            db, user, f"{action} {data.role.lower()} account and access for {data.name}"
        )
        return {"id": data.id}


def read_upload(file):
    data = file.file.read(resume.LIMIT + 1)
    name = Path(file.filename or "").name
    require(
        0 < len(data) <= resume.LIMIT and 0 < len(name) < 256,
        "Choose a non-empty file up to 4 MB.",
        400,
    )
    return name, data


@app.post("/api/parse")
def parse_file(request: Request, file: UploadFile = File(...)):
    with connection() as db:
        user = current(db, request)
        require(can(user, "add") or can(user, "edit"))
    name, data = read_upload(file)
    text, ocr = read_resume(name, data)
    values = resume.parse(text)
    if not can(user, "salary"):
        for k in SALARY:
            values.pop(k, None)
    return dict(values=values, ocr=ocr)


class CandidateForm(BaseModel):
    model_config = ConfigDict(extra="forbid")
    id: int | None = None
    revision: int | None = None
    owner: int
    fields: dict[str, str]
    projectId: int | None = None


def authorize_write(db, request, form):
    user = current(db, request)
    require(
        can(user, "edit" if form.id is not None else "add") and scope(user, form.owner)
    )
    prior = None
    if form.id is not None:
        prior = db.execute(
            "SELECT id,owner,details,revision,project_id FROM candidates WHERE id=%s",
            (form.id,),
        ).fetchone()
        require(prior and scope(user, prior["owner"]))
        require(
            prior["revision"] == form.revision,
            "This record has changed. Reopen it before saving.",
            409,
        )
    if not prior or prior["owner"] != form.owner:
        dest = member(db, form.owner)
        require(dest and dest["active"], "Choose an active record owner.", 400)
    chosen = (
        form.projectId
        if "projectId" in form.model_fields_set
        else (prior["project_id"] if prior else None)
    )
    if chosen:
        check_assignment(db, user, chosen, form.owner, prior)
    form.projectId = chosen
    return user, prior


@app.post("/api/candidates")
def save_candidate(
    request: Request, payload: str = Form(...), file: UploadFile | None = File(None)
):
    try:
        form = CandidateForm.model_validate_json(payload)
    except ValueError:
        raise HTTPException(400, "Check the candidate form.")
    if file:
        with connection() as db:
            authorize_write(db, request, form)
        name, blob = read_upload(file)
        extracted, _ = read_resume(name, blob, allow_ocr=bool(form.projectId))
    with connection(True) as db:
        user, prior = authorize_write(db, request, form)
        allowed = FIELDS if can(user, "salary") else FIELDS - SALARY
        require(set(form.fields) <= allowed)
        fields = {k: v.strip() for k, v in form.fields.items()}
        require(
            all(len(v) <= (5000 if k == "notes" else 1000) for k, v in fields.items()),
            "One of the entries is too long.",
            400,
        )
        previous = json.loads(prior["details"]) if prior else {}
        fields = {**previous, **fields}
        require(
            fields.get("name")
            and fields.get("position")
            and fields.get("stage") in STAGES,
            "Enter a name, position and valid stage.",
            400,
        )
        if fields.get("interview"):
            try:
                datetime.strptime(fields["interview"], "%Y-%m-%dT%H:%M")
            except ValueError:
                raise HTTPException(400, "Check the interview date.")
        require(
            fields.get("interview") or fields["stage"] != "Interview scheduled",
            "Choose an interview date and time.",
            400,
        )
        email = fields.get("email", "").lower()
        phone = re.sub(r"\D", "", fields.get("phone", ""))[-10:]
        if email or len(phone) >= 9:
            for r in db.execute(
                "SELECT id,owner,details,project_id FROM candidates WHERE id!=%s",
                (form.id or 0,),
            ):
                if r["project_id"] != form.projectId:
                    continue
                other = json.loads(r["details"])
                if (email and email == other.get("email", "").lower()) or (
                    len(phone) >= 9
                    and phone == re.sub(r"\D", "", other.get("phone", ""))[-10:]
                ):
                    if fields["position"].casefold() == other["position"].casefold():
                        raise HTTPException(
                            409,
                            "This contact already has an application for this position. Check existing records or contact your admin.",
                        )
        if prior:
            db.execute(
                "UPDATE candidates SET details=%s,owner=%s,project_id=%s,revision=revision+1 WHERE id=%s",
                (json.dumps(fields), form.owner, form.projectId, form.id),
            )
        else:
            form.id = db.execute(
                "INSERT INTO candidates(owner,created,details,project_id) VALUES(%s,%s,%s,%s) RETURNING id",
                (
                    form.owner,
                    datetime.now(timezone.utc).replace(tzinfo=None).isoformat(),
                    json.dumps(fields),
                    form.projectId,
                ),
            ).fetchone()["id"]
        if prior and prior["project_id"] != form.projectId:
            revoke_pending(db, form.id)
        if file:
            db.execute(
                "UPDATE candidates SET filename=%s,document=%s WHERE id=%s",
                (name, blob, form.id),
            )
        if form.projectId and (not prior or file):
            check_new_cv(db, form.projectId, form.id, fields, extracted if file else "")
        audit(
            db,
            user,
            f"{'Updated' if prior else 'Added'} {fields['name']} · {fields['stage']} · #{form.id}",
        )
        return {"id": form.id}


@app.get("/api/candidates/{cid}/resume")
def download(cid: int, request: Request):
    from urllib.parse import quote

    with connection() as db:
        user = current(db, request)
        row = db.execute(
            "SELECT owner,filename FROM candidates WHERE id=%s", (cid,)
        ).fetchone()
        require(can(user, "resume") and row and scope(user, row["owner"]))
        require(row["filename"], "No resume on file.", 404)
        content = db.execute(
            "SELECT document FROM candidates WHERE id=%s", (cid,)
        ).fetchone()["document"]
        audit(db, user, f"Downloaded resume for #{cid}")
        return Response(
            content,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": "attachment; filename*=UTF-8''"
                + quote(row["filename"])
            },
        )


@app.delete("/api/candidates/{cid}")
def delete(cid: int, request: Request):
    with connection(True) as db:
        user = current(db, request)
        row = db.execute("SELECT owner FROM candidates WHERE id=%s", (cid,)).fetchone()
        require(can(user, "delete") and row and scope(user, row["owner"]))
        db.execute("DELETE FROM candidates WHERE id=%s", (cid,))
        audit(db, user, f"Deleted candidate #{cid}")
    return {"ok": True}


@app.get("/api/export")
def export(request: Request, interviews: bool = False, projectId: int | None = None):
    import csv

    with connection() as db:
        user = current(db, request)
        require(can(user, "export"))
        output = io.StringIO()
        writer = csv.writer(output)
        columns = (
            ["id", "created", "owner", "projectId", "hiringProfile"]
            + sorted(FIELDS if can(user, "salary") else FIELDS - SALARY)
            + [f"{k}Score" for k in KINDS]
        )
        writer.writerow(["profileId" if k == "projectId" else k for k in columns])
        items = []
        for row in db.execute(
            "SELECT id,created,owner,details,filename,picture,revision,project_id FROM candidates ORDER BY id"
        ):
            if not scope(user, row["owner"]) or (
                projectId is not None and row["project_id"] != projectId
            ):
                continue
            item = candidate(row, user)
            if interviews and not item.get("interview"):
                continue
            items.append(item)
        projects = {p["id"]: p["name"] for p in workspace(db, user, items)}
        owners = {o["id"]: o["name"] for o in db.execute("SELECT id,name FROM users")}
        for item in items:
            item["owner"] = owners[item["owner"]]
            item["hiringProfile"] = projects.get(item["projectId"], "")
            item["projectId"] = item["projectId"] or ""
            for k, run in item.get("runs", {}).items():
                if run["score"] is not None:
                    item[f"{k}Score"] = run["score"]
            values = [str(item.get(k, "")) for k in columns]
            writer.writerow(
                [
                    "'" + s if s.lstrip().startswith(("=", "+", "-", "@")) else s
                    for s in values
                ]
            )
        audit(
            db,
            user,
            "Exported interview data" if interviews else "Exported candidate data",
        )
    return Response(
        "\ufeff" + output.getvalue(),
        media_type="text/csv",
        headers={"Content-Disposition": "attachment; filename=hireflow.csv"},
    )


app.include_router(router)
app.include_router(mail_router)

if not os.environ.get("VERCEL"):
    # In a deployment, the Vercel CDN serves public/ directly.
    app.mount("/", StaticFiles(directory=ROOT / "public", html=True), name="static")