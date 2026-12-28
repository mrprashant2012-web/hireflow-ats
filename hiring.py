"""Hiring projects and scoped assessments. Public routes use explicit capabilities only."""

import json
import re
import secrets
import time
from datetime import datetime, timezone
from typing import Literal
from urllib.parse import urlparse

from fastapi import APIRouter, Request, UploadFile, File, Form
import resume
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from access import audit, can, current, digest, member, read_resume, require, scope
from database import connection
from intelligence import cv_review, followup, similarity, vector

router = APIRouter(prefix="/api")
KINDS = ("screen", "ai", "cv", "skill", "technical", "role", "showcase")
LANES = [
    "Unassigned",
    "Shortlisted",
    "In progress",
    "Rejected",
    "Selected",
    "Joined",
    "Exited",
    "Closed",
]
WEEK = 7 * 24 * 3600


@router.get("/ready")
def ready():
    """Verify the deployed model can load and run without customer data."""
    require(any(vector("interview")), "Interview model is unavailable.", 503)
    return {"ready": True}


class Input(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class Question(Input):
    prompt: str = Field(min_length=1, max_length=1600)
    options: list[str] = Field(default_factory=list, max_length=6)
    correct: int = Field(default=0, ge=0, le=5)


class Spec(Input):
    enabled: bool
    title: str = Field(min_length=1, max_length=110)
    weight: int = Field(ge=0, le=100)
    prompt: str = Field(default="", max_length=2400)
    questions: list[Question] = Field(default_factory=list, max_length=12)
    rubric: str = Field(default="", max_length=1200)


class Project(Input):
    name: str = Field(min_length=1, max_length=130)
    client: str = Field(default="", max_length=110)
    department: str = Field(default="", max_length=100)
    tags: str = Field(default="", max_length=260)
    location: str = Field(default="", max_length=130)
    description: str = Field(default="", max_length=5000)
    owner: int
    members: list[int] = Field(default_factory=list, max_length=150)
    status: Literal["Active", "Draft", "Archived"]
    specs: dict[str, Spec]
    revision: int = 0
    id: int | None = None


def participants(p):
    return {p["creator"], p["config"]["owner"], *p["config"]["members"]}


def visible(user, p):
    return p and can(user, "view") and any(scope(user, i) for i in participants(p))


def manages(user, p):
    return can(user, "projects") and all(scope(user, uid) for uid in participants(p))


def project(db, user, pid, active=False):
    p = db.execute("SELECT * FROM projects WHERE id=%s", (pid,)).fetchone()
    require(visible(user, p))
    require(
        not active or p["config"]["status"] == "Active",
        "Activate the profile first.",
        409,
    )
    return p


def check_assignment(db, user, pid, owner, prior=None):
    same = prior and prior["project_id"] == pid
    p = project(db, user, pid, not same)
    require(owner in participants(p), "Choose an owner on the hiring team.", 400)


def revoke_pending(db, cid):
    db.execute(
        "UPDATE assessment_runs SET invitation=NULL,state='Revoked' WHERE candidate_id=%s AND state='Invited'",
        (cid,),
    )


def current_state(r):
    if r["state"] == "Invited" and r["expires"] < time.time():
        return "Expired"
    return r["state"]


def workspace(db, user, records):
    people = {r["id"]: r for r in records}
    projects = []
    for p in db.execute("SELECT * FROM projects ORDER BY id DESC"):
        if not visible(user, p):
            continue
        cfg = p["config"]
        manage = manages(user, p)
        if not manage:
            cfg["members"] = [n for n in cfg["members"] if scope(user, n)]
            for spec in cfg["specs"].values():
                spec.pop("questions", None)
                spec.pop("rubric", None)
        projects.append(
            dict(
                **cfg,
                id=p["id"],
                created=p["created"],
                creator=p["creator"],
                manage=manage,
                revision=p["revision"],
                published=bool(p["publish_key"]),
                publishKey=p["publish_key"] if manage or can(user, "add") else None,
            )
        )
    if people:
        for r in db.execute(
            """SELECT a.id,a.candidate_id,kind,score,auto_score,state,expires,updated,spec->>'title' AS title FROM assessment_runs a JOIN candidates c ON c.id=a.candidate_id AND c.project_id=a.project_id WHERE a.candidate_id=ANY(%s) ORDER BY a.id""",
            (list(people),),
        ):
            rec = people[r["candidate_id"]]
            rec.setdefault("runs", {})[r["kind"]] = dict(
                id=r["id"],
                score=r["score"],
                auto=r["auto_score"],
                state=current_state(r),
                updated=r["updated"],
                title=r["title"],
            )
        for n in db.execute(
            "SELECT candidate_id,count(*) AS total FROM candidate_notes WHERE candidate_id=ANY(%s) GROUP BY candidate_id",
            (list(people),),
        ):
            people[n["candidate_id"]]["noteCount"] = n["total"]
    return projects


@router.post("/projects")
def save_project(data: Project, request: Request):
    with connection(True) as db:
        user = current(db, request)
        require(can(user, "projects"))
        prior = project(db, user, data.id) if data.id else None
        if prior:
            require(manages(user, prior))
            require(
                prior["revision"] == data.revision,
                "Profile changed. Reopen the settings.",
                409,
            )
        require(set(data.specs) == set(KINDS), "Check the assessment types.", 400)
        for k, s in data.specs.items():
            if not s.enabled:
                continue
            if k in ("skill", "screen"):
                require(s.questions, "Add at least one question.", 400)
                for q in s.questions:
                    if k == "skill":
                        require(
                            2 <= len(q.options) <= 6
                            and q.correct < len(q.options)
                            and all(0 < len(o) <= 250 for o in q.options)
                            and len(set(q.options)) == len(q.options),
                            "Check question options and correct answers.",
                            400,
                        )
                    else:
                        require(not q.options, "Screening uses text responses.", 400)
            else:
                require(s.prompt, "Complete the assessment prompt or criteria.", 400)
            if k == "cv":
                require(
                    1
                    <= len([t for t in re.split("[,;\n]", s.prompt) if t.strip()])
                    <= 25,
                    "Enter up to 25 CV criteria.",
                    400,
                )
        for uid in set([data.owner] + data.members):
            person = member(db, uid)
            require(
                scope(user, uid) and person and person["active"],
                "Choose active team members within your scope.",
                400,
            )
        cfg = data.model_dump(exclude={"revision", "id"})
        if prior:
            assigned = {
                r["owner"]
                for r in db.execute(
                    "SELECT DISTINCT owner FROM candidates WHERE project_id=%s",
                    (data.id,),
                )
            }
            require(
                assigned <= {prior["creator"], data.owner, *data.members},
                "Reassign candidates before removing their owner.",
                409,
            )
            if prior["publish_key"] and data.status == "Active":
                require(
                    data.description, "Add a job description before publishing.", 400
                )
            db.execute(
                "UPDATE projects SET config=%s,revision=revision+1,publish_key=CASE WHEN %s THEN publish_key ELSE NULL END WHERE id=%s",
                (Jsonb(cfg), data.status == "Active", data.id),
            )
            if data.status != "Active":
                db.execute(
                    "UPDATE assessment_runs SET invitation=NULL,state='Revoked' WHERE project_id=%s AND state='Invited'",
                    (data.id,),
                )
        else:
            data.id = db.execute(
                "INSERT INTO projects(creator,config) VALUES(%s,%s) RETURNING id",
                (user["id"], Jsonb(cfg)),
            ).fetchone()["id"]
        audit(db, user, f"Saved Hiring Profile {data.name} · {data.status}")
        return {"id": data.id}


@router.post("/projects/{pid}/publish/{enabled}")
def publish(pid: int, enabled: bool, request: Request):
    with connection(True) as db:
        user = current(db, request)
        p = project(db, user, pid, enabled)
        require(manages(user, p))
        require(
            not enabled or p["config"]["description"],
            "Add a job description first.",
            400,
        )
        key = secrets.token_urlsafe(24) if enabled else None
        db.execute(
            "UPDATE projects SET publish_key=%s, revision=revision+1 WHERE id=%s",
            (key, pid),
        )
        audit(db, user, ("Published" if enabled else "Closed") + f" job post #{pid}")
        return {"key": key}


def candidate(db, user, cid, right="view", files=False):
    fields = "id,owner,details,revision,project_id"
    if files:
        fields += ",filename,document"
    row = db.execute(
        "SELECT " + fields + " FROM candidates WHERE id=%s", (cid,)
    ).fetchone()
    require(can(user, right) and row and scope(user, row["owner"]))
    return row


class Move(Input):
    items: dict[int, int] = Field(min_length=1, max_length=500)
    stage: str


@router.post("/pipeline")
def move(data: Move, request: Request):
    require(data.stage in LANES, "Invalid stage.", 400)
    with connection(True) as db:
        user = current(db, request)
        for cid, rev in data.items.items():
            c = candidate(db, user, cid, "edit")
            require(
                c["revision"] == rev,
                "The board has changed. Refresh and try again.",
                409,
            )
            if c["project_id"]:
                project(db, user, c["project_id"], True)
            details = json.loads(c["details"])
            details["stage"] = data.stage
            db.execute(
                "UPDATE candidates SET details=%s,revision=revision+1 WHERE id=%s",
                (json.dumps(details), cid),
            )
            audit(db, user, f"Moved {details['name']} to {data.stage} · #{cid}")
    return {"moved": len(data.items)}


@router.post("/projects/{pid}/source/{cid}")
def add_existing(pid: int, cid: int, request: Request):
    with connection(True) as db:
        user = current(db, request)
        p = project(db, user, pid, True)
        c = candidate(db, user, cid, "add")
        require(
            c["owner"] in participants(p),
            "Add the record owner to this profile first.",
            409,
        )
        require(
            cid and c["project_id"] != pid, "Candidate already in this profile.", 409
        )
        fields = json.loads(c["details"])
        for record in db.execute(
            "SELECT details FROM candidates WHERE project_id=%s", (pid,)
        ):
            prior = json.loads(record["details"])
            if any(
                fields.get(k) and fields[k].casefold() == prior.get(k, "").casefold()
                for k in ("email", "phone")
            ):
                require(False, "This contact is already in this profile.", 409)
        if not c["project_id"] and can(user, "edit"):
            db.execute(
                "UPDATE candidates SET project_id=%s,revision=revision+1 WHERE id=%s",
                (pid, cid),
            )
            ident = cid
        else:
            for k in (
                "interview",
                "interviewer",
                "mode",
                "notes",
                "currentCtc",
                "expectedCtc",
            ):
                fields.pop(k, None)
            fields.update(
                source="Talent Finder", position=p["config"]["name"], stage="Unassigned"
            )
            ident = db.execute(
                """INSERT INTO candidates(owner,created,details,project_id,filename,document)
            SELECT owner,%s,%s,%s,filename,document FROM candidates WHERE id=%s RETURNING id""",
                (stamp(), json.dumps(fields), pid, cid),
            ).fetchone()["id"]
        audit(db, user, f"Added application #{ident} to profile #{pid}")
        return {"id": ident}


def stamp():
    return datetime.now(timezone.utc).replace(tzinfo=None).isoformat()


@router.get("/projects/{pid}/find")
def find(pid: int, request: Request):
    with connection() as db:
        user = current(db, request)
        p = project(db, user, pid, True)
        cfg = p["config"]
        target = vector(
            cfg["name"]
            + " "
            + cfg["specs"]["cv"]["prompt"]
            + " "
            + cfg["description"][:700]
        )
        matches = []
        for row in db.execute(
            "SELECT id,owner,details FROM candidates WHERE project_id IS DISTINCT FROM %s",
            (pid,),
        ):
            if not scope(user, row["owner"]):
                continue
            profile = json.loads(row["details"])
            source = " ".join(
                profile.get(k, "")
                for k in ("position", "designation", "skills", "education")
            )
            matches.append((similarity(target, vector(source)), row["id"]))
        return {"ids": [cid for _, cid in sorted(matches, reverse=True)]}


class Note(Input):
    body: str = Field(min_length=1, max_length=2000)


@router.post("/records/{cid}/notes")
def add_note(cid: int, data: Note, request: Request):
    with connection(True) as db:
        user = current(db, request)
        candidate(db, user, cid, "edit")
        db.execute(
            "INSERT INTO candidate_notes(candidate_id,author,body) VALUES(%s,%s,%s)",
            (cid, user["name"], data.body),
        )
        audit(db, user, f"Added note on application #{cid}")
        return {"ok": True}


@router.get("/records/{cid}/review")
def report(cid: int, request: Request):
    with connection() as db:
        user = current(db, request)
        c = candidate(db, user, cid)
        notes = db.execute(
            "SELECT author,body,created FROM candidate_notes WHERE candidate_id=%s ORDER BY id DESC",
            (cid,),
        ).fetchall()
        runs = db.execute(
            "SELECT id,kind,spec,answers,state,score,auto_score,feedback,reviewer,updated,expires FROM assessment_runs WHERE candidate_id=%s AND project_id=%s ORDER BY id",
            (cid, c["project_id"]),
        ).fetchall()
        for r in runs:
            r["state"] = current_state(r)
            if r["kind"] == "cv":
                for result in r["answers"]:
                    for item in result.get("criteria", []):
                        if item.get("origin") == "Resume" and not can(user, "resume"):
                            item.update(evidence="", related="")
            if not can(user, "assess"):
                r["spec"] = {"title": r["spec"]["title"]}
        return {"notes": notes, "runs": runs}


class Review(Input):
    score: float = Field(ge=0, le=10, allow_inf_nan=False)
    feedback: str = Field(max_length=3000)
    updated: datetime


@router.post("/assessments/{rid}/review")
def review(rid: int, data: Review, request: Request):
    with connection(True) as db:
        user = current(db, request)
        row = db.execute("SELECT * FROM assessment_runs WHERE id=%s", (rid,)).fetchone()
        require(row)
        c = candidate(db, user, row["candidate_id"], "assess")
        require(
            c["project_id"] == row["project_id"]
            and row["state"] in ("Submitted", "Scored", "Reviewed")
        )
        require(
            row["updated"] == data.updated,
            "This review changed. Reopen the record.",
            409,
        )
        db.execute(
            "UPDATE assessment_runs SET score=%s,feedback=%s,reviewer=%s,state='Reviewed',updated=now() WHERE id=%s",
            (data.score, data.feedback, user["name"], rid),
        )
        audit(db, user, f"Reviewed {row['spec']['title']} for application #{c['id']}")
    return {"ok": True}


class Invite(Input):
    kinds: list[str] = Field(min_length=1, max_length=6)


@router.post("/records/{cid}/invite")
def invite(cid: int, data: Invite, request: Request):
    token = secrets.token_urlsafe(32)
    expires = time.time() + WEEK
    with connection(True) as db:
        user = current(db, request)
        c = candidate(db, user, cid, "assess")
        p = project(db, user, c["project_id"], True)
        for kind in dict.fromkeys(data.kinds):
            spec = p["config"]["specs"].get(kind)
            require(
                kind != "cv" and spec and spec["enabled"],
                "Choose an enabled assessment.",
                400,
            )
            old = db.execute(
                "SELECT * FROM assessment_runs WHERE candidate_id=%s AND project_id=%s AND kind=%s",
                (cid, p["id"], kind),
            ).fetchone()
            require(
                not old or old["state"] in ("Invited", "Revoked"),
                "A completed submission already exists.",
                409,
            )
            if old and old["state"] == "Invited":
                db.execute(
                    "UPDATE assessment_runs SET invitation=%s,expires=%s,updated=now() WHERE id=%s",
                    (digest(token), expires, old["id"]),
                )
            else:
                db.execute(
                    """INSERT INTO assessment_runs(project_id,candidate_id,kind,spec,state,invitation,expires,next_question)
                VALUES(%s,%s,%s,%s,'Invited',%s,%s,%s) ON CONFLICT(project_id,candidate_id,kind)
                DO UPDATE SET spec=excluded.spec,state='Invited',invitation=excluded.invitation,expires=excluded.expires,
                next_question=excluded.next_question,answers='[]',updated=now()""",
                    (
                        p["id"],
                        cid,
                        kind,
                        Jsonb(spec),
                        digest(token),
                        expires,
                        spec["prompt"],
                    ),
                )
        audit(
            db,
            user,
            f"Created private assessment link for #{cid} · {', '.join(data.kinds)}",
        )
    return {"token": token, "expires": expires}


@router.post("/records/{cid}/revoke")
def revoke(cid: int, request: Request):
    with connection(True) as db:
        user = current(db, request)
        candidate(db, user, cid, "assess")
        revoke_pending(db, cid)
        audit(db, user, f"Revoked open assessment invitations for #{cid}")
    return {"ok": True}


def check_new_cv(db, pid, cid, details, text):
    if not pid or not (
        text.strip()
        or any(
            details.get(k) for k in ("skills", "experience", "education", "designation")
        )
    ):
        return
    cfg = db.execute("SELECT config FROM projects WHERE id=%s", (pid,)).fetchone()[
        "config"
    ]
    spec = cfg["specs"]["cv"]
    if not spec["enabled"] or cfg["status"] != "Active":
        return
    result, score = cv_review(spec["prompt"], details, text)
    db.execute(
        """INSERT INTO assessment_runs(project_id,candidate_id,kind,spec,state,answers,auto_score,score)
        VALUES(%s,%s,'cv',%s,'Scored',%s,%s,%s) ON CONFLICT(project_id,candidate_id,kind)
        DO UPDATE SET spec=excluded.spec,answers=excluded.answers,auto_score=excluded.auto_score,score=excluded.score,updated=now()
        WHERE assessment_runs.reviewer IS NULL""",
        (pid, cid, Jsonb(spec), Jsonb([result]), score, score),
    )


@router.post("/records/{cid}/cv")
def evaluate_cv(cid: int, request: Request):
    with connection() as db:
        user = current(db, request)
        c = candidate(db, user, cid, "assess", can(user, "resume"))
        p = project(db, user, c["project_id"], True)
        spec = p["config"]["specs"]["cv"]
        require(spec["enabled"], "Enable CV evaluation first.", 400)
    text = ""
    if c.get("document"):
        text, _ = read_resume(c["filename"], bytes(c["document"]))
    details = json.loads(c["details"])
    require(
        text.strip()
        or any(
            details.get(k) for k in ("skills", "experience", "education", "designation")
        ),
        "Add a resume or fill in professional details first.",
        400,
    )
    result, score = cv_review(spec["prompt"], details, text)
    with connection(True) as db:
        user = current(db, request)
        fresh = candidate(db, user, cid, "assess")
        require(
            fresh["revision"] == c["revision"]
            and (not text or can(user, "resume"))
            and project(db, user, c["project_id"], True)["revision"] == p["revision"],
            "Details changed. Refresh and retry.",
            409,
        )
        db.execute(
            """INSERT INTO assessment_runs(project_id,candidate_id,kind,spec,state,answers,auto_score,score)
        VALUES(%s,%s,'cv',%s,'Scored',%s,%s,%s) ON CONFLICT(project_id,candidate_id,kind)
        DO UPDATE SET spec=excluded.spec,answers=excluded.answers,auto_score=excluded.auto_score,score=CASE WHEN assessment_runs.reviewer IS NULL THEN excluded.score ELSE assessment_runs.score END,updated=now()""",
            (p["id"], cid, Jsonb(spec), Jsonb([result]), score, score),
        )
        audit(db, user, f"Checked CV criteria for application #{cid}")
    return {"ok": True}


class Ticket(Input):
    token: str = Field(min_length=24, max_length=70)


class Reply(Ticket):
    run: int
    step: int
    answer: str = Field(min_length=1, max_length=12000)
    url: str = Field(default="", max_length=1000)


def session_runs(db, key):
    rows = db.execute(
        """SELECT r.*,p.config->>'name' AS project FROM assessment_runs r
    JOIN candidates c ON c.id=r.candidate_id AND c.project_id=r.project_id
    JOIN projects p ON p.id=r.project_id
    WHERE invitation=%s AND expires>%s AND p.config->>'status'='Active' ORDER BY r.id""",
        (digest(key), time.time()),
    ).fetchall()
    require(
        rows, "This link is invalid, expired or closed. Contact the recruiter.", 404
    )
    return rows


def present(rows):
    for i, r in enumerate(rows):
        if r["state"] != "Invited":
            continue
        spec = r["spec"]
        kind = r["kind"]
        step = len(r["answers"])
        prompt = r["next_question"]
        options = []
        if kind in ("screen", "skill"):
            q = spec["questions"][step]
            prompt = q["prompt"]
            options = q["options"]
            total = len(spec["questions"])
        else:
            total = 3 if kind in ("ai", "role") else 1
        return dict(
            run=r["id"],
            project=r["project"],
            title=spec["title"],
            step=step,
            kind=kind,
            total=total,
            prompt=prompt,
            options=options,
            number=i + 1,
            count=len(rows),
            scenario=spec["prompt"] if kind == "role" else "",
        )
    return {"done": True}


@router.post("/take")
def get_turn(data: Ticket):
    with connection() as db:
        return present(session_runs(db, data.token))


@router.post("/respond")
def submit_turn(data: Reply):
    with connection(True) as db:
        rows = session_runs(db, data.token)
        turn = present(rows)
        require(
            turn.get("run") == data.run and turn.get("step") == data.step,
            "That answer has already been recorded. Refresh to resume.",
            409,
        )
        r = rows[turn["number"] - 1]
        kind = r["kind"]
        item = {"question": turn["prompt"], "answer": data.answer}
        if kind == "skill":
            require(data.answer in turn["options"], "Select an option.", 400)
            item["correct"] = (
                turn["options"].index(data.answer)
                == r["spec"]["questions"][data.step]["correct"]
            )
        if kind == "showcase":
            try:
                parsed = urlparse(data.url)
                valid = (
                    parsed.scheme == "https"
                    and parsed.hostname
                    and not parsed.username
                    and " " not in data.url
                )
            except ValueError:
                valid = False
            require(valid, "Enter a valid HTTPS portfolio or project link.", 400)
            item["url"] = data.url
        answers = r["answers"] + [item]
        score = None
        state = "Invited"
        prompt = ""
        if len(answers) == turn["total"]:
            state = "Submitted"
            if kind == "skill":
                score = round(sum(a["correct"] for a in answers) * 10 / len(answers), 1)
                state = "Scored"
        elif kind in ("ai", "role"):
            prompt = followup(kind, data.answer, [a["question"] for a in answers])
        db.execute(
            """UPDATE assessment_runs SET answers=%s, state=%s, next_question=%s, auto_score=%s,score=%s,updated=now() WHERE id=%s""",
            (Jsonb(answers), state, prompt, score, score, r["id"]),
        )
        if state != "Invited":
            audit(
                db,
                {"name": "Candidate"},
                f"Submitted {r['spec']['title']} for application #{r['candidate_id']}",
            )
        return present(session_runs(db, data.token))


def opening(db, token):
    row = db.execute(
        "SELECT * FROM projects WHERE publish_key=%s AND config->>'status'='Active'",
        (token,),
    ).fetchone()
    require(row, "This application link is closed.", 404)
    return row


def screening(cfg):
    spec = cfg["specs"]["screen"]
    return [q["prompt"] for q in spec["questions"]] if spec["enabled"] else []


@router.post("/opening")
def view_job(data: Ticket):
    with connection() as db:
        p = opening(db, data.token)
        cfg = p["config"]
        return {
            **{k: cfg[k] for k in ["name", "description", "department", "location"]},
            "questions": screening(cfg),
            "revision": p["revision"],
        }


def limit_submission(db, request, token, action, cap):
    now = time.time()
    db.execute("DELETE FROM application_limits WHERE started<%s", (now - 3600,))
    ip = request.headers.get("x-vercel-forwarded-for") or (
        request.client.host if request.client else "unknown"
    )
    for key, limit in [(ip, cap), ("all", cap * 10)]:
        key_hash = digest(f"{action}/{token}/{key}")
        n = db.execute(
            """INSERT INTO application_limits VALUES(%s,%s,1)
            ON CONFLICT(source) DO UPDATE SET n=application_limits.n+1 RETURNING n""",
            (key_hash, now),
        ).fetchone()["n"]
        require(n <= limit, "Too many requests. Try again later.", 429)


@router.post("/application-resume")
def application_resume(
    request: Request,
    token: str = Form(..., min_length=24, max_length=70),
    file: UploadFile = File(...),
):
    # Public uploads are transient. Keep the editable text only on submission.
    with connection(True) as db:
        opening(db, token)
        limit_submission(db, request, token, "extract", 15)
    name = file.filename or ""
    data = file.file.read(resume.LIMIT + 1)
    require(
        0 < len(name) < 256 and 0 < len(data) <= resume.LIMIT,
        "Choose a file up to 4 MB.",
        400,
    )
    text, _ = read_resume(name, data, allow_ocr=False)
    text = text.replace("\x00", "").strip()
    require(text, "No readable text found. Paste your CV text instead.", 400)
    extracted = resume.parse(text[:26000])
    result = {
        k: extracted[k][:limit]
        for k, limit in {
            "name": 100,
            "email": 180,
            "phone": 40,
            "skills": 1000,
            "experience": 100,
        }.items()
        if k in extracted
    }
    return {
        "values": {**result, "resume": text[:26000]},
        "truncated": len(text) > 26000,
    }


class Application(Ticket):
    revision: int
    name: str = Field(min_length=1, max_length=100)
    email: str = Field(max_length=180, pattern=r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
    phone: str = Field(default="", max_length=40)
    skills: str = Field(min_length=1, max_length=1000)
    experience: str = Field(default="", max_length=100)
    resume: str = Field(default="", max_length=26000)
    replies: list[str] = Field(max_length=12)
    consent: bool


@router.post("/apply")
def apply(data: Application, request: Request):
    with connection(True) as db:
        p = opening(db, data.token)
        cfg = p["config"]
        require(
            p["revision"] == data.revision,
            "The posting changed. Refresh and check the questions.",
            409,
        )
        require(data.consent, "Consent is required.", 400)
        prompts = screening(cfg)
        require(
            len(data.replies) == len(prompts)
            and all(0 < len(s) <= 2000 for s in data.replies),
            "Complete each question.",
            400,
        )
        require(
            member(db, cfg["owner"])["active"], "The job is temporarily closed.", 409
        )
        limit_submission(db, request, data.token, "apply", 30)
        if db.execute(
            "SELECT 1 FROM candidates WHERE project_id=%s AND lower(details::jsonb->>'email')=%s",
            (p["id"], data.email.lower()),
        ).fetchone():
            return {"done": True}
        detail = data.model_dump(
            include={"name", "email", "phone", "skills", "experience"}
        )
        detail.update(position=cfg["name"], source="Job post", stage="Unassigned")
        cid = db.execute(
            """INSERT INTO candidates(owner,created,details,project_id,document,filename) VALUES(%s,%s,%s,%s,%s,%s) RETURNING id""",
            (
                cfg["owner"],
                stamp(),
                json.dumps(detail),
                p["id"],
                data.resume.encode() if data.resume else None,
                "Application.txt" if data.resume else None,
            ),
        ).fetchone()["id"]
        check_new_cv(db, p["id"], cid, detail, data.resume)
        if prompts:
            answers = [
                {"question": q, "answer": a} for q, a in zip(prompts, data.replies)
            ]
            db.execute(
                "INSERT INTO assessment_runs(project_id,candidate_id,kind,spec,state,answers) VALUES(%s,%s,'screen',%s,'Submitted',%s)",
                (p["id"], cid, Jsonb(cfg["specs"]["screen"]), Jsonb(answers)),
            )
        audit(
            db, {"name": "Job post"}, f"Application #{cid} received for {cfg['name']}"
        )
        return {"done": True}