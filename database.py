"""PostgreSQL persistence for Vercel functions. Never fall back to temporary storage."""

import os
from contextlib import contextmanager

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row

SCHEMA = """
CREATE SCHEMA IF NOT EXISTS hireflow;
SET LOCAL search_path TO hireflow;
CREATE TABLE IF NOT EXISTS users(
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    name TEXT NOT NULL, email TEXT NOT NULL UNIQUE, password TEXT NOT NULL,
    role TEXT NOT NULL CHECK(role IN ('Admin','Manager','Recruiter')),
    active SMALLINT DEFAULT 1, rights TEXT DEFAULT '[]', team TEXT DEFAULT '[]',
    picture INTEGER, sample SMALLINT DEFAULT 0
);
CREATE UNIQUE INDEX IF NOT EXISTS one_admin ON users(role) WHERE role='Admin';
CREATE TABLE IF NOT EXISTS sessions(
    token TEXT PRIMARY KEY, user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    expires DOUBLE PRECISION NOT NULL
);
CREATE TABLE IF NOT EXISTS candidates(
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    owner INTEGER NOT NULL REFERENCES users(id), created TEXT NOT NULL,
    details TEXT NOT NULL, picture INTEGER, filename TEXT, document BYTEA,
    revision INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS candidate_owner ON candidates(owner);
CREATE TABLE IF NOT EXISTS events(
    id INTEGER GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    actor TEXT, action TEXT,
    at TEXT DEFAULT to_char(CURRENT_TIMESTAMP AT TIME ZONE 'UTC','YYYY-MM-DD HH24:MI:SS')
);
CREATE TABLE IF NOT EXISTS attempts(email TEXT, at DOUBLE PRECISION);
"""
HIRING = """
CREATE TABLE IF NOT EXISTS projects (
 id integer generated always as identity primary key,
 creator integer not null references users(id),
 config jsonb not null, revision integer not null default 1,
 created text default to_char(now() at time zone 'UTC','YYYY-MM-DD"T"HH24:MI:SS'),
 publish_key text unique
);
ALTER TABLE candidates ADD COLUMN IF NOT EXISTS project_id integer references projects(id);
CREATE INDEX IF NOT EXISTS project_candidates ON candidates(project_id);
CREATE TABLE IF NOT EXISTS assessment_runs (
 id integer generated always as identity primary key,
 project_id integer not null references projects(id),
 candidate_id integer not null references candidates(id) on delete cascade,
 kind text not null, spec jsonb not null,
 answers jsonb not null default '[]', next_question text,
 score numeric(4,1), auto_score numeric(4,1), feedback text not null default '',
 reviewer text, state text not null, invitation text, expires double precision,
 updated timestamptz not null default now(),
 UNIQUE (project_id,candidate_id,kind)
);
CREATE INDEX IF NOT EXISTS invite_lookup ON assessment_runs(invitation) WHERE invitation IS NOT NULL;
CREATE TABLE IF NOT EXISTS candidate_notes (
 id integer generated always as identity primary key,
 candidate_id integer not null references candidates(id) on delete cascade,
 author text not null, body text not null, created timestamptz default now()
);
CREATE TABLE IF NOT EXISTS application_limits (source text primary key, started double precision, n integer);
"""
MAIL_SCHEMA = """
ALTER TABLE users ADD COLUMN IF NOT EXISTS personal_gmail boolean NOT NULL DEFAULT true;
CREATE TABLE IF NOT EXISTS personal_gmail_connections (
 user_id integer PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
 email text NOT NULL, secret text NOT NULL, revision text NOT NULL
);
CREATE TABLE IF NOT EXISTS recovery_codes (
 token text primary key, user_id integer not null references users(id) on delete cascade,
 expires double precision not null, kind text not null, created double precision not null
);
CREATE INDEX IF NOT EXISTS recovery_user ON recovery_codes(user_id);
CREATE TABLE IF NOT EXISTS mail_imports (
 mailbox text not null, profile integer not null references projects(id), attachment text not null,
 result text not null, created double precision not null, candidate_id integer references candidates(id) on delete set null,
 PRIMARY KEY(mailbox, profile, attachment)
);
CREATE TABLE IF NOT EXISTS gmail_picks (
 mailbox text not null, attachment text not null, profile integer references projects(id),
 created double precision not null, candidate_id integer references candidates(id) on delete set null,
 PRIMARY KEY(mailbox,attachment)
);
CREATE TABLE IF NOT EXISTS mail_routes (
 profile integer primary key references projects(id), label text not null, started bigint not null,
 cursor bigint not null default 0, validity text not null default '', last_checked double precision default 0
);
CREATE TABLE IF NOT EXISTS gmail_connection (
 id int primary key check(id=1), email text not null, secret text not null, sender boolean not null,
 revision text not null, last_attempt double precision default 0, last_sync double precision default 0,
 last_error text not null default '', lease double precision default 0
);
"""
# Serialize small-team writes, including first-admin registration and duplicate checks.
LOCK = "SELECT pg_advisory_xact_lock(164741902, 1)"


@contextmanager
def connection(write=False):
    url = os.environ.get("DATABASE_URL") or os.environ.get("POSTGRES_URL")
    if not url:
        raise HTTPException(
            503, "Connect PostgreSQL to this Vercel project and redeploy."
        )
    options = dict(row_factory=dict_row, connect_timeout=12, prepare_threshold=None)
    if os.environ.get("VERCEL"):
        options["sslmode"] = "require"
    try:
        with psycopg.connect(url, **options) as db:
            db.execute("SET LOCAL statement_timeout='15s'")
            if write:
                db.execute(LOCK)
            if not db.execute("SELECT to_regclass('hireflow.users') AS tbl").fetchone()[
                "tbl"
            ]:
                if not write:
                    db.execute(LOCK)
                db.execute(SCHEMA)
            db.execute("SET LOCAL search_path TO hireflow")
            if not db.execute(
                "SELECT to_regclass('hireflow.application_limits') AS tbl"
            ).fetchone()["tbl"]:
                if not write:
                    db.execute(LOCK)
                if not db.execute(
                    "SELECT to_regclass('hireflow.application_limits') AS tbl"
                ).fetchone()["tbl"]:
                    db.execute(HIRING)
            if not db.execute(
                "SELECT to_regclass('hireflow.gmail_picks') IS NOT NULL AND to_regclass('hireflow.personal_gmail_connections') IS NOT NULL AS tbl"
            ).fetchone()["tbl"]:
                if not write:
                    db.execute(LOCK)
                db.execute(MAIL_SCHEMA)
            yield db
    except psycopg.Error as exc:
        # Keep connection strings, applicant names and query arguments out of errors.
        print("PostgreSQL request failed", type(exc).__name__, exc.sqlstate)
        raise HTTPException(
            503,
            "Database unavailable. Check the PostgreSQL connection and schema permissions.",
        ) from None