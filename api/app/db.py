import os
import re

from sqlalchemy import create_engine, text
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import DeclarativeBase, sessionmaker

engine = create_engine(os.environ["DATABASE_URL"], pool_pre_ping=True)
SessionLocal = sessionmaker(engine, expire_on_commit=False)


class Base(DeclarativeBase):
    pass


# ponytail: idempotent ALTERs run on boot instead of Alembic; switch to Alembic when migrations need ordering/rollback
MIGRATIONS = [
    "ALTER TABLE observations ADD COLUMN IF NOT EXISTS commit_sha varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE users ADD COLUMN IF NOT EXISTS active boolean NOT NULL DEFAULT true",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS kev_detail json NOT NULL DEFAULT '{}'::json",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS supporting_repos json NOT NULL DEFAULT '[]'::json",
    "ALTER TABLE product_findings ADD COLUMN IF NOT EXISTS origin varchar(16) NOT NULL DEFAULT 'external-dast'",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS status varchar(16) NOT NULL DEFAULT 'active'",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS decommissioned_at timestamptz",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS decommissioned_by varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS decommission_reason text NOT NULL DEFAULT ''",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS build_state varchar(16) NOT NULL DEFAULT ''",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS build_note text NOT NULL DEFAULT ''",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS build_run_id integer",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS build_checked_at timestamptz",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS exposure varchar(16) NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS data_sensitivity varchar(16) NOT NULL DEFAULT 'unknown'",
    "ALTER TABLE findings ALTER COLUMN source_id TYPE varchar(200)",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS detail json NOT NULL DEFAULT '{}'::json",
    "ALTER TABLE assessments ADD COLUMN IF NOT EXISTS kind varchar(16) NOT NULL DEFAULT 'strix'",
    "ALTER TABLE assessments ADD COLUMN IF NOT EXISTS product varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE assessments ALTER COLUMN application_id DROP NOT NULL",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS kind varchar(16) NOT NULL DEFAULT 'dependency'",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS location varchar(300) NOT NULL DEFAULT ''",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS product varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS fix_released date",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS fix_basis varchar(80) NOT NULL DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS rem_state varchar(24) NOT NULL DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS rem_channel varchar(40) NOT NULL DEFAULT ''",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS rem_evidence json NOT NULL DEFAULT '[]'::json",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS rem_checked timestamptz",
    "ALTER TABLE findings ADD COLUMN IF NOT EXISTS rem_by varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE applications ADD COLUMN IF NOT EXISTS pci_scope boolean NOT NULL DEFAULT false",
    "ALTER TABLE controls ADD COLUMN IF NOT EXISTS applies_to varchar(16) NOT NULL DEFAULT ''",
    "ALTER TABLE risks ADD COLUMN IF NOT EXISTS register_key varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE risks ADD COLUMN IF NOT EXISTS register_url varchar(300) NOT NULL DEFAULT ''",
    "ALTER TABLE risks ADD COLUMN IF NOT EXISTS register_mode varchar(8) NOT NULL DEFAULT ''",
    "ALTER TABLE risks ADD COLUMN IF NOT EXISTS registered_by varchar(64) NOT NULL DEFAULT ''",
    "ALTER TABLE risks ADD COLUMN IF NOT EXISTS registered_at timestamptz",
    "ALTER TABLE assessments ADD COLUMN IF NOT EXISTS stage varchar(32) NOT NULL DEFAULT ''",
    "ALTER TABLE assessments ADD COLUMN IF NOT EXISTS summary varchar(200) NOT NULL DEFAULT ''",
    "ALTER TABLE model_entries ADD COLUMN IF NOT EXISTS credential_id integer REFERENCES model_credentials(id) ON DELETE SET NULL",
    "ALTER TABLE assessments ADD COLUMN IF NOT EXISTS finding_id integer REFERENCES findings(id) ON DELETE SET NULL",
]


def _has_column(c, m: str) -> bool:
    """True when an 'ALTER TABLE t ADD COLUMN IF NOT EXISTS col' has nothing to do. Even then the ALTER takes a table lock that waits behind the worker's open transaction
    (a running sandbox run), which kept the API from starting (502, 2026-12-18): ask the catalogue first, take no lock."""
    k = re.match(r"ALTER TABLE (\w+) ADD COLUMN IF NOT EXISTS (\w+)", m)
    return bool(k and c.execute(text("select 1 from information_schema.columns where table_name=:t and column_name=:c"), {"t": k.group(1), "c": k.group(2)}).first())


def migrate():
    """Every statement is idempotent. One that cannot get its table lock in 3 seconds (the worker holds a transaction open during a run) is skipped and retried at the next boot,
    so the API always starts."""
    for m in MIGRATIONS:
        try:
            with engine.begin() as c:
                if _has_column(c, m):
                    continue
                if engine.dialect.name == "postgresql":
                    c.execute(text("SET LOCAL lock_timeout = '3s'"))
                c.execute(text(m))
        except OperationalError as e:
            print(f"migration skipped (table busy), will retry at next start: {m[:90]} ({str(e.orig)[:60]})", flush=True)


def get_db():
    with SessionLocal() as s:
        yield s
