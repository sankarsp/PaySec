"""Database models. PostgreSQL in production (DATABASE_URL), SQLite for a laptop demo."""
from __future__ import annotations

import os
from contextvars import ContextVar
from datetime import datetime, timedelta, timezone

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, TypeDecorator, create_engine, inspect, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, relationship, sessionmaker

DATA_DIR = os.environ.get("PAYSEC_DATA", os.path.expanduser("~/.paysec"))
os.makedirs(DATA_DIR, exist_ok=True)
DATABASE_URL = os.environ.get("DATABASE_URL", f"sqlite:///{os.path.join(DATA_DIR, 'paysec.db')}")

engine = create_engine(DATABASE_URL, pool_pre_ping=True,
                       connect_args={"check_same_thread": False} if DATABASE_URL.startswith("sqlite") else {})
SessionLocal = sessionmaker(bind=engine, expire_on_commit=False)


def now():
    return datetime.now(timezone.utc)


class UTCDateTime(TypeDecorator):
    """SQLite drops the time zone, so browsers read UTC as local time. Put it back on the way out."""
    impl = DateTime(timezone=True)
    cache_ok = True

    def process_result_value(self, value, dialect):
        return value.replace(tzinfo=timezone.utc) if value is not None and value.tzinfo is None else value


class Base(DeclarativeBase):
    pass


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(120), unique=True)
    name: Mapped[str] = mapped_column(String(200))
    email: Mapped[str] = mapped_column(String(200), default="")
    roles: Mapped[list] = mapped_column(JSON, default=list)  # admin, pentester, dev, tiso, itao, iso, viewer
    password_hash: Mapped[str] = mapped_column(String(300), default="")
    sso_subject: Mapped[str] = mapped_column(String(300), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


class SessionToken(Base):
    __tablename__ = "sessions"
    token: Mapped[str] = mapped_column(String(100), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    expires_at: Mapped[datetime] = mapped_column(UTCDateTime())


class Application(Base):
    __tablename__ = "applications"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(200))
    description: Mapped[str] = mapped_column(Text, default="")
    business_owner: Mapped[str] = mapped_column(String(200), default="")
    triage: Mapped[dict] = mapped_column(JSON, default=dict)   # answers to the risk-based triage
    tier: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    scans = relationship("Scan", back_populates="application", cascade="all, delete-orphan")


class AppAccess(Base):
    """Who may see an application. Only needed for people without an oversight role."""
    __tablename__ = "application_access"
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"), primary_key=True)
    given_by: Mapped[str] = mapped_column(String(200), default="")
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


class Scan(Base):
    __tablename__ = "scans"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"))
    kind: Mapped[str] = mapped_column(String(20))           # path | upload | url | sample
    target: Mapped[str] = mapped_column(String(1000))
    checks: Mapped[list] = mapped_column(JSON, default=list)
    status: Mapped[str] = mapped_column(String(20), default="queued")  # queued|running|done|failed
    progress: Mapped[str] = mapped_column(String(300), default="")
    error: Mapped[str] = mapped_column(Text, default="")
    authorised_by: Mapped[str] = mapped_column(String(200))
    authorisation_ref: Mapped[str] = mapped_column(String(200))
    authorisation_scope: Mapped[str] = mapped_column(Text, default="")
    started_by: Mapped[int] = mapped_column(ForeignKey("users.id"))
    summary: Mapped[dict] = mapped_column(JSON, default=dict)
    sbom: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    finished_at: Mapped[datetime | None] = mapped_column(UTCDateTime(), nullable=True)
    application = relationship("Application", back_populates="scans")


class Finding(Base):
    __tablename__ = "findings"
    id: Mapped[int] = mapped_column(primary_key=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id"), index=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), index=True)
    project: Mapped[str] = mapped_column(String(300))
    rule_id: Mapped[str] = mapped_column(String(80))
    area: Mapped[str] = mapped_column(String(40))
    severity: Mapped[str] = mapped_column(String(10))
    title: Mapped[str] = mapped_column(String(400))
    file: Mapped[str] = mapped_column(String(1000))
    line: Mapped[int] = mapped_column(Integer)
    snippet: Mapped[str] = mapped_column(Text)
    fix: Mapped[str] = mapped_column(Text)
    meaning: Mapped[str] = mapped_column(Text, default="")
    impact: Mapped[str] = mapped_column(Text, default="")
    cwe: Mapped[str] = mapped_column(String(40), default="")
    fingerprint: Mapped[str] = mapped_column(String(40), index=True)
    code_hash: Mapped[str] = mapped_column(String(40))
    status: Mapped[str] = mapped_column(String(30), default="new")
    fp_reason: Mapped[str] = mapped_column(String(200), default="")
    fp_evidence: Mapped[str] = mapped_column(Text, default="")
    ticket_ref: Mapped[str] = mapped_column(String(200), default="")
    extra: Mapped[dict] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    updated_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    events = relationship("Event", back_populates="finding", order_by="Event.at", cascade="all, delete-orphan")


class Event(Base):
    """Every sign-off step and comment. Append-only: the audit record."""
    __tablename__ = "events"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id"))
    user_name: Mapped[str] = mapped_column(String(200))
    role: Mapped[str] = mapped_column(String(20))
    action: Mapped[str] = mapped_column(String(40))
    from_status: Mapped[str] = mapped_column(String(30))
    to_status: Mapped[str] = mapped_column(String(30))
    comment: Mapped[str] = mapped_column(Text, default="")
    at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    finding = relationship("Finding", back_populates="events")


class WebTest(Base):
    """The result of one topic on the web and API test checklist, for one application."""
    __tablename__ = "web_tests"
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), primary_key=True)
    topic: Mapped[str] = mapped_column(String(40), primary_key=True)
    status: Mapped[str] = mapped_column(String(10), default="todo")
    note: Mapped[str] = mapped_column(Text, default="")
    tester: Mapped[str] = mapped_column(String(200), default="")
    authorised_by: Mapped[str] = mapped_column(String(200), default="")
    authorisation_ref: Mapped[str] = mapped_column(String(200), default="")
    at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


class Suppression(Base):
    __tablename__ = "suppressions"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), index=True)
    fingerprint: Mapped[str] = mapped_column(String(40), index=True)
    code_hash: Mapped[str] = mapped_column(String(40))
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"))
    title: Mapped[str] = mapped_column(String(400), default="")
    reason: Mapped[str] = mapped_column(String(200), default="")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(UTCDateTime(), default=now)
    user: Mapped[str] = mapped_column(String(200))
    action: Mapped[str] = mapped_column(String(100))
    detail: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(45), default="", server_default="")


def init_db():
    upgrading = inspect(engine).has_table("applications") and not inspect(engine).has_table("application_access")
    Base.metadata.create_all(engine)
    if "ip" not in {c["name"] for c in inspect(engine).get_columns("audit_log")}:  # from before 1.5.0
        with engine.begin() as con:
            con.execute(text("ALTER TABLE audit_log ADD COLUMN ip VARCHAR(45) NOT NULL DEFAULT ''"))
    if upgrading:  # from before 1.2.0: keep access for people who already worked on an application
        with SessionLocal() as db:
            pairs = set(db.query(Scan.application_id, Scan.started_by).distinct())
            pairs |= set(db.query(Finding.application_id, Event.user_id).join(Event, Event.finding_id == Finding.id).distinct())
            for app_id, user_id in sorted(tuple(p) for p in pairs):
                db.add(AppAccess(application_id=app_id, user_id=user_id, given_by="upgrade to 1.2.0"))
            db.add(AuditLog(user="system", action="access_carried_over", detail=f"{len(pairs)} people-to-application links from past work"))
            db.commit()


IP_DAYS = int(os.environ.get("PAYSEC_IP_DAYS", "90"))  # 0 means addresses are never recorded
current_ip: ContextVar[str] = ContextVar("current_ip", default="")  # set for each web request


def audit(db, user: str, action: str, detail: str = ""):
    db.add(AuditLog(user=user, action=action, detail=detail[:4000], ip=current_ip.get() if IP_DAYS > 0 else ""))


def forget_old_ips(db) -> int:
    """The log entry stays. Only the address is removed, because it can be personal data."""
    n = db.query(AuditLog).filter(AuditLog.ip != "", AuditLog.at < now() - timedelta(days=max(IP_DAYS, 0))).update({"ip": ""}, synchronize_session=False)
    db.commit()
    return n
