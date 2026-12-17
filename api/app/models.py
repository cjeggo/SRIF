from datetime import date, datetime, timezone

from sqlalchemy import Boolean, Date, DateTime, Float, ForeignKey, Integer, JSON, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base


def now():
    return datetime.now(timezone.utc)


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(primary_key=True)
    username: Mapped[str] = mapped_column(String(64), unique=True)
    password_hash: Mapped[str] = mapped_column(String(256))
    role: Mapped[str] = mapped_column(String(32))
    active: Mapped[bool] = mapped_column(Boolean, default=True)


class Setting(Base):
    """Runtime configuration. Secret values are stored encrypted (see config.py)."""

    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")
    secret: Mapped[bool] = mapped_column(Boolean, default=False)
    updated_by: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Application(Base):
    __tablename__ = "applications"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(Text, default="")
    business_owner: Mapped[str] = mapped_column(String(128), default="")
    engineering_owner: Mapped[str] = mapped_column(String(128), default="")
    cost_centre: Mapped[str] = mapped_column(String(64), default="")
    criticality: Mapped[str] = mapped_column(String(16), default="medium")
    testing_policy: Mapped[str] = mapped_column(Text, default="")
    jira_project: Mapped[str] = mapped_column(String(32), default="")
    product: Mapped[str] = mapped_column(String(64), default="")  # overarching product, e.g. product-a; groups applications in the Relationships view
    exposure: Mapped[str] = mapped_column(String(16), default="unknown")  # internet | internal | unknown
    data_sensitivity: Mapped[str] = mapped_column(String(16), default="unknown")  # high | medium | low | unknown
    pci_scope: Mapped[bool] = mapped_column(Boolean, default=False)  # in PCI scope: selects the PCI remediation timeframes
    status: Mapped[str] = mapped_column(String(16), default="active")  # active | decommissioned: a soft delete. Everything is kept for audit; lists, scans and syncs skip it.
    decommissioned_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    decommissioned_by: Mapped[str] = mapped_column(String(64), default="")
    decommission_reason: Mapped[str] = mapped_column(Text, default="")
    build_state: Mapped[str] = mapped_column(String(16), default="")  # '' untried | building | buildable | close | failed | given_up (onboard.py)
    build_note: Mapped[str] = mapped_column(Text, default="")
    build_run_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    build_checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    supporting_repos: Mapped[list] = mapped_column(JSON, default=list)  # [{"path": "group/repo", "note": "what is in it"}]: DB scripts etc. handed to Sandbox DAST builds; never scanned, never findings
    environments: Mapped[list["Environment"]] = relationship(cascade="all, delete-orphan", lazy="selectin")
    repositories: Mapped[list["Repository"]] = relationship(cascade="all, delete-orphan", lazy="selectin")


class Environment(Base):
    __tablename__ = "environments"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"))
    type: Mapped[str] = mapped_column(String(16))  # dev | test | prod
    target: Mapped[str] = mapped_column(String(256), default="")


class Repository(Base):
    __tablename__ = "repositories"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"))
    gitlab_path: Mapped[str] = mapped_column(String(256))


class Observation(Base):
    """Evidence that a component at a version was seen in a repository manifest."""

    __tablename__ = "observations"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"))
    repository: Mapped[str] = mapped_column(String(256))
    ecosystem: Mapped[str] = mapped_column(String(32))
    name: Mapped[str] = mapped_column(String(256), index=True)
    version: Mapped[str] = mapped_column(String(64))
    manifest_path: Mapped[str] = mapped_column(String(256))
    source: Mapped[str] = mapped_column(String(32))  # fixture | gitlab
    commit_sha: Mapped[str] = mapped_column(String(64), default="")
    collected_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


class Finding(Base):
    """Technical observation, separate from the business Risk it may contribute to (FR-RISK-01)."""

    __tablename__ = "findings"
    __table_args__ = (UniqueConstraint("application_id", "source", "source_id", "ecosystem", "component", "version", "repository"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), index=True)
    source: Mapped[str] = mapped_column(String(32))  # srif-osv, semgrep, trivy; gitlab later
    kind: Mapped[str] = mapped_column(String(16), default="dependency")  # dependency | code | secret | misconfig
    location: Mapped[str] = mapped_column(String(300), default="")  # file:line for non-dependency findings
    detail: Mapped[dict] = mapped_column(JSON, default=dict)  # scanner explanation, fix guidance, references (shown on the finding card)
    source_id: Mapped[str] = mapped_column(String(200))  # CVE id when known, else the advisory id
    cve_id: Mapped[str | None] = mapped_column(String(32), nullable=True)
    vuln_ids: Mapped[list] = mapped_column(JSON, default=list)
    title: Mapped[str] = mapped_column(Text, default="")
    ecosystem: Mapped[str] = mapped_column(String(32))
    component: Mapped[str] = mapped_column(String(256))
    version: Mapped[str] = mapped_column(String(64))
    repository: Mapped[str] = mapped_column(String(256))
    manifest_paths: Mapped[list] = mapped_column(JSON, default=list)
    commit_sha: Mapped[str] = mapped_column(String(64), default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    cvss_vector: Mapped[str] = mapped_column(String(128), default="")
    severity_label: Mapped[str] = mapped_column(String(16), default="")
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_date_added: Mapped[str] = mapped_column(String(16), default="")
    kev_detail: Mapped[dict] = mapped_column(JSON, default=dict)  # added, due, ransomware, action, name from the CISA feed
    fixed_version: Mapped[str] = mapped_column(String(64), default="")
    fix_released: Mapped[date | None] = mapped_column(Date, nullable=True)  # when the vendor released the fix (starts the remediation clock)
    fix_basis: Mapped[str] = mapped_column(String(80), default="")  # where that date came from; "unknown" = looked up, not found; "" = not looked up yet
    rem_state: Mapped[str] = mapped_column(String(24), default="")  # fix_available | pending_vendor | no_fix; "" = not investigated yet (fixdate.investigate)
    rem_channel: Mapped[str] = mapped_column(String(40), default="")  # what the consumer installs from: maven, npm, pypi, debian:13, ubuntu, alpine
    rem_evidence: Mapped[list] = mapped_column(JSON, default=list)  # source URLs the conclusion rests on
    rem_checked: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)  # last time rules or the model investigated (monitoring re-checks after a week)
    rem_by: Mapped[str] = mapped_column(String(64), default="")  # a person's username when they overrode the conclusion; "" = SRIF's own
    state: Mapped[str] = mapped_column(String(24), default="open")  # open | no_longer_detected
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    observed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)  # when the inventory evidence was collected


class Risk(Base):
    __tablename__ = "risks"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), index=True)
    title: Mapped[str] = mapped_column(String(256))
    scenario: Mapped[str] = mapped_column(Text, default="")
    inherent: Mapped[str] = mapped_column(String(16), default="")
    residual: Mapped[str] = mapped_column(String(16), default="")
    confidence: Mapped[str] = mapped_column(String(16), default="")
    review_required: Mapped[bool] = mapped_column(Boolean, default=False)
    status: Mapped[str] = mapped_column(String(24), default="open")  # open | treating | accepted | avoided
    complexity: Mapped[str] = mapped_column(String(4), default="")  # R1..R4, provisional
    methodology: Mapped[str] = mapped_column(String(16), default="")
    rationale: Mapped[list] = mapped_column(JSON, default=list)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    # Company risk register (a Jira project). One SRIF risk maps to at most one register issue.
    register_key: Mapped[str] = mapped_column(String(64), default="")
    register_url: Mapped[str] = mapped_column(String(300), default="")
    register_mode: Mapped[str] = mapped_column(String(8), default="")  # jira | stub
    registered_by: Mapped[str] = mapped_column(String(64), default="")
    registered_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class RiskFinding(Base):
    __tablename__ = "risk_findings"
    risk_id: Mapped[int] = mapped_column(ForeignKey("risks.id"), primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), primary_key=True)


class RiskAssessment(Base):
    """Append-only history of every rating, with the methodology version used (FR-RISK-09)."""

    __tablename__ = "risk_assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    risk_id: Mapped[int] = mapped_column(ForeignKey("risks.id"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    methodology: Mapped[str] = mapped_column(String(16))
    inherent: Mapped[str] = mapped_column(String(16))
    residual: Mapped[str] = mapped_column(String(16))
    confidence: Mapped[str] = mapped_column(String(16))
    rationale: Mapped[list] = mapped_column(JSON, default=list)
    actor: Mapped[str] = mapped_column(String(64))


class Decision(Base):
    __tablename__ = "decisions"
    id: Mapped[int] = mapped_column(primary_key=True)
    risk_id: Mapped[int] = mapped_column(ForeignKey("risks.id"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    option: Mapped[str] = mapped_column(String(16))  # remediate | mitigate | accept | avoid
    owner: Mapped[str] = mapped_column(String(128), default="")
    authority: Mapped[str] = mapped_column(String(64))  # SRIF user who recorded it
    rationale: Mapped[str] = mapped_column(Text, default="")
    compensating_controls: Mapped[str] = mapped_column(Text, default="")
    expires_on: Mapped[date | None] = mapped_column(Date, nullable=True)
    basis: Mapped[dict] = mapped_column(JSON, default=dict)  # assessment/evidence state the decision was based on (FR-DEC-05)


class Control(Base):
    __tablename__ = "controls"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id"), index=True)
    type: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(Text, default="")
    owner: Mapped[str] = mapped_column(String(128), default="")
    evidence: Mapped[str] = mapped_column(Text, default="")
    last_validated: Mapped[date | None] = mapped_column(Date, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="asserted")  # asserted | validated
    applies_to: Mapped[str] = mapped_column(String(16), default="")  # "" = all finding kinds, else dependency | code | secret | misconfig


class Remediation(Base):
    """Work to address a risk. Jira closure moves it to awaiting_verification, never straight to resolved (FR-JIRA-07)."""

    __tablename__ = "remediations"
    id: Mapped[int] = mapped_column(primary_key=True)
    risk_id: Mapped[int] = mapped_column(ForeignKey("risks.id"), index=True)
    objective: Mapped[str] = mapped_column(Text)
    acceptance_criteria: Mapped[str] = mapped_column(Text, default="")
    complexity: Mapped[str] = mapped_column(String(4), default="")  # R1..R4, provisional planning aid only
    jira_key: Mapped[str] = mapped_column(String(32), default="")
    jira_url: Mapped[str] = mapped_column(String(256), default="")
    jira_status: Mapped[str] = mapped_column(String(64), default="")
    jira_mode: Mapped[str] = mapped_column(String(8), default="stub")  # stub | jira
    status: Mapped[str] = mapped_column(String(24), default="open")  # open | in_progress | awaiting_verification | verified | failed
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Verification(Base):
    __tablename__ = "verifications"
    id: Mapped[int] = mapped_column(primary_key=True)
    remediation_id: Mapped[int] = mapped_column(ForeignKey("remediations.id"), index=True)
    outcome: Mapped[str] = mapped_column(String(24))  # passed | partially_passed | failed | unable_to_verify
    method: Mapped[str] = mapped_column(String(16))  # manual | gitlab | strix
    note: Mapped[str] = mapped_column(Text, default="")
    by: Mapped[str] = mapped_column(String(64))
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class Assessment(Base):
    """A Strix assessment job. Claimed and executed by the separate worker process, never by the API."""

    __tablename__ = "assessments"
    id: Mapped[int] = mapped_column(primary_key=True)
    application_id: Mapped[int | None] = mapped_column(ForeignKey("applications.id"), index=True, nullable=True)  # empty for a live pentest: it belongs to a product, not one application (Decision 36)
    product: Mapped[str] = mapped_column(String(64), default="")  # set for a live pentest
    target: Mapped[str] = mapped_column(String(256))
    environment: Mapped[str] = mapped_column(String(16), default="")
    profile: Mapped[str] = mapped_column(String(32))
    kind: Mapped[str] = mapped_column(String(16), default="strix")  # strix (live pentest) | sast | repo-scan | web-scan | dynamic | code-review (Strix on source) | exploit (DSARI, running app; not built)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)  # exploit kind: the finding this run is targeted at
    status: Mapped[str] = mapped_column(String(24), default="queued")  # queued | running | completed | failed | cancelled | timed_out | requires_intervention
    stage: Mapped[str] = mapped_column(String(32), default="")
    summary: Mapped[str] = mapped_column(String(200), default="")  # one-line result, e.g. "2 of 3 probes passed"  # dynamic kind: preparing | building | deploying | assessing | collecting_evidence
    cancel_requested: Mapped[bool] = mapped_column(Boolean, default=False)
    runner: Mapped[str] = mapped_column(String(16), default="")  # stub | strix
    initiator: Mapped[str] = mapped_column(String(64), default="")
    justification: Mapped[str] = mapped_column(Text, default="")
    config: Mapped[dict] = mapped_column(JSON, default=dict)  # immutable snapshot of what was authorised
    log: Mapped[str] = mapped_column(Text, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    started_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class EvidenceArtifact(Base):
    """Evidence kept by SRIF after the disposable sandbox is destroyed (MVP Phase 2, spec 4.4 and 11)."""

    __tablename__ = "evidence_artifacts"
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(120))
    content: Mapped[str] = mapped_column(Text, default="")
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class AuditEvent(Base):
    __tablename__ = "audit_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    actor: Mapped[str] = mapped_column(String(64))
    action: Mapped[str] = mapped_column(String(64))
    entity: Mapped[str] = mapped_column(String(128))
    detail: Mapped[dict] = mapped_column(JSON, default=dict)


class RegistryConnection(Base):
    """A package or image registry builds may use (Admin > Registries). The token is encrypted like secret settings and never returned.
    Scope is a product (e.g. Product-A) or empty for shared. Status is from the last check, made from the execution VM."""

    __tablename__ = "registry_connections"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(60))
    kind: Mapped[str] = mapped_column(String(20))
    url: Mapped[str] = mapped_column(String(500))
    product: Mapped[str] = mapped_column(String(64), default="")
    purpose: Mapped[str] = mapped_column(String(10), default="packages")  # images | packages | both
    username: Mapped[str] = mapped_column(String(200), default="")
    token: Mapped[str] = mapped_column(Text, default="")  # Fernet-encrypted
    status: Mapped[str] = mapped_column(String(30), default="unchecked")
    status_detail: Mapped[str] = mapped_column(Text, default="")
    checked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    updated_by: Mapped[str] = mapped_column(String(64), default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ImageSubstitution(Base):
    """Admin-approved like-for-like swap of a base image a build cannot use, e.g. a private JRE image for eclipse-temurin:21-jre."""

    __tablename__ = "image_substitutions"
    id: Mapped[int] = mapped_column(primary_key=True)
    source: Mapped[str] = mapped_column(String(255), unique=True)  # registry/path without tag (plan.image_ref form)
    target: Mapped[str] = mapped_column(String(255))
    note: Mapped[str] = mapped_column(Text, default="")
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ModelCredential(Base):
    """One API key per provider account (Admin > Models > Credentials), entered once and used by any number of model entries. Encrypted, never returned."""

    __tablename__ = "model_credentials"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(60), unique=True)
    provider: Mapped[str] = mapped_column(String(12))  # anthropic | openrouter | local
    api_key: Mapped[str] = mapped_column(Text, default="")  # Fernet-encrypted
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ModelEntry(Base):
    """An AI model SRIF may call (Admin > Models). The key is encrypted like other secrets and never returned. Only an approved, unexpired entry can be used (Decision 33)."""

    __tablename__ = "model_entries"
    id: Mapped[int] = mapped_column(primary_key=True)
    name: Mapped[str] = mapped_column(String(60), unique=True)
    route: Mapped[str] = mapped_column(String(12))  # anthropic | openrouter | local
    model_id: Mapped[str] = mapped_column(String(120))
    endpoint: Mapped[str] = mapped_column(String(300), default="")
    api_key: Mapped[str] = mapped_column(Text, default="")  # legacy: moved to a ModelCredential at start-up, kept empty
    credential_id: Mapped[int | None] = mapped_column(ForeignKey("model_credentials.id", ondelete="SET NULL"), nullable=True)
    credential: Mapped["ModelCredential | None"] = relationship(lazy="joined")
    hosts: Mapped[list] = mapped_column(JSON, default=list)  # OpenRouter: [{"slug": "mistral/nvfp4/eu", "region": "EU"}] - the only hosts a request may use
    price_in: Mapped[float] = mapped_column(Float, default=0)  # per million tokens
    price_out: Mapped[float] = mapped_column(Float, default=0)
    approved_by: Mapped[str] = mapped_column(String(64), default="")
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    approval_note: Mapped[str] = mapped_column(String(300), default="")  # who signed it off, and on what conditions
    data_allowed: Mapped[list] = mapped_column(JSON, default=list)  # source | findings
    review_expires: Mapped[date | None] = mapped_column(Date, nullable=True)
    created_by: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ModelCall(Base):
    """One model call, for audit and budgets. No prompt or reply text: only what is needed to account for it."""

    __tablename__ = "model_calls"
    id: Mapped[int] = mapped_column(primary_key=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    entry_id: Mapped[int | None] = mapped_column(ForeignKey("model_entries.id", ondelete="SET NULL"), nullable=True)
    model: Mapped[str] = mapped_column(String(120), default="")
    purpose: Mapped[str] = mapped_column(String(40), default="")
    assessment_id: Mapped[int | None] = mapped_column(nullable=True)
    host: Mapped[str] = mapped_column(String(120), default="")
    tokens_in: Mapped[int] = mapped_column(default=0)
    tokens_out: Mapped[int] = mapped_column(default=0)
    cost_usd: Mapped[float] = mapped_column(Float, default=0)
    outcome: Mapped[str] = mapped_column(String(20), default="ok")  # ok | refused | error
    note: Mapped[str] = mapped_column(String(300), default="")


class RemediationEvent(Base):
    """History of a finding's remediation conclusion: one row each time the state, the date or its basis changes."""
    __tablename__ = "remediation_events"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id"), index=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    by: Mapped[str] = mapped_column(String(64), default="srif")
    state: Mapped[str] = mapped_column(String(24))
    channel: Mapped[str] = mapped_column(String(40), default="")
    released: Mapped[date | None] = mapped_column(Date, nullable=True)
    basis: Mapped[str] = mapped_column(String(160), default="")
    note: Mapped[str] = mapped_column(String(300), default="")


class AssessmentFinding(Base):
    """What an External DAST run said about one existing finding (rung 3 of the evidence ladder). Written only after code checked it against the run's evidence."""

    __tablename__ = "assessment_findings"
    __table_args__ = (UniqueConstraint("assessment_id", "finding_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    assessment_id: Mapped[int] = mapped_column(ForeignKey("assessments.id", ondelete="CASCADE"), index=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), index=True)
    verdict: Mapped[str] = mapped_column(String(16))  # found | possible | not_found | not_tested
    outcome: Mapped[str] = mapped_column(String(32))  # the exploit.py outcome the ladder reads
    confidence: Mapped[str] = mapped_column(String(8), default="")
    quote: Mapped[str] = mapped_column(Text, default="")
    reasoning: Mapped[str] = mapped_column(Text, default="")
    model: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class ProductFinding(Base):
    """Something an External DAST run proved that matched no existing finding. Product level; linked to an application when the evidence ties it to one (Decision 41),
    which promotes it to a normal Finding (finding_id). Unlinking removes that Finding and keeps this row."""

    __tablename__ = "product_findings"
    __table_args__ = (UniqueConstraint("product", "source_id"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    product: Mapped[str] = mapped_column(String(64), index=True)
    source_id: Mapped[str] = mapped_column(String(32))
    assessment_id: Mapped[int | None] = mapped_column(ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True)
    title: Mapped[str] = mapped_column(Text, default="")
    endpoint: Mapped[str] = mapped_column(String(300), default="")
    severity_label: Mapped[str] = mapped_column(String(16), default="")
    cvss_score: Mapped[float | None] = mapped_column(Float, nullable=True)
    detail: Mapped[dict] = mapped_column(JSON, default=dict)
    state: Mapped[str] = mapped_column(String(24), default="open")
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    application_id: Mapped[int | None] = mapped_column(ForeignKey("applications.id", ondelete="SET NULL"), nullable=True, index=True)
    finding_id: Mapped[int | None] = mapped_column(ForeignKey("findings.id", ondelete="SET NULL"), nullable=True)
    linked_by: Mapped[str] = mapped_column(String(64), default="")  # "srif" or a username
    link_reason: Mapped[str] = mapped_column(Text, default="")
    linked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    origin: Mapped[str] = mapped_column(String(16), default="external-dast")  # external-dast (the deployed system) | sandbox-dast (a disposable sandbox of the application)


class SiblingLesson(Base):
    """What a failed attempt taught about one repository (a sibling or the application): the next run starts from it instead of re-learning it."""

    __tablename__ = "sibling_lessons"
    __table_args__ = (UniqueConstraint("repository", "text"),)
    id: Mapped[int] = mapped_column(primary_key=True)
    repository: Mapped[str] = mapped_column(String(256), index=True)
    text: Mapped[str] = mapped_column(String(600))
    run_id: Mapped[int | None] = mapped_column(nullable=True)
    at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)


class EvidenceRequest(Base):
    """A finding waiting for, or going through, automatic evidence gathering (design: SRIF - Auto Evidence Queue and Compose Builder Design). One per finding. A person's request
    (origin manual) goes before an automatic one and is the only thing that runs a finding again once it is done."""

    __tablename__ = "evidence_requests"
    id: Mapped[int] = mapped_column(primary_key=True)
    finding_id: Mapped[int] = mapped_column(ForeignKey("findings.id", ondelete="CASCADE"), unique=True, index=True)
    application_id: Mapped[int] = mapped_column(ForeignKey("applications.id", ondelete="CASCADE"), index=True)
    origin: Mapped[str] = mapped_column(String(8), default="auto")  # auto | manual
    state: Mapped[str] = mapped_column(String(12), default="queued")  # queued | running | stopped
    tried: Mapped[list] = mapped_column(JSON, default=list)  # rungs a run was started for: a rung is never tried twice without a person asking
    stop_reason: Mapped[str] = mapped_column(Text, default="")
    assessment_id: Mapped[int | None] = mapped_column(ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=now)
