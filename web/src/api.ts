export async function api<T>(path: string, method = "GET", body?: unknown): Promise<T> {
  const r = await fetch("/api" + path, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) {
    const d = await r.json().catch(() => ({}));
    throw new Error(typeof d.detail === "string" ? d.detail : `${r.status} ${r.statusText}`);
  }
  return r.status === 204 ? (undefined as T) : r.json();
}

export type Me = { username: string; role: string; can_write: boolean; can_cve: boolean; is_admin: boolean; can_decide: boolean };
export type UserRow = { id: number; username: string; role: string; active: boolean };
export type RegistryConnection = {
  id: number; name: string; kind: string; url: string; product: string; purpose: "images" | "packages" | "both"; username: string; has_token: boolean;
  status: string; status_detail: string; checked_at: string | null; updated_by: string; updated_at: string;
};
export type Substitution = { id: number; source: string; target: string; note: string; created_by: string; created_at: string };
export type SettingRow = {
  key: string; group: string; label: string; secret: boolean; hint: string; source: "ui" | "environment" | "default" | "unset";
  number: boolean; required: boolean; value: string; default: string; updated_by: string; updated_at: string | null;
};
export type Remediation = {
  id: number; risk_id: number; objective: string; acceptance_criteria: string; complexity: string; jira_key: string; jira_url: string;
  jira_status: string; jira_mode: "stub" | "jira"; status: string; created_by: string; created_at: string; updated_at: string;
  verifications: { at: string; outcome: string; method: string; note: string; by: string }[];
};
export type AssessmentKind = { label: string; target: "url" | "repository"; active: boolean; source: string; description: string };
export type Assessment = {
  kind: string;
  id: number; n?: number; application_id: number | null; application: string; product: string; finding_id: number | null; finding?: string; target: string; environment: string; profile: string; status: string; stage: string; summary: string;
  cancel_requested: boolean; runner: string; initiator: string; created_at: string; started_at: string | null; finished_at: string | null;
  config: Record<string, unknown>; log?: string; justification?: string; cost?: { scan: number; srif: number; total: number };
};
import type { Clock } from "./Clock";
export type Env = { type: string; target: string };
export type Application = {
  id: number; name: string; description: string; business_owner: string; engineering_owner: string;
  cost_centre: string; criticality: string; testing_policy: string; jira_project: string; product: string;
  exposure: string; data_sensitivity: string; pci_scope: boolean; status?: string; build?: { state: string; note: string; run: number | null };
  environments: Env[]; repositories: string[];
  supporting_repos: { path: string; note: string }[];
};
export type Observation = {
  application: string; repository: string; ecosystem: string; name: string; version: string;
  manifest_path: string; source: string; commit_sha: string; collected_at: string; age_days: number; stale: boolean; lifecycle?: string;
};
export type SyncSummary = { steps: Record<"inventory" | "gitlab_findings" | "refresh", Record<string, any>> };
export type Evidence = {
  repository: string; manifest_path: string; name: string; version: string; collected_at: string;
  source: string; commit_sha?: string; in_range: boolean | null; stale: boolean;
};
export type Outcome = "confirmed_affected" | "potentially_affected" | "unknown" | "confirmed_not_affected";
export type Impact = {
  advisory: { id: string; aliases: string[]; summary: string; source: string; affected: { ecosystem: string; name: string }[] };
  evaluated_at: string;
  counts: Record<Outcome, number>;
  results: {
    application_id: number; application: string; criticality: string; business_owner: string;
    engineering_owner: string; environments: string[]; outcome: Outcome; reason: string;
    rule_version: string; evidence: Evidence[];
  }[];
};
export type Standin = { kind: string; from?: string; to?: string; reason?: string; what?: string; by?: string };
export type RunSummary = { standins?: Standin[]; id: number; status: string; summary: string; reason: string; created_at: string; conclusion: { outcome: string; confidence: string; rationale: string } | null; scope: string | null };
export type TestBit = { id: number; status: string; outcome: string; confidence: string; standins?: number };
export type Rung = { rung: number; name: string; run: number | null; source: string; verdict: "confirmed" | "possible" | "not_confirmed" | "unable"; confidence: string; standins: number; strength: "strong" | "moderate" | "weak" | "none"; text: string };
/** Evidence gathering for one finding: waiting (queued), going (running) or finished (stopped, with why). origin is who asked. */
export type EvidenceReq = { state: "queued" | "running" | "stopped"; origin: "auto" | "manual"; stop_reason: string; assessment_id: number | null; tried: number[] };

export type Finding = {
  id: number; application_id: number; application: string; source: string; source_id: string; cve_id: string | null;
  kind: string; location: string; vuln_ids: string[]; title: string; ecosystem: string; component: string; version: string; fixed_version: string;
  repository: string; manifest_paths: string[]; commit_sha: string; cvss_score: number | null; severity_label: string;
  kev: boolean; kev_date_added: string; state: string; false_positive?: { by: string; at: string; reason: string } | null; suggest_fp?: string | null; also_found_by?: string[]; duplicate?: boolean; tested?: { dsari?: TestBit; review?: TestBit; best?: Rung }; evidence?: EvidenceReq | null;
  clock?: Clock;
  in_risks?: { id: number; title: string; status: string; expires_on: string | null; expired: boolean }[];
  kev_detail: { added?: string; due?: string; ransomware?: string; action?: string; name?: string }; first_seen: string; last_seen: string; observed_at: string; rem_state: string; rem_channel: string; rem_evidence: string[]; rem_by: string; severity: string;
};
export type FindingDetail = Finding & {
  detail: { description?: string; message?: string; fix?: string; references?: string[]; cwe?: string[]; owasp?: string[]; impact?: string; likelihood?: string; confidence?: string } & StrixBits;
  cvss_vector: string; cvss_breakdown: { metric: string; value: string; tone: number }[];
  advisory: { summary?: string; details?: string; published?: string; modified?: string; aliases?: string[]; cwe?: string[]; references?: string[] };
  consequence: { text: string; basis: string[]; grounded: boolean };
  source_url: string; risks: { id: number; title: string; residual: string; status: string }[];
  ladder: { rungs: Rung[]; headline: Rung | null; sufficient: boolean; next: number };
  code_review: RunSummary | null;
  evidence_request: EvidenceReq | null;
  exploit_test: RunSummary | null;
  rem_events: { at: string; by: string; state: string; channel: string; released: string | null; basis: string; note: string }[];
};
export type RefreshSummary = { components_checked: number; created: number; updated: number; no_longer_detected: number; kev_hits: number; kev_feed: string };
export type Control = {
  id: number; type: string; description: string; owner: string; evidence: string; last_validated: string | null;
  status: string; credited: boolean; credit_reason: string; applies_to: string;
};
export type RiskRow = {
  id: number; application_id: number; application: string; title: string; inherent: string; residual: string;
  confidence: string; review_required: boolean; status: string; findings: number; updated_at: string; acceptance_expired: boolean; product?: string;
};
export type RiskDetail = Omit<RiskRow, "findings"> & {
  clock: Clock | null;
  scenario: string; methodology: string; created_by: string;
  register: { key: string; url: string; mode: string; by: string; at: string } | null; register_mode: string;
  rationale: { step: string; effect: number; detail: string }[];
  app_context: { criticality: string; exposure: string; data_sensitivity: string };
  consequences: { text: string; basis: string[]; count: number; of: number }[]; context: string;
  findings: Finding[]; controls: Control[];
  decisions: { at: string; option: string; owner: string; authority: string; rationale: string; compensating_controls: string; expires_on: string | null; basis: { residual: string; confidence: string } }[];
  assessments: { at: string; methodology: string; inherent: string; residual: string; confidence: string; actor: string }[];
};
export type AuditRow = { at: string; actor: string; action: string; entity: string; detail: unknown };


/** What Strix wrote about an issue it proved (Sandbox DAST and External DAST): kept whole, shown whole. */
export type StrixBits = { target?: string; endpoint?: string; method?: string; found_at?: string; fix_effort?: string; proof_of_concept?: string; counterevidence?: string; strix_id?: string;
  sections?: Record<string, string>; service?: string; standin?: boolean; repository?: string; run_id?: number; run_n?: number | null; found_by?: string };
