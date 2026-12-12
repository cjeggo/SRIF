# DSARI Results in Findings and Risk Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Surface a DSARI exploitability conclusion as a three-state pill (proven exploitable / unable to confirm / proven safe) next to the existing KEV indicator on every screen a finding appears, and wire it into the risk rating methodology using the two mechanisms that already exist for KEV and for Controls.

**Architecture:** No new table. Three columns on `Finding` carry the latest tested state (the `Assessment` row stays the full record and the evidence link). One pure mapping function in `exploit.py` turns (outcome, confidence) into the three-state label everything else consumes: the rating engine's `_fdict()`, the finding JSON, and (indirectly) the dashboard rollup. `risk.py` gains two small, existing-shaped additions: a KEV-style +1 to inherent, a Controls-style −1 to residual, each on its own explained step. Frontend: a pill component used in two places, plus a small `Dsari.tsx` fix (it currently hides `exploit`-kind assessments entirely) and one dashboard block shaped like the existing `known_exploited` one.

**Tech Stack:** FastAPI/SQLAlchemy (Python 3.13), idempotent `ALTER ... IF NOT EXISTS` migrations (no Alembic), React/TypeScript/Vite frontend, pytest-style stdlib tests run via `python -m tests.<name>` inside the `srif-api` container image.

**Spec:** `SRIF - DSARI Results in Findings and Risk.md` (Obsidian vault, `my-org/CyberSec/SRIF`) — the plan argues from that design; read it first.

## Global Constraints

- No new findings are created from a DSARI result; no new table; no per-finding override UI (all non-goals in the spec).
- The three-state mapping lives in exactly one function, reused by the backend rating code and the finding JSON — never re-implemented in the frontend.
- Green only reduces residual when it is on the single *worst* open finding (the one driving the risk's base severity); a green finding elsewhere changes nothing, matching how an unvalidated control already changes nothing.
- `demonstrated_prevented` + high confidence is the only outcome that maps to "proven safe"; `not_currently_exploitable` never does, at any confidence (spec: "weak, never proof of safety").
- Untested is visually distinct from yellow ("unable to confirm") in the UI: a plain dash/muted state, not the amber pill.
- Every rating change gets its own line in `assess()`'s `steps` list (existing transparency pattern); no silent scoring.
- Deploying to the SRIF VM and execution VM is out of scope for this plan (the lab is shut down); all tasks are buildable and testable locally. The final task notes the deploy command for when the lab is back.

## Review Focus

- A finding tested more than once: the three columns must reflect the *latest* completed `exploit` Assessment, not the first or an aggregate. (Task 2's test covers re-test overwriting the earlier state.)
- A finding that is both KEV and DSARI-red: inherent must only gain +1 total from "proven exploitable" (on top of any separate +1 from KEV) — not double-counted as one mechanism, matching the spec's "a finding can be both KEV and DSARI-red; it still only adds +1 per mechanism." (Task 4.)
- A risk with several open findings where a *non-worst* finding is green: residual must not move. (Task 4.)
- An `exploit` Assessment that failed or was cancelled before a conclusion: the three Finding columns must not be touched (only a `status == "completed"` run with a conclusion writes them). (Task 2.)
- The confidence spelling mismatch risk: `exploit.OUTCOMES`/confidence values are lower-case snake strings (`"confirmed_exploitable"`, `"high"`); the mapping function and its tests must use those exact values, not re-invent casing. (Task 1.)

---

### Task 1: Three-state mapping function

**Files:**
- Modify: `api/app/exploit.py`
- Test: `api/tests/test_exploit.py`

**Interfaces:**
- Consumes: nothing new (uses the existing `OUTCOMES` tuple already in `exploit.py`).
- Produces: `reduced_state(outcome: str | None, confidence: str | None) -> str | None` — returns `"exploitable"`, `"safe"`, `"unconfirmed"`, or `None` (never tested). Tasks 2, 3 and 4 call this by name.

- [ ] **Step 1: Write the failing tests**

```python
from app.exploit import reduced_state

def test_reduced_state_mapping():
    assert reduced_state("confirmed_exploitable", "high") == "exploitable"
    assert reduced_state("confirmed_exploitable", "medium") == "unconfirmed"
    assert reduced_state("confirmed_exploitable", "low") == "unconfirmed"
    assert reduced_state("demonstrated_prevented", "high") == "safe"
    assert reduced_state("demonstrated_prevented", "medium") == "unconfirmed"
    assert reduced_state("not_currently_exploitable", "high") == "unconfirmed"  # never "safe", at any confidence
    for outcome in ("likely_exploitable", "potentially_exploitable", "insufficient_evidence"):
        assert reduced_state(outcome, "high") == "unconfirmed"
    assert reduced_state(None, None) is None
    assert reduced_state("not_a_real_outcome", "high") == "unconfirmed"  # defensive: an unrecognised outcome is never upgraded
```

- [ ] **Step 2: Run test to verify it fails**

Run: `podman run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/t.db -v $PWD/api/app:/srv/app:ro -v $PWD/api/tests:/srv/tests:ro -w /srv -e PYTHONPATH=/srv srif-api python -m tests.test_exploit`
Expected: FAIL (`ImportError` or `AttributeError`, `reduced_state` not defined)

- [ ] **Step 3: Implement `reduced_state(outcome: str | None, confidence: str | None) -> str | None` in `api/app/exploit.py`**

Add near `OUTCOMES`. `"exploitable"` iff `outcome == "confirmed_exploitable" and confidence == "high"`. `"safe"` iff `outcome == "demonstrated_prevented" and confidence == "high"`. `None` iff `outcome is None`. Otherwise `"unconfirmed"`.

- [ ] **Step 4: Run test to verify it passes**

Run: same command as Step 2, add `test_reduced_state_mapping` to the `if __name__ == "__main__":` block at the bottom of `test_exploit.py`.
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add api/app/exploit.py api/tests/test_exploit.py
git commit -m "DSARI: three-state (exploitable/safe/unconfirmed) mapping for findings and risk"
```

---

### Task 2: Finding columns, migration, and the worker writing them

**Files:**
- Modify: `api/app/models.py` (the `Finding` class)
- Modify: `api/app/db.py` (`MIGRATIONS` list)
- Modify: `api/app/worker.py` (`run_exploit`)
- Test: `api/tests/test_exploit.py`

**Interfaces:**
- Consumes: `exploit.reduced_state` (Task 1, for the test only — the columns store the raw outcome/confidence, not the reduced state; `reduced_state` is computed on read in Task 3).
- Produces: `Finding.exploit_outcome: str` (default `""`), `Finding.exploit_confidence: str` (default `""`), `Finding.exploit_assessment_id: int | None` (FK to `assessments.id`, `ondelete="SET NULL"`). Task 3 reads these three.

- [ ] **Step 1: Add the three columns to `Finding` in `api/app/models.py`**

```python
exploit_outcome: Mapped[str] = mapped_column(String(32), default="")
exploit_confidence: Mapped[str] = mapped_column(String(8), default="")
exploit_assessment_id: Mapped[int | None] = mapped_column(ForeignKey("assessments.id", ondelete="SET NULL"), nullable=True)
```

Place alongside the other derived/evidence fields (near `kev`, `kev_detail`).

- [ ] **Step 2: Add the migration lines to `MIGRATIONS` in `api/app/db.py`**

```python
"ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_outcome varchar(32) NOT NULL DEFAULT ''",
"ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_confidence varchar(8) NOT NULL DEFAULT ''",
"ALTER TABLE findings ADD COLUMN IF NOT EXISTS exploit_assessment_id integer REFERENCES assessments(id) ON DELETE SET NULL",
```

(Follow the existing idempotent `ALTER ... IF NOT EXISTS` style; append at the end of the list.)

- [ ] **Step 3: Write the failing test for the worker writing these columns**

`run_exploit` already builds `result = {"outcome": ..., "confidence": ..., "rationale": ...}` and does `a.config = {**a.config, "scope": stmt, "conclusion": result}` on success. Since `run_exploit` needs a live DB/executor to run end to end, test only the small, pure part: factor the three-column assignment into its own function so it is unit-testable without the rest of `run_exploit`.

```python
from app.exploit import apply_conclusion_to_finding
from types import SimpleNamespace

def test_apply_conclusion_to_finding_sets_the_three_columns():
    f = SimpleNamespace(exploit_outcome="", exploit_confidence="", exploit_assessment_id=None)
    apply_conclusion_to_finding(f, {"outcome": "confirmed_exploitable", "confidence": "high", "rationale": "x"}, assessment_id=42)
    assert (f.exploit_outcome, f.exploit_confidence, f.exploit_assessment_id) == ("confirmed_exploitable", "high", 42)

def test_apply_conclusion_to_finding_overwrites_on_retest():
    f = SimpleNamespace(exploit_outcome="confirmed_exploitable", exploit_confidence="high", exploit_assessment_id=42)
    apply_conclusion_to_finding(f, {"outcome": "not_currently_exploitable", "confidence": "low", "rationale": "x"}, assessment_id=99)
    assert (f.exploit_outcome, f.exploit_confidence, f.exploit_assessment_id) == ("not_currently_exploitable", "low", 99)
```

- [ ] **Step 4: Run test to verify it fails**

Run: `podman run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/t.db -v $PWD/api/app:/srv/app:ro -v $PWD/api/tests:/srv/tests:ro -w /srv -e PYTHONPATH=/srv srif-api python -m tests.test_exploit`
Expected: FAIL, `apply_conclusion_to_finding` not defined

- [ ] **Step 5: Implement `apply_conclusion_to_finding(f, result: dict, assessment_id: int) -> None` in `api/app/exploit.py`, and call it from `run_exploit`**

The function sets the three attributes from `result["outcome"]`, `result["confidence"]`, and `assessment_id`. In `api/app/worker.py`'s `run_exploit`, call `exploit.apply_conclusion_to_finding(f, result, a.id)` right after `result = exploit.parse_conclusion(...)` (or the fallback dict), before `db.commit()` — only on the path that reaches `a.status = "completed"`, never on a `Stop`/failed path.

- [ ] **Step 6: Run test to verify it passes**

Run: same command as Step 4, add both new tests to the `if __name__ == "__main__":` block.
Expected: PASS

- [ ] **Step 7: Commit**

```bash
git add api/app/models.py api/app/db.py api/app/worker.py api/app/exploit.py api/tests/test_exploit.py
git commit -m "DSARI: store the latest exploit conclusion on the Finding row"
```

---

### Task 3: Expose the state in the finding JSON and the rating engine's input

**Files:**
- Modify: `api/app/routes_risk.py` (`finding_out`, `_fdict`)
- Test: `api/tests/test_risk.py`

**Interfaces:**
- Consumes: `exploit.reduced_state(outcome, confidence) -> str | None` (Task 1).
- Produces: `finding_out()` output gains `"exploit_state"`, `"exploit_outcome"`, `"exploit_confidence"`, `"exploit_assessment_id"`. `_fdict()` output gains `"exploit_state"`. Task 4 consumes `_fdict()["exploit_state"]`; the frontend (Task 5) consumes `finding_out()`'s four new keys.

- [ ] **Step 1: Write the failing tests**

```python
def test_finding_out_and_fdict_expose_exploit_state():
    f = make_finding(exploit_outcome="confirmed_exploitable", exploit_confidence="high", exploit_assessment_id=7)  # use this file's existing finding-building helper/fixture
    out = finding_out(f, "App")
    assert out["exploit_state"] == "exploitable" and out["exploit_outcome"] == "confirmed_exploitable" and out["exploit_assessment_id"] == 7
    assert _fdict(f)["exploit_state"] == "exploitable"
    untested = make_finding(exploit_outcome="", exploit_confidence="", exploit_assessment_id=None)
    assert finding_out(untested, "App")["exploit_state"] is None and _fdict(untested)["exploit_state"] is None
```

Use whatever finding-construction helper `test_risk.py` already has (check the file first); if there is none, build a minimal `Finding(...)` with the fields the two functions read, same pattern as the file's existing tests.

- [ ] **Step 2: Run test to verify it fails**

Run: `podman run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/t.db -v $PWD/api/app:/srv/app:ro -v $PWD/api/tests:/srv/tests:ro -w /srv -e PYTHONPATH=/srv srif-api python -m tests.test_risk`
Expected: FAIL, `KeyError` on `"exploit_state"`

- [ ] **Step 3: Add the four/one keys**

In `finding_out()`: add `"exploit_state": exploit.reduced_state(f.exploit_outcome or None, f.exploit_confidence or None), "exploit_outcome": f.exploit_outcome, "exploit_confidence": f.exploit_confidence, "exploit_assessment_id": f.exploit_assessment_id`. In `_fdict()`: add `"exploit_state": exploit.reduced_state(f.exploit_outcome or None, f.exploit_confidence or None)`. Import `exploit` at the top of `routes_risk.py` alongside the other `from . import ...` module imports.

- [ ] **Step 4: Run test to verify it passes**

Run: same as Step 2.
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add api/app/routes_risk.py api/tests/test_risk.py
git commit -m "DSARI: expose the exploit state on findings and in the rating engine's input"
```

---

### Task 4: Rating methodology — KEV-style inherent bump, Controls-style residual reduction

**Files:**
- Modify: `api/app/risk.py` (`assess`)
- Test: `api/tests/test_risk.py`

**Interfaces:**
- Consumes: `f["exploit_state"]` on each finding dict (Task 3's `_fdict()` output; `assess()` takes `findings: list[dict]`, already uses `f.get("kev")` the same way). `test_risk.py` already defines a finding-building helper, `f(cvss=9.8, kev=False, state="open", observed=NOW)` (module-level fixtures `TODAY`, `NOW`, `APP` alongside it) — extend it with one more keyword, do not hand-build dicts.
- Produces: `assess()`'s return dict is unchanged in shape; two more entries appear in `steps` when triggered. No new function, no signature change. `test_risk.py`'s `f()` helper gains an `exploit=None` keyword.

- [ ] **Step 1: Extend the `f()` helper in `api/tests/test_risk.py`**

Add a keyword: `def f(cvss=9.8, kev=False, state="open", observed=NOW, exploit=None):`, and add `"exploit_state": exploit` to the dict it returns. (The helper has no `"kind"` key today and `assess()`/`_tech_level()` never read one, so none is needed here either.)

- [ ] **Step 2: Write the failing tests**

```python
def test_dsari_exploitable_adds_one_to_inherent_like_kev():
    r = assess(APP, [f(cvss=5.0, exploit="exploitable")], [], TODAY)
    assert any(s["step"] == "Threat context" and "DSARI" in s["detail"] and s["effect"] == 1 for s in r["steps"])

def test_dsari_and_kev_together_still_only_add_one_each():
    r = assess(APP, [f(cvss=5.0, kev=True, exploit="exploitable")], [], TODAY)
    assert sum(s["effect"] for s in r["steps"] if s["step"] == "Threat context") == 2  # +1 KEV, +1 DSARI, never more

def test_dsari_safe_on_the_worst_finding_reduces_residual():
    r = assess(APP, [f(cvss=9.0, exploit="safe")], [], TODAY)
    assert r["residual"] == LEVELS[LEVELS.index(r["inherent"]) - 1]
    assert any(s["step"] == "DSARI" and s["effect"] == -1 for s in r["steps"])

def test_dsari_safe_on_a_non_worst_finding_changes_nothing():
    worst = {**f(cvss=9.0), "source_id": "CVE-1"}
    safer = {**f(cvss=3.0, exploit="safe"), "source_id": "CVE-2"}
    r = assess(APP, [worst, safer], [], TODAY)
    assert r["inherent"] == r["residual"]  # no reduction: the finding driving severity was never tested
```

(`LEVELS` is already imported/defined at module scope in `api/app/risk.py`; import it into the test file alongside `assess` if not already imported.)

- [ ] **Step 2: Run test to verify it fails**

Run: `podman run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/t.db -v $PWD/api/app:/srv/app:ro -v $PWD/api/tests:/srv/tests:ro -w /srv -e PYTHONPATH=/srv srif-api python -m tests.test_risk`
Expected: FAIL (no "Threat context"/"DSARI" step with those details; residual not reduced)

- [ ] **Step 3: Add the two mechanisms in `assess()`**

Right after the existing `if kev:` block (inherent, "Threat context" step), add:

```python
dsari = [f["source_id"] for f in open_f if f.get("exploit_state") == "exploitable"]
if dsari:
    total += 1
    steps.append({"step": "Threat context", "effect": +1, "detail": f"DSARI proved exploitable: {', '.join(sorted(set(dsari)))}"})
```

After `inherent = min(max(total, 1), 4)` and after the existing `residual = max(inherent - (1 if credited else 0), 1)` / its "Controls" step, add a second reduction keyed on `worst` (the dict already selected by `max(levels, key=...)` a few lines above):

```python
dsari_safe = worst.get("exploit_state") == "safe"
if dsari_safe:
    residual = max(residual - 1, 1)
    steps.append({"step": "DSARI", "effect": -1, "detail": f"Worst open finding ({worst['source_id']}) proven not exploitable by DSARI, high confidence"})
```

Place this after the Controls step so both reductions are visible in order; `residual` must already be clamped to `>= 1` by the existing `max(..., 1)`, and this second reduction re-clamps the same way.

- [ ] **Step 4: Run test to verify it passes**

Run: same as Step 2.
Expected: PASS

- [ ] **Step 5: Commit**

```bash
git add api/app/risk.py api/tests/test_risk.py
git commit -m "DSARI: proven-exploitable raises inherent like KEV; proven-safe on the worst finding lowers residual like a control"
```

---

### Task 5: Frontend pill (Findings list and finding card)

**Files:**
- Modify: `web/src/api.ts` (`Finding` type)
- Modify: `web/src/Findings.tsx`
- Modify: `web/src/FindingCard.tsx`
- Create: `web/src/ExploitPill.tsx`

**Interfaces:**
- Consumes: `Finding.exploit_state: "exploitable" | "safe" | "unconfirmed" | null`, `.exploit_outcome: string`, `.exploit_confidence: string`, `.exploit_assessment_id: number | null` (Task 3's JSON, added to the existing `Finding` type).
- Produces: `ExploitPill({ state, outcome, confidence, assessmentId }: { state: string | null; outcome: string; confidence: string; assessmentId: number | null }) -> JSX.Element`, used by both `Findings.tsx` and `FindingCard.tsx` so the three-state visual lives in one place.

- [ ] **Step 1: Add the four fields to the `Finding` type in `web/src/api.ts`**

```ts
exploit_state: "exploitable" | "safe" | "unconfirmed" | null;
exploit_outcome: string; exploit_confidence: string; exploit_assessment_id: number | null;
```

- [ ] **Step 2: Create `web/src/ExploitPill.tsx`**

Red pill (reuse the existing `lvl-Critical` class) for `"exploitable"`, green (`lvl-Low` or the project's existing low/green class — check `style.css` for the one KEV/controls already use for "good") for `"safe"`, amber/`stale` class for `"unconfirmed"`, and a plain `<span className="muted">—</span>` (no pill) for `null`/untested. Title attribute: `${outcome.replace(/_/g, " ")} (confidence: ${confidence})` when tested, `"Not tested"` when not. Wrap in an `<a>` that calls an `onOpen(assessmentId)` prop when `assessmentId` is set (same click-through pattern `riskCell` in `Findings.tsx` already uses for risk pills — follow that, not a new pattern).

- [ ] **Step 3: Place it in `Findings.tsx`'s table, next to the existing KEV column**

Add a `<th>DSARI</th>` header next to `Exploited` and a `<td>` rendering `<ExploitPill .../>`, wired to open the same assessment-detail mechanism the DSARI tab uses (check `Dsari.tsx` / `Assessments.tsx` for the existing "open one assessment" call and reuse it; if none is reachable from `Findings.tsx` without new plumbing, open a `/assessments/{id}` fetch inline the same way `FindingCard.tsx` already fetches on demand, and show it in a small inline panel — match whatever the codebase's existing closest pattern is, it is the implementer's call once in the file).

- [ ] **Step 4: Place it in `FindingCard.tsx`'s tiles, next to "Exploited in the wild"**

Same four-tile grid (`className="tiles four"` block) already shows the KEV tile; add a fifth tile (or replace the grid with five across — implementer's call, matching the project's existing CSS for tile grids) using `ExploitPill`.

- [ ] **Step 5: Manual check (no automated frontend test in this repo for display components)**

Run: `npx tsc --noEmit` (via the existing `node:22-alpine` container pattern used earlier this project) to confirm the new type and component compile cleanly.
Expected: no errors.

- [ ] **Step 6: Commit**

```bash
git add web/src/api.ts web/src/ExploitPill.tsx web/src/Findings.tsx web/src/FindingCard.tsx
git commit -m "DSARI: three-state pill on the Findings list and finding card"
```

---

### Task 6: Fix the DSARI tab to show exploit-kind assessments

**Files:**
- Modify: `web/src/Dsari.tsx`

**Interfaces:**
- Consumes: the existing `/assessments` endpoint's `kind` field (now `"dynamic"` or `"exploit"`).
- Produces: nothing new consumed elsewhere; this task is self-contained.

- [ ] **Step 1: Change the kind filter**

`Dsari.tsx` currently has `const load = () => api<Assessment[]>("/assessments").then((r) => setRows(r.filter((a) => a.kind === "dynamic")));`. Change the filter to `["dynamic", "exploit"].includes(a.kind)`, and add a `kind` column (or a small label/pill) to the existing results table so the two are distinguishable at a glance — do not merge their display into one indistinguishable row.

- [ ] **Step 2: Manual check**

Run: `npx tsc --noEmit`
Expected: no errors.

- [ ] **Step 3: Commit**

```bash
git add web/src/Dsari.tsx
git commit -m "DSARI: show exploit-kind assessments on the DSARI tab, not only dynamic ones"
```

---

### Task 7: Dashboard rollup

**Files:**
- Modify: `api/app/routes_dashboard.py` (`summary`)
- Modify: `web/src/Dashboard.tsx`
- Test: whatever test file already covers `routes_dashboard.summary` (check for one before creating `api/tests/test_dashboard.py`; if none exists, create it following this project's existing test-file conventions)

**Interfaces:**
- Consumes: `Finding.exploit_outcome`, `.exploit_confidence`, `.cve_id`, `.source_id`, `.component`, `.application_id` (already available on every `Finding` the function iterates as `open_f`).
- Produces: `summary()`'s return dict gains a `"dsari_confirmed"` key, same list-of-dicts shape as `"known_exploited"`.

- [ ] **Step 1: Write the failing test**

```python
def test_summary_includes_dsari_confirmed_rollup():
    # build at least one open Finding with exploit_outcome="confirmed_exploitable", exploit_confidence="high" on a known app,
    # and one with exploit_outcome="demonstrated_prevented" (must NOT appear in the rollup)
    out = summary(db, apps)
    assert out["dsari_confirmed"] == [{"cve": "CVE-1", "findings": 1, "components": ["x"], "apps": ["App"]}]
```

Follow the exact fixture/session setup this project's existing dashboard test (or `test_risk.py` if none exists yet) already uses to build `db`/`apps`/`Finding` rows.

- [ ] **Step 2: Run test to verify it fails**

Run: `podman run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/t.db -v $PWD/api/app:/srv/app:ro -v $PWD/api/tests:/srv/tests:ro -w /srv -e PYTHONPATH=/srv srif-api python -m tests.test_dashboard` (or the file found in Step 1)
Expected: FAIL, `KeyError: 'dsari_confirmed'`

- [ ] **Step 3: Add the rollup, mirroring the existing `known_exploited` block**

In `summary()`, alongside the existing `kev = defaultdict(...)` loop over `open_f`, add a second accumulator using `exploit.reduced_state(f.exploit_outcome or None, f.exploit_confidence or None) == "exploitable"` as the filter (import `exploit`), grouped and shaped exactly like `known_exploited` (`{"cve": ..., "findings": ..., "components": sorted(...)[:3], "apps": sorted(...)}`, sorted by `-findings`). Add it to the return dict as `"dsari_confirmed"`.

- [ ] **Step 4: Run test to verify it passes**

Run: same as Step 2.
Expected: PASS

- [ ] **Step 5: Add the one-line block to `Dashboard.tsx`**

Same visual treatment as the existing "known exploited" block (find it in `Dashboard.tsx` and copy its shape), labelled distinctly, e.g. "Proven exploitable by DSARI" vs. "Known exploited (CISA KEV)" — never on the same line, never merged.

- [ ] **Step 6: Manual check**

Run: `npx tsc --noEmit`
Expected: no errors.

- [ ] **Step 7: Commit**

```bash
git add api/app/routes_dashboard.py web/src/Dashboard.tsx api/tests/test_dashboard.py  # or whichever test file Step 1 used
git commit -m "DSARI: dashboard rollup of findings proven exploitable, same shape as the KEV one"
```

---

### Task 8: Full regression and deploy note

**Files:** none changed; verification only.

- [ ] **Step 1: Run the full backend test suite**

Run: `podman run --rm -e SECRET_KEY=x -e DATABASE_URL=sqlite:////tmp/t.db -v $PWD/api/app:/srv/app:ro -v $PWD/api/tests:/srv/tests:ro -w /srv -e PYTHONPATH=/srv srif-api sh -c 'for t in test_exploit test_risk test_dashboard test_siblings test_modelprep test_gateway test_plan test_config test_scans test_gradle test_model_credentials; do python -m tests.$t || exit 1; done'`
Expected: every module prints `ok`.

- [ ] **Step 2: Run the frontend type check**

Run: `podman run --rm -v $PWD/web:/w:ro node:22-alpine sh -c 'cp -r /w /b && cd /b && npm install --silent && npx tsc --noEmit && echo TSC_OK'`
Expected: `TSC_OK`.

- [ ] **Step 3: Note the deploy step for when the lab is back (do not run now)**

`rsync` the repo root to the SRIF VM (exclude `.git`, `node_modules`, `backups`, `.env`), `docker compose up -d --build api worker web`; check `Assessments` has nothing `queued`/`running` first (a worker restart fails any in-flight run). No execution-VM change in this plan.

- [ ] **Step 4: Update the vault**

Mark `SRIF - DSARI Results in Findings and Risk.md`'s status line `built, not yet deployed`; add a dated entry to `SRIF - Build Plan.md`'s progress log.
