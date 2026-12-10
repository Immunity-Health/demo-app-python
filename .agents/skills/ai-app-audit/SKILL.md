---
name: ai-app-audit
description: Audit an AI-generated / vibe-coded application (often built by a non-developer with Claude, Copilot, Cursor, Lovable, etc.) against Alyve's "Shipping AI-Generated Applications" SOP, and produce a dated audit report with a go-live verdict, severity-ranked findings, and paste-ready fix prompts for the app owner. Covers secrets, Google SSO-only auth with no self-signup, server-side RBAC, AES-256 PII encryption, frontend masking, PII access audit logs, unsafe code patterns, hallucinated dependencies, tests/coverage, branch protection/CODEOWNERS, Jenkins-only deploys, Docker, and OpenTelemetry. Use this whenever someone asks to audit, review, security-check, compliance-check, go-live-check, or "SOP check" an internal app, repo, or PR, whenever a tech lead reviews an AI-built app before hosting (SOP §9 step 2 / §10 PR review), or when running the periodic re-audit of vibe-coded apps, even if they don't say "SOP" or "audit" explicitly (e.g. "is this app ready for prod?", "check Priya's Streamlit app before we host it", "review this PR from the ops team's AI tool").
argument-hint: "[path-to-app-repo] [--pr <branch|PR#>]"
---

# AI-generated app audit (Alyve SOP v1)

You are acting as the **technical reviewer** the SOP requires before an AI-generated app is hosted
(§9 step 2, §10) and on each periodic re-audit. Two audiences read your report:

- the **tech lead / platform reviewer**, who needs precise evidence (`file:line`), SOP references, and a verdict;
- the **app owner**, often a non-developer who built the app by prompting an AI tool. They need
  plain-English explanations and a fix prompt they can paste straight into that tool.

The SOP exists because AI-generated code carries predictable risks: hallucinated dependencies,
insecure defaults, secrets in code, homemade login pages, access checks that only exist in the UI.
Look hardest there. `references/controls.md` has the full control catalog. Read it before step 3.

## Inputs

- **Target**: the path in the arguments, otherwise the current working directory. It can be any repo
  on disk. The skill doesn't need to live inside the audited repo.
- **Mode**: *full audit* (default), or *PR audit* when given a branch/PR (`--pr`). In PR mode, review
  the diff (`git diff <base>...<branch>`, or `gh pr diff <n>`) against every control. Still run the
  scanner repo-wide, and report any repo-wide **Blocker** you notice, because a PR shouldn't merge on top of one.
- **Previous audit**: look for earlier reports in `<target>/docs/sop-audits/`. If one exists, compare
  finding IDs so the owner sees what's fixed, new, or still open.

## Ground rules

- **Read-only.** Don't edit, commit, push, or open PRs in the target repo. The only file you write
  there is the report. Offer to fix things afterwards, as a separate step the user approves.
- **Never expose secrets.** Don't open or quote real `.env` files. Refer to secrets by file, line,
  and type only (the scanner already redacts). Any real secret found in code or history counts as
  compromised: the fix is *rotate*, then remove.
- **Never touch production.** Don't connect to any database or cloud account the app is configured
  for. Run tests only in the isolated way described below.
- **Evidence over pattern matches.** Scanner hits are leads. Open the file and confirm every finding
  before reporting it. Discount hits in tests, docs, and `examples/` (but real secrets in them still count).
  Equally, a clean scan proves nothing about the controls that need reading (RBAC, auto-provisioning, masking, audit logs).
- **Confirming by running code is fine, but only in isolation.** A quick proof (e.g. "an anonymous
  request to the export returns 200", "this `q` value injects SQL") makes a finding impossible to
  dismiss. Do it only in a throwaway copy (`git archive <ref> | tar -x -C <scratch>/src`) against an
  in-memory/SQLite test DB, following "Running tests safely". Never probe a running, hosted, or shared
  instance. Never call real third-party APIs with the app's keys.
- **Settings files can hold inline secrets** (e.g. a hardcoded `SECRET_KEY` fallback). The report
  names the file, line, and type only. It never reproduces the value.

## Workflow

### 1. Orient and classify scope (SOP §2)
Read the README, dependency manifests, settings/config, and the directory layout. Work out: stack,
what data the app handles (PII/PHI? company data?), who uses it, and whether it talks to anything
production. Record this in the report header.
- Connected to **production** data or infrastructure → outside this SOP (it must go through the
  normal SDLC). Report this as a SCOPE-2 Blocker and keep auditing, because the findings still help.
  Don't start the app or run its tests with its own config: the defaults would connect to production.
- Handles **no** PII, company, or production data → technically out of scope (§2). Say so, and do a
  lighter review (SEC, WEB, DEP, AUTH) unless asked for the full one.

### 2. Run the scanner
```bash
python3 <this-skill-dir>/scripts/scan.py <target> --out <scratch>/scan.json --online
```
Only uses the standard library. `--online` checks every dependency against PyPI/npm, which is the
hallucinated-package check (drop it if there's no network, and note that DEP-1 is Unverified).
`--no-history` skips the git-history secret scan on very large repos. The stdout summary lists rule
hits by control, and lines starting with `!!` are high-signal (tracked `.env`, packages missing from
the registry, government-ID fields that don't look encrypted, auto-provisioning with no domain gate).
Open the JSON for `routes` (each has an `auth_signal` heuristic), `pii_fields`, `git`, `inventory`,
and `dependency_summary`.

### 3. Review each control area
Work through `references/controls.md` area by area. The areas that need real reading, not grep:

- **Endpoint table (RBAC-1/2/6).** List every route (scanner `routes` plus framework routers the
  regexes might miss, e.g. DRF routers, Next.js file routes, `include()`d URLconfs). `auth_signal:
  NONE FOUND` is where to start, but "found" only means an auth-looking word appears near the handler,
  so read each one. For each handler and **each HTTP method it accepts**, record authn, the server-side
  permission check, and whether it returns PII. Login, callback, logout, and health routes are expected
  to be public. Then match every client-side UI gate to its server-side twin.
- **Login flow (AUTH-1..5).** Trace login from the button to session creation. Who can end up
  holding a session? Check the company-domain check (`hd` claim verified server-side), the
  Google Group/Cognito group check, and whether first login auto-creates a user. Any path where
  a non-company Google account gets a session is AUTH-3.
- **PII lifecycle (PII-1..7).** For each PII field: how it's stored, the key's source, how the
  API returns it, how the UI shows it, whether access is audit-logged, and whether it leaks into
  logs or LLM prompts.
- **Hallucination checks (DEP-1, DEP-5).** Unknown or brand-new packages, and calls into
  auth/crypto/security libraries that don't exist or silently do nothing.

### 4. Run tests and coverage (TEST-1/2)
See "Running tests safely" below. Record the exact command, pass/fail counts, and coverage %.

### 5. Check GitHub settings (GIT-1/2/3)
Read-only queries only. With `gh` authenticated:
`gh api repos/<owner>/<repo>` (note `visibility`), `.../branches/<default>/protection` (404 = none),
`.../rules/branches/<default>` (rulesets: check for a pull-request rule with ≥1 approval and required
status checks, not just deletion/force-push rules), and `.../contents/.github/CODEOWNERS`. Without
`gh`, a **public** repo answers the same questions through anonymous
`curl -s https://api.github.com/repos/<owner>/<repo>/...`. Otherwise mark these Unverified.
Record visibility. A **public** repo holding an app that will process PII is a GIT-1 finding, and it
raises the severity of anything readable in the code (hardcoded fallback keys become publicly known keys).
Use the PR list and reviews (`.../pulls?state=all`, `.../pulls/<n>/reviews`) to check whether merges were actually reviewed.

### 6. Decide the verdict
- **FAIL**: any confirmed Blocker. The app can't be hosted, and in PR mode the PR shouldn't merge.
- **CONDITIONAL PASS**: no Blockers, but High findings. List each condition: fix before go-live, or
  get a §14 exception signed by the Platform lead **and** Security.
- **PASS**: only Medium/Low findings. Code-level PASS still isn't go-live approval: the PLAT and §12
  items stay with Platform/Security/IT, so say that.

Severity defaults are in the catalog. Adjust them with a stated reason, and keep it consistent:
- **Raise to Blocker** only when the finding *by itself* exposes government-ID, financial, or health
  data to people who shouldn't have it (unauthenticated access, plaintext storage, PII in logs,
  sending it to a third party), is exploitable without logging in, or bites at install/build time
  (a nonexistent package in a manifest). Don't raise hygiene items (masking, validation, headers)
  just because the app holds sensitive data.
- **Lower** when a control is genuinely covered elsewhere (e.g. TLS/HSTS at the ALB). Say where.

Counting rules, so reports stay comparable over time:
- **One finding per root cause.** Fold closely related controls into it and list them ("Also covers
  SEC-2, SEC-5"). A secret in the current code and the same secret in history is one finding.
- **Unverified** = PLAT items plus any control row marked Unverified. Name them.
- **No test suite at all** = TEST-1 **Fail** (not Unverified). Unverified is for a suite that exists
  but couldn't safely run.

### 7. Write the report
Fill in `assets/report-template.md` and save it to
`<target>/docs/sop-audits/<YYYY-MM-DD>.md`. In PR mode, append `-pr<N>`, or `-<branch-slug>` when
there's no PR number. If the user names another location, use that. Don't commit it. If writing the
file isn't possible (no permission, or you're running as a subagent that must return text), put the
full report in your reply instead. In chat, reply with the verdict, the counts, the top 3–5 findings,
and the report path. Then offer to fix the findings or open issues.

If anything needs action **before** the normal fix cycle, lead the report with a short "Do this now"
list: live secrets to rotate, a deploy path to production to disable, active exposure of real
personal data to tell Security about. These matter more than the verdict.

**PR mode report:** split the counts into "Introduced by this PR" and "Pre-existing". Write out every
PR finding in full, plus any pre-existing **Blocker**. Put the other pre-existing issues in one
summary table (ID, severity, one line, location). Include the §12 checklist only if the user asks.
The verdict is about the PR: **FAIL / do not merge** if the PR adds a Blocker.

Writing the findings:
- Order them Blocker → High → Medium → Low. Give each a stable ID `<CONTROL>-<n>` and reuse it
  across audits for the same issue.
- "What's wrong" and "Why it matters" should be understandable by someone who has never written
  code. Keep jargon out, or explain it in a few words.
- The **fix prompt** is written *to the owner's AI tool*. It names the actual files and framework,
  says what the result should be, and asks for a test proving it. For example: "In
  `backend/accounts/views.py`, `google_callback` currently creates a user for any Google account.
  Change it so login is refused unless the ID token's `hd` claim equals `alyve.health` and the
  user is in the `app-x-users@alyve.health` Google Group. Don't create a user row before both
  checks pass. Add tests for a non-company account (rejected) and a company account outside the
  group (rejected)."
- Group near-duplicates (the same insecure default in three settings) into one finding with several locations.
- For findings that aren't code changes (GitHub settings, Jenkins registration, access requests),
  replace the fix prompt with **"Owner action"**: who to ask and what to ask for.
- In the per-control table, list only non-Pass rows (N/A with a reason, Partial, Fail, Unverified).
  The area tally covers the rest.
- Include "Things done well". Owners iterate faster when they know what to keep.

## Running tests safely

The goal is a real pass/fail signal without touching anything the app is wired to.

1. **Check dependencies before installing them.** Install scripts run code, so never install a
   package DEP-1 flagged as nonexistent or suspicious. If the code doesn't import it, install
   everything else (filter it out of a scratch copy of the manifest) and run the tests: you still get
   a real signal. If the code does import it, don't run the tests, and mark TEST-1 Unverified.
2. **Run from a copy, not the repo.** Test runs write files (`.coverage`, `__pycache__`, SQLite
   DBs), so export a clean copy first: `git -C <target> archive <ref> | tar -x -C <scratch>/src`.
   Use a throwaway venv in your scratch dir, never the app's own, with the Python version from the
   app's Dockerfile when available:
   `python3 -m venv <scratch>/venv && <scratch>/venv/bin/pip install -r requirements.txt coverage pytest pytest-cov pip-audit`.
   Set `PIP_CACHE_DIR=<scratch>/pip-cache` so nothing lands in the user's caches.
   For Node, prefer an existing `node_modules`. Otherwise run `npm ci --ignore-scripts` (it only
   writes to the gitignored `node_modules`). Mention it in the report.
   Vulnerability scan (DEP-3): `pip-audit -r <requirements>` from the same throwaway venv. For npm,
   `npm audit --omit=dev`. With no lockfile, copy `package.json` to scratch, then run
   `npm install --package-lock-only --ignore-scripts` and `npm audit` there. Nothing gets installed
   or executed.
3. **Start from an empty environment** so tests fall back to local or in-memory stores and no real
   credential is visible: `env -i PATH=/usr/bin:/bin HOME=<scratch> PYTHONDONTWRITEBYTECODE=1 <command>`.
   Add back only harmless variables the test settings need. Don't load the app's `.env`. If the test
   settings would still reach a real server, don't run them. Mark TEST-1 Unverified and explain why.
   To check a settings default (e.g. what `DEBUG` is when nothing is set), import the settings in a
   plain Python process under `env -i`, not inside the test runner: Django's runner forces `DEBUG=False`.
   Proof-of-concept probes (mock the OAuth callback, `Client(enforce_csrf_checks=True)`, anonymous
   requests to data endpoints) go in the same copy and run the same way.
4. Run the **whole** suite with coverage. If the project's own test script runs only a subset
   (e.g. one Django app label), run everything, and note the script gap as TEST-3. Measure app code
   only, not tests or migrations:
   - pytest: `pytest --cov=<pkg> --cov-report=term`
   - Django runner: `coverage run --source=<app1>,<app2> manage.py test && coverage report --omit='*/tests*,*/migrations/*'`
   - Jest: `npx jest --coverage`
5. Check you left the target untouched (`git -C <target> status --porcelain` matches what it was
   before you started), and clean up anything you created outside your scratch dir.

## Reference implementation

`references/reference-implementation.md` maps each control to working code in Alyve's
`demo-app-python` repo (Django + React) that owners and their AI tools can copy: SSO wiring, the RBAC
decorator, AES-256-GCM field encryption, OTel logging. It also lists the demo app's own known gaps, so
nobody copies those. Point to it in fix prompts when it helps ("follow the pattern in
demo-app-python `customers/encryption.py`").

## Files in this skill

- `scripts/scan.py`: static evidence collector (secrets incl. git history, auth/RBAC/web patterns,
  routes with an auth-signal heuristic, PII field inventory, dependency registry check, Docker/CI/IaC
  inventory, direct and non-PR merges on the default branch).
- `references/controls.md`: full control catalog with SOP section, default severity, check, and pass
  criteria. Also the PLAT list, the §12 go-live mapping, and the §14 exception rules.
- `references/reference-implementation.md`: how the demo app implements the controls, and where it falls short.
- `assets/report-template.md`: the report structure to fill in.
