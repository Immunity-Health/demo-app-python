# Control catalog — "Shipping AI-Generated Applications at Alyve" SOP v1 (2026-07-22)

Each control has an ID (keep IDs stable so audits can be compared over time), the SOP section it
comes from, a default severity, what to check, and what "pass" looks like. Severity is a default:
raise it if the issue is actively exploitable or touches real PII, and lower it with a stated
reason if it's clearly mitigated.

Status values: **Pass** · **Fail** · **Partial** · **N/A** (control doesn't apply, and say why) ·
**Unverified** (can't be proven from the repo; name who can verify it: Platform, Security, or IT).

## Contents
- [SCOPE: applicability](#scope--applicability-2)
- [SEC: secrets & configuration](#sec--secrets--configuration-3-5-8-12-part-b)
- [AUTH: authentication (SSO only)](#auth--authentication-6-7-part-b)
- [RBAC: authorization](#rbac--authorization-7-part-b)
- [PII: sensitive data](#pii--sensitive-data-3)
- [WEB: unsafe code patterns](#web--unsafe-code-patterns-10-part-b)
- [DEP: dependencies & hallucinations](#dep--dependencies--hallucinations-8-10)
- [TEST: tests & coverage](#test--tests--coverage-8-12-part-b)
- [GIT: repo & change management](#git--repo--change-management-3-9-10-part-b)
- [CI: pipeline](#ci--pipeline-8)
- [CON: container & runtime](#con--container--runtime-5-8)
- [OBS: observability](#obs--observability-3-11)
- [INF: infrastructure-as-code (only if present in repo)](#inf--infrastructure-as-code-4-5-11)
- [PLAT: platform-owned items (always Unverified from code)](#plat--platform-owned-items)
- [§12 go-live checklist mapping](#12-go-live-checklist-mapping)

---

## SCOPE — applicability (§2)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| SCOPE-1 | Info | Stack: Python or Node.js backend, MySQL, source on GitHub. | Stack matches. Any other DB (Postgres, Mongo, Firebase, Supabase) or language gets a **High** "non-standard stack" finding that needs an exception (§14). |
| SCOPE-2 | Blocker | No connection to **production** DB/S3/services. Look for prod hostnames, `*.rds.amazonaws.com`, `s3://` buckets, ARNs, "prod" in connection config, AWS keys. | Only local/test/sandbox resources, all configured through env vars. A prod connection means the app is **outside this SOP** and has to go through the normal engineering SDLC. |
| SCOPE-3 | Info | Data classification: does the app handle PII/PHI, company data, or production data? | Record the answer. §2 says an app handling *none* of these is out of scope, so say that and do a lighter review (SEC/WEB/DEP only). If it handles PII/PHI, apply every PII control strictly (§9 step 2 "extra review"). |
| SCOPE-4 | Info | Audience: internal or limited-external. A public consumer product is out of scope. | Internal or limited external. |

## SEC — secrets & configuration (§3, §5, §8, §12, Part B)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| SEC-1 | Blocker | No real secret in source: API keys, tokens, passwords, private keys, connection strings with passwords, OAuth client secrets. Scanner `SEC-*` rules are leads, so confirm each one. | None. For any **real** secret: it must be **rotated** (count it as leaked), then removed. Rewriting history doesn't un-leak it. |
| SEC-2 | Blocker | No secret anywhere in git history (scanner `history_secret_hits`, `sensitive_files_ever_committed`). | Clean. §12 needs "No secrets in repo history". |
| SEC-3 | Blocker | `.env` files are gitignored and not tracked (`tracked_env_files`). `.env.example` holds placeholders only. Never open or quote the contents of a real `.env` in the report. | `.env` ignored, not tracked, example file has blanks or placeholders. |
| SEC-4 | High | No insecure **fallback defaults** for secrets or credentials, e.g. `os.getenv("SECRET_KEY", "literal")`, `MYSQL_PASSWORD` defaulting to `"root"`, `process.env.X \|\| "abc"`. These silently turn into the prod value when an env var is missing. | Missing secret means the app fails to start (or the fallback only applies behind an explicit local-dev flag). |
| SEC-5 | Blocker | No secrets in Dockerfile `ENV`/`ARG`, compose files, Jenkinsfile, workflow YAML, or scripts. | None. Runtime secrets come from Secrets Manager through the ECS task definition. |
| SEC-6 | High | All environment-specific config (DB host/user/password/name, hostnames, API base URLs, keys) is read from env vars. No hardcoded test **or** prod values (Part B "code must never assume which environment it's running in"). | Env-driven. Hardcoded `localhost` defaults are fine for dev *only* when they can't leak into prod behaviour. |
| SEC-7 | Blocker | No production keys, AWS access keys, or prod account IDs anywhere. The SOP denies IAM users and access keys outright (§4.1). | None. |

## AUTH — authentication (§6, §7, Part B)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| AUTH-1 | Blocker | No app-local signup or login: no password fields, no register/forgot-password routes, no password hashing (`bcrypt`, `set_password`, `passport-local`...), no user table with password column. §7: an AI-generated "sign up" form is a **required fix before merge**. | None. `set_unusable_password()` on SSO-provisioned users is fine. |
| AUTH-2 | High | SSO goes through **Google Workspace OIDC** (the corporate IdP), or Cognito federated to it. Other IdPs (Zoho, GitHub, Facebook, Auth0 social...) are deviations. | Google Workspace only. Any other IdP needs a §14 exception. |
| AUTH-3 | Blocker | **No self-registration.** The login callback must reject anyone who isn't (a) in the company Google Workspace domain (`hd` claim checked server-side, not just the `hd=` URL hint) **and** (b) in the app's Google Group or Cognito group for this environment. Auto-creating a user row for *any* verified Google account on first login *is* self-signup, even when the new user has zero permissions: they still get an authenticated session and every endpoint that only checks `is_authenticated`. | Domain **and** group enforced before a session is created. Say which one is missing. |
| AUTH-4 | High | Token handling: an OIDC library validates ID token signature, issuer, audience, and expiry (Authlib/`google-auth`/`openid-client`/`jose`). `email_verified` checked. No hand-rolled JWT decode without verification (`jwt.decode(..., verify=False)`, `options={"verify_signature": False}`). | Library validation, claims checked. |
| AUTH-5 | Blocker | No backdoors: hardcoded admin emails, `if user == "admin"`, `DISABLE_AUTH`/`SKIP_AUTH` flags, debug or test login routes reachable in prod, default superuser creation in code or migrations, magic query params. | None. |
| AUTH-6 | High | No secondary password login surface, e.g. Django admin (`admin.site.urls`) with `createsuperuser` passwords, Flask-Admin, Strapi/Directus admin, phpMyAdmin/Adminer in compose. | Removed, or put behind SSO with RBAC. |
| AUTH-7 | Medium | Sessions are short-lived and cookies hardened: `Secure`, `HttpOnly`, `SameSite`, a reasonable max age. The SOP target is short-lived Cognito JWTs validated on every request, so an app-local session store is a (common) deviation to note. | Short expiry, hardened cookies. |
| AUTH-8 | Medium | Logout actually invalidates the session. The post-login redirect target isn't user-controlled (see WEB-8). | OK. |

## RBAC — authorization (§7, Part B)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| RBAC-1 | Blocker | **Every** route that reads or changes data checks authentication **and** the right role/permission **server-side**. Build the endpoint table (method, path, handler, authn, authz, returns PII?) from the scanner `routes` plus your own reading, and check each handler, including every HTTP method a handler accepts (GET protected but POST open is a classic AI bug). | Every non-public route has an explicit server-side check. Public routes are limited to login/callback/health/static. |
| RBAC-2 | High | No client-only access control: every UI gate (`permissions.includes`, `isAdmin`, hidden buttons) has a server-side twin. "Hiding a button in the UI is not access control." | Each client check maps to a server check. List any that don't. |
| RBAC-3 | High | Roles come from **IdP group membership** (Google Group / Cognito group claim on the validated token), not from role tables the app stores and edits itself. | Group-claim driven. App-DB-stored role assignment is a deviation (§7): note it, and say who can grant roles today. |
| RBAC-4 | Medium | At least viewer and admin (or app-specific) roles exist, and tests prove a viewer is refused admin actions (§12 "RBAC roles tested"). | Roles defined and covered by tests. |
| RBAC-5 | Medium | Least privilege by default: a newly provisioned user gets no permissions. Superuser shortcuts (`is_superuser` → all permissions) can only be reached by platform admins. | Default deny. |
| RBAC-6 | High | Object-level access (IDOR): where records belong to users/teams, handlers scope queries to what the caller is allowed to see instead of fetching by raw ID. | Scoped queries, or a documented reason every permitted user sees all records. |

## PII — sensitive data (§3)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| PII-1 | High (Blocker for govt IDs, financial, or health data) | Every PII/PHI field is **encrypted at rest with AES-256** (GCM preferred). Build the field inventory from the scanner `pii_fields` plus the models: names, email, phone, address, DOB, Aadhaar, PAN, passport, bank, health, insurance. "PII data should never be stored in plain text." | All PII encrypted. When plaintext is kept for a reason (e.g. email as login key), record it as a finding with the mitigation (blind index/HMAC for lookups) rather than silently passing it. |
| PII-2 | High | Key management: key comes from an env var / Secrets Manager / KMS, **is independent of other app secrets** (not derived from `SECRET_KEY`), differs between test and prod, and has no hardcoded fallback. Crypto: AES-256 (32-byte key), random 96-bit nonce per encryption for GCM, no ECB, no static IV, no Fernet (Fernet is AES-128-CBC and does not meet "AES-256"). | All true. |
| PII-3 | High | **Frontend masking**: PII is masked when displayed (e.g. `XXXX-XXXX-1234`, `98******10`). Also check the API: if it returns full plaintext PII to the browser, masking in the UI alone still leaks through DevTools. Recommend server-side masking with an explicit, permissioned, audited "reveal". | Masked in UI. API masks by default, or returns full values only to a reveal permission. |
| PII-4 | High | **Audit logging of PII access**: who (user id/email) accessed which person's record, what action, when. Covers list views too. Logs must not contain the PII values themselves. | Audit trail exists for every PII read/write/delete/export path. |
| PII-5 | High | No PII or secrets in application logs, error messages, exception traces, URLs/query strings, analytics events, or **LLM prompts sent to external AI APIs** (if the app uses OpenAI/Anthropic/LiteLLM, trace what data goes into prompts). | None, or documented approval for LLM data flow. |
| PII-6 | High | Test data only: no real-looking production data in fixtures, seeds, CSVs, SQL dumps, or committed SQLite DBs (scanner `tracked_data_files`). No code that copies prod data into test. | Synthetic/masked data only. |
| PII-7 | Medium | Export/download/bulk endpoints (CSV, PDF) have the same authz, masking, and audit as the views. | Consistent. |

## WEB — unsafe code patterns (§10, Part B)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| WEB-1 | Blocker | No string-built SQL: f-strings or `%`/`+`/`.format` in `execute`/`raw`/`extra`, template literals in `query()`, `$queryRawUnsafe`. | ORM or parameterized queries only. |
| WEB-2 | Blocker | No `eval`/`exec`/`new Function` on input, no `pickle`/`marshal`/unsafe `yaml.load` on untrusted data, no `shell=True`/`os.system`/`child_process.exec` built from input. | None reachable from user input. |
| WEB-3 | High | CORS isn't permissive: no `*`, no allow-all flags, no reflected origin with credentials. | Explicit allowlist (or same-origin via proxy). |
| WEB-4 | High | CSRF protection intact for cookie/session-authenticated state-changing endpoints. `@csrf_exempt` on a session-authed POST is a real vulnerability. | CSRF on, or the endpoint uses bearer tokens (not cookies). |
| WEB-5 | High | Production-safe settings: `DEBUG` defaults to **off**, no `ALLOWED_HOSTS=['*']`, security headers/HSTS/secure cookies when served over HTTPS. | Safe by default. Dev needs explicit opt-in. |
| WEB-6 | Medium | Input validation at API boundaries: schema/serializer/form validation, malformed JSON returns 400 (not 500), length limits. | Validated. |
| WEB-7 | High | XSS: no `dangerouslySetInnerHTML`, `|safe`, `mark_safe`, `innerHTML=`, `v-html` on user-controlled data. | None on user data. |
| WEB-8 | Medium | No open redirects (`next`/`redirect` params used without an allowlist). | Allowlisted. |
| WEB-9 | High | TLS verification never disabled (`verify=False`, `rejectUnauthorized:false`). Errors don't leak stack traces to clients. | OK. |
| WEB-10 | Medium | Rate limiting / brute-force protection isn't provided in-app: WAF covers the baseline (§4.2). Check only for expensive endpoints that call paid APIs (LLMs) with no per-user limit. | Paid/expensive calls bounded. |

## DEP — dependencies & hallucinations (§8, §10)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| DEP-1 | High | **Every dependency exists and is what it claims.** Run the scanner with `--online`. `exists: false` in an install manifest is a **Blocker** whether or not it's imported: the build breaks today, and anyone can register the name and get code executed on every `pip install`/`npm install` (slopsquatting). Also flag very recent `first_release` dates, names one letter off a popular package, and packages whose summary doesn't match how the code uses them (slopsquatting). | All real, established, used as intended. |
| DEP-2 | Medium | Versions pinned (Python `==`, npm lockfile committed). No `*`/`latest`/git-URL dependencies. | Pinned + lockfile. |
| DEP-3 | High | Known vulnerabilities: run `pip-audit -r requirements.txt` / `npm audit --omit=dev` when available (in a throwaway venv, never the app's). Critical/High CVEs in reachable code are High findings. | No unaddressed critical/high CVEs. Say if the tool couldn't run. |
| DEP-4 | Low | No unexplained or unused dependencies (declared but never imported, or only used by example scripts). Every dependency grows the attack surface and the review burden. | Each dependency is used and explainable. |
| DEP-5 | High | Hallucinated **APIs**: spot-check unusual imports and calls against the installed library version (functions that don't exist, wrong module paths, made-up config keys). Pay extra attention to auth, crypto, and security middleware, because a call that silently does nothing is the worst case. | Calls are real and do what the code assumes. |

## TEST — tests & coverage (§8, §12, Part B)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| TEST-1 | Blocker | A unit test suite exists **and passes**. Run it (see SKILL.md "Running tests safely"). Record the command and result. | Exists, green. No suite at all = **Fail**. A suite that exists but couldn't safely run = Unverified, with the reason. |
| TEST-2 | High | Coverage is measured and meets the agreed minimum. The SOP doesn't give a number. Use the org threshold if it's in the repo/CI; otherwise report the actual % and treat <70% as a finding, labelled "provisional threshold". | Meets threshold. |
| TEST-3 | Low | Tooling follows Part B: Python uses `pytest` + `pytest-cov` + `unittest.mock`/`pytest-mock`; Node uses Jest + `jest.mock`; tests in `tests/` mirroring `src/`. | Matches, or a close equivalent (note it). |
| TEST-4 | Medium | Every endpoint and non-trivial function has tests for the normal case, an edge/empty case, and an error case. Unit tests mock the DB and external calls. | Covered. List untested endpoints. |
| TEST-5 | High | Security-critical behaviour is tested: unauthenticated → 401/redirect, wrong role → 403, PII stored encrypted, masking applied, signup impossible, non-domain user rejected. | Tests exist for each. |

## GIT — repo & change management (§3, §9, §10, Part B)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| GIT-1 | High | Hosted on GitHub under the company org (`git.origin`) and **private** (check `visibility`). | Private, in the company org. No remote, or a non-GitHub host → Fail. A local-path clone of a GitHub repo → Unverified. Public → Fail, unless it's deliberately a public teaching repo and the real deployment comes from a private copy (record that on the intake ticket). |
| GIT-2 | High | Branch protection on `main`: no direct pushes, ≥1 approving review, required status checks. Check with `gh api repos/<owner>/<repo>/branches/main/protection` when `gh` is authenticated. Otherwise mark Unverified. | Enabled as specified. |
| GIT-3 | High | `CODEOWNERS` exists and names a technical reviewer who is **not** the app owner (for non-developer-built apps). | Present and correct. |
| GIT-4 | Medium | History shows changes arriving through **reviewed** PRs: `direct_commits_on_default` should be ~0 after the initial commit, and `non_pr_merges_on_default` (local `git merge` pushed to main) should be empty. List them. Check a few merged PRs had an approving review. | Reviewed PR merges only. |
| GIT-5 | Low | Single repo holds frontend and backend. Simple MVC-style structure (§3). | Yes. |
| GIT-6 | Low | README explains how to run and test locally, and which env vars are needed (names only). | Present. |

## CI — pipeline (§8)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| CI-1 | High | A `Jenkinsfile` exists and uses the shared library/template (`@Library(...)`) instead of a hand-rolled pipeline. | Present, templated. Absent means go-live is blocked until Platform registers the pipeline (§9 step 5). Report it as a go-live gap, not a code defect. |
| CI-2 | Medium | Stages cover build, lint, dependency scan, secret scan, tests with a coverage gate, and deploy only on merge to `main` (scanner `jenkinsfile_details.mentions`). | All present (usually inherited from the shared library). |
| CI-3 | Blocker | No credentials in pipeline config. | None. |
| CI-4 | High | **No alternate path to prod**: no GitHub Actions/scripts that deploy to AWS, Vercel/Netlify/Heroku/Fly configs, `aws ecs update-service` in scripts, `terraform apply` run from laptops. | Jenkins is the only deploy path. |

## CON — container & runtime (§5, §8)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| CON-1 | Medium | Dockerfile exists. For production, base images come from the private ECR mirror, not public Docker Hub. | ECR base, or noted as "Platform to repoint to ECR mirror". |
| CON-2 | Medium | Runs as a non-root user. Minimal image. No build tools in the final stage. | Yes. |
| CON-3 | High | `.dockerignore` excludes `.env`, `.git`, local DBs, `node_modules`. No secrets copied into the image. | Yes. |
| CON-4 | Medium | A health-check endpoint exists (needed for the §8 stage 7 post-deploy smoke check) and doesn't expose internals. | Present. |
| CON-5 | Low | Production server is a real app server (gunicorn/uvicorn/node), not `runserver`/`flask run`/`vite dev`. Migrations aren't run automatically against prod on container start without Platform agreement. | OK. |

## OBS — observability (§3, §11)

| ID | Default | Check | Pass |
|----|---------|-------|------|
| OBS-1 | Medium (High if downtime affects business continuity) | OpenTelemetry SDK for **logs, metrics, and traces**, with auto-instrumentation for the web framework, the MySQL driver, and the HTTP client (`opentelemetry-instrumentation-*`, `@opentelemetry/auto-instrumentations-node`). Export over OTLP to the localhost sidecar, endpoint from `OTEL_EXPORTER_OTLP_ENDPOINT`. | All three signals plus auto-instrumentation. Logs-only is Partial. |
| OBS-2 | High | No CloudWatch for app monitoring (watchtower, boto3 `logs`/`cloudwatch` clients, EMF). Needs a §14 exception if used. | None. |
| OBS-3 | Low | Structured logging via the logging framework (no stray `print`/`console.log` of data). Errors are logged with context but without PII (see PII-5). | OK. |

## INF — infrastructure-as-code (§4, §5, §11)

INF-1 only applies when the repo contains Terraform/CloudFormation/CDK/compose. Otherwise **N/A**
(infra is Platform-owned). INF-2 and INF-3 are about the app's own DB client config, so check them always.

| ID | Default | Check | Pass |
|----|---------|-------|------|
| INF-1 | Blocker | No `0.0.0.0/0` ingress, no public IPs on compute, no publicly accessible RDS, no IAM users/access keys, no public S3, no disabling CloudTrail/GuardDuty/Config, storage encryption on. | Clean. |
| INF-2 | Medium | DB client enforces TLS (`ssl`/`ssl_mode=REQUIRED`/`ssl: {rejectUnauthorized: true}`), since §5 requires TLS in transit. | Enforced, or a Platform-provided setting noted. |
| INF-3 | High | DB credentials are app-specific and least-privilege. Defaults like `root` or a shared admin user fail this (§5). | App-scoped user. |

## PLAT — platform-owned items

Nothing in the repo can prove these. Always list them as **Unverified: confirm with Platform/Security/IT**, and never mark them Pass from code. Keep the list short in the report.

- Hosted in the isolated `ai-apps-hosting` account. SCP guardrails active (§4.1)
- ALB/API Gateway IP allowlist reflects intended consumers only. WAF attached (§4.2–4.3)
- ECS Fargate in private subnets, OTel sidecar deployed and emitting (§5, §11)
- RDS: private, KMS-encrypted, TLS enforced, app-scoped credentials in Secrets Manager (§5, §12)
- Cognito app client federated to Google, self-registration **disabled** (§9 step 4)
- InstaSafe ZTNA access for named technical contacts only (§6, §12)
- Jenkins job registered with the coverage gate (§9 step 5). First PR→deploy walkthrough done (§9 step 6)
- Leadership demo done with test data before prod (§3 "Validate the use case")
- Quarterly access reviews (§11)

## §12 go-live checklist mapping

Include this table in every full audit so the reviewer can see go-live readiness at a glance.

| §12 item | Evidence from controls |
|----------|------------------------|
| Repo from standard template, branch protection + CODEOWNERS active | GIT-1, GIT-2, GIT-3 |
| ≥1 successful PR → review → merge → Jenkins deploy | GIT-4, CI-1 (+ Platform) |
| No secrets in repo history | SEC-1, SEC-2, SEC-3 |
| RDS credentials scoped to this app, in Secrets Manager | INF-3, SEC-4, SEC-6 (+ Platform) |
| IP allowlist reflects intended consumers | Platform |
| InstaSafe ZTNA for named contacts only | Platform |
| SSO verified end-to-end; self-signup disabled; RBAC roles tested | AUTH-1..5, RBAC-1..4, TEST-5 |
| OTel sidecar emitting logs/metrics/traces | OBS-1 (+ Platform) |
| Unit tests passing, coverage ≥ threshold | TEST-1, TEST-2 |
| App owner read Part B, did first-deploy walkthrough | Ask the owner |

## Exceptions (§14)

These deviations are allowed **only** with written sign-off from **both** the Platform lead and
Security, logged on the app's intake ticket with a reason and review date: public endpoint without
IP allowlist, direct-to-main push rights, shared/broad IAM role, access outside ZTNA, app-local
login/signup, CloudWatch instead of OTel. Also list non-standard stack/IdP here. If the repo
documents an exception, record it and its review date, and flag it if the review date has passed.
