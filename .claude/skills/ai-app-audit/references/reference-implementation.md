# Reference implementation: `demo-app-python`

Alyve's demo app (`github.com/Immunity-Health/demo-app-python`: Django 5 + React 19/Vite, MySQL
with a SQLite fallback) is the worked example of the SOP's app-level controls. When a finding's fix
is "do what the demo app does", point the owner at the file below. Paths are relative to the repo
root.

Snapshot: commit `84b3b7f` (2026-09). Check the file still exists before citing it.

## Patterns worth copying

| Control | What to copy | Where |
|---|---|---|
| AUTH-1 | SSO-only login UI: no password form. Login buttons link to backend OAuth endpoints. Users provisioned from SSO get `set_unusable_password()`. Copy the **Google** button only. | `frontend/src/pages/LoginPage.tsx`, `backend/accounts/views.py` (`_get_or_create_user`) |
| AUTH-4 | Google OIDC through a maintained library (Authlib, using Google's discovery document, so the library validates signature/issuer/expiry). Rejects accounts without `email_verified`. Copy the **wiring**, then add the domain + group gate the demo lacks (see gaps 1–2). | `backend/accounts/oauth.py` (Google block), `backend/accounts/views.py` (`google_login`, `google_callback`) |
| RBAC-1 | A reusable server-side decorator returning 401 (unauthenticated) / 403 (no permission) for JSON APIs, plus explicit `has_perm` checks per HTTP method inside handlers. Don't copy the `@csrf_exempt` on `customer_api` (gap 5). | `backend/accounts/decorators.py` (`require_permission`), `backend/customers/views.py` |
| RBAC-5 | Permission backend that resolves permissions from roles and direct grants. New users get nothing by default. Copy it **without** also keeping `ModelBackend` enabled (gap 17). | `backend/accounts/backends.py`, `backend/accounts/models.py` |
| RBAC-4 / TEST-5 | Tests proving anonymous → 401, authenticated-without-permission → 403, with-permission → 200. | `backend/accounts/tests.py` |
| RBAC-2 | The UI hides actions based on `/api/auth/me` permissions, and the server enforces the same permission independently. | `frontend/src/pages/CustomersPage.tsx` (`canAddCustomer`) + `backend/customers/views.py` |
| PII-1 / PII-2 | AES-256-GCM field encryption: 32-byte key, random 12-byte nonce per value, nonce stored with the ciphertext. Model properties encrypt on set and decrypt on get, so callers never touch ciphertext. Only `*_encrypted` columns are persisted. | `backend/customers/encryption.py`, `backend/customers/models.py`, `backend/customers/forms.py` |
| TEST-5 | A test that reads the raw DB column and asserts the plaintext isn't in it. | `backend/customers/tests.py` (`test_customer_pii_is_stored_encrypted`) |
| SEC-3 / SEC-6 | Config from env vars, `.env` gitignored, `.env.example` with blank placeholders and comments explaining each variable. | `backend/config/settings.py`, `.gitignore`, `backend/.env.example` |
| OBS-1 (partial) | Switchable log backend: plain stdout for dev, OTLP exporter for hosted envs, with endpoint and service name from the standard `OTEL_*` env vars. | `backend/config/otel_logging.py`, `backend/config/settings.py` (`LOG_BACKEND`) |
| CON-2 / CON-3 | Multi-stage Dockerfile: build tools only in the builder stage, non-root `app` user, `.dockerignore` excludes `.env`/`.git`/SQLite (but add `venv/` and `.env.*`: gap 18). Production server is uvicorn, not `runserver`. | `backend/Dockerfile`, `backend/.dockerignore` |
| GIT-5 / GIT-6 | Single repo holding frontend and backend. MVC-style Django app. One-command local run and test scripts. | `run.sh`, `test.sh`, `CLAUDE.md`, `README.md` |
| DEP-2 | Python deps pinned with `==`. npm lockfile committed. | `backend/requirements.txt`, `frontend/package-lock.json` |

## Known gaps in the demo app. Don't copy these.

Found by auditing the demo app itself with this skill (2026-09-24, commit `84b3b7f`). When an
audited app copied one of these, cite the control, not the demo app. Remove rows here as the demo
app fixes them.

| # | Control | Gap | Where |
|---|---|---|---|
| 1 | AUTH-3 | Any verified Google account gets a user row and a session. No `hd` (company domain) check, no Google Group check. | `backend/accounts/views.py` (`_get_or_create_user`, `google_callback`) |
| 2 | AUTH-2 / AUTH-3 | Zoho is wired in as a second IdP, and its callback doesn't even check `email_verified`. Users are matched by email across IdPs, so a Zoho account registered with a colleague's address logs in as that colleague. | `backend/accounts/oauth.py`, `views.py` (`zoho_*`), `LoginPage.tsx` |
| 3 | RBAC-3 | Roles and permissions live in app DB tables (edited via Django admin), not IdP group claims. | `backend/accounts/models.py`, `backends.py` |
| 4 | AUTH-6 | Django admin mounted at `/admin/`: a username/password login surface. | `backend/config/urls.py` |
| 5 | WEB-4 | `@csrf_exempt` on the session-authenticated `POST /api/customers/`. | `backend/customers/views.py` |
| 6 | SEC-4 / SEC-2 / WEB-5 | Hardcoded `SECRET_KEY` fallback (also in git history). `DEBUG` defaults to true. MySQL user/password fall back to `root`/`root`. | `backend/config/settings.py` |
| 7 | PII-2 | `PII_ENCRYPTION_KEY` falls back to a hash of `SECRET_KEY`, so the key isn't independent and may not differ between test and prod. | `backend/config/settings.py` |
| 8 | PII-1 | `first_name`, `last_name`, `email` stored in plaintext. | `backend/customers/models.py` |
| 9 | PII-3 | API and UI return and show full phone, address, and Aadhaar. No masking. | `customers/views.py` (`customer_api`), `CustomersPage.tsx`, `customer_list.html` |
| 10 | PII-4 | No audit log of who viewed, created, or deleted which customer. | `customers/views.py` |
| 11 | OBS-1 | OTel covers logs only: no traces/metrics, no auto-instrumentation. | `config/otel_logging.py` |
| 12 | INF-2 | MySQL connection doesn't enforce TLS. | `config/settings.py` |
| 13 | CON-1 / CON-4 | Docker Hub base image. No health-check endpoint. | `backend/Dockerfile`, `config/urls.py` |
| 14 | GIT-3 / CI-1 / GIT-4 | No `CODEOWNERS`, no `Jenkinsfile`. Direct commits on `main`. | repo |
| 15 | TEST-3 | Django test runner, not pytest/pytest-cov. `test.sh` runs only the `customers` app, so the `accounts` RBAC tests are skipped. | `test.sh`, `*/tests.py` |
| 16 | DEP-4 / DEP-3 | `openai`/`pydantic` are only used by `examples/`. Authlib 1.6.5 has published advisories (ID-token verification): upgrade. | `backend/requirements.txt` |
| 17 | AUTH-6 / RBAC-3 | `ModelBackend` is enabled, so password auth works and Django's built-in user permissions are a second, hidden way to grant access alongside the RBAC tables. | `backend/config/settings.py` (`AUTHENTICATION_BACKENDS`) |
| 18 | CON-3 / DEP-2 | `.dockerignore` misses `venv/` and `.env.*`. `uvicorn[standard]` is installed unpinned in the Dockerfile. | `backend/.dockerignore`, `backend/Dockerfile` |
| 19 | WEB-6 | JSON API skips `CustomerForm` validation: malformed JSON or a duplicate email → 500, and invalid email/Aadhaar values are accepted. | `backend/customers/views.py` (`customer_api` POST) |
| 20 | GIT-1 / GIT-2 | Repo is public. The `main` ruleset only blocks deletion/force-push, with no required review. A local `git merge` was pushed straight to `main`. | GitHub settings |

## Node.js equivalents

The demo app is Django. For Express/Next.js apps, point fix prompts at these equivalents:

| Control | Node.js approach |
|---|---|
| AUTH-1..4 | `openid-client` (or Cognito Hosted UI + `aws-jwt-verify`) with Google's discovery document. Verify the ID token; require `email_verified`, `hd === "<company domain>"`, and group membership before creating a session. Never `jwt.decode` for auth, always `jwt.verify`/`jose.jwtVerify` with explicit `algorithms`, `issuer`, `audience`. |
| RBAC-1 | `requireAuth` + `requireRole(role)` Express middleware on every router/route (401/403). Next.js: check the session in every route handler/server action, not only in `middleware.ts` matchers. |
| PII-1/2 | Node `crypto.createCipheriv('aes-256-gcm', key32, randomBytes(12))`. Store `iv + authTag + ciphertext` (base64). Key = 32 bytes from `PII_ENCRYPTION_KEY`; fail on startup if it's missing or the wrong length. |
| WEB-1 | `mysql2` placeholders (`pool.query('... WHERE id = ?', [id])`), Prisma/Sequelize/Knex query builders. Never template literals in SQL. |
| WEB-3/5 | `cors({ origin: process.env.ALLOWED_ORIGIN, credentials: true })`, `helmet()`, `app.disable('x-powered-by')`. |
| TEST | Jest + supertest, `jest.mock` for DB/HTTP clients, export `app` separately from `listen()`. |
| OBS-1 | `@opentelemetry/sdk-node` + `@opentelemetry/auto-instrumentations-node`, OTLP exporter to `OTEL_EXPORTER_OTLP_ENDPOINT`. |
