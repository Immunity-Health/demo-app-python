# SOP Audit — {{APP_NAME}}

| | |
|---|---|
| **Audit date** | {{YYYY-MM-DD}} |
| **Repo / commit** | {{origin}} @ `{{short-sha}}` ({{branch}}) |
| **Audit type** | {{Full audit / PR audit of <branch or PR #>}} |
| **SOP** | Shipping AI-Generated Applications at Alyve, v1 (2026-07-22) |
| **Stack** | {{e.g. Django 5.2 + React 19, MySQL}} |
| **Data handled** | {{e.g. PII: phone, address, Aadhaar}} |
| **Previous audit** | {{path + date, or "none"}} |

## Verdict: {{FAIL / CONDITIONAL PASS / PASS}}

{{2–4 plain-English sentences a non-developer app owner can follow: can this go live, what is the
single most important thing to fix, and roughly how much work remains.}}

| Blocker | High | Medium | Low | Unverified (platform) |
|---|---|---|---|---|
| {{n}} | {{n}} | {{n}} | {{n}} | {{n}} |

<!-- PR mode: use two rows instead: "Introduced by this PR" and "Pre-existing". -->

{{Only when something needs action before the normal fix cycle:}}
## Do this now
1. {{Rotate <type of secret> (file:line). Treat it as leaked even after it's removed from code.}}
2. {{Disable <deploy path to prod> / tell Security about <active exposure>.}}

{{If a previous audit exists:}}
**Since last audit:** {{n}} fixed · {{n}} new · {{n}} still open. {{one line on the trend}}

## Findings

<!-- PR mode: full write-ups for everything the PR introduces, plus any pre-existing Blocker. Put
     other pre-existing issues in a "Pre-existing issues" table: ID | Severity | Issue | Where | Fix direction. -->

<!-- One block per finding, ordered Blocker → High → Medium → Low. Keep IDs stable:
     <CONTROL-ID>-<n>, e.g. AUTH-3-1. Reuse the same ID for the same issue in later audits. -->

### {{AUTH-3-1}} · {{Blocker}} · {{Anyone with a Google account can sign in}}
- **SOP:** {{§7 "No signup, anywhere"}}
- **Where:** [{{backend/accounts/views.py:39}}]({{backend/accounts/views.py:39}})
- **What's wrong:** {{plain English: what happens, who could exploit it}}
- **Why it matters:** {{consequence in business terms}}
- **How to fix:** {{concrete technical fix a reviewer would accept}}
- **Fix prompt for your AI tool:**
  > {{A paste-ready instruction the app owner can give Claude/Copilot, specific to this repo's
  > files and framework, that includes "add a test that proves it".}}
  <!-- Non-code findings (GitHub settings, Jenkins, access): replace with "Owner action": who to ask, what to ask for. -->
- **Status vs last audit:** {{New / Still open / Regressed}}

## Endpoint access review

| Method | Path | Handler | Authn | Authz (server-side) | Returns PII | Verdict |
|---|---|---|---|---|---|---|
| {{GET}} | {{/api/customers/}} | {{customers.views.customer_api}} | {{session}} | {{customers.view_customer}} | {{yes, unmasked}} | {{⚠️}} |

## PII inventory

| Field | Where stored | Encrypted at rest | Masked in UI | Access audited |
|---|---|---|---|---|
| {{aadhar_number}} | {{Customer.aadhar_number_encrypted}} | {{✅ AES-256-GCM}} | {{❌}} | {{❌}} |

## Control results

| Area | Pass | Partial | Fail | N/A | Unverified |
|---|---|---|---|---|---|
| SCOPE / SEC / AUTH / RBAC / PII / WEB / DEP / TEST / GIT / CI / CON / OBS / INF | | | | | |

<details><summary>Per-control status (non-Pass rows only)</summary>

| Control | Status | Evidence / note |
|---|---|---|
| SEC-1 | {{Pass}} | {{scanner clean, manual review of settings files}} |

</details>

## §12 go-live checklist

| Item | Status | Notes |
|---|---|---|
| Repo from template, branch protection + CODEOWNERS | {{❌}} | |
| ≥1 PR → review → merge → Jenkins deploy | {{❓ Platform}} | |
| No secrets in repo history | | |
| RDS creds app-scoped, in Secrets Manager | | |
| IP allowlist reflects intended consumers | ❓ Platform | |
| InstaSafe ZTNA for named contacts only | ❓ Platform/IT | |
| SSO end-to-end, self-signup disabled, RBAC roles tested | | |
| OTel sidecar emitting logs/metrics/traces | | |
| Unit tests passing, coverage ≥ threshold | | |
| Owner read Part B, did first-deploy walkthrough | ❓ Ask owner | |

## Exceptions needed (§14)

{{Deviations that can't be fixed now and need written Platform lead + Security sign-off on the
intake ticket, or "None".}}

## What was checked and how

- Scanner: `scan.py {{flags}}`: {{files scanned}}, git history {{scanned / skipped}}, dependency registry check {{online / offline}}
- Tests: `{{command}}` → {{result, coverage %}}
- GitHub settings: {{checked via gh / not verifiable}}
- Not checked / limitations: {{e.g. couldn't run npm audit offline}}

## Things done well

{{2–5 bullets. Acknowledge controls implemented correctly so the owner knows what to keep.}}
