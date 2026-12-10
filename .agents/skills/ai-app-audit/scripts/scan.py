#!/usr/bin/env python3
"""Static evidence collector for the ai-app-audit skill (Alyve "Shipping
AI-Generated Applications" SOP). Standard library only, read-only.

Usage:
    python3 scan.py <target-dir> [--out scan.json] [--online] [--no-history]

Every hit is a *lead* for the auditor to confirm by reading the code, not a
verdict. Secret-looking values are redacted in the output.
"""

import argparse
import datetime
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from collections import Counter, defaultdict
from pathlib import Path

SKIP_DIRS = {
    ".git", "node_modules", "venv", ".venv", "env", "__pycache__", "dist", "build",
    ".next", ".nuxt", ".svelte-kit", "coverage", "htmlcov", ".pytest_cache",
    ".mypy_cache", ".ruff_cache", ".tox", "site-packages", ".idea", ".vscode",
    ".turbo", "vendor", "graphify-out", ".claude", ".agents", ".terraform",
}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Pipfile.lock", "uv.lock"}
TEXT_EXT = {
    ".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".html", ".htm", ".vue", ".svelte",
    ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".conf", ".env", ".txt", ".md",
    ".sh", ".bash", ".zsh", ".bat", ".ps1", ".tf", ".tfvars", ".hcl", ".sql", ".properties",
    ".xml", ".gradle", ".prisma", ".graphql", ".jinja", ".j2", ".ejs", ".hbs",
}
TEXT_NAMES = {"Dockerfile", "Jenkinsfile", "Procfile", "Makefile", "CODEOWNERS", ".env", ".gitignore", ".dockerignore"}
FRONTEND_EXT = {".jsx", ".tsx", ".vue", ".svelte", ".html", ".htm"}
FRONTEND_DIRS = {"frontend", "client", "web", "ui", "public", "static", "components", "pages", "app-ui"}
MAX_FILE_BYTES = 1_000_000
MAX_HITS_PER_RULE = 40

PII_WORDS = (
    r"aadh?aa?r|pan_?(no|number|card)?|ssn|social_security|passport|voter_?id|driving_?licen[cs]e|"
    r"dob|date_?of_?birth|birth_?date|phone|mobile|contact_?no|address|pincode|zip_?code|"
    r"bank|account_?(no|number)|ifsc|upi|card_?(no|number)|cvv|salary|income|"
    r"diagnos\w*|medical|health|prescription|disease|condition|allerg\w*|blood|insurance|policy_?(no|number)|"
    r"gender|religion|caste|email|first_?name|last_?name|full_?name|guardian|nominee"
)

# ---------------------------------------------------------------------------
# Rules: (id, control, severity_hint, title, regex, scope, extra)
#   scope: any | code | backend | frontend | infra | docker | deploy
#   extra: {"also": regex that must also match the line,
#           "path": regex the file path must match, "exclude": path regex to skip,
#           "secret": True -> redact match, "flags": re flags}
# ---------------------------------------------------------------------------
R = []


def rule(rid, control, sev, title, pattern, scope="code", **extra):
    flags = extra.pop("flags", 0)
    R.append({
        "id": rid, "control": control, "severity_hint": sev, "title": title,
        "re": re.compile(pattern, flags), "scope": scope,
        "also": re.compile(extra["also"], re.I) if "also" in extra else None,
        "path": re.compile(extra["path"], re.I) if "path" in extra else None,
        "exclude": re.compile(extra["exclude"], re.I) if "exclude" in extra else None,
        "secret": extra.get("secret", False),
    })


# Secrets (SOP §3, §5 Secrets, §8 stage 3, §12, Part B)
rule("SEC-AWS-KEY", "SEC-1", "Blocker", "AWS access key id", r"\b(AKIA|ASIA)[0-9A-Z]{16}\b", "any", secret=True)
rule("SEC-AWS-SECRET", "SEC-1", "Blocker", "AWS secret access key", r"(?i)aws_secret_access_key\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}", "any", secret=True)
rule("SEC-PRIVATE-KEY", "SEC-1", "Blocker", "Private key material", r"-----BEGIN (RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY", "any", secret=True)
rule("SEC-GITHUB-TOKEN", "SEC-1", "Blocker", "GitHub token", r"\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}\b|github_pat_[A-Za-z0-9_]{50,}", "any", secret=True)
rule("SEC-SLACK-TOKEN", "SEC-1", "Blocker", "Slack token/webhook", r"xox[baprs]-[A-Za-z0-9-]{10,}|hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]+", "any", secret=True)
rule("SEC-GOOGLE-KEY", "SEC-1", "Blocker", "Google API key", r"AIza[0-9A-Za-z\-_]{35}", "any", secret=True)
rule("SEC-GOOGLE-OAUTH", "SEC-1", "Blocker", "Google OAuth client secret", r"GOCSPX-[A-Za-z0-9_\-]{20,}", "any", secret=True)
rule("SEC-LLM-KEY", "SEC-1", "Blocker", "LLM provider API key (OpenAI/Anthropic/etc.)", r"\bsk-(ant-|proj-|live-)?[A-Za-z0-9_\-]{24,}", "any", secret=True)
rule("SEC-STRIPE", "SEC-1", "Blocker", "Stripe live key", r"\b[sr]k_live_[0-9a-zA-Z]{20,}", "any", secret=True)
rule("SEC-JWT", "SEC-1", "High", "Hardcoded JWT", r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}", "any", secret=True)
rule("SEC-DJANGO-KEY", "SEC-4", "High", "Hardcoded Django SECRET_KEY", r"django-insecure-[^\"'\s]{10,}", "any", secret=True)
rule("SEC-CONN-STRING", "SEC-1", "Blocker", "Connection string with inline password",
     r"\b(mysql|mysql\+\w+|postgres|postgresql|mongodb(\+srv)?|redis|amqp|mssql)://[^:\s/\"'@]+:(?!\$\{|<|password@|pass@|\*+@)[^@\s\"']+@", "any", secret=True)
rule("SEC-GENERIC", "SEC-1", "High", "Literal assigned to a secret-looking name",
     r"(?i)\b[\w-]*(password|passwd|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key)[\w-]*[\"']?\s*[:=]\s*[\"'](?!\$\{|<|your|change|example|xxx|\*\*\*|placeholder|dummy|test|fake|none|null)[^\"'\s]{8,}[\"']",
     "any", secret=True)
rule("SEC-INSECURE-DEFAULT", "SEC-4", "High", "Secret/credential env var with a hardcoded fallback",
     r"(getenv|environ\.get|config)\(\s*[\"'][A-Z0-9_]*(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE|_KEY|_USER)[A-Z0-9_]*[\"']\s*,\s*[\"'][^\"']+[\"']"
     r"|process\.env\.[A-Z0-9_]*(SECRET|PASSWORD|TOKEN|_KEY|_USER)[A-Z0-9_]*\s*(\|\||\?\?)\s*[\"'][^\"']+[\"']", "code")

rule("SEC-ENV-VALUE", "SEC-3", "Blocker", "Secret-looking value in a git-tracked .env file",
     r"^\s*(export\s+)?[A-Z0-9_]*(SECRET|PASSWORD|PASSWD|TOKEN|API_KEY|PRIVATE_KEY|ACCESS_KEY|CLIENT_SECRET|DATABASE_URL|_KEY)[A-Z0-9_]*\s*=\s*[\"']?[^\s\"'#]{4,}", "envfile")

# Authentication (SOP §6-7, Part B)
rule("AUTH-PASSWORD-INPUT", "AUTH-1", "Blocker", "Password input field in UI", r"type\s*=\s*\{?[\"']password[\"']", "frontend")
rule("AUTH-SIGNUP-ROUTE", "AUTH-1", "Blocker", "Signup/register/password-reset route or link",
     r"[\"'/`](signup|sign-up|sign_up|register|registration|create-account|create_account|forgot-password|reset-password|password-reset)[\"'/`]", "code")
rule("AUTH-LOCAL-PASSWORD", "AUTH-1", "Blocker", "Local password hashing/login primitives",
     r"\b(set_password|make_password|check_password|UserCreationForm|AuthenticationForm|LoginView|passlib|generate_password_hash|check_password_hash|passport-local|LocalStrategy|hashpw|bcryptjs?|argon2)\b", "code")
rule("AUTH-DJANGO-ADMIN", "AUTH-6", "High", "Django admin mounted (username/password login surface)", r"admin\.site\.urls", "backend")
rule("AUTH-MODELBACKEND", "AUTH-6", "High", "Django password auth backend enabled (ModelBackend: password login + 2nd permission path)",
     r"django\.contrib\.auth\.backends\.ModelBackend", "backend")
rule("AUTH-NONSTANDARD-IDP", "AUTH-2", "High", "Non-Google identity provider wired in",
     r"(?i)\b(zoho|github|facebook|twitter|linkedin|microsoft|azure[_-]?ad|auth0|okta|keycloak|firebase|clerk|supabase|cognito)\b",
     "code", also=r"oauth|oidc|login|sso|provider|authorize|client_id|strategy|signin|register\(")
rule("AUTH-BACKDOOR", "AUTH-5", "Blocker", "Possible auth bypass / backdoor",
     r"(?i)(DISABLE_AUTH|SKIP_AUTH|AUTH_DISABLED|BYPASS_AUTH|NO_AUTH|DEV_LOGIN|FAKE_LOGIN|MOCK_AUTH|master[_-]?password|backdoor)"
     r"|is_superuser\s*=\s*True|is_staff\s*=\s*True"
     r"|(email|username|user)\s*(==|===|in)\s*\[?\s*[\"'][^\"']+@[^\"']+[\"']"
     r"|\b(password|passwd|pwd)\s*(==|===)\s*[\"'][^\"']+[\"']", "code")
rule("AUTH-ADMIN-COMPARE", "AUTH-5", "High", "Hardcoded 'admin' identity comparison on the server",
     r"(user(name)?|email|login)\s*(==|===)\s*[\"']admin[\"']", "backend", flags=re.I)
rule("AUTH-JWT-NO-VERIFY", "AUTH-4", "Blocker", "JWT decoded without signature verification",
     r"jwt\.decode\(|jwtDecode\(|jwt_decode\(", "backend", path=r"\.(m|c)?[jt]sx?$")
rule("AUTH-JWT-NO-VERIFY-PY", "AUTH-4", "Blocker", "JWT verification disabled",
     r"verify_signature[\"']?\s*:\s*False|verify\s*=\s*False[^\n]*jwt|jwt[^\n]*verify\s*=\s*False|algorithms\s*=\s*\[\s*[\"']none", "backend")
rule("AUTH-AUTOPROVISION", "AUTH-3", "High", "User auto-created on first login (check domain + group gate)",
     r"get_or_create\(|findOrCreate|findOneAndUpdate\([^)]*upsert|\.upsert\(|create_user\(", "backend",
     path=r"auth|account|login|oauth|sso|user", exclude=r"(^|/)migrations/|(^|/)tests?(/|\.py$)|test_|\.(test|spec)\.")
rule("AUTH-DOMAIN-GATE", "AUTH-3", "Info", "Company-domain / hosted-domain restriction (presence is good)",
     r"(?i)\bhd\b|hosted_?domain|allowed_?domains?|workspace_?domain|endswith\(\s*[\"']@", "backend")
rule("AUTH-GROUP-CLAIM", "RBAC-3", "Info", "IdP group/role claim usage (presence is good)",
     r"(?i)cognito:groups|\bgroups\b.*(claim|token|userinfo)|admin\.directory|directory_v1|groups\.google|googleapis\.com/admin", "backend")

# Authorization / web security (SOP §7, §10, Part B)
rule("WEB-CSRF-EXEMPT", "WEB-4", "High", "CSRF protection disabled",
     r"csrf_exempt|@csrf\.exempt|csrf\s*:\s*false|WTF_CSRF_ENABLED\s*=\s*False|CSRF_ENABLED\s*=\s*False", "backend")
rule("RBAC-ALLOWANY", "RBAC-1", "High", "Endpoint explicitly open (AllowAny / empty permission classes)",
     r"AllowAny|permission_classes\s*=\s*[\[\(]\s*[\]\)]|authentication_classes\s*=\s*[\[\(]\s*[\]\)]", "backend")
rule("RBAC-CLIENT-CHECK", "RBAC-2", "Info", "Client-side role/permission check (needs server-side twin)",
     r"(permissions|roles?|perms)\s*\??\.\s*(includes|indexOf|has|some)\(|\brole\s*===?\s*[\"']|\bisAdmin\b|\bcanEdit\b|\bcanDelete\b|\bcanAdd\w*\b", "frontend")
rule("WEB-SQL-CONCAT", "WEB-1", "Blocker", "SQL built by string formatting/concatenation",
     r"\.(execute|executemany|raw|extra)\(\s*(f[\"']|[\"'][^\"']*[\"']\s*(%|\+|\.format))"
     r"|\.(execute|query)\(\s*[\"'`][^\"'`]*(SELECT|INSERT|UPDATE|DELETE)[^\"'`]*[\"'`]\s*\+"
     r"|\.(query|execute|raw)\(\s*`[^`]*\$\{"
     r"|\$queryRawUnsafe|\$executeRawUnsafe|sequelize\.literal\(|knex\.raw\(\s*`[^`]*\$\{"
     r"|text\(\s*f[\"']", "backend", flags=re.I)
rule("WEB-EVAL", "WEB-2", "Blocker", "Dynamic code execution / unsafe deserialization / shell",
     r"(?<![\.\w])(eval|exec)\(|new Function\(|pickle\.loads?\(|yaml\.load\((?![^)]*SafeLoader)|shell\s*=\s*True|os\.system\(|os\.popen\(|child_process|vm\.runIn\w+\(|marshal\.loads\(",
     "backend")
rule("WEB-CORS", "WEB-3", "High", "Overly permissive CORS",
     r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|CORS_ORIGIN_ALLOW_ALL\s*=\s*True|allow_origins\s*=\s*\[\s*[\"']\*[\"']"
     r"|Access-Control-Allow-Origin[\"']?\s*[,:]\s*[\"']\*|origin\s*:\s*([\"']\*[\"']|true)\b|\bcors\(\s*\)|\bCORS\(\s*app\s*\)", "backend")
rule("WEB-DEBUG", "WEB-5", "High", "Debug mode on (or on by default)",
     r"^\s*DEBUG\s*=\s*True\b|(getenv|environ\.get)\(\s*[\"'][A-Z_]*DEBUG[\"']\s*,\s*[\"'](true|1|yes|on)[\"']|app\.run\([^)]*debug\s*=\s*True", "backend", flags=re.I)
rule("WEB-ALLOWED-HOSTS", "WEB-5", "Medium", "ALLOWED_HOSTS wildcard", r"ALLOWED_HOSTS\s*=\s*\[\s*[\"']\*[\"']", "backend")
rule("WEB-XSS", "WEB-7", "High", "Raw HTML rendering (XSS risk)",
     r"dangerouslySetInnerHTML|\|\s*safe\b|mark_safe\(|\.innerHTML\s*=|v-html|autoescape\s+off|\{\{\{", "code")
rule("WEB-OPEN-REDIRECT", "WEB-8", "Medium", "Redirect target taken from request",
     r"redirect\(\s*request\.(GET|args|query_params|POST)|res\.redirect\(\s*req\.(query|body|params)", "backend")
rule("WEB-INSECURE-COOKIE", "AUTH-7", "Medium", "Cookie security flag disabled",
     r"SESSION_COOKIE_SECURE\s*=\s*False|CSRF_COOKIE_SECURE\s*=\s*False|SESSION_COOKIE_HTTPONLY\s*=\s*False|httpOnly\s*:\s*false", "backend")
rule("WEB-TLS-VERIFY-OFF", "WEB-9", "High", "TLS certificate verification disabled",
     r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|CERT_NONE", "code")
rule("WEB-UNGUARDED-JSON", "WEB-6", "Medium", "Request body parsed without validation/error handling (check)",
     r"json\.loads\(\s*request\.body|JSON\.parse\(\s*req\.body", "backend")

# PII (SOP §3)
rule("PII-WEAK-CRYPTO", "PII-2", "High", "Weak / non-AES-256 crypto for data protection",
     r"MODE_ECB|createCipher\(|\bDES3?\b|\bRC4\b|hashlib\.md5|\bFernet\b|aes-128|AES128|\bmd5\(", "backend")
rule("PII-STATIC-IV", "PII-2", "High", "Static IV/nonce", r"\b(iv|nonce)\s*=\s*b?[\"'][^\"']+[\"']|Buffer\.alloc\(\s*(12|16)\s*\)", "backend", flags=re.I)
rule("PII-KEY-DERIVED-FROM-APP-SECRET", "PII-2", "High", "Encryption key derived from app SECRET_KEY",
     r"(ENCRYPT|PII|FIELD|DATA)\w*KEY\w*\s*=.*SECRET_KEY", "backend", flags=re.I)
rule("PII-IN-LOGS", "PII-5", "High", "PII/secret-looking value passed to a log/print call",
     r"(print\(|console\.(log|info|debug|warn|error)\(|(log|logger|logging|_log|_logger|getLogger\([^)]*\))\.(info|debug|warning|warn|error|exception|critical)\()[^\n]*\b(" + PII_WORDS + r"|password|token|secret)\b",
     "code", flags=re.I)
rule("PII-TO-LLM", "PII-5", "High", "Record fields interpolated into an LLM prompt (check what data leaves)",
     r"(content|prompt|messages?|input|system)\s*[:=][^\n]*(\$\{|\{[a-z_.]+\}|%s|\+\s*\w)[^\n]*\b(" + PII_WORDS + r"|notes?|name|patient|customer|record|row)\b",
     "backend", flags=re.I)
rule("PII-BULK-EXPORT", "PII-7", "Medium", "Bulk export/download of records (check authz, masking, audit)",
     r"csv\.writer|DictWriter|text/csv|to_csv\(|Content-Disposition|openpyxl|xlsxwriter|json2csv|papaparse\.unparse|exceljs", "backend")
rule("PII-MASK", "PII-3", "Info", "Masking helper (presence is good)",
     r"(?i)\bmask\w*\(|\bredact\w*\(|\*{4,}|X{4,}|slice\(\s*-4\s*\)|\[-4:\]", "code")
rule("PII-AUDIT-LOG", "PII-4", "Info", "Audit-log code (presence is good)", r"(?i)\baudit", "backend")

# Observability (SOP §3, §11)
rule("OBS-CLOUDWATCH", "OBS-2", "High", "CloudWatch used for app monitoring (SOP: OTel only)",
     r"watchtower|boto3\.client\(\s*[\"'](logs|cloudwatch)[\"']|aws-embedded-metrics|@aws-sdk/client-cloudwatch|CloudWatchLogs|aws_cloudwatch_log", "code")
rule("OBS-OTEL", "OBS-1", "Info", "OpenTelemetry usage (presence is good)", r"opentelemetry|@opentelemetry/", "code")
rule("OBS-HEALTH", "CON-4", "Info", "Health-check route (presence is good)", r"[\"'/`](health|healthz|healthcheck|ready|readyz|livez|ping)[\"'/`]", "backend")

# Scope / production isolation (SOP §2, §3)
rule("SCOPE-PROD-REF", "SCOPE-2", "Blocker", "Reference to production / AWS resource",
     r"\.rds\.amazonaws\.com|arn:aws:[a-z0-9-]+:[a-z0-9-]*:\d{12}|\bprod(uction)?[-_.](db|database|mysql|rds|bucket|s3|api)\b|s3://", "any", flags=re.I)

# Deployment path (SOP §8, §10, Part B)
rule("CI-ALT-DEPLOY", "CI-4", "High", "Deploy command outside Jenkins (direct-to-cloud path)",
     r"\baws\s+(ecs|s3\s+(cp|sync)|lambda|elasticbeanstalk|cloudformation|deploy)\b|\beb\s+deploy|\bvercel\b\s+(--prod|deploy)|netlify\s+deploy|\bfly\s+deploy|git\s+push\s+heroku|gcloud\s+(app|run)\s+deploy|kubectl\s+apply|serverless\s+deploy|cdk\s+deploy|terraform\s+apply",
     "deploy")

# Infrastructure-as-code (SOP §4, §5, §11)
rule("INF-OPEN-INGRESS", "INF-1", "Blocker", "0.0.0.0/0 or ::/0 rule", r"0\.0\.0\.0/0|::/0", "infra")
rule("INF-PUBLIC-IP", "INF-1", "Blocker", "Public IP on compute", r"associate_public_ip_address\s*=\s*true|AssociatePublicIpAddress[\"']?\s*:\s*[\"']?true|assign_?public_?ip[\"']?\s*[:=]\s*[\"']?(ENABLED|true)|map_public_ip_on_launch\s*=\s*true", "infra", flags=re.I)
rule("INF-PUBLIC-DB", "INF-1", "Blocker", "Publicly accessible database", r"publicly_accessible\s*=\s*true|PubliclyAccessible[\"']?\s*:\s*[\"']?true", "infra", flags=re.I)
rule("INF-IAM-USER", "INF-1", "Blocker", "IAM user / access key resource", r"aws_iam_user\b|aws_iam_access_key|AWS::IAM::User|AWS::IAM::AccessKey", "infra")
rule("INF-PUBLIC-S3", "INF-1", "Blocker", "Public S3 bucket", r"public-read|PublicRead|block_public_acls\s*=\s*false|BlockPublicAcls[\"']?\s*:\s*false", "infra", flags=re.I)
rule("INF-UNENCRYPTED", "INF-1", "High", "Storage encryption disabled", r"storage_encrypted\s*=\s*false|StorageEncrypted[\"']?\s*:\s*[\"']?false|encrypted\s*=\s*false", "infra", flags=re.I)
rule("INF-AUDIT-DISABLE", "INF-1", "Blocker", "Disables CloudTrail/GuardDuty/Config", r"enable_logging\s*=\s*false|StopLogging|DeleteDetector|DeleteConfigurationRecorder", "infra")

# Container (SOP §5)
rule("CON-ENV-SECRET", "SEC-5", "Blocker", "Secret baked into image via ENV/ARG",
     r"^\s*(ENV|ARG)\s+\w*(SECRET|PASSWORD|TOKEN|API_KEY|PRIVATE_KEY)\w*[= ]\s*\S+", "docker", flags=re.I)
rule("CON-UNPINNED-INSTALL", "DEP-2", "Medium", "Package installed in Dockerfile without a pinned version",
     r"(pip3?\s+install|npm\s+(i|install)\s+-g)\s[^\n]*?[\"' ](?!-)[A-Za-z][\w.\-]*(\[[^\]]*\])?[\"']?(\s|$)(?![^\n]*==)", "docker", flags=re.I)
rule("CON-ADD-URL", "CON-1", "Medium", "ADD from remote URL", r"^\s*ADD\s+https?://", "docker", flags=re.I)

LLM_PACKAGES = {
    "openai", "anthropic", "litellm", "langchain", "langchain-openai", "langchain-anthropic", "langchain-core",
    "google-generativeai", "google-genai", "cohere", "mistralai", "groq", "together", "replicate",
    "@anthropic-ai/sdk", "@google/generative-ai", "@google/genai", "ai", "@ai-sdk/openai", "llamaindex", "llama-index",
}
OTEL_INSTRUMENTATION_HINTS = ("opentelemetry-instrumentation", "@opentelemetry/auto-instrumentations", "@opentelemetry/instrumentation")
FRAMEWORKS = {
    "django": "Django", "flask": "Flask", "fastapi": "FastAPI", "starlette": "Starlette",
    "express": "Express", "next": "Next.js", "react": "React", "vue": "Vue", "@nestjs/core": "NestJS",
    "koa": "Koa", "fastify": "Fastify", "@hapi/hapi": "hapi", "svelte": "Svelte", "@remix-run/node": "Remix",
    "streamlit": "Streamlit", "gradio": "Gradio",
}
DB_DRIVERS = {
    "mysqlclient": "mysql", "pymysql": "mysql", "mysql-connector-python": "mysql", "aiomysql": "mysql",
    "mysql": "mysql", "mysql2": "mysql", "psycopg2": "postgres", "psycopg2-binary": "postgres",
    "psycopg": "postgres", "asyncpg": "postgres", "pg": "postgres", "pymongo": "mongodb", "motor": "mongodb",
    "mongoose": "mongodb", "mongodb": "mongodb", "sqlite3": "sqlite", "better-sqlite3": "sqlite",
    "redis": "redis", "supabase": "supabase", "firebase-admin": "firebase", "firebase": "firebase",
    "@prisma/client": "prisma", "sqlalchemy": "sqlalchemy", "sequelize": "sequelize", "typeorm": "typeorm",
    "boto3": "aws-sdk", "@aws-sdk/client-s3": "aws-s3",
}


# ---------------------------------------------------------------------------
def run(cmd, cwd, timeout=60):
    try:
        p = subprocess.run(cmd, cwd=cwd, capture_output=True, text=True, timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except (OSError, subprocess.TimeoutExpired) as e:
        return 1, "", str(e)


def iter_files(root):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.endswith(".egg-info")]
        for name in filenames:
            p = Path(dirpath) / name
            if name in TEXT_NAMES or name.startswith("Dockerfile") or name.startswith(".env") or p.suffix.lower() in TEXT_EXT:
                try:
                    if p.stat().st_size <= MAX_FILE_BYTES:
                        yield p
                except OSError:
                    pass


def classify(rel):
    parts = set(Path(rel).parts[:-1])
    name = Path(rel).name
    ext = Path(rel).suffix.lower()
    kinds = set()
    if re.match(r"^\.env(\.[\w-]+)?$", name) and not re.search(r"\.(example|sample|template|dist|defaults)$", name):
        kinds.add("envfile")
    if name.startswith("Dockerfile") or name.endswith(".dockerfile"):
        kinds.add("docker")
    if ext in {".tf", ".tfvars", ".hcl"} or "cdk" in parts or "infra" in parts or "terraform" in parts or "cloudformation" in parts:
        kinds.add("infra")
    if ext in {".yaml", ".yml", ".json"} and ("template" in name.lower() or "cfn" in name.lower() or "serverless" in name.lower()):
        kinds.add("infra")
    if ext in {".sh", ".bash", ".zsh", ".bat", ".ps1"} or name in {"Makefile", "Jenkinsfile", "Procfile", "package.json"} or ".github" in parts:
        kinds.add("deploy")
    if ext in FRONTEND_EXT or parts & FRONTEND_DIRS:
        kinds.add("frontend")
    elif ext in {".py", ".js", ".ts", ".mjs", ".cjs"}:
        kinds.add("backend")
    if ext in {".py", ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".vue", ".svelte", ".html", ".htm", ".jinja", ".j2", ".ejs", ".hbs"}:
        kinds.add("code")
    return kinds


def is_test_path(rel):
    r = rel.lower()
    return bool(re.search(r"(^|/)(tests?|__tests__|spec|e2e|fixtures?)/|(^|/)test_[^/]*$|_test\.\w+$|\.(test|spec)\.\w+$|(^|/)tests\.py$|conftest\.py$", r))


def is_doc_path(rel):
    r = rel.lower()
    return r.endswith(".md") or r.endswith(".txt") or "/docs/" in f"/{r}" or r.endswith(".example") or ".env.example" in r or "/examples/" in f"/{r}"


def redact(text, m):
    s = m.group(0)
    shown = s[:6] + f"…[redacted {len(s)} chars]"
    return text.replace(s, shown)


def scope_ok(scope, kinds):
    if scope == "any":
        return True
    return scope in kinds


def scan_patterns(root, files, tracked=None):
    hits = defaultdict(list)
    counts = Counter()
    for p in files:
        rel = str(p.relative_to(root))
        if p.name in LOCKFILES:
            continue
        kinds = classify(rel)
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        in_test, in_doc = is_test_path(rel), is_doc_path(rel)
        is_env = "envfile" in kinds
        if is_env and tracked is not None and rel not in tracked:
            continue  # untracked local .env files are expected (SOP §3); never read their values
        for ln, line in enumerate(lines, 1):
            if len(line) > 2000:
                line = line[:2000]
            secret_matched = False
            stripped = line.lstrip()
            is_import = bool(re.match(r"(from\s+\S+\s+import\s|import\s|const\s+\{?[\w\s,]+\}?\s*=\s*require\()", stripped))
            is_comment = stripped.startswith(("#", "//", "/*", "*", "<!--"))
            for r in R:
                if (is_import or is_comment) and not r["secret"] and r["severity_hint"] != "Info" and r["scope"] != "envfile":
                    continue
                if not scope_ok(r["scope"], kinds):
                    continue
                if r["path"] and not r["path"].search(rel):
                    continue
                if r["exclude"] and r["exclude"].search(rel):
                    continue
                m = r["re"].search(line)
                if not m or (r["also"] and not r["also"].search(line)):
                    continue
                if r["secret"]:
                    if secret_matched and r["id"] == "SEC-GENERIC":
                        continue  # already reported by a more specific secret rule
                    secret_matched = True
                counts[r["id"]] += 1
                if len(hits[r["id"]]) >= MAX_HITS_PER_RULE:
                    continue
                snippet = line.strip()
                if is_env:
                    snippet = re.sub(r"=.*$", "=<redacted>", snippet)
                elif r["secret"]:
                    snippet = redact(snippet, m)
                hits[r["id"]].append({
                    "file": rel, "line": ln, "snippet": snippet[:200],
                    "in_test": in_test, "in_docs_or_example": in_doc,
                })
    out = []
    for r in R:
        if r["id"] in hits:
            out.append({
                "rule": r["id"], "control": r["control"], "severity_hint": r["severity_hint"],
                "title": r["title"], "count": counts[r["id"]], "hits": hits[r["id"]],
            })
    return out


# ---------------------------------------------------------------------------
ROUTE_RES = [
    ("django", re.compile(r"\b(re_)?path\(\s*r?[\"']([^\"']*)[\"']\s*,\s*([\w\.]+(\.as_view\(\))?|include\([^)]*\))")),
    ("flask", re.compile(r"@\w+\.route\(\s*[\"']([^\"']+)[\"'](.*)\)")),
    ("fastapi/flask2", re.compile(r"@\w+\.(get|post|put|patch|delete|api_route)\(\s*[\"']([^\"']+)[\"']")),
    ("express", re.compile(r"\b(app|router|server)\.(get|post|put|patch|delete|all|use)\(\s*[\"'`]([^\"'`]+)[\"'`]")),
    ("nextjs-api", None),
]


def find_routes(root, files):
    routes = []
    for p in files:
        rel = str(p.relative_to(root))
        if p.suffix.lower() not in {".py", ".js", ".ts", ".mjs", ".cjs"} or is_test_path(rel) or "frontend" in classify(rel):
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for ln, line in enumerate(lines, 1):
            for kind, rx in ROUTE_RES:
                if rx and rx.search(line):
                    routes.append({"framework": kind, "file": rel, "line": ln, "snippet": line.strip()[:200]})
                    break
    # Next.js / file-based API routes
    for p in files:
        rel = str(p.relative_to(root))
        if re.search(r"(^|/)(pages/api|app/api)/.*\.(js|ts)$", rel) or re.search(r"(^|/)app/api/.*/route\.(js|ts)$", rel):
            routes.append({"framework": "nextjs-api", "file": rel, "line": 1, "snippet": "(file-based API route)"})
    return routes


AUTH_SIGNAL = re.compile(
    r"login_required|permission_required|require_permission|requires?_role|has_perm|is_authenticated|IsAuthenticated|"
    r"permission_classes|user_passes_test|staff_member_required|jwt_required|auth_required|login_manager|current_user|"
    r"Depends\([^)]*(user|auth|token|verify)|Security\(|requireAuth|requireRole|ensureAuth|isAuthenticated|isLoggedIn|"
    r"passport\.authenticate|verifyToken|\bauthenticate\(|\bauthorize\(|\bprotect\w*\(|checkJwt|withAuth|getServerSession|auth\(\)",
    re.I)


def _python_handler_block(py_index, func):
    """Return decorator lines + first ~60 body lines of `def func(`, searching all python files."""
    for rel, lines in py_index.items():
        for i, line in enumerate(lines):
            if re.match(rf"\s*(async\s+)?def\s+{re.escape(func)}\s*\(", line) or re.match(rf"\s*class\s+{re.escape(func)}\b", line):
                start = i
                while start > 0 and lines[start - 1].lstrip().startswith("@"):
                    start -= 1
                end = i + 1
                while end < len(lines) and end < i + 60 and not re.match(r"(def|class|async def)\s", lines[end]):
                    end += 1
                return rel, i + 1, "\n".join(lines[start:end])
    return None, None, None


def annotate_route_auth(root, files, routes):
    py_index = {}
    for p in files:
        if p.suffix == ".py" and not is_test_path(str(p.relative_to(root))):
            try:
                py_index[str(p.relative_to(root))] = p.read_text(encoding="utf-8", errors="ignore").splitlines()
            except OSError:
                pass
    global_mw = {}
    for r in routes:
        if r["framework"] == "express" and re.search(r"\.use\(", r["snippet"]) and AUTH_SIGNAL.search(r["snippet"]):
            global_mw.setdefault(r["file"], []).append(r["line"])
    for r in routes:
        snip = r["snippet"]
        if r["framework"] == "django":
            m = re.search(r"path\(\s*r?[\"'][^\"']*[\"']\s*,\s*([\w\.]+)", snip)
            target = m.group(1) if m else ""
            if target.startswith("admin.site"):
                r["auth_signal"] = "django-admin (password login)"
                continue
            if "include(" in snip or target.endswith("urls"):
                r["auth_signal"] = "n/a (include)"
                continue
            func = target.split(".")[-1].replace("as_view", "") if target else ""
            rel, ln, block = _python_handler_block(py_index, func) if func else (None, None, None)
            if block is None:
                r["auth_signal"] = "unknown (handler not found)"
            else:
                r["handler"] = f"{rel}:{ln}"
                r["auth_signal"] = "found" if AUTH_SIGNAL.search(block) else "NONE FOUND"
        elif r["framework"] in ("flask", "fastapi/flask2"):
            lines = py_index.get(r["file"], [])
            i = r["line"] - 1
            block = "\n".join(lines[max(0, i - 5): i + 40])
            r["auth_signal"] = "found" if AUTH_SIGNAL.search(block) else "NONE FOUND"
        elif r["framework"] == "express":
            if re.search(r"\.use\(", snip):
                r["auth_signal"] = "middleware"
                continue
            if AUTH_SIGNAL.search(snip):
                r["auth_signal"] = "found"
            elif any(l < r["line"] for l in global_mw.get(r["file"], [])):
                r["auth_signal"] = "found (app/router-level middleware)"
            else:
                r["auth_signal"] = "NONE FOUND"
        else:
            r["auth_signal"] = "unknown"
    return routes


def find_pii_fields(root, files):
    decl = re.compile(r"^\s*[\"']?(?P<name>\w*(" + PII_WORDS + r")\w*|name)[\"']?\s*[:=]\s*(?P<rhs>.*)$", re.I)
    ddl = re.compile(r"^\s*[`\"]?(?P<name>\w*(" + PII_WORDS + r")\w*|name)[`\"]?\s+(?P<rhs>(VARCHAR|CHAR|TEXT|MEDIUMTEXT|LONGTEXT|TINYTEXT|INT|BIGINT|DATE|DATETIME|BLOB|JSON|NVARCHAR|STRING)\b.*)$", re.I)
    model_path = re.compile(r"model|schema|entit|prisma|migration|\.sql$|types?/", re.I)
    out = []
    for p in files:
        rel = str(p.relative_to(root))
        if not model_path.search(rel) or is_test_path(rel):
            continue
        try:
            lines = p.read_text(encoding="utf-8", errors="ignore").splitlines()
        except OSError:
            continue
        for ln, line in enumerate(lines, 1):
            m = decl.match(line) or ddl.match(line)
            if not m:
                continue
            rhs = m.group("rhs")
            # Only keep things that look like field/column declarations
            if not re.search(r"models\.\w+|Column\(|mapped_column|db\.Column|Field\(|DataTypes|Sequelize\.|String|Text|VARCHAR|varchar|type\s*:|\bstr\b|string|number|Mapped\[", rhs + line):
                continue
            name = m.group("name")
            out.append({
                "field": name, "file": rel, "line": ln, "snippet": line.strip()[:160],
                "looks_encrypted": bool(re.search(r"encrypt|cipher|enc_|_enc\b|Encrypted", line)),
                "kind": "frontend-type (not storage)" if ("frontend" in classify(rel) or re.search(r"\.d\.ts$|(^|/)types?/", rel)) else "storage/model",
            })
    return out


# ---------------------------------------------------------------------------
def parse_requirements(path):
    deps = []
    for raw in path.read_text(encoding="utf-8", errors="ignore").splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line or line.startswith(("-", "git+", "http")):
            if line.startswith(("git+", "http")):
                deps.append({"name": line, "spec": "", "pinned": False, "source": "url"})
            continue
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", line)
        if m:
            spec = m.group(3).strip()
            deps.append({"name": m.group(1).lower(), "spec": spec, "pinned": spec.startswith("=="), "source": "registry"})
    return deps


def parse_pyproject(path):
    try:
        import tomllib
    except ImportError:
        return []
    try:
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return []
    deps = []
    for d in data.get("project", {}).get("dependencies", []) or []:
        m = re.match(r"^([A-Za-z0-9_.\-]+)(\[[^\]]*\])?\s*(.*)$", d)
        if m:
            spec = m.group(3).strip()
            deps.append({"name": m.group(1).lower(), "spec": spec, "pinned": spec.startswith("=="), "source": "registry"})
    for name, spec in (data.get("tool", {}).get("poetry", {}).get("dependencies", {}) or {}).items():
        if name.lower() == "python":
            continue
        s = spec if isinstance(spec, str) else json.dumps(spec)
        deps.append({"name": name.lower(), "spec": s, "pinned": bool(re.match(r"^\d", s)), "source": "registry"})
    return deps


def parse_package_json(path):
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return [], {}
    deps = []
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        for name, spec in (data.get(section) or {}).items():
            src = "registry"
            if re.match(r"^(git|github:|http|file:|link:)", str(spec)):
                src = "url"
            deps.append({
                "name": name, "spec": spec, "dev": section != "dependencies", "source": src,
                "pinned": bool(re.match(r"^\d", str(spec))), "loose": spec in ("*", "latest", "") or str(spec).startswith(">"),
            })
    return deps, data.get("scripts") or {}


def registry_lookup(eco, name):
    try:
        if eco == "pypi":
            url = f"https://pypi.org/pypi/{name}/json"
        else:
            url = "https://registry.npmjs.org/" + name.replace("/", "%2F")
        req = urllib.request.Request(url, headers={"User-Agent": "ai-app-audit-scanner", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=10) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        if eco == "pypi":
            times = [f["upload_time"] for files in data.get("releases", {}).values() for f in files if f.get("upload_time")]
            info = data.get("info", {})
            return {"exists": True, "first_release": min(times)[:10] if times else None,
                    "latest": info.get("version"), "summary": (info.get("summary") or "")[:120]}
        return {"exists": True, "first_release": (data.get("time", {}).get("created") or "")[:10] or None,
                "latest": data.get("dist-tags", {}).get("latest"), "summary": (data.get("description") or "")[:120]}
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return {"exists": False}
        return {"exists": None, "error": f"HTTP {e.code}"}
    except Exception as e:
        return {"exists": None, "error": str(e)[:80]}


def collect_deps(root, files, online):
    manifests = []
    all_names = set()
    for p in files:
        rel = str(p.relative_to(root))
        if re.search(r"(^|/)requirements[^/]*\.txt$", rel):
            manifests.append({"file": rel, "ecosystem": "pypi", "deps": parse_requirements(p)})
        elif p.name == "pyproject.toml":
            manifests.append({"file": rel, "ecosystem": "pypi", "deps": parse_pyproject(p)})
        elif p.name == "package.json":
            deps, scripts = parse_package_json(p)
            lock = any((p.parent / lf).exists() for lf in ("package-lock.json", "yarn.lock", "pnpm-lock.yaml"))
            for d in deps:
                d["pinned_by_lockfile"] = lock
            manifests.append({"file": rel, "ecosystem": "npm", "deps": deps, "scripts": scripts, "lockfile": lock})
    for m in manifests:
        for d in m["deps"]:
            all_names.add(d["name"].lower())
            if online and d.get("source") == "registry":
                d["registry"] = registry_lookup(m["ecosystem"], d["name"])
    return manifests, all_names


# ---------------------------------------------------------------------------
def git_checks(root, history):
    g = {"is_repo": False}
    rc, out, _ = run(["git", "rev-parse", "--is-inside-work-tree"], root)
    if rc != 0 or out.strip() != "true":
        return g
    g["is_repo"] = True
    _, out, _ = run(["git", "remote", "get-url", "origin"], root)
    g["origin"] = out.strip() or None
    g["on_github"] = bool(g["origin"] and "github.com" in g["origin"])
    _, out, _ = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], root)
    g["current_branch"] = out.strip()
    _, out, _ = run(["git", "symbolic-ref", "--short", "refs/remotes/origin/HEAD"], root)
    default = out.strip().split("/", 1)[-1] if out.strip() else None
    if not default:
        for cand in ("main", "master"):
            if run(["git", "rev-parse", "--verify", cand], root)[0] == 0:
                default = cand
                break
    g["default_branch"] = default
    _, out, _ = run(["git", "status", "--porcelain"], root)
    g["uncommitted_changes"] = len([l for l in out.splitlines() if l.strip()])

    _, out, _ = run(["git", "ls-files"], root)
    tracked = out.splitlines()
    env_re = re.compile(r"(^|/)\.env(\.[\w-]+)?$")
    safe_env = re.compile(r"\.(example|sample|template|dist|defaults)$")
    g["tracked_env_files"] = [f for f in tracked if env_re.search(f) and not safe_env.search(f)]
    g["tracked_key_files"] = [f for f in tracked if re.search(r"\.(pem|key|p12|pfx|jks|keystore)$|(^|/)id_(rsa|ed25519|ecdsa)$|credentials\.json$|service[-_]?account.*\.json$", f)]
    g["tracked_data_files"] = [f for f in tracked if re.search(r"\.(sqlite3?|db|dump|bak|csv|xlsx?)$", f)]

    if default:
        _, out, _ = run(["git", "log", "--first-parent", "--format=%H%x09%P%x09%an%x09%ad%x09%s", "--date=short", default], root)
        direct, merges, non_pr_merges = [], 0, []
        for line in out.splitlines():
            parts = line.split("\t")
            if len(parts) < 5:
                continue
            parents = parts[1].split()
            if len(parents) >= 2:
                merges += 1
                if not re.match(r"Merge pull request #\d+|.*\(#\d+\)$", parts[4]):
                    non_pr_merges.append({"sha": parts[0][:8], "subject": parts[4][:80]})
            elif parents:  # skip root commit
                direct.append({"sha": parts[0][:8], "author": parts[2], "date": parts[3], "subject": parts[4][:80]})
        g["first_parent_merges"] = merges
        g["direct_commits_on_default"] = len(direct)
        g["direct_commit_samples"] = direct[:10]
        g["non_pr_merges_on_default"] = non_pr_merges[:10]

    _, out, _ = run(["git", "log", "--all", "--diff-filter=A", "--name-only", "--format="], root, timeout=120)
    ever = sorted({f for f in out.splitlines() if f and ((env_re.search(f) and not safe_env.search(f)) or re.search(r"\.(pem|key|p12|pfx)$|(^|/)id_rsa$|credentials\.json$", f))})
    g["sensitive_files_ever_committed"] = ever

    if history:
        g["history_secret_hits"], g["history_truncated"] = history_secret_scan(root)
    return g


def history_secret_scan(root, max_lines=400_000):
    secret_rules = [r for r in R if r["secret"]]
    hits, seen = [], set()
    try:
        proc = subprocess.Popen(["git", "log", "--all", "-p", "--no-color", "--unified=0", "--format=COMMIT %H %ad", "--date=short"],
                                cwd=root, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, errors="ignore")
    except OSError:
        return [], False
    commit, date, path, n, truncated = None, None, None, 0, False
    for line in proc.stdout:
        n += 1
        if n > max_lines:
            truncated = True
            break
        if line.startswith("COMMIT "):
            bits = line.split()
            commit, date = bits[1][:8], bits[2] if len(bits) > 2 else ""
        elif line.startswith("+++ "):
            path = line[6:].strip() if line.startswith("+++ b/") else None
        elif line.startswith("+") and path and Path(path).name not in LOCKFILES:
            for r in secret_rules:
                m = r["re"].search(line)
                if m:
                    key = (r["id"], path, m.group(0))
                    if key in seen:
                        continue
                    seen.add(key)
                    hits.append({"rule": r["id"], "commit": commit, "date": date, "file": path,
                                 "snippet": redact(line[1:].strip(), m)[:200]})
    proc.kill()
    return hits[:100], truncated


# ---------------------------------------------------------------------------
def repo_files_inventory(root, files):
    inv = {}
    rels = [str(p.relative_to(root)) for p in files]
    ext_counts = Counter(Path(r).suffix.lower() for r in rels if Path(r).suffix)
    inv["top_extensions"] = dict(ext_counts.most_common(12))
    inv["dockerfiles"] = [r for r in rels if Path(r).name.startswith("Dockerfile") or r.endswith(".dockerfile")]
    inv["compose_files"] = [r for r in rels if re.search(r"(^|/)(docker-)?compose[^/]*\.ya?ml$", r)]
    inv["jenkinsfiles"] = [r for r in rels if Path(r).name == "Jenkinsfile" or r.endswith(".jenkinsfile")]
    inv["codeowners"] = [r for r in rels if Path(r).name == "CODEOWNERS"]
    inv["github_workflows"] = [r for r in rels if r.startswith(".github/workflows/")]
    inv["iac_files"] = [r for r in rels if "infra" in classify(r)]
    inv["alt_deploy_configs"] = [r for r in rels if Path(r).name in {"vercel.json", "netlify.toml", "Procfile", "fly.toml", "app.yaml", "render.yaml", "serverless.yml", "serverless.yaml", "amplify.yml", "railway.json", "firebase.json"}]
    inv["env_files_on_disk"] = [r for r in rels if re.search(r"(^|/)\.env(\.[\w-]+)?$", r)]
    inv["test_files"] = [r for r in rels if is_test_path(r) and Path(r).suffix in {".py", ".js", ".ts", ".jsx", ".tsx"}]
    fw = set()
    for r in inv["test_files"][:200]:
        try:
            t = (root / r).read_text(encoding="utf-8", errors="ignore")
        except OSError:
            continue
        for name, rx in {"django-testcase": r"from django\.test|django\.test import", "pytest": r"import pytest|^def test_", "unittest": r"import unittest|unittest\.TestCase",
                         "jest/vitest": r"\bdescribe\(|\bit\(|\btest\(", "supertest": r"supertest"}.items():
            if re.search(rx, t, re.M):
                fw.add(name)
    inv["test_frameworks_detected"] = sorted(fw)
    inv["coverage_config"] = [r for r in rels if Path(r).name in {".coveragerc", "pytest.ini", "setup.cfg", "tox.ini", "jest.config.js", "jest.config.ts", "vitest.config.ts", "vitest.config.js"}]

    # Jenkinsfile details
    jf_info = []
    for r in inv["jenkinsfiles"]:
        txt = (root / r).read_text(encoding="utf-8", errors="ignore")
        jf_info.append({
            "file": r, "uses_shared_library": bool(re.search(r"@Library\(", txt)),
            "mentions": {k: bool(re.search(v, txt, re.I)) for k, v in {
                "lint": r"lint|eslint|flake8|ruff", "dependency_scan": r"pip-audit|npm audit|snyk|trivy|dependency-check|safety",
                "secret_scan": r"gitleaks|trufflehog|detect-secrets|git-secrets", "tests": r"pytest|jest|npm (run )?test|manage\.py test",
                "coverage_gate": r"cov-fail-under|coverageThreshold|--fail-under|coverage", "main_only_deploy": r"branch\s+['\"]?main|when\s*\{[^}]*branch",
            }.items()},
        })
    inv["jenkinsfile_details"] = jf_info

    # Dockerfile details
    df_info = []
    for r in inv["dockerfiles"]:
        txt = (root / r).read_text(encoding="utf-8", errors="ignore")
        stages = set(m.lower() for m in re.findall(r"^\s*FROM\s+.*\s+AS\s+(\S+)", txt, re.I | re.M))
        bases = []
        for m in re.finditer(r"^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)", txt, re.I | re.M):
            img = m.group(1)
            if img.lower() in stages or img.lower() == "scratch":
                continue
            bases.append({"image": img, "from_private_ecr": ".dkr.ecr." in img})
        users = re.findall(r"^\s*USER\s+(\S+)", txt, re.I | re.M)
        df_info.append({
            "file": r, "base_images": bases, "final_user": users[-1] if users else None,
            "runs_as_root": (not users) or users[-1] in {"root", "0"},
            "healthcheck": bool(re.search(r"^\s*HEALTHCHECK", txt, re.I | re.M)),
        })
    inv["dockerfile_details"] = df_info

    # ignore files
    def ignores_env(fname):
        out = []
        for gi in [r for r in rels if Path(r).name == fname]:
            txt = (root / gi).read_text(encoding="utf-8", errors="ignore")
            out.append({"file": gi, "ignores_env": bool(re.search(r"^\s*(\*\*/)?\.env(\*|\.\*)?\s*$|^\s*\*\.env\s*$", txt, re.M))})
        return out
    inv["gitignore"] = ignores_env(".gitignore")
    inv["dockerignore"] = ignores_env(".dockerignore")
    for di in inv["dockerignore"]:
        txt = (root / di["file"]).read_text(encoding="utf-8", errors="ignore")
        d = (root / di["file"]).parent
        missing = []
        for name in ("venv", ".venv", "node_modules", ".git"):
            if (d / name).exists() and not re.search(rf"^\s*(\*\*/)?{re.escape(name)}/?\s*$", txt, re.M):
                missing.append(name)
        if not re.search(r"^\s*(\*\*/)?\.env[\.\*]", txt, re.M):
            missing.append(".env.* variants")
        di["not_excluded"] = missing
    return inv


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("target", nargs="?", default=".")
    ap.add_argument("--out", help="write JSON here (default: stdout)")
    ap.add_argument("--online", action="store_true", help="verify every dependency exists on PyPI/npm (hallucination check)")
    ap.add_argument("--no-history", action="store_true", help="skip git history secret scan")
    args = ap.parse_args()

    root = Path(args.target).resolve()
    if not root.is_dir():
        sys.exit(f"not a directory: {root}")
    files = list(iter_files(root))

    manifests, dep_names = collect_deps(root, files, args.online)
    inventory = repo_files_inventory(root, files)
    inventory["frameworks"] = sorted({v for k, v in FRAMEWORKS.items() if k in dep_names})
    inventory["data_stores"] = sorted({v for k, v in DB_DRIVERS.items() if k in dep_names})
    inventory["llm_sdks"] = sorted(n for n in dep_names if n in LLM_PACKAGES or n.startswith("langchain"))
    inventory["otel_packages"] = sorted(n for n in dep_names if "opentelemetry" in n)
    inventory["otel_auto_instrumentation"] = any(any(h in n for h in OTEL_INSTRUMENTATION_HINTS) for n in dep_names)
    inventory["test_tooling"] = sorted(n for n in dep_names if n in {"pytest", "pytest-cov", "pytest-django", "pytest-mock", "coverage", "jest", "vitest", "@testing-library/react", "mocha", "supertest", "ts-jest"})

    result = {
        "meta": {
            "target": str(root), "scanned_at": datetime.datetime.now().isoformat(timespec="seconds"),
            "files_scanned": len(files), "online_dependency_check": args.online, "scanner_version": "1.3",
        },
        "inventory": inventory,
        "dependencies": manifests,
        "git": git_checks(root, not args.no_history),
        "routes": annotate_route_auth(root, files, find_routes(root, files)),
        "pii_fields": find_pii_fields(root, files),
        "pattern_hits": None,
    }

    tracked = None
    if result["git"].get("is_repo"):
        rc, out, _ = run(["git", "ls-files"], root)
        tracked = set(out.splitlines()) if rc == 0 else None
    result["pattern_hits"] = scan_patterns(root, files, tracked)

    missing, loose, no_lock = [], [], []
    for m in manifests:
        for d in m["deps"]:
            if d.get("registry", {}).get("exists") is False:
                missing.append(f"{d['name']} ({m['file']})")
            if d.get("loose") or (m["ecosystem"] == "pypi" and d.get("source") == "registry" and not d.get("pinned")):
                loose.append(f"{d['name']}@{d.get('spec') or '*'}")
        if m["ecosystem"] == "npm" and not m.get("lockfile"):
            no_lock.append(m["file"])
    result["dependency_summary"] = {"not_on_registry": missing, "unpinned_or_loose": loose, "npm_manifests_without_lockfile": no_lock}

    text = json.dumps(result, indent=2)
    if args.out:
        Path(args.out).write_text(text, encoding="utf-8")
        # short human summary on stdout
        print(f"Scanned {len(files)} files in {root}")
        print(f"Frameworks: {', '.join(inventory['frameworks']) or '-'} | data stores: {', '.join(inventory['data_stores']) or '-'}")
        print(f"Routes found: {len(result['routes'])} | PII-like fields: {len(result['pii_fields'])} | test files: {len(inventory['test_files'])}")
        g = result["git"]
        if g.get("is_repo"):
            print(f"Git: origin={g.get('origin')} default={g.get('default_branch')} direct-commits-on-default={g.get('direct_commits_on_default')} "
                  f"merges={g.get('first_parent_merges')} tracked-env={len(g.get('tracked_env_files', []))} history-secret-hits={len(g.get('history_secret_hits', []))}")
            if g.get("tracked_env_files"):
                print(f"  !! .env files tracked by git: {', '.join(g['tracked_env_files'])}")
        if not any(x["ignores_env"] for x in inventory["gitignore"]):
            print("  !! no .gitignore rule for .env" + ("" if inventory["gitignore"] else " (no .gitignore at all)"))
        if missing:
            print(f"  !! DEPENDENCIES NOT FOUND ON REGISTRY (possible hallucination): {', '.join(missing)}")
        elif not args.online:
            print("  (dependency registry check skipped: run with --online for DEP-1)")
        if loose:
            print(f"  unpinned/loose deps: {', '.join(loose[:15])}{' ...' if len(loose) > 15 else ''}")
        if no_lock:
            print(f"  npm manifests without lockfile: {', '.join(no_lock)}")
        if inventory["llm_sdks"]:
            print(f"  LLM SDKs present (check PII-5 data flow): {', '.join(inventory['llm_sdks'])}")
        gov = re.compile(r"aadh?aa?r|pan_?(no|number|card)|passport|ssn|voter|licen[cs]e|bank|account_?(no|number)|card_?(no|number)|diagnos|medical|health", re.I)
        plain_gov = sorted({f"{f['field']} ({f['file']}:{f['line']})" for f in result["pii_fields"] if gov.search(f["field"]) and not f["looks_encrypted"] and not re.search(r"types?/|\.d\.ts$|frontend|client", f["file"])})
        if plain_gov:
            print(f"  !! govt-ID/financial/health fields that don't look encrypted (PII-1): {', '.join(plain_gov[:10])}")
        rule_ids = {h["rule"]: h for h in result["pattern_hits"]}
        if "AUTH-AUTOPROVISION" in rule_ids and "AUTH-DOMAIN-GATE" not in rule_ids:
            print("  !! users are auto-provisioned on login and no company-domain (hd) check was found (AUTH-3)")
        unauth = [f"{r['snippet'][:70]} ({r['file']}:{r['line']})" for r in result["routes"] if r.get("auth_signal") == "NONE FOUND"]
        if unauth:
            print(f"  routes with NO auth signal in handler (verify each, RBAC-1): {len(unauth)}")
            for u in unauth[:15]:
                print(f"     - {u}")
        print("Pattern hits (rule / control / hint / count):")
        for h in result["pattern_hits"]:
            print(f"  {h['rule']:<34} {h['control']:<8} {h['severity_hint']:<8} {h['count']}")
        print(f"Full JSON: {args.out}")
    else:
        print(text)


if __name__ == "__main__":
    main()
