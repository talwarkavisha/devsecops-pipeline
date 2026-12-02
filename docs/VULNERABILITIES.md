# Planted vulnerabilities and their fixes

The `main` branch contains a deliberately insecure version of CampusPortal.
The `secure` branch fixes every problem. Each item has the same number in
both versions (`VULN-xx` / `FIX-xx` comments in the code, `IAC-xx` /
`FIX-IAC-xx` in Terraform), so you can show an examiner exactly where each
problem was and how it was fixed.

The "Found by" column was checked by real pipeline runs.

## Application and container

| # | Problem | Where | Found by | Fix in `secure` |
|---|---|---|---|---|
| VULN-01 | Hard-coded secrets (Flask key, DB password, JWT key) | `app/app.py` | Gitleaks (our custom rule) + Semgrep (our rule) | Read from environment variables |
| VULN-02 | Passwords hashed with MD5 | `app/app.py` | Semgrep (our rule) | `generate_password_hash` (scrypt, salted) |
| VULN-03 | SQL injection in login (`admin' --` logs in as admin) | `app/app.py` | Semgrep (our rule) + **ZAP confirmed it on the live app** | Parameterised query |
| VULN-04 | Database errors (and the SQL query) shown to the user | `app/app.py` | ZAP (reflected XSS through the error page) | Generic error message only |
| VULN-05 | Reflected XSS in `/search` | `app/app.py` | Semgrep (our rule) | Jinja2 template (auto-escaping) |
| VULN-06 | Path traversal + any file type in upload | `app/app.py` | Semgrep (our rule) | `secure_filename`, extension allow-list, size limit |
| VULN-07 | OS command injection in `/admin/backup` | `app/app.py` | Semgrep (our rule) | Strict name check + Python `tarfile`, no shell |
| VULN-08 | Unsafe `yaml.load` (remote code execution) | `app/app.py` | Semgrep (our rule) + Trivy (PyYAML CVE-2020-14343, critical) | `yaml.safe_load` + PyYAML 6 |
| VULN-09 | Flask debug mode on (remote code execution via debugger) | `app/app.py` | Semgrep (our rule) | gunicorn production server |
| VULN-10 | Outdated libraries with 42 known CVEs | `app/requirements.txt` | Trivy (dependency scan) | Current versions |
| VULN-11 | Old `python:3.7` base image: ~17,500 OS CVEs | `Dockerfile` | Trivy (image scan) | `python:3.12-slim` + `apt-get upgrade` at build |
| VULN-12 | Password baked into the image (`ENV`) | `Dockerfile` | Gitleaks (our custom rule) | Passed at run time instead |
| VULN-13 | Container runs as root | `Dockerfile` | Checkov `CKV_DOCKER_3` | `USER appuser` (uid 10001) |
| VULN-14 | No health check | `Dockerfile` | Checkov `CKV_DOCKER_2` | `HEALTHCHECK` calling `/health` |
| (extra) | No CSP / X-Frame-Options / nosniff headers, no CSRF tokens | whole app | ZAP | Security headers + CSRF token on every form |

## Cloud infrastructure (Terraform)

| # | Problem | Found by (Checkov) | Fix in `secure` |
|---|---|---|---|
| IAC-01 | S3 bucket not encrypted with a managed key | `CKV_AWS_145` | KMS key with yearly rotation |
| IAC-02 | No versioning | `CKV_AWS_21` | Versioning enabled |
| IAC-03 | No access logging | `CKV_AWS_18` | Logs to a separate log bucket |
| IAC-04 | Public-access block switched off | `CKV_AWS_53/54/55/56` | All four settings on |
| IAC-05 | Bucket policy lets **anyone** read every assignment | `CKV_AWS_70` | Policy only denies non-HTTPS access |
| IAC-06 | No VPC flow logs | `CKV2_AWS_11` | Flow logs to the log bucket |
| IAC-07 | SSH open to the internet | `CKV_AWS_24` | Removed (only HTTPS is open) |
| IAC-08 | MySQL port open to the internet | **`CKV_CUSTOM_1` - our own Checkov policy** (Checkov has no built-in check for this) | Removed |
| IAC-09 | All outbound traffic allowed | `CKV_AWS_382` | Only HTTPS outbound |
| IAC-10 | IAM user with long-lived access key | `CKV_AWS_273` | IAM role (short-lived credentials) |
| IAC-11 | `"*:*"` admin policy on that user | `CKV_AWS_62/63/286-290/355`, `CKV2_AWS_40` | Least-privilege policy (only `s3:GetObject/PutObject` on the bucket + KMS use) |

## What is still reported on the `secure` branch (and why it passes)

| Finding | Severity | Why it does not block |
|---|---|---|
| ~226 OS-package CVEs in `python:3.12-slim` | mostly HIGH/MEDIUM/LOW **with no fix released yet** | Policy only blocks vulnerabilities that have a fixed version. They still count (a little) in the risk score. |
| 6 `pip` CVEs inside the base image | MEDIUM / LOW | Below the blocking threshold. Could be removed with `pip install --upgrade pip` in the Dockerfile. |
| S3 cross-region replication, event notifications, lifecycle rules; security group not attached | LOW | Cost/housekeeping controls, not direct risks. Lifecycle rules are left out only because LocalStack cannot emulate them (see the comment in `terraform/main.tf`). |
| ZAP informational alerts | INFO | Informational only. |

These could be formally accepted with a waiver in `policy/policy.yaml`
(reason + approver + expiry date). That is a decision for you and your
project guide, so no waivers are configured.
