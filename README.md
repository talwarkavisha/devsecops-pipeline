# Policy-driven DevSecOps pipeline for cloud applications

A CI/CD pipeline that **automatically blocks insecure code before it reaches
the cloud**. Every push is scanned five ways before deployment, attacked
like a real hacker would after deployment, and only allowed through if it
meets a written security policy.

Everything is **free**: GitHub Actions free runners, open-source scanners,
and [LocalStack](https://github.com/localstack/localstack) as a local copy of
AWS. No cloud account or credit card is needed.

| Stage | Tool | Finds |
|---|---|---|
| 1. Secret detection | Gitleaks + **our custom rules** | Passwords and keys committed to code |
| 2. SAST | Semgrep + **our 8 custom rules** | SQL injection, XSS, command injection, ... in source code |
| 3. SCA | Trivy | Libraries with known CVEs |
| 4. IaC scanning | Checkov + **our custom policy** | Insecure Terraform and Dockerfile settings |
| 5. Container scanning | Trivy | Vulnerable OS packages in the Docker image |
| ⛔ Security gate | **our aggregator + policy engine** | Merges everything, applies `policy/policy.yaml`, blocks or allows |
| 6. Deploy to staging | Terraform → LocalStack | Creates S3, KMS, VPC, security groups, IAM |
| 7. DAST | OWASP ZAP | Attacks the running app (SQLi, XSS, missing headers, ...) |
| ⛔ Final gate | **our aggregator** | Blocks if the live attack found real problems |
| 8. Promote | GitHub environment | "Production" (main branch only) |

## How it works

```mermaid
flowchart LR
    dev[Developer pushes code] --> s1[Gitleaks] & s2[Semgrep] & s3[Trivy fs] & s4[Checkov] & s5[Docker build + Trivy image]
    s1 & s2 & s3 & s4 & s5 --> agg[Aggregator<br/>normalise · de-duplicate · risk score]
    pol[(policy.yaml)] --> agg
    agg --> gate{Security gate}
    gate -- FAIL --> pr[❌ PR comment + blocked]
    gate -- PASS --> deploy[Terraform → LocalStack<br/>start app]
    deploy --> zap[OWASP ZAP attack]
    zap --> gate2{Final gate}
    gate2 -- FAIL --> pr
    gate2 -- PASS --> prod[✅ Promote to production]
    agg --> db[(SQLite)] --> dash[Streamlit dashboard]
```

## What is our own work (not just configured tools)

Existing tools each produce their own noisy report in their own format. The
original part of this project is everything that turns them into **one
enforceable decision**:

1. **Aggregator** (`aggregator/`) - parses all 6 scanners' JSON into one
   format, normalises severities, and **de-duplicates** (for example the same
   CVE reported by both Trivy scans, or the same SQL injection flagged by two
   Semgrep rules).
2. **Policy engine** (`policy/policy.yaml`) - the gate rules in one readable
   file: which severities block, secrets always block, library CVEs only block
   if a fix exists, **fail closed** if any scanner crashes, and **waivers
   with an approver and expiry date**.
3. **Risk score** (0-100, grade A-F) - weighted by severity and whether a fix
   exists, so 10,000 unfixable OS CVEs cannot drown the 4 secrets you
   actually committed.
4. **Severity for Checkov** - the free Checkov gives no severity at all, so we
   assigned one to each check and wrote plain-English fixes (`policy/iac-fixes.yaml`).
5. **Custom detection rules** - 8 Semgrep rules, 1 Gitleaks rule (the default
   rules found only 1 of our 4 planted secrets; ours find all 4), and 1 Checkov
   policy (database ports open to the internet - Checkov has no built-in check).
6. **Developer-friendly report** - PR comment that lists your own mistakes
   first and groups library/OS CVEs by package ("upgrade X to Y fixes 15 CVEs").
7. **Dashboard** - history, trend, "what changed since last build", and an
   upgrade plan.
8. **19 unit tests** for all of the above.

## Results (measured on real runs)

| | `main` (vulnerable) | `secure` (fixed) |
|---|---|---|
| Gate decision | ❌ FAIL | ✅ PASS |
| Risk score | 100/100 (F) | 22/100 (B) |
| Blocking findings | 3,215 | 0 |
| Unique findings | 17,544 | 243 (none fixable at or above the blocking level) |
| Secrets / code flaws / IaC (blocking) | 4 / 7 / 16 | 0 / 0 / 0 |
| ZAP attack | SQL injection + XSS confirmed | nothing found |

Every planted problem and its fix: [docs/VULNERABILITIES.md](docs/VULNERABILITIES.md).

## Project structure

```
app/                  CampusPortal - Flask student portal (the app under test)
Dockerfile            container image for the app
terraform/            cloud infrastructure (S3, KMS, VPC, security groups, IAM)
.github/workflows/    the pipeline (devsecops.yml)
aggregator/           OUR CODE: parsers, de-dupe, gate, risk score, reports, DB
policy/               OUR CODE: policy.yaml (gate rules) + iac-fixes.yaml
semgrep-rules/        OUR CODE: custom SAST rules
checkov-policies/     OUR CODE: custom IaC policy
.gitleaks.toml        OUR CODE: custom secret rules
dashboard/            OUR CODE: Streamlit dashboard
scripts/              run everything locally; fetch reports from GitHub
tests/                unit tests for the aggregator
```

## Run it on GitHub (the real pipeline)

1. Create a new **public** repository on GitHub (public repos get unlimited
   free Actions minutes). Do not add a README.
2. Push both branches:
   ```bash
   git remote add origin https://github.com/<your-username>/<repo-name>.git
   ```
   ```bash
   git push -u origin main secure
   ```
3. Open the **Actions** tab: the run for `main` turns **red** at the security
   gate. Click the run to see the report in the job summary.
4. Open a **pull request** from `secure` into `main`. The pipeline runs, posts
   a report as a PR comment, and turns **green** - this is your demo.

> GitHub may warn about the fake secrets in the vulnerable code. They are not
> real credentials; that is the point of the demo.

## Run it on your laptop (no GitHub needed)

Needs Docker and Python 3.10+. On Windows use WSL2.

```bash
python3 -m venv .venv && source .venv/bin/activate
```
```bash
pip install -r requirements-dev.txt
```
```bash
python -m pytest -q
```
```bash
./scripts/local_scan.sh --dast
```
```bash
streamlit run dashboard/app.py
```

`local_scan.sh` runs every scanner from the same pinned Docker images as the
pipeline, saves the result to `data/security.db`, and exits 1 if the gate
fails. Switch branch (`git checkout secure`) and run it again to see the gate
pass and the trend improve.

To load real GitHub runs into the dashboard: `gh auth login`, then
`./scripts/fetch_github_reports.sh`.

## Demo script for the viva (5 minutes)

1. Show `docs/VULNERABILITIES.md` - "we planted 14 app and 11 cloud problems".
2. Log in to the vulnerable app with username `admin' --` - it works (SQL injection).
3. Show the failed pipeline run and the PR comment: every problem, where it is, how to fix it.
4. Show the dashboard for the failed build.
5. Show the `secure` branch diff for one or two fixes (`FIX-03`, `FIX-IAC-05`).
6. Show the green pipeline and the dashboard trend: risk 100 → 22, blocking 3,215 → 0.
7. Open `policy/policy.yaml` - "the security team controls what is allowed through one file".

## Known limitations / future work

- The cloud is simulated with LocalStack, not real AWS (the Terraform is
  real AWS code and would work unchanged against an AWS account).
- ZAP scans without logging in, so pages behind the login are only covered
  by static analysis. Authenticated DAST is a good next step.
- Gitleaks scans the current files, not the full git history.
- A possible extension: AI-generated fix suggestions for each finding.
