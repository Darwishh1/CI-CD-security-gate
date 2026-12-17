# CI/CD Security Gate

A GitHub Actions pipeline that scans every pull request with free security
scanners and blocks the merge when it finds something serious. Built as a
student cybersecurity portfolio project, at $0.

> **Warning:** `app/` is a deliberately vulnerable demo app (VulnNotes).
> The bugs are planted on purpose so the gate has something to catch.
> Do not deploy it anywhere reachable from the internet. The AWS keys in it
> are random fake values.
>
> Fun fact: the first push of this repo was rejected by GitHub secret scanning
> push protection because of a fake AWS secret access key. That layer sits in
> front of this gate, so the demo now plants only secrets it lets through.

## Status

| Phase | What | State |
|---|---|---|
| 0 | Repo, vulnerable demo app, plain CI | done |
| 1 | Secrets (Gitleaks) + SAST (Semgrep) | todo |
| 2 | SCA (Trivy fs) + IaC (Checkov) | todo |
| 3 | Image build + container scan (Trivy image) + GHCR | todo |
| 4 | DAST (OWASP ZAP baseline) | todo |
| 5 | The gate: `gate/evaluate.py` + `policy.yml` + exceptions | todo |
| 6 | Nightly rescans, load test, SECURITY.md, write-up | todo |

## Repo layout

```
app/app.py                 VulnNotes, a tiny Flask app with planted bugs
tests/test_app.py          pytest tests (incl. tests proving the bugs are real)
requirements.txt           pinned, deliberately outdated dependencies
Dockerfile                 deliberately insecure container build
terraform/main.tf          deliberately public S3 bucket (never applied)
.github/workflows/ci.yml   Phase 0 CI: tests + Docker smoke test
```

## Planted vulnerabilities

| ID | Where | Bug | Which scanner should catch it |
|---|---|---|---|
| VULN-1 | `app/app.py` `/users` | SQL injection (CWE-89) | Semgrep, ZAP |
| VULN-2 | `app/app.py` `/search` | Reflected XSS (CWE-79) | Semgrep, ZAP |
| VULN-3 | `app/app.py` top | Hardcoded AWS key ID and Flask secret key (CWE-798) | Gitleaks |
| VULN-4 | `app/app.py` bottom | Flask debug mode on 0.0.0.0 (CWE-489) | Semgrep |
| VULN-5 | `requirements.txt` | Outdated Flask, Werkzeug, Jinja2 with CVEs | Trivy fs |
| VULN-6 | `Dockerfile` | Runs as root, old base image, no healthcheck | Trivy image, Checkov |
| VULN-7 | `terraform/main.tf` | Public, unencrypted S3 bucket | Checkov |

## Run it locally

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
pytest -v                          # run the tests
python -m app.app                  # app on http://localhost:5000

# or with Docker
docker build -t vulnnotes .
docker run --rm -p 127.0.0.1:5000:5000 vulnnotes
```

Bind to `127.0.0.1` when running it yourself. It is vulnerable on purpose.

## Supply chain hygiene

Every GitHub Action in `.github/workflows/` is pinned to a full commit SHA,
not a version tag, with the version in a comment. Tags can be moved by
whoever controls the action's repo; a SHA cannot. The workflow token
defaults to `contents: read`.
