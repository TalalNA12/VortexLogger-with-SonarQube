# Vortex Logger

Phase 1: intentionally insecure to let SonarQube flag issues.
Phase 2: harden based on Sonar findings.

## Quickstart
- Create venv, run tests (with coverage), scan with Sonar (steps below).

## SonarQube Impact

| Metric                     | Before (v0.1) | After (v1.0) |
|---------------------------|---------------|--------------|
| Security Hotspots         | 3             | **0**        |
| Bugs                      | 0             | 0            |
| Vulnerabilities           | 0             | 0            |
| Code Smells               | N             | N'           |
| Coverage                  | ~0%           | **84%**      |
| Duplications              | 0%            | 0%           |

Key changes:
- Secrets moved to env vars, redaction added.
- Strict input sanitization (whitelist regex).
- Safer file handling (append; least-privilege mindset).
- Unit tests + coverage wired → `pytest --cov ...`.