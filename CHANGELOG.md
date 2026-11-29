# Changelog

## Unreleased

- **CI** — `Icaro0310/devin-powerups/.github/workflows/verify-wheel-version.yml`
  repin from `9249702` to `d6867df4` in `pypi-publish.yml` (dependabot).
- **devin-janitor** — `report` now exits **3** (was 0) when the report is
  degraded: `classification_error`, any store entry carrying an `error`,
  or a failed `cleanup_tiers` pass. Read-only contract unchanged — 0 on a
  clean report — but schedulers can now alarm on silent degradation.
- **CI** — `auto-approve.yml` caller now grants `statuses: read` at
  workflow and job level. The v1.16 bump (#120) repinned the reusable
  without the permission `pr-approve.yml@v1.16` requires — the judge
  gate and arm re-verification read the `Devin Review` /
  `devin-judge/review` commit statuses through it, and `workflow_call`
  caps the reusable's grants by the caller's. Every `auto-approve` run
  since the bump died in `startup_failure`, so no PR could be approved
  or auto-merged; `devin-judge` already carried the grant.
  `tests/integration/test_auto_approve_gate.py` pins the contract.
- **CI** — `pr-approve` caller bumped from v1.14 to v1.16 in
  `auto-approve.yml`: v1.16 moves the auto-merge arm into a dedicated
  `arm-auto-merge` job inside the reusable so the approve path runs
  read-only again — `contents: write` stays on the caller for the
  arm; `tests/integration/test_auto_approve_gate.py` pins the new
  contract.
- **CI** — `pr-approve` caller bumped from v1.12 to v1.14 in
  `auto-approve.yml`: v1.14 adds the auto-merge arm (`gh pr merge
  --auto` once checks pass), so the caller now grants `contents: write`
  at workflow level and on the `approve` job — the permission the arm
  requires; `tests/integration/test_auto_approve_gate.py` pins the new
  contract.
- **CI** — `Icaro0310/devin-powerups/.github/workflows/verify-wheel-version.yml`
  repin from `7db1276` to `9249702` in `pypi-publish.yml` (dependabot).
- **CI** — `docker-publish.yml` `sigstore/cosign-installer` bumped
  4.1.2 → 4.1.3 (Dependabot PR #117); signing path unchanged.
- **devin-redact** — adversarial secret-detection hardening: new
  `connection_uri`/`webhook_url` secret categories, expanded token
  prefixes (GitLab/npm/PyPI/SendGrid/Square/Shopify/…), UTF-16 and
  lossy-decode coverage, publish-index hardening, JSON-structure-safe
  redaction, and fail-closed scanning of undecodable text-marked
  blobs (see `packages/redact/CHANGELOG.md`).
- **CI** — `pr-approve` caller repinned from v1.6 to v1.9 in
  `auto-approve.yml`: the v1.9 gate fixes self-cancellation so a
  successful approval no longer renders as a failed check, and adds a
  fresh-head recheck plus paginated dedup;
  `tests/integration/test_auto_approve_gate.py` pins the new version.
- **CI/publish** — the wheel gate in `pypi-publish.yml` no longer crashes
  with `StopIteration` on wheels without `entry_points.txt` (the
  install-scheduler shape, which ships no console scripts). Scriptless
  wheels now pass the script/extra coverage check honestly while
  declared-but-missing scripts still fail; the gate's python block is
  exercised by tests against fixture wheels.
- **Docs/janitor-legacy** — archived script fixes from Devin Review on
  the scrub PR: `EXPORTER` is now `JANITOR_EXPORTER`-overridable with
  the historical script name as default, the judge bridge module is
  `JANITOR_JUDGE_MODULE`-configurable (scrubbed name is a placeholder),
  and SKILL.md no longer implies cron support for the Windows-only
  script.
- **CI** — `actions/checkout` bumped to 7.0.1 across `ci.yml`,
  `docker-publish.yml`, `pypi-publish.yml` and `redact-action.yml` (dependabot).
- **CI** — `pr-approve` caller bumped from v1.1 to v1.6 in
  `auto-approve.yml` (the v1.6 gate adds cross-repo fix anchors and
  gate-eligible concurrency) and gains the `pull_request_review_comment`
  trigger so fix-commit replies re-run the gate on the same head;
  `tests/integration/test_auto_approve_gate.py` pins the caller contract.
- **Docker** — `docker-publish.yml` builds and pushes
  `ghcr.io/icaro0310/devin-redact` after `redact-v*` releases; PRs
  smoke-build against the latest published PyPI wheel.
- **Docs** — refreshed the generated `Part of the DEVIN ecosystem` block: journey recuration v2 (six paths, zero repeats, `Local-first ops` label, `devin-bridge` in DevOps).
- **Docs** — ecosystem journey recuration applied (six curated audiences); stale `Path:` line removed from the devin-redact eco-block, which is not a registry entry.
- **CI** — Ruff lint job added (`astral-sh/ruff-action`, pinned); codebase now
  lints clean with documented fail-soft ignores on legacy scripts.
- **Publish** — consolidated `pypi-publish.yml` builds and uploads
  `devin-redact`, `devin-backup`, `devin-janitor` and
  `devin-install-scheduler` via PyPI Trusted Publishing (OIDC), tag
  `*-v*` or manual dispatch.

## 2026-10 (F4 consolidation)

- Packages consolidated into this repo:
  `devin-redact` 0.2.0, `devin-backup` 0.1.0, `devin-janitor` 0.1.0,
  `devin-install-scheduler` 0.1.0.
- Prior per-repo history lives in each package's git history.
