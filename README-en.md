# LCR — Local Code Review (offline, zero-dependency core)

**LCR** is a local-first AI code review CLI: a deterministic core (10 secret-scanner
families, 45+ language rules, risk scoring, CI exit codes) that always runs offline,
plus an optional AI layer that talks **only to on-prem/loopback OpenAI-compatible
endpoints by default**. Public model endpoints require an explicit dangerous opt-in.
The deterministic layer makes no network calls; doctor, AI, OTel, webhook, and publish
operations can use the network when explicitly enabled.

- **Zero dependencies** — a single `lcr.py` file, Python 3.8+ stdlib only
- **Deterministic by default** — AI is optional (`--ai`), graceful degradation when absent
- **Adversarial verification** (`--verify`) — a second, fresh verifier tries to *disprove*
  every AI finding (confirmed / needs-validation / rejected)
- **4-platform CLI writeback** — GitHub, GitLab, Bitbucket Cloud, Azure DevOps; hardened CI templates cover GitHub/GitLab
- **4-engine normalization** — built-in rules + gitleaks + semgrep (local YAML) + tree-sitter AST
- **Evaluation built-in** — `bench` golden fixture (47 findings, 10 languages, F1 1.000)
- **Commercial-ready** — offline RSA license, project config, audit log, SARIF, dashboard

## Quick start

```bash
python3 lcr/lcr.py review --staged          # deterministic review (CI-friendly)
python3 lcr/lcr.py review --full            # whole-tree audit
git diff --name-only main...HEAD > changed.txt   # feed a CI changed-file list
python3 lcr/lcr.py review --changed-files changed.txt
python3 lcr/lcr.py doctor                   # self-check incl. egress canary
bash lcr/demo/run_demo.sh                   # guided demo
```

Exit codes: `0` PASS · `1` WARN · `2` BLOCK (`--fail-on`) · `4` error.

> **Project config (`.lcr.json`) is not trusted by default since v1.19** — in CI the PR
> author controls that file, so policy keys (`exclude`/`fail_on`/`severity_overrides`/
`gitleaks`) are ignored unless you pass `--trust-project-config` (owner-run repos / shadow
mode). Explicit CLI flags always win.

## Optional AI layer (local models only)

```bash
ollama pull qwen2.5-coder:7b
python3 lcr/lcr.py config set --endpoint http://127.0.0.1:11434/v1 --model qwen2.5-coder:7b
python3 lcr/lcr.py review --staged --ai --verify
```

Measured on a golden fixture: **Qwen2.5-Coder 7B (Q4_K_M) independently reproduced
34/34 AI-evaluated golden findings with zero false positives**; 1.5B is not usable; 14B does not
beat 7B; 32B is impractical on ≤24GB-memory hosts (decode bottleneck). See
[评测报告.md](评测报告.md) for the full model curve.

## Privacy and network behavior

1. **No deterministic-layer egress**: rule review makes zero network calls; the AI layer
   validates loopback/RFC1918 endpoints and rejects public IPs unless `--allow-public-endpoint`
   is explicitly supplied.
2. **Bounded persistence**: reports, baselines, ledgers, configuration, license data, and audit
   metadata can be written locally. Secret-bearing configuration/token files use mode 0600;
   audit logs contain metadata rather than source code.
3. **Verifiable**: `doctor` ships an egress canary; production isolation still requires a
   K8s NetworkPolicy/firewall. The container image itself does not enforce egress denial.

## CI trust boundary

The GitHub template separates tokenless PR review/gate from a protected-default-branch
`workflow_run` publisher that reruns the trusted scanner at the exact PR head SHA. The
GitLab MR template never receives a write token. Reports bind base/head/scanner provenance,
and JSON/SARIF findings must match exactly.

Templates do not replace platform enforcement: require the trusted gate workflow in GitHub
rulesets, and enforce a trusted GitLab pipeline with protected runners/variables. Otherwise a
PR/MR source branch may be able to remove or impersonate the check.

## Docs

- [README (中文, full)](README.md) — commands, engines, commercial features
- [HANDOFF.md](HANDOFF.md) — ops handoff manual (install/CI/shadow SOP/license ops/FAQ)
- [评测报告-en.md](评测报告-en.md) — evaluation report (English): benchmark, model curve, real-repo data
- [评测报告.md](评测报告.md) — evaluation report (中文 original)
- [开源筛选与集成决策.md](开源筛选与集成决策.md) — engine screening decisions
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) / [LICENSE](LICENSE)

License: Apache-2.0 for the core (see LICENSE-CHOICE.md for the open-core rationale).
LCR output is review assistance, not a security audit or compliance certification.
