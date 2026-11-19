# LCR — Local Code Review (offline, zero-dependency core)

**LCR** is a local-first AI code review CLI: a deterministic core (10 secret-scanner
families, 45+ language rules, risk scoring, CI exit codes) that always runs offline,
plus an optional AI layer that talks **only to on-prem/loopback OpenAI-compatible
endpoints** — public endpoints are rejected by design, so your code never leaves
the network.

- **Zero dependencies** — a single `lcr.py` file, Python 3.8+ stdlib only
- **Deterministic by default** — AI is optional (`--ai`), graceful degradation when absent
- **Adversarial verification** (`--verify`) — a second, fresh verifier tries to *disprove*
  every AI finding (confirmed / needs-validation / rejected)
- **4-platform writeback** — GitHub, GitLab, Bitbucket Cloud, Azure DevOps inline comments
- **4-engine normalization** — built-in rules + gitleaks + semgrep (local YAML) + tree-sitter AST
- **Evaluation built-in** — `bench` golden fixture (47 findings, 10 languages, F1 1.000)
- **Commercial-ready** — offline RSA license, project config, audit log, SARIF, dashboard

## Quick start

```bash
python3 lcr/lcr.py review --staged          # deterministic review (CI-friendly)
python3 lcr/lcr.py review --full            # whole-tree audit
python3 lcr/lcr.py doctor                   # self-check incl. egress canary
bash lcr/demo/run_demo.sh                   # guided demo
```

Exit codes: `0` PASS · `1` WARN · `2` BLOCK (`--fail-on`) · `4` error.

## Optional AI layer (local models only)

```bash
ollama pull qwen2.5-coder:7b
python3 lcr/lcr.py config set --endpoint http://127.0.0.1:11434/v1 --model qwen2.5-coder:7b
python3 lcr/lcr.py review --staged --ai --verify
```

Measured on a golden fixture: **Qwen2.5-Coder 7B (Q4_K_M) independently reproduced
47/47 golden findings with zero false positives**; 1.5B is not usable; 14B does not
beat 7B; 32B is impractical on ≤24GB-memory hosts (decode bottleneck). See
[评测报告.md](评测报告.md) for the full model curve.

## Privacy guarantee

1. **No code egress**: deterministic layer makes zero network calls; the AI layer
   validates the endpoint is loopback/RFC1918 (public IPs refused by default).
2. **Nothing persisted**: workspaces are in-memory/tempfs, logs carry metadata only.
3. **Verifiable**: `doctor` ships an egress canary (outbound connect to 1.1.1.1 must fail);
   pair with the K8s NetworkPolicy / nftables recipes in [代码安全与出网隔离方案.md](../代码安全与出网隔离方案.md).

## Docs

- [README (中文, full)](README.md) — commands, engines, commercial features
- [HANDOFF.md](HANDOFF.md) — ops handoff manual (install/CI/shadow SOP/license ops/FAQ)
- [评测报告.md](评测报告.md) — benchmark & real-repo data
- [开源筛选与集成决策.md](开源筛选与集成决策.md) — engine screening decisions
- [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md) / [LICENSE](LICENSE)

License: Apache-2.0 for the core (see LICENSE-CHOICE.md for the open-core rationale).
LCR output is review assistance, not a security audit or compliance certification.
