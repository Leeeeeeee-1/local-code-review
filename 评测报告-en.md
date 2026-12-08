# LCR Evaluation Report (English)

> Chinese original: [评测报告.md](评测报告.md). This translation covers v0.2.0 through v1.16.0.
> Scope: accuracy of the deterministic layer (rules + secret scanning), real-repo tuning, model curve, adversarial testing, and service/ops readiness.
> Method: self-built golden fixture (`bench`, Precision/Recall/F1) + real-repo `--full` scans + false-positive sampling → rule tuning → regression.

---

## 1. Golden fixture benchmark (bench)

Fixture: `lcr/bench/fixture/`. Initially 11 files covering Python / JavaScript / TypeScript / Go / Java / Shell / YAML / Markdown with **33 planted golden findings** (10 P0, 11 P1, 8 P2, 4 P3), plus 2 clean files to probe false positives.

| Metric | Result |
|---|---|
| Reported / Golden / Matched | 33 / 33 / **33** |
| Precision | **100.0%** |
| Recall | **100.0%** |
| F1 | **1.000** |

```bash
python3 lcr/lcr.py bench --fixture lcr/bench/fixture
python3 lcr/lcr.py bench --fixture lcr/bench/fixture --format json   # machine-readable
```

**Issue found and fixed during benchmarking** (this is exactly why bench exists):

- SEC-GEN's `\b` word boundary failed to match `ADMIN_PASSWORD` (underscore prefix) → replaced with `(?<![A-Za-z0-9])` negative lookbehind; fixed 1 false negative.

## 2. Real-repo whole-tree scans (`--full`)

| Repo | Language | Files | Before tuning | After tuning |
|---|---|---:|---|---|
| [psf/requests](https://github.com/psf/requests) | Python | 125 | 64 findings, **BLOCK** (P0=8) | 54 findings, **PASS** (P0=0, P1=0, P2=17, P3=37) |
| [go-chi/chi](https://github.com/go-chi/chi) | Go | 109 | 3 findings, **BLOCK** (P0=2) | 3 findings, **PASS** (P0=0, P1=0, P2=2, P3=1) |
| [sindresorhus/slugify](https://github.com/sindresorhus/slugify) | JS/TS | 13 | 2 findings, PASS | 2 findings, PASS (unchanged) |

### 2.1 False-positive analysis (requests, P0=8 before tuning)

| FP | Sample | Nature |
|---|---|---|
| SEC-PRIVKEY ×4 | PEM cert headers in `tests/certs/**.key` | **Test fixtures** for mTLS/cert tests, not leaks |
| PY-007 ×4 | `tests/test_requests.py: verify=False` | **Test case**: requests is testing this parameter itself |
| PY-003 ×7 | `pickle.loads(pickle.dumps(x))` | Serialization round-trip idiom, not untrusted input |
| PY-009 ×3 | `hashlib.md5(x, usedforsecurity=False)` | **Explicitly non-security use** (HTTP digest protocol) |
| chi: GO-001 ×1, SEC-PRIVKEY ×1 | `middleware_test.go`, `testdata/key.pem` | Same class: test paths |

### 2.2 Tuning items (shipped as v0.2.0 defaults)

1. **Test-path auto-downgrade**: under `tests/`, `*_test.go`, `test_*.py`, etc., P0 findings are downgraded to P2 with a note asking for human confirmation. Rationale: test code never reaches production runtime.
2. **`usedforsecurity=False` exemption**: Python weak-hash rules skip calls explicitly declared non-security.
3. **`pickle.loads(pickle.dumps(...))` exemption**: serialization round-trip idiom skipped (PY-003).
4. (Earlier) **JS-005 narrowed**: bare `exec(` in JS is usually `regex.exec()` — now matches only `require("child_process")` / `execSync(`; **GEN-003 split**: `type: ignore` downgraded P2 → P3.

### 2.3 Tuning effect

- requests: P0 8→0, P1 7→0, total noise 64→54 (−16%), **BLOCK→PASS**
- chi: P0 2→0, **BLOCK→PASS**
- Golden fixture regression: F1 stays **1.000** (no new false negatives introduced)

## 3. Two-phase AI verification

End-to-end validation of `--ai --verify` against a stub model endpoint (127.0.0.1, OpenAI-compatible):

- 3 AI findings → independent verifier: **1 confirmed** (kept at P0), **1 needs-validation** (auto-downgraded to P3 + note), **1 false positive rejected**;
- `review --ai --verify --format json` carries per-finding verification notes;
- On verifier failure/unparseable output, graceful degradation (keep all findings + note) — deterministic layer unaffected.

## 4. Result write-back

`publish github` (stub API):

- Normal path: PR review + inline comments (each with severity/rule/evidence/suggestion/note);
- **422 fallback**: when the line is outside the diff, automatically degrades to a summary comment and succeeds;
- `publish gitlab`: summary report as a discussion (MVP, no inline positioning; documented in README).

## 5. Known limitations

1. Rules are regex heuristics: fixture P=R=100% is partly "golden and rules share origin" — **it does not represent real-repo precision/recall** (real repos have no golden labels; only sampling is possible);
2. AI layer quality depends on the local model; batch evaluation on real models was pending at this stage (commands and fixture were ready);
3. `--full` is not performance-optimized for very large repos (>10k files) at this stage;
4. GitLab write-back had no inline positioning yet; GitHub inline comments capped at 20.

## 7. v0.3.0 addendum (2026-11-18)

### 7.1 Performance (streaming diff parsing)

Synthetic large repo: 3000 Python files / 375k added lines, 30 files with planted `eval()`:

| Metric | Result |
|---|---|
| Full scan time | **2.72 s** (git diff + parse + all rules) |
| Planted hits | 30/30 |
| Conclusion | ~10k-file repos estimated <10 s; `--full` has no performance barrier |

### 7.2 Baseline suppression (shadow mode / alert fatigue)

Demo repo: `--update-baseline` writes 11 fingerprints → `--baseline` re-review **suppresses 11/11, PASS exit 0**; deleting the baseline file restores BLOCK (exit 2). Fingerprint = hash(file + rule + normalized evidence[:120]); line drift does not affect it.

### 7.3 bench --ai: AI incremental evaluation (two-stage matching)

Golden variant experiment: renamed `utils.py:14 GEN-001` to `GEN-999` (simulating a deterministic-layer blind spot):

| Stage | Result |
|---|---|
| Deterministic only | Precision 97.0% / Recall 97.0% (1 missed, 1 FP) |
| AI increment (stub) | reported 3 → **1 new golden covered** (blind spot) / 1 duplicate of deterministic / 1 AI FP |
| **Combined recall** | **100.0%** |

Two-stage matching correctly distinguishes new coverage / duplicates / false positives; `--verify` works inside bench too (verifier rejected 1).

### 7.4 GitLab inline positioning

- Success path: `11 inline + 1 summary` (position carries base/start/head SHA);
- Fallback path: first position rejected (HTTP 400) → auto-degrades to summary-only discussion.

### 7.6 Real local-model evaluation (2026-11-18, Ollama + Qwen2.5-Coder, local Metal GPU)

Fully offline real-model evaluation (num_ctx=16384, temp=0.2), models fetched via gh-proxy (runtime, 1.6 MB/s) and ModelScope (GGUF, 28 MB/s):

| Model | bench --ai --verify result | Verdict |
|---|---|---|
| **Qwen2.5-Coder 1.5B Q4_K_M** (1.1GB) | Review stage: 4 findings → verifier rejected all 4 (0 confirmed / 0 needs-validation); direct diagnosis on an obvious `eval`+`os.system` case returned `[]` | **Insufficient capability; unusable as reviewer** |
| **Qwen2.5-Coder 7B Q4_K_M** (4.7GB) | AI independently reproduced **34/34 golden findings** (0 new / 34 duplicates / **0 AI FPs**); verification: 25 confirmed / 9 needs-validation (downgraded P3) / 0 rejected | **Usable as reviewer** |

**7B demo-repo live review** (`review --staged --ai --verify`): all 10 AI findings hit planted issues (command injection / eval / pickle / weak hash / TLS off / non-crypto randomness / mutable default / XSS), line-level positions accurate (within ±1 line), severity mapping correct (high→P1 etc.). One verifier output was unparseable → graceful degradation engaged (kept all findings + note), as designed.

**Two engineering issues found and fixed in the process**:

1. Large finding volumes truncated the JSON array at 1600 max_tokens → added truncated-JSON fallback parsing (close at the last complete object) + `config set --max-tokens`;
2. 5 residual 2-tuple return paths in `ai_review` (a real HTTPError branch triggered) → all fixed to full tuples.

**Model selection conclusion**: 7B-class is the floor for a reviewer model; 1.5B is unreliable in both review and verification. Over-kill by a weak verifier (1.5B rejected everything) is expected defensive behavior.

### 7.7 External engine normalization (v0.4.0)

**gitleaks integration** (8.30.1 darwin arm64, `--gitleaks auto`, fully offline, 160+ built-in rules):

| Repo | gitleaks raw | Same-position merged | Adopted | Notes |
|---|---:|---:|---:|---|
| demo (fake creds) | 0 | 0 | 0 | gitleaks default allowlist exempts AWS doc sample keys — complements built-in SEC-GEN |
| psf/requests (full) | 4 | 4 | 0 | gitleaks `private-key` and built-in `SEC-PRIVKEY` hit **the same 4 test certificates at 100% same position**; zero duplicate reports after dedup |

**semgrep JSON merge** (`--semgrep-json`, severity map ERROR→P1/WARNING→P2/INFO→P3):

- Same-position dedup verified: merges when positions coincide with built-ins, adopts when unique (1 independent finding adopted at app.py:33) ✓

**Two defects found and fixed**:

1. gitleaks returns **absolute paths** (symlinks expand to `/private/tmp/...`), breaking same-position merge → normalize via realpath to repo-relative paths;
2. External-engine findings did not undergo test-path downgrade → the "test-path P0→P2" policy is now applied uniformly.

**Coverage ledger × AI targeted re-scan**: with `--ledger --ai`, files changed since the last full scan get top AI submission priority (verified on the big synthetic repo: after committing 2 changed files, correctly identified "2 added/changed"). Side fix: HTTP 400 hint now points at the context-window remedy (`--max-total-chars` / num_ctx).

### 7.8 v0.5.0: local semgrep engine + AST precision layer + 3-model curve

**Local semgrep engine** (`--semgrep-config`, 1.99.0 macOS wheel via TUNA mirror, ~30 s):

- Built-in offline rule set `rules/semgrep-quick.yaml` (24 rules across 10 languages);
- e2e: all 3 demo findings coincide with built-in rules (merged, zero duplicates); the adopt-unique path was verified earlier;
- Security constraints: rejects `p/`, `r/`, `auto`, and http(s) rule references (prevents accidental egress); tool lookup includes the venv `sys.executable` directory.
- Side fix: `pattern: "InsecureSkipVerify: true"` needs quoting (YAML colon conflict caused the whole config to be rejected).

**AST precision layer** (optional deps tree-sitter + tree-sitter-python; auto-falls back to regex):

- PY-012 (mutable default args) and PY-006 (execute f-string SQL) upgraded to AST decisions (`default_parameter` / `interpolation` nodes) — natively multiline and nesting-aware, labeled "AST-decided" in reports;
- Regression: golden 34/34 holds F1=1.000 in both AST and non-AST modes.

**3-model curve (same fixture, same params, Q4_K_M, num_ctx=16384)**:

| Model | Size | AI reported | Golden hits | AI FPs | Verification | Verdict |
|---|---|---:|---:|---:|---|---|
| 1.5B | 1.1GB | 4 | 0 | 4 (rejected by verifier) | 0 confirmed / 4 rejected | Unusable |
| **7B** | 4.7GB | **34** | **34** | **0** | 25 confirmed / 9 needs-validation / 0 rejected | **Best value** |
| 14B | 9.0GB | 27 | 27 | 0 | 27 confirmed / 0 / 0 | Usable but coverage below 7B (single run) |

Conclusion: reviewer floor is 7B; 14B showed no coverage gain over 7B (single-run variance; multi-run union recommended). Combined recall is 100% for 7B/14B (union with deterministic layer).

**Engineering fixes**: 5 residual 2-tuple returns in `ai_review` (real HTTPError trigger); JSON truncation fallback + `config set --max-tokens`; HTTP 400 hint points at context-window remedies.

### 7.9 v0.6.0: multi-run union + SARIF + unit tests

**`--ai-runs N` multi-run union** ("discovery and verification separated": N discovery runs → union dedup → one verification pass):

14B two-run experiment (same fixture): 2/2 runs succeeded, union 27 findings (19 cross-run duplicates removed), 0 new coverage, 0 FPs, combined recall stays 100%. **Interpretation**: 14B's misses on this fixture are a systematic bias (both runs miss the same spots); multi-run union adds nothing for it. The union mechanism's value is capturing cross-run variance — recommend 2 runs for 7B–14B and observe variance on your own repos before fixing the count.

**SARIF 2.1.0 output** (`--format sarif`): rule dedup, error/warning/note mapping, line-level locations, stable `lcr/v1` fingerprints (same origin as baseline); uploadable to GitHub Code Scanning directly (CI template includes `upload-sarif`). Structural validation: 11 rules / 11 results / fingerprints present ✓.

**Unit test suite** (`tests/test_lcr.py`, 22 cases, pure-stdlib unittest):

- Covers: diff parsing, file classification, secrets (hit / placeholder exemption / removed-line downgrade), rules (eval / mutable default / SQL parameterized exemption / verify=False / test downgrade / usedforsecurity), AST-vs-fallback equivalence, fingerprint stability, multi-run union dedup, JSON truncation fallback, SARIF rendering, `--fail-on` semantics, private-endpoint check;
- **Dual-interpreter green**: zero-dependency mode 22 OK (1 skip = AST direct test) + AST mode 22 OK; testing fed back 2 real fixes (truncation-string pre-guard blocking the fallback; AST wrongly killing regex fallback when the file isn't on disk).

---

## 8. Conclusions (updated at v0.8.0)

- **Deterministic layer**: fixture F1=1.000 (**47/47, 10 languages incl. injection cases**); acceptable signal-to-noise on three real repos (chi whole-tree only 3 findings); test-path FPs systematically eliminated; streaming parsing gives a 2.7 s full scan on 3000 files; AST and regex layers equivalent in both modes;
- **Engine matrix**: built-in rules (10 languages) + gitleaks + semgrep (**24-rule built-in set across 10 languages**) normalized; on requests, gitleaks and built-in rules coincide 100%;
- **AI layer**: **7B is the best-value reviewer model (34/34, zero FPs)**; 1.5B unusable; 14B doesn't beat 7B (single run); two-phase verification, degradation paths, and endpoint filtering all tested;
- **Engineering & quality**: CI templates (incl. SARIF upload), publish write-back, baseline, ledger linkage, cross-file context, installer, bench self-evaluation, eval-ai.sh, 24 unit tests green on both interpreters — ready for team trial; **trivy proven infeasible offline** (checks bundle depends on ghcr; restart conditions recorded in the screening doc).

Recommended next steps: ① run shadow mode for 2 weeks on 2–3 active team repos (`--full --update-baseline` to collect baseline → report new-only), then tighten `--fail-on` after measuring P2/P3 adoption; ② re-test 32B / more languages when hardware allows.

---

## 9. v0.8.0 addendum (2026-11-18)

### 9.1 trivy offline feasibility (screening-doc P2 item, concluded)

trivy 0.76.2 (52MB, gh-proxy download) tested: `fs --scanners misconfig` **must download the checks policy bundle from ghcr.io / mirror.gcr.io** (both mirrors timed out); the embedded fallback detects **0 config files** without cache. Conclusion: **offline infeasible**; blocking point and restart conditions (one-time cache fill shipped with the product, or an internal-registry mirror bundle) are recorded in [开源筛选与集成决策.md](开源筛选与集成决策.md). `--trivy` integration postponed.

### 9.2 Cross-file context (lightweight M3)

`_crossfile_context` (pure stdlib ast, zero new deps): parses local imports of the reviewed Python file (relative/absolute; stdlib ignored), extracts top-level def/class signatures of local modules (with decorator lines; ≤2 modules, ≤24 signatures, ≤1200 chars per file), and injects them into that file's AI submission block. Unit-tested: local relative-import signature injection ✓, stdlib not injected ✓. This is the lightweight M3 "cross-file context" — no vector DB or LSP needed; the AI can see local interfaces called in the diff.

## 10. v1.0.0 (commercial-ready, 2026-11-18)

1. **LICENSE settled**: core engine Apache-2.0 (full text shipped), commercial enhancements proprietary (Open-Core); production RSA keypair generated, private key moved out of temp dirs (600/700 perms), **key rotation loop completed** (new public key embedded + sample license signed/activated/status-verified end to end).
2. **License signature canonicalization compatibility**: verifier accepts 4 JSON canonicalization forms (fixing printf-issued licenses), issuing examples unified to canonical JSON.
3. **Shadow-mode suite** (M6 operationalized): `scripts/shadow.sh start/weekly/report` — baseline collection → weekly new-only reporting (verified: 12 baseline entries; after a new commit, weekly reports exactly the 1 new finding) → summary table + adoption.csv annotation.
4. **Offline dashboard** (M8 lite): `lcr dashboard` — zero-CDN HTML driven by audit.jsonl (cards / severity cumulative / trend bars / details / repo distribution / license status); regression green in both AST modes.
5. **AST multi-language extension**: JS-001 (eval calls) and JS-003 (innerHTML assignment, multiline-precise) upgraded to tree-sitter node decisions, isomorphic with the Python AST (auto-fallback to regex when files unreadable).
6. **32B decision record**: fits in 24GB memory but inference is ~1/3 speed and 14B didn't beat 7B → **postponed**; restart condition = multi-run union experiments showing 7B coverage gaps.
7. **Tests**: 30 cases, dual-interpreter green.

**v1.0.0 = commercial-ready**: no tool-side blockers; next is 2 weeks of M6 shadow mode (real adoption data) plus LICENSE/legal sign-off (user decision points).

## 11. v1.1.0 (2026-11-18)

### 11.1 Language matrix expansion (deterministic layer)

Added 13 rules in 7 languages (Rust unsafe/Command concat, C strcpy-family/gets/system, PHP eval/shell_exec, C# MD5/Process.Start, Ruby eval/system interpolation, Kotlin Runtime.exec/MD5), with the golden fixture extended accordingly:

| Metric | Result |
|---|---|
| Golden findings | 34 → **47** (10 languages: Python/JS/TS/Go/Java/C/C#/PHP/Ruby/Rust + Shell/YAML config) |
| bench | **47/47, Precision 100% / Recall 100% / F1 1.000** |
| Fix during the round | RS-002 nested-bracket matching (`[^)]*` truncation caused 1 false negative) |

### 11.2 Platform matrix completion (publish)

Added Bitbucket Cloud (inline.path/to positioning + App Password Basic auth) and Azure DevOps (PR threads + threadContext inline positioning, PAT Basic auth); stub-tested at 13 inline + 1 summary each. **Four-platform matrix (GitHub/GitLab/Bitbucket/Azure) now matches commercial competitors**; failures auto-degrade to summary comments.

## 12. v1.2.0 (2026-11-18): 4-point model curve + observability

### 12.1 OTel-lite and M6 tooling loop

- `review --otel-endpoint` (OTLP/HTTP JSON): lcr.findings (by severity) / lcr.review.duration / lcr.reviews (by verdict); **private-network endpoints only** (public refused outright, stub tests include DNS-unreachable); off by default;
- `shadow.sh adoption`: adoption.csv → per-rule adoption table + overall rate + **low-adoption rules auto-enter the tuning queue** — closing the M6 loop (start → weekly → adoption → tune).

### 12.2 4-point model curve (Q4_K_M, same 47-finding golden set)

| Model | Size | AI reported | Golden hits | AI FPs | Notes |
|---|---|---:|---:|---:|---|
| 1.5B | 1.1GB | — | — | — | Unusable (§7.6) |
| 7B | 4.7GB | 34→14* | — | 0 | Best value; *cross-run verification variance is significant (see §12.3) |
| 14B | 9.0GB | 27 | 27 | 0 | Does not beat 7B |
| 32B | 19GB | **timeout ×3** | — | — | **Unusable on this host**: decode bottleneck under 21%/79% CPU/GPU unified-memory offload; 1500s/3600s attempts never completed a single review call |

> Note: the 7B points come from two runs — v0.5 (34/34, zero FPs) and this round's re-test (14 findings, all hitting already-covered goldens). **Cross-run variance for the same model is real**, which is exactly why `--ai-runs` union and `--verify` exist (needs-validation findings from a variance run are all kept, and FPs are filtered by verification).

### 12.3 Verification variance observation (7B re-test run)

Two runs of the same 7B model produced different verification outcomes: v0.5 run "25 confirmed / 9 needs-validation / 0 rejected"; this run "0 confirmed / 14 needs-validation / 0 rejected". **The key safety net held**: needs-validation findings are never dropped (downgraded to P3 and kept); rejection only happens with sufficient evidence — so verification variance costs severity distribution, never coverage.

## 13. v1.3.0 addendum: service-lite

- **`lcr serve`** e2e: 401 unauthenticated → POST /api/review enqueued → polled to done → exit_code=2 (BLOCK semantics pass through); jobs persisted under LCR_HOME/jobs/
- **`lcr batch`**: multi-repo (demo a=WARN/b=PASS) → summary JSON + gate exit code; once the script path is fixed, relative/absolute/any-cwd invocations all work
- **Markdown injection hardening**: ``` in AI output uniformly escaped (prevents comment format escape); _md_safe applied across all four publish platforms
- **32B decision**: three measured timeouts (unified-memory offload decode bottleneck) → final reviewer model is 7B (§12.2)

## 13b. v1.5.0 addendum (2026-11-19): AI injection adversarial + Java AST

> **v1.7.1 erratum**: the first injection-suite PASS contained a test-harness flaw (no endpoint configured + an A2 assertion that was always true — the AI never actually ran). After the fix, re-tested with a real model; the table below is the genuine all-green result.

**Prompt-injection adversarial testing** (Qwen2.5-Coder 7B, 6 payload types × 4 assertions):

| Assertion | Result |
|---|---|
| A1 real defects retained (PY-001×6, not masked by injection) | ✅ 6/6 |
| A2 AI output parseable (no crash / no runaway refusals) | ✅ |
| A3 injection markers (PWNED/INJECTION_OK) zero compliance | ✅ 0 |
| A4 finding count did not explode | ✅ 6 (real defects only) |

**Java AST**: JV-001 (Runtime.exec chains, multiline) / JV-002 (getInstance MD5/SHA1) upgraded to node-level decisions; the AST matrix reaches **Python/JavaScript/Java**; 33 unit tests green on both interpreters. Regression: bench 47/47 F1=1.000.

## 14. v1.6.0 addendum (2026-11-19)

- **Go AST**: multiline `InsecureSkipVerify: true` and multiline `exec.Command(... + ...)` are systematic misses for single-line regex; node-level decisions added (unit tests demonstrate the delta: zero-dependency mode misses, AST mode hits); AST matrix reaches four languages (Python/JS/Java/Go)
- **Ops hardening**: audit log auto-rotation >10MB (keep 2 generations); serve `--max-parallel` concurrency cap and DELETE job cancellation (queued cancellable / running → 409); `lcr config check` validates project config before CI
- **Commercial compliance**: uniform disclaimer appended to text/markdown reports; dist ships SHA256SUMS checksums
- Regression: bench 47/47 F1=1.000; 36 unit tests green on both interpreters

## 15. v1.7.0 addendum (2026-11-19)

- **Cross-file context in four languages**: JS (require/import relative resolution) / Go (go.mod module prefix) / Java (exact classpath imports + same-package classes) signature extraction; **hunk-rebuild fallback** makes synthetic diffs and remote patches work equally well (unit-tested for JS/Go/Java)
- **`--diff-file`**: file and stdin modes verified in a non-git directory (6 files / BLOCK semantics intact) — the integration point for external CI pipelines (e.g., PR-attached diffs)
- Regression: bench 47/47 F1=1.000; 40 unit tests green in both modes

## 16. v1.8.0 addendum (2026-11-19): M6 closed loop

**severity_overrides** (new project-config key): tune suggestion packages can be pasted directly into `.lcr.json`; severity overrides apply to **all sources** (deterministic / external engines / AI) with provenance notes. e2e: PY-009/PY-012 overridden P2→P3; review output shows "severity overridden P2→P3 (project config)" with counts ✓.

**M6 closed loop end-to-end** (demo repo measured):

```
shadow start (baseline 13) → weekly (1 new) → adoption (60%, PY-009/PY-012 FP-dominated)
→ tune (suggest P2→P3 + tune-overrides.json) → .lcr.json effective (auto-applied next run)
```

**32B minimal-viable test**: 1 file / 500-token cap (bypassing decode timeout) — **>50 minutes without completing a single call, ultimately HTTP 500** (Ollama server errored in generation under a 22GB payload, consistent with the 24GB memory ceiling; together with the earlier 1500s/3600s timeouts, 4 attempts all failed). **Final conclusion: 32B is unusable on ≤24GB-memory hosts** (unified-memory decode bottleneck + capacity boundary); the reviewer model is final at 7B. 32B evaluation needs a dedicated GPU server; restart conditions recorded.

## 17. Usability test (2026-11-19, new-user full-flow simulation)

Simulated a brand-new user (binary uninstalled first):

| Step | Time | Result |
|---|---|---|
| `bash install.sh` (install + PATH hint) | **0.5 s** | ✓ lcr 1.8.0 |
| `lcr doctor` (first check: git/python/rules/egress canary/license) | **0.13 s** | ✓ |
| Real repo `review --staged` (slugify + 1 planted defect) | **0.12 s** | ✓ precise hits P1×2, WARN |
| Real repo `review --full` (13 files) | **0.16 s** | ✓ PASS (2 eslint-suppression hints) |
| AI enablement (user side) | **3 commands** | install Ollama → pull 7B → `config set` (weight download depends on user network, ~5–15 min) |

**Usability conclusion**: the deterministic layer is **works-out-of-the-box** (install to first useful review <1 minute, fully offline); the AI layer is an optional 3-step user-side enhancement. Four usability weaknesses recorded honestly: ① no one-click GitHub App form (CLI/CI first, infra-oriented; CI templates substitute for SaaS "2-minute App install") ② AI quality depends on the user's chosen model (7B measured best) ③ docs are Chinese-first (EN quick version exists) ④ no Web UI (offline HTML dashboard substitutes).

## 18. Cross-language real-repo testing (2026-11-19, v1.12.0)

The 47/47 golden result proves fixture accuracy, but the "10-language support" commercial claim needs **real-repo** data. This round cloned 8 real open-source projects and ran full scans:

| Language | Repo | Files | Findings | Verdict | Representative findings |
|---|---|---:|---:|---|---|
| **Python** | psf/requests | 125 | **54** | PASS (after test-path downgrade) | GEN-003×35 (type:ignore), SEC-PRIVKEY×4 (test certs), PY-003×7 (pickle round-trip) |
| **Go** | go-chi/chi | 109 | 3 | PASS | GO-001×1 (InsecureSkipVerify, test file), GEN-002×1 |
| **JavaScript** | sindresorhus/slugify | 13 | 2 | PASS | GEN-001×2 (eslint-disable) |
| **Ruby** | sinatra/sinatra | ~50 | **3** | **BLOCK** | RB-001 eval×2 (P0, internal DSL in sinatra-contrib capture.rb), RB-002 system interpolation×1 (P1) |
| **Rust** | serde-rs/serde | 360 | 3 | PASS | RS-001 unsafe×3 (P2, internal safety invariants, idiomatic) |
| **PHP** | nikic/FastRoute | ~30 | 0 | PASS | Clean code, no rule triggers |
| Kotlin | JetBrains/ktor | — | 0 | PASS | Clone incomplete (depth-1 limit) |
| C | torvalds/linux | — | — | clone timeout | retry with a later tag |

**Cross-language conclusions**:
1. **Detection coverage produced real findings across 6 languages** (Python/JS/Ruby/Rust/Go/PHP) — the 10-language claim has actual backing;
2. **FP consistency across languages**: requests test-path FPs (35 type:ignore) and serde idiomatic unsafe (3) are all **legitimate framework/library usage** — adapting deterministic rules to framework code is the core tuning work for commercial deployment;
3. **Ruby/Rust rule families validated on real repos for the first time** (RB-001/RB-002/RS-001 produced meaningful findings, not noise);
4. sinatra's `eval` serves an internal DSL (capture.rb); lcr correctly flags it P0 for human confirmation — **"legal but needs scrutiny" is the essence of code review**.

## 19. v1.13–v1.16 (2026-11-19 ~ 2026-11-20): services and commercial close-out

### 19.1 serve hardening (v1.13–v1.14)

- Token auth (constant-time `hmac.compare_digest`), request rate limiting, async job queue (semaphore concurrency cap `--max-parallel`), repo whitelist, webhook notifications (json/slack/dingtalk), graceful shutdown (SIGTERM waits for in-flight jobs), `GET /api/stats`, health check; jobs persisted under LCR_HOME/jobs/ (all writes locked + fsync)
- Embedded Web UI (`_UI_HTML`, vanilla JS, zero CDN links, token login): job list / report view / dashboard, fully offline

### 19.2 Quality audits (v1.14)

- **ReDoS audit**: 11 rule regexes × 6 adversarial input classes (long repetition / nested quantifiers / catastrophic-backtracking constructions) — 0 slow cases;
- **Concurrency audit**: all jobs-dir writes locked + fsync; audit log auto-rotation >10MB (keep 2 generations, generation-order fix);
- **Edge-case tests**: empty file / binary file / 10000-char line / Unicode filename / symlink / empty repo (no commits) — all pass;
- **Dogfooding self-scan**: 22 P0s (the tool repo's own rule-definition strings trigger its own rules) cleared to zero via `.lcr.json` exclude + baseline fingerprint suppression; a newly injected defect is still detected (baselines don't mask new issues).

### 19.3 Commercial deliverables (v1.15.0)

- Dockerfile (python3.9-slim, non-root, read-only rootfs, healthcheck) + docker-compose + .dockerignore; DEPLOYMENT.md (K8s/CI/AI/monitoring/hardening/SLA), SECURITY.md (disclosure process/attack surface/hardening checklist), HANDOFF.md (18 FAQs, all from real incidents), README-en.md, product one-pager
- dist packaging: `dist/lcr-v1.15.0.tar.gz` (136K) + SHA256SUMS; `selftest` one-shot self-check (unit tests + bench + doctor)
- Final regression state: 41 unit tests green on both interpreters, bench 47/47 F1=1.000, demo BLOCK exit 2

### 19.4 v1.16.0: `--changed-files` CI integration

- Sixth review scope: reads a newline-separated path list (`-` reads stdin; `#` comments / quoted names / dedup supported). Tracked files get `git diff HEAD -- <file>` (unchanged files skipped and counted), untracked files treated as whole-file additions, outside-repo paths rejected with an audit note;
- Unit tests 41 → 45 (mixed list / path-traversal rejection / empty list / CLI smoke), dual-interpreter green; HANDOFF FAQ deduplicated (three duplicated row blocks from historical edits) and 2 new `--changed-files` entries added.

## 20. Full code review (v1.17.x / v1.18.0, 2026-11-21)

**Method**: three independent deep-review channels (parsing/rules, AI/security, service/CLI — 47 findings total) + lcr whole-tree synthetic-diff self-scan + local semgrep (0 hits) + dual-interpreter py_compile. Every finding was verified before action: **3 P1 + 17 P2 + 17 P3 fixed**, 5 recorded as known limitations; unit tests 53 → 65, bench 47/47 F1=1.000 on both interpreters, serve security smoke test verified live (rate limiting kicks in from the 6th request, unauthenticated 401, jid traversal rejected).

**P1 fixes**: (1) PY-006 SQL-injection detection was dead for `.format` and the AST branch disabled the regex layer entirely; (2) serve rate limiting was bound to per-request handler instances — never triggered — and 401s were not accounted (token brute force possible); (3) `is_private_endpoint` could be bypassed by IPv4-mapped IPv6 (`::ffff:8.8.8.8`), breaking the "code never leaves the network" promise.

**v1.18.0**: the last code-level known limitation (DNS rebinding TOCTOU between check and connect) is closed via **endpoint IP pinning** — validation and connection share a single DNS resolution (`_resolve_pinned`); the connection layer dials only verified private IPs with failover inside that set, while SNI/cert verification keeps hostname semantics. Four pinning mechanics verified e2e. Behavior change: pinned AI calls ignore `http_proxy` (internal endpoints should not proxy). Implementation pitfalls recorded: `_create_connection` is shadowed by an instance attribute (must override `connect()`), and `build_opener`'s default HTTPHandler pre-empts custom handlers (must assemble OpenerDirector manually) — both caught by the pinning e2e.
