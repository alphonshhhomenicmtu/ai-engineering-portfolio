# Interactive Remote AI Engineering Portfolio Site (v4.0)

Zero-backend static GitHub Pages portfolio (December 2026 CTO Systems Proof V4.0 Edition) showcasing verified production systems, fail-closed security firewalls, high-throughput simulation engines, and reproducible ML verification benchmarks:

- **PE-Verify V6.4.0**: `929/929` pytest passing (`0` failed, `1` Linux-only skip), `105` checks across `14` engineering domains, `72/72` controlled multi-domain hallucination catch at `0.0% FP`, `3.975ms` adversarial p99 latency with SymPy DoS bounds, AST circular-test detector, Stage-2 fail-closed verdict/MCP schema guard, standalone offline CLI (`zero_numpy_runtime=true`), paired with **8 air-gapped `--network none` Docker RL environments** (Python, Rust, Go `-race`, TypeScript, Three.js r172 3D, Linux SRE, 4-state anti-cheat + SHA-256 receipts).
- **OpenGuard-Solana**: `287/287` Vitest passing (offline M1 hardening preview; live browser firewall sandbox + public repo), full **Token-2022 7-extension guard**, **SHA-256 simulation-to-tx wire binding** (30s expiry), **deterministic ordered RPC failover** with canonical JSON quorum, Ed25519 signed intents, `BigInt` spend caps, zero-dep xAI Grok / MCP stdio 6-tool firewall, and SHA-256 hash-chained audit logs.
- **HiSim-Pro C++20 KV-Cache Simulator**: `8,444 req/s` deterministic 10,000-request replay (`DET=True` SHA-256), `+11.93pp` L1 hit rate and `-44.42%` TTFT on multi-turn coding-agent workloads (`S3-Radix` 3-tier `HBM -> Host DRAM -> NVMe` with congestion-aware prefetch vs LRU baselines), auto-compiled C++20 (`-O3 -Werror`) radix-hash/heap accelerator with bit-exact Python fallback (`29/29` pytest).
- **Multi-Modal & ML Verification Benchmarks**: Speech/acoustic verification (`DD-001 V4`, `R2=0.9482` standalone school-grouped CV, `0.9473` calibrated 5-fold CV, `6/6` paired wins, `80/80` pytest) and LLM stylometric attribution meta-fusion (`KG-002 V17`, `+3.11pp BA` on real 2,699-row OOF across `5/5` folds, `216/216` pytest).
- **Additional Live Shipped Releases**: **RoleForge Negotiation Studio** (`26/26` pytest, `0%` cross-tenant leak), **ReconPilot Audit Studio** (`39/39` pytest, BigInt parity), **FluxSpec Studio** (`152/152` pytest, `8/8` live FLUX 3 Video cinema cut), **Enterprise Feishu/DingTalk/WeCom Citation RAG Kit** (`25/25` pytest, HMAC/SHA-1 webhooks, pre-LLM PII redaction, SHA-256 hash-chained audit logs), **Atlassian Forge v3 MCP Suite** (`43/43` + `45/45` + `47/47`), **Security/Policy/Voice/RTOS Firewalls** (`102/102` ZecGuard Rust + `81/81` GeckoGuard + `77/77` VoiceGuard Cloud Run + `34/34` QNX-PulseGuard C++20 RTOS), **Go concurrency optimization** (`213/213 Go -race`), plus 5 deterministic in-browser sandboxes (`78/78` pytest parity) and direct per-order fixed-milestone scopes.

## Pages & Assets

- `index.html`: Pure idiomatic English V4.0 portfolio (zero CJK, zero em-dashes, zero external CDNs; tailored for international CTOs, evaluation teams, founders, and async engineering contracts).
- `zh.html`: Natural Chinese V4.0 companion portfolio (for APAC and domestic RMB engineering teams, synced to all December 2026 V4.0 benchmarks and 30%/70% milestone handover).
- `engine.js`: Pure ES module housing deterministic RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, and all 5 sandbox simulation engines (zero DOM or external CDN dependencies).
- `app.js`: Shared bilingual DOM controller mounting all 5 interactive sandboxes.
- `styles.css`: Responsive studio engineering stylesheet tested at `1440px` desktop and `390px` mobile with zero horizontal overflow.
- `tests/test_portfolio_site.mjs`: Automated Node (`node --test`) verification suite covering JS syntax, RFC crypto parity, all 5 sandboxes, HTML structure, V4.0 proof contracts, responsive CSS guards, and strict hygiene checks.

## Local Preview & Verification

```bash
# 1. Run automated unit, HTML contract, CSS responsive, and sanitization tests
node --test tests/test_portfolio_site.mjs

# 2. Preview locally in any browser
python3 -m http.server 8090
# Open http://127.0.0.1:8090/index.html or http://127.0.0.1:8090/zh.html
```
