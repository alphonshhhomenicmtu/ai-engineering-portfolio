# Interactive Remote AI Engineering Portfolio Site (v3)

Zero-backend static GitHub Pages portfolio (Per-Order Client-Closing Edition) showcasing verified live production releases: **RoleForge Negotiation Studio** (`26/26` pytest, `0%` cross-tenant leak, live bilingual sandbox), **ReconPilot Audit Studio** (`39/39` pytest, zero-dependency exact-cent CLI + BigInt CN/EN browser reconciler, 1:1 Python-vs-JS parity), **PE-Verify V5.5** (`709/709` pytest, `72/72` 12-domain ablation, AST circular-test detector, standalone CLI), **FluxSpec Studio** (`152/152` pytest, `8/8` live FLUX 3 Video cinema cut), **Atlassian Forge v3 MCP Suite** (`43/43` + `45/45` + `47/47`), **Security/Policy/Voice Firewalls** (`102/102` + `81/81` + `77/77`), **Go concurrency** (`213/213 Go -race`), plus 5 deterministic in-browser sandboxes (`78/78 pytest`) and direct per-order fixed-milestone scopes.

## Pages & Assets

- `index.html`: Native English V3 portfolio (overseas USD/USDC buyers: Turing, BrainChain, Spiral, RSC, indie founders; verification harnesses, OWASP LLM Top 10 + CWE red-team suites, MCP guardrails, and Rust/Python/TS backends).
- `zh.html`: Natural Chinese V3 portfolio (domestic RMB buyers: Brix Labs, Eleduck, V2EX, TalentsAI; Agent RL environments, modular AI Agent & Citation RAG, Python data/finance reconciliation, interactive Web/H5 dashboards, and 30%/70% milestone handover).
- `engine.js`: Pure ES module housing deterministic RFC 6234 SHA-256, RFC 2104 HMAC-SHA256, and all 5 sandbox simulation engines (zero DOM or external CDN dependencies).
- `app.js`: Shared bilingual DOM controller mounting all 5 interactive sandboxes.
- `styles.css`: Responsive studio engineering stylesheet tested at `1440px` desktop and `390px` mobile with zero horizontal overflow.
- `tests/test_portfolio_site.mjs`: Automated Node (`node --test`) verification suite.

## Local Preview & Verification

```bash
# 1. Run automated unit, HTML contract, CSS responsive, and sanitization tests
node --test tests/test_portfolio_site.mjs

# 2. Preview locally in any browser
python3 -m http.server 8090
# Open http://127.0.0.1:8090/index.html or http://127.0.0.1:8090/zh.html
```
