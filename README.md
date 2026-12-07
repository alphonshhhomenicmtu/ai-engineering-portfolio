# Interactive Remote AI Engineering Portfolio Site

Zero-backend, static GitHub Pages portfolio showcasing 5 deterministic in-browser sandboxes mirroring our tested Python, FastAPI, n8n, MCP, and multi-agent guardrail engineering demos (78/78 pytest), plus a Go high-concurrency performance case study (213/213 Go -race).

## Pages & Assets

- `index.html`: Native English interactive portfolio (Upwork Fixed-Price, Contra USDC, HN Contract, international buyers).
- `zh.html`: Natural Chinese interactive portfolio (Eleduck / APAC buyers, including the 30% upfront deposit + milestone handover workflow).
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
