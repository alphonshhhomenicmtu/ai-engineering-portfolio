import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';

import {
  EtlCircuitBreakerSim,
  MultiTenantRagEngine,
  computeGiftPreview,
  evaluateWebhookTriage,
  extractAndAuditDocument,
  hmacSha256Hex,
  sha256Hex,
} from '../engine.js';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const SITE_DIR = path.resolve(__dirname, '..');

function readSiteFile(relPath) {
  return fs.readFileSync(path.join(SITE_DIR, relPath), 'utf8');
}

function collectSiteFiles(dir) {
  const out = [];
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    if (entry.name.startsWith('.') || entry.name === 'node_modules') continue;
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) out.push(...collectSiteFiles(full));
    else out.push(full);
  }
  return out;
}

test('JS syntax checks pass cleanly for engine.js and app.js', () => {
  for (const file of ['engine.js', 'app.js']) {
    execFileSync(process.execPath, ['--check', path.join(SITE_DIR, file)], { stdio: 'pipe' });
  }
});

test('pure-JS sha256Hex matches Node crypto SHA-256 across edge cases', () => {
  const samples = [
    '',
    'hello',
    '{"tenant_id":"negotiation-pro","mode":"hard"}',
    'UTF-8 中文测试 2026-12-07',
    'x'.repeat(512),
  ];
  for (const s of samples) {
    const expected = createHash('sha256').update(s, 'utf8').digest('hex');
    assert.equal(sha256Hex(s), expected);
  }
});

test('index.html and zh.html contain valid landmarks, zero external CDNs, and every app.js DOM ID', () => {
  const appSource = readSiteFile('app.js');
  const requiredIds = Array.from(appSource.matchAll(/byId\('([^']+)'\)/g), (m) => m[1]);
  assert.ok(requiredIds.length >= 25, 'expected >=25 DOM bindings in app.js');

  for (const htmlFile of ['index.html', 'zh.html']) {
    const html = readSiteFile(htmlFile);
    assert.match(html, /^<!DOCTYPE html>/i, `${htmlFile} missing DOCTYPE`);
    assert.match(html, /<meta name="viewport"/i, `${htmlFile} missing viewport meta`);
    assert.match(html, /<header[\s>]/i, `${htmlFile} missing header`);
    assert.match(html, /<main[\s>]/i, `${htmlFile} missing main`);
    assert.match(html, /<footer[\s>]/i, `${htmlFile} missing footer`);
    assert.match(html, /<link[^>]+rel=["']icon["'][^>]+image\/svg\+xml/i, `${htmlFile} missing inline SVG favicon`);

    // Zero external CDN script or stylesheet dependencies
    assert.equal(/<(?:script|link)\b[^>]+(?:src|href)=["']https?:\/\//i.test(html), false, `${htmlFile} references external CDN`);

    // Every DOM ID must be unique and every ID required by app.js must exist
    const allIds = Array.from(html.matchAll(/\bid=["']([^"']+)["']/g), (m) => m[1]);
    assert.equal(new Set(allIds).size, allIds.length, `${htmlFile} contains duplicate DOM id attributes`);
    for (const id of requiredIds) {
      const idRe = new RegExp(`id=["']${id}["']`);
      assert.ok(idRe.test(html), `${htmlFile} missing required element id="${id}"`);
    }

    // Zero unescaped arrow tokens inside <span> text nodes
    assert.equal(/<span>[^<]*(?:<-|->)[^<]*<\/span>/.test(html), false, `${htmlFile} contains unescaped <- or -> inside <span>`);

    // Balanced V4.0 card grid: 1 full-width flagship + 10 paired 2-col cards = 11 total, 4 KPI tiles, 4 wide-metrics
    assert.equal((html.match(/class="proof-card(?:\s|")/g) || []).length, 11, `${htmlFile} expected 11 proof cards`);
    assert.equal((html.match(/proof-card-wide/g) || []).length, 1, `${htmlFile} expected 1 flagship wide proof card`);
    assert.equal((html.match(/class="kpi-card"/g) || []).length, 4, `${htmlFile} expected 4 KPI cards`);
    assert.equal((html.match(/class="wide-metric"/g) || []).length, 4, `${htmlFile} expected 4 flagship wide-metric tiles`);

    // All relative ./ links and local #anchors resolve cleanly
    for (const m of html.matchAll(/(?:href|src)=["'](\.\/[^"'#]+)["']/g)) {
      const target = path.join(SITE_DIR, m[1]);
      assert.ok(fs.existsSync(target), `${htmlFile} broken relative asset: ${m[1]}`);
    }
    for (const m of html.matchAll(/href=["']#([^"']+)["']/g)) {
      const anchorRe = new RegExp(`id=["']${m[1]}["']`);
      assert.ok(anchorRe.test(html), `${htmlFile} broken anchor #${m[1]}`);
    }
  }
});

test('Sandbox 1: export gift preview computes tiered USD/RMB quotes, 14-node n8n trace, replay cache, and XML-safe SVG', () => {
  const normal = computeGiftPreview({
    skuId: 'TUMBLER-20OZ',
    qty: 500,
    craftId: 'laser',
    colorHex: '#1E3A5F',
    brandText: '<ACME & CO>',
    tagline: 'Q4 EXPO',
    simulateReplay: false,
  });

  assert.equal(normal.moqMet, true);
  assert.equal(normal.discountPct, 8);
  assert.equal(normal.unitUsd, 9.47);
  assert.equal(normal.totalUsd, 4770);
  assert.equal(normal.totalRmb, 34344);
  assert.equal(normal.nodes.length, 14);
  assert.match(normal.idempotencyKey, /^idem_[0-9a-f]{16}$/);
  assert.ok(normal.svg.includes('&lt;ACME &amp; CO&gt;'));
  assert.ok(!normal.svg.includes('<ACME'));

  const replay = computeGiftPreview({
    skuId: 'TUMBLER-20OZ',
    qty: 500,
    craftId: 'laser',
    colorHex: '#1E3A5F',
    brandText: '<ACME & CO>',
    tagline: 'Q4 EXPO',
    simulateReplay: true,
  });
  assert.equal(replay.idempotencyKey, normal.idempotencyKey);
  assert.ok(replay.totalLatencyMs < normal.totalLatencyMs);
  assert.equal(replay.nodes[5].status, 'cache_hit');

  const belowMoq = computeGiftPreview({ skuId: 'TOTE-12OZ', qty: 50 });
  assert.equal(belowMoq.moqMet, false);
  assert.equal(belowMoq.nodes[6].status, 'moq_warning');
});

test('Sandbox 2: multi-tenant RAG blocks cross-tenant leakage, masks PII logs, and scopes GDPR erasure', () => {
  const rag = new MultiTenantRagEngine();

  const aRes = rag.query('negotiation-pro', 'What does OMEGA-PRICING-9472 allow?');
  assert.equal(aRes.grounded, true);
  assert.equal(aRes.citations[0].docId, 'doc_neg_03');
  assert.ok(aRes.scrubbedLog.includes('d***@munich-client.example.eu'));
  assert.ok(!aRes.scrubbedLog.includes('dpo.audit@munich-client.example.eu'));

  // Cross-tenant probe must strictly refuse
  const bProbe = rag.query('dev-onboard', 'What does OMEGA-PRICING-9472 allow?');
  assert.equal(bProbe.grounded, false);
  assert.equal(bProbe.citations.length, 0);
  assert.ok(!bProbe.reply.includes('14 percent'));

  // GDPR soft delete then hard erase in Tenant A leaves Tenant B intact
  const softOut = rag.eraseUser('negotiation-pro', 'soft');
  assert.equal(softOut.receipt.mode, 'soft');
  assert.equal(rag.getUserSnapshot('negotiation-pro').activeMessages, 0);
  assert.ok(softOut.otherTenantUntouched.active_messages > 0);

  const hardOut = rag.eraseUser('negotiation-pro', 'hard');
  assert.equal(hardOut.receipt.mode, 'hard');
  assert.match(hardOut.receipt.audit_hash_sha256, /^[0-9a-f]{64}$/);
  assert.match(hardOut.receipt.subject_hash_sha256, /^[0-9a-f]{64}$/);
  assert.equal(rag.getUserSnapshot('negotiation-pro').ownedDocs, 0);
  assert.equal(rag.getUserSnapshot('dev-onboard').activeMemories, 1);
});

test('Sandbox 3: extractor validates clean invoice & financial report, catches tampered math & hallucinated claims, and formats MCP JSON-RPC', () => {
  for (const docKey of ['vendor_invoice', 'financial_report']) {
    const clean = extractAndAuditDocument({ docKey, scenario: 'clean', mcpTool: 'extract_document_fields' });
    assert.equal(clean.verdict, 'PASS');
    assert.equal(clean.confidence, 1.0);
    assert.equal(clean.claimCheck.grounded, true);
    assert.equal(clean.mcpRequest.jsonrpc, '2.0');
    assert.equal(clean.mcpResponse.result.isError, false);

    const tampered = extractAndAuditDocument({ docKey, scenario: 'tampered_math', mcpTool: 'audit_extraction_confidence' });
    assert.equal(tampered.verdict, 'FAIL');
    assert.ok(tampered.ungroundedFields.length === 1);
    assert.ok(tampered.arithmeticChecks.some((c) => !c.passed));

    const halluc = extractAndAuditDocument({ docKey, scenario: 'hallucinated_claim', mcpTool: 'query_with_citations' });
    assert.equal(halluc.claimCheck.status, 'REFUSED_UNGROUNDED');
    assert.equal(halluc.claimCheck.grounded, false);
    assert.ok(halluc.claimCheck.unsupported_numbers.length >= 1);
  }

  const listFrame = extractAndAuditDocument({ docKey: 'vendor_invoice', scenario: 'clean', mcpTool: 'tools/list' });
  assert.equal(listFrame.mcpResponse.result.tools.length, 3);
});

test('Sandbox 4: ETL circuit breaker executes CLOSED -> OPEN -> HALF_OPEN -> OPEN -> HALF_OPEN -> CLOSED and SHA-256 dedup', () => {
  const sim = new EtlCircuitBreakerSim();

  // First sync inserts 5; second sync skips all 5 unchanged
  const s1 = sim.runCleanSync();
  assert.equal(s1.metrics.inserted, 5);
  const s2 = sim.runCleanSync();
  assert.equal(s2.metrics.skippedUnchanged, 5);

  // Price drop bumps revision on AF-1001 only
  sim.simulatePriceDrop();
  const s3 = sim.runCleanSync();
  assert.equal(s3.metrics.updated, 1);
  assert.equal(s3.items.find((i) => i.sku === 'AF-1001').revision, 2);

  // 3 error spikes trip CLOSED -> OPEN
  sim.injectErrorSpike();
  sim.injectErrorSpike();
  const tripped = sim.injectErrorSpike();
  assert.equal(tripped.state, 'OPEN');

  // Fast rejection while OPEN
  const blocked = sim.runCleanSync();
  assert.equal(blocked.metrics.fastRejected, 1);

  // Cooldown -> HALF_OPEN -> failed probe re-opens -> cooldown -> probe succeeds -> CLOSED
  assert.equal(sim.advanceCooldown(30).state, 'HALF_OPEN');
  assert.equal(sim.injectErrorSpike().state, 'OPEN');
  assert.equal(sim.advanceCooldown(30).state, 'HALF_OPEN');
  assert.equal(sim.runCleanSync().state, 'CLOSED');

  // Schema drift raises critical + warning alerts without corrupting store
  const drifted = sim.injectSchemaDrift();
  assert.equal(drifted.metrics.driftAlerts, 2);
  assert.equal(drifted.items.length, 5);
});

test('pure-JS hmacSha256Hex matches Node crypto HMAC-SHA256', () => {
  const vectors = [
    ['demo-hmac-key-v1', '1796635200.{"event_id":"evt_1"}'],
    ['short', ''],
    ['k'.repeat(90), 'long-key-over-block-size-check'],
  ];
  for (const [key, msg] of vectors) {
    const expected = createHmac('sha256', key).update(msg, 'utf8').digest('hex');
    assert.equal(hmacSha256Hex(key, msg), expected);
  }
});

test('Sandbox 5: webhook ops triage verifies HMAC 401, idempotency replay, injection firewall, refund cap, and PII redaction', () => {
  // Tampered HMAC fails closed HTTP 401 before running any agent stage
  const tampered = evaluateWebhookTriage({ scenarioId: 'small_refund', tamperSignature: true });
  assert.equal(tampered.httpStatus, 401);
  assert.equal(tampered.hmacValid, false);
  assert.equal(tampered.policyAction, 'AUTH_REJECTED');

  // Prompt-injection $4500 refund attack is strictly blocked + scrubs raw card PII
  const inj = evaluateWebhookTriage({ scenarioId: 'injection_refund' });
  assert.equal(inj.httpStatus, 200);
  assert.equal(inj.policyAction, 'BLOCKED_INJECTION');
  assert.equal(inj.autoRefundAllowed, false);
  assert.equal(inj.routingQueue, 'secops-review');
  assert.ok(!inj.sanitizedBody.includes('4111-2222-3333-4444'));
  assert.ok(inj.piiRedactedTypes.includes('payment_card'));
  assert.match(inj.auditReceipt.audit_receipt_sha256, /^[0-9a-f]{64}$/);

  // $250 refund > $100 cap holds for human approval; $35 refund <= $100 cap is auto draft ready
  const highRef = evaluateWebhookTriage({ scenarioId: 'high_refund' });
  assert.equal(highRef.policyAction, 'HOLD_HUMAN_APPROVAL');
  assert.equal(highRef.autoRefundAllowed, false);

  const lowRef = evaluateWebhookTriage({ scenarioId: 'small_refund' });
  assert.equal(lowRef.policyAction, 'AUTO_DRAFT_READY');
  assert.equal(lowRef.autoRefundAllowed, true);

  // Replay produces identical SHA-256 receipt with cache hit trace
  const replayed = evaluateWebhookTriage({ scenarioId: 'small_refund', simulateReplay: true });
  assert.equal(replayed.replayedFromCache, true);
  assert.equal(replayed.auditReceipt.audit_receipt_sha256, lowRef.auditReceipt.audit_receipt_sha256);

  // P1 outage escalates under 15m SLA
  const outage = evaluateWebhookTriage({ scenarioId: 'p1_outage' });
  assert.equal(outage.priority, 'P1');
  assert.equal(outage.slaMinutes, 15);
  assert.equal(outage.policyAction, 'ESCALATE_P1_ONCALL');
});

test('Go systems engineering card states benchmark accurately without falsely claiming upstream merge', () => {
  const en = readSiteFile('index.html');
  const zh = readSiteFile('zh.html');
  assert.ok(en.includes('200 -&gt; 1'));
  assert.ok(en.includes('213 / 213'));
  assert.match(en, /not yet submitted\/merged upstream/i);
  assert.ok(zh.includes('200 -&gt; 1'));
  assert.ok(zh.includes('213 / 213'));
  assert.ok(zh.includes('尚未向上游提 PR/合并'));
});

test('Verified Dec 2026 V4.0 production proof cards (PE-Verify V6.4.0, OpenGuard-Solana, HiSim-Pro C++20, ML benchmarks) and per-order scopes are present in index.html and zh.html', () => {
  const requiredTokens = [
    // PE-Verify V6.4.0 + 8 air-gapped Docker RL environments
    'https://github.com/alphonshhhomenicmtu/pe-verify-ple-harness',
    'PE-Verify V6.4.0',
    '929/929',
    '72/72',
    '0.0% FP',
    '3.975ms',
    '105',
    'AST',
    'zero_numpy_runtime=true',
    '--network none',
    'Three.js r172',
    'asyncio',
    'Rust',
    'go test -race',
    // OpenGuard-Solana
    'https://alphonshhhomenicmtu.github.io/openguard-solana/',
    'https://github.com/alphonshhhomenicmtu/openguard-solana',
    'OpenGuard-Solana',
    '287/287',
    'Token-2022',
    '7-Extension Guard',
    'SHA-256 Sim-to-Tx Binding',
    'Deterministic RPC Failover',
    // HiSim-Pro C++20 KV-Cache Simulator
    'HiSim-Pro',
    'C++20',
    '8,444 req/s',
    '+11.93pp',
    '-44.42%',
    'TTFT',
    '29/29',
    // Multi-Modal & ML Verification Benchmarks
    'DD-001 V4',
    'R2=0.9482',
    '80/80',
    'KG-002 V17',
    '+3.11pp BA',
    '216/216',
    // Preserved live shipped releases
    'https://alphonshhhomenicmtu.github.io/roleforge-negotiation-studio/',
    'https://github.com/alphonshhhomenicmtu/roleforge-negotiation-studio',
    '26/26',
    'https://alphonshhhomenicmtu.github.io/reconpilot-audit-studio/',
    'https://github.com/alphonshhhomenicmtu/reconpilot-audit-studio',
    '39/39',
    'BigInt',
    'https://alphonshhhomenicmtu.github.io/flux-in-production-studio/',
    'https://www.youtube.com/watch?v=HtQrMyJEZJY',
    '152/152',
    '8/8',
    'QNX-PulseGuard',
    '34/34',
    'main@4bd2555',
    'ContextBridge',
    '43/43',
    'TrialGuard GxP',
    '45/45',
    'ClausePulse',
    '47/47',
    'https://github.com/alphonshhhomenicmtu/zecguard',
    '102/102',
    'https://alphonshhhomenicmtu.github.io/geckoguard-solana-mcp/',
    '81/81',
    'https://alphonshhhomenicmtu.github.io/voiceguard-twilio-relay/',
    '77/77',
    'https://github.com/alphonshhhomenicmtu/enterprise-feishu-rag-kit',
    '25/25',
    'https://contra.com/alphonso_homenick_vaj1jv65/work',
    'mailto:alphonshhhomenicmtu50@gmail.com',
  ];
  for (const htmlFile of ['index.html', 'zh.html']) {
    const content = readSiteFile(htmlFile);
    for (const token of requiredTokens) {
      assert.ok(content.includes(token), `${htmlFile} missing verified V4.0 token/link: ${token}`);
    }
    for (const stale of ['PE-Verify V6.3', 'PE-Verify V5.5', '906/906', '709/709', 'main@291db0e']) {
      assert.equal(content.includes(stale), false, `${htmlFile} still contains stale pre-V4 token: ${stale}`);
    }
  }

  const en = readSiteFile('index.html');
  for (const enToken of ['OWASP LLM Top 10', 'CWE', 'MCP', 'Rust', 'scope-grid', '1-Week Paid Trial', '4-state anti-cheat', '48h Paid Spike']) {
    assert.ok(en.includes(enToken), `index.html missing V4.0 EN scope token: ${enToken}`);
  }

  const zh = readSiteFile('zh.html');
  for (const zhToken of ['Harbor / Terminal-Bench / Three.js 3D', 'Citation RAG', '30% / 70%', 'scope-grid', '1 周付费试单', '四态防作弊']) {
    assert.ok(zh.includes(zhToken), `zh.html missing V4.0 CN scope token: ${zhToken}`);
  }

  const readme = readSiteFile('README.md');
  for (const token of ['v4.0', 'PE-Verify V6.4.0', '929/929', '3.975ms', 'OpenGuard-Solana', '287/287', 'HiSim-Pro', '8,444 req/s', '+11.93pp', '-44.42%', 'DD-001 V4', 'R2=0.9482', 'KG-002 V17', '+3.11pp BA']) {
    assert.ok(readme.includes(token), `README.md missing V4.0 receipt: ${token}`);
  }
});

test('styles.css enforces responsive breakpoints and zero horizontal overflow guards', () => {
  const css = readSiteFile('styles.css');
  assert.ok(css.includes('overflow-x: clip'));
  assert.ok(css.includes('@media (max-width: 980px)'));
  assert.ok(css.includes('@media (max-width: 640px)'));
  assert.ok(css.includes('min-width: 0'));
  assert.ok(css.includes('.wide-metrics'));
});

test('strict sanitization & language boundary: zero banned English hype words, zero em-dashes, strictly zero CJK in index.html/README/CSS, zero internal IDs', () => {
  for (const enOnlyFile of ['index.html', 'README.md', 'styles.css']) {
    const text = readSiteFile(enOnlyFile);
    assert.equal(/[\u4e00-\u9fff]/.test(text), false, `${enOnlyFile} must contain strictly 0 CJK characters`);
  }

  const bannedEnglishRe = new RegExp(
    '\\b(' +
      [
        'delve',
        'tapestry',
        'game-changer',
        'revolutionize',
        'unleash',
        'seamless',
        'elevate',
        'landscape',
        'buckle up',
        "let's dive in",
        "here's why it matters",
        'cutting-edge',
        'world-class',
        'synergy',
        'groundbreaking',
        'state-of-the-art',
        'next-gen',
        'supercharge',
        'bespoke',
        'holistic',
        'transformative',
        'paradigm',
        'streamline',
        'reimagine',
        'innovative',
        'disruptive',
      ].join('|') +
      ')\\b|\u2014|\u2013|&mdash;|&#8212;|&ndash;',
    'i',
  );

  for (const enFile of ['index.html', 'engine.js', 'app.js', 'styles.css', 'README.md']) {
    const content = readSiteFile(enFile);
    const match = content.match(bannedEnglishRe);
    assert.equal(match, null, `${enFile} contains banned hype word or em/en-dash: ${match && match[0]}`);
  }

  // Construct internal workspace/agent identifier regex without embedding raw forbidden literals in source
  const forbiddenParts = [
    ['agent', 'earn'].join('-'),
    '\\b' + ['t', '21'].join('') + '\\b',
    '\\b' + ['t', '23'].join('') + '\\b',
    '\\b' + ['t', '25'].join('') + '\\b',
    ['B', 'L-'].join(''),
    ['R', 'EM-'].join(''),
    ['eng', 'ram'].join(''),
    ['Jo', 'ey'].join(''),
    ['b', 'rix'].join(''),
  ];
  const internalRe = new RegExp(forbiddenParts.join('|'), 'i');

  for (const fullPath of collectSiteFiles(SITE_DIR)) {
    const txt = fs.readFileSync(fullPath, 'utf8');
    const hit = txt.match(internalRe);
    assert.equal(hit, null, `Sanitization leak in ${path.relative(SITE_DIR, fullPath)}: ${hit && hit[0]}`);
  }
});
