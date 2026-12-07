/**
 * DOM controller mounting all 4 deterministic interactive sandboxes on index.html (en) and zh.html (zh).
 */

import {
  EtlCircuitBreakerSim,
  MultiTenantRagEngine,
  TENANT_BRANDS,
  computeGiftPreview,
  evaluateWebhookTriage,
  extractAndAuditDocument,
} from './engine.js';

const IS_ZH = (document.documentElement.lang || '').toLowerCase().startsWith('zh');

function byId(id) {
  return document.getElementById(id);
}

function escapeHtml(str) {
  return String(str || '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;');
}

/* ---------------- Mount Sandbox 1: Export Gift Preview & n8n Pipeline ---------------- */

function mountGiftSandbox() {
  const skuEl = byId('s1-sku');
  const qtyEl = byId('s1-qty');
  const craftEl = byId('s1-craft');
  const brandEl = byId('s1-brand');
  const tagEl = byId('s1-tagline');
  const replayEl = byId('s1-replay');
  const swatches = Array.from(document.querySelectorAll('.swatch-btn[data-color]'));

  let activeColor = '#1E3A5F';

  function render() {
    const result = computeGiftPreview({
      skuId: skuEl.value,
      qty: Number(qtyEl.value),
      craftId: craftEl.value,
      colorHex: activeColor,
      brandText: brandEl.value,
      tagline: tagEl.value,
      simulateReplay: replayEl.checked,
    });

    byId('s1-svg-stage').innerHTML = result.svg;
    byId('s1-unit-price').textContent = `$${result.unitUsd.toFixed(2)}`;
    byId('s1-total-usd').textContent = `$${result.totalUsd.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;
    byId('s1-total-rmb').textContent = `¥${result.totalRmb.toLocaleString('en-US', { minimumFractionDigits: 2 })}`;

    const metaEl = byId('s1-quote-meta');
    if (IS_ZH) {
      metaEl.textContent = `${result.sku.fobPort} | 交期 ${result.sku.leadDays} | 阶梯折扣 ${result.discountPct}% | 版费 $${result.setupUsd} | 幂等键 ${result.idempotencyKey}`;
    } else {
      metaEl.textContent = `${result.sku.fobPort} | Lead ${result.sku.leadDays} | Volume discount ${result.discountPct}% | Setup $${result.setupUsd} | Key ${result.idempotencyKey}`;
    }

    const statusBadge = byId('s1-status-badge');
    if (!result.moqMet) {
      statusBadge.className = 'badge badge-warn';
      statusBadge.textContent = IS_ZH ? `低于起订量 (MOQ ${result.sku.moq})` : `BELOW MOQ (${result.sku.moq})`;
    } else if (result.replayedFromCache) {
      statusBadge.className = 'badge badge-info';
      statusBadge.textContent = IS_ZH ? `幂等缓存命中 (${result.totalLatencyMs}ms)` : `IDEMPOTENT CACHE HIT (${result.totalLatencyMs}ms)`;
    } else {
      statusBadge.className = 'badge badge-pass';
      statusBadge.textContent = IS_ZH ? `14 节点执行完成 (${result.totalLatencyMs}ms)` : `14 NODES OK (${result.totalLatencyMs}ms)`;
    }

    byId('s1-node-trace').innerHTML = result.nodes
      .map((n) => {
        const cls =
          n.status === 'cache_hit' || n.status === 'skipped_cached'
            ? 'trace-item is-cached'
            : n.status === 'moq_warning'
              ? 'trace-item is-warn'
              : 'trace-item';
        return `<div class="${cls}"><span class="t-name">${n.step}. ${escapeHtml(n.name)}</span><span>${n.ms}ms</span></div>`;
      })
      .join('');
  }

  for (const el of [skuEl, qtyEl, craftEl, brandEl, tagEl, replayEl]) {
    el.addEventListener('input', render);
    el.addEventListener('change', render);
  }
  for (const btn of swatches) {
    btn.addEventListener('click', () => {
      activeColor = btn.dataset.color || '#1E3A5F';
      swatches.forEach((b) => b.classList.toggle('active', b === btn));
      render();
    });
  }
  render();
}

/* ---------------- Mount Sandbox 2: Multi-Tenant RAG & GDPR Erasure ---------------- */

function mountRagSandbox() {
  const rag = new MultiTenantRagEngine();
  let activeTenant = 'negotiation-pro';

  const tenantButtons = Array.from(document.querySelectorAll('[data-tenant-btn]'));
  const queryInput = byId('s2-query');
  const runBtn = byId('s2-run-btn');
  const presetBtns = Array.from(document.querySelectorAll('[data-s2-preset]'));
  const softBtn = byId('s2-gdpr-soft');
  const hardBtn = byId('s2-gdpr-hard');
  const resetBtn = byId('s2-reset');

  function updateTenantChrome() {
    const brand = TENANT_BRANDS[activeTenant];
    const snap = rag.getUserSnapshot(activeTenant);
    tenantButtons.forEach((b) => b.classList.toggle('active-tab', b.dataset.tenantBtn === activeTenant));
    byId('s2-brand-label').textContent = `${brand.brandName} · ${brand.characterName}`;
    byId('s2-user-snapshot').textContent = IS_ZH
      ? `用户 eu_user_42 状态：会话 ${snap.activeSessions} | 消息 ${snap.activeMessages} | 记忆 ${snap.activeMemories} | 个人文档 ${snap.ownedDocs}`
      : `User eu_user_42 state: sessions ${snap.activeSessions} | messages ${snap.activeMessages} | memories ${snap.activeMemories} | owned docs ${snap.ownedDocs}`;
  }

  function runQuery() {
    const res = rag.query(activeTenant, queryInput.value);
    const badge = byId('s2-ground-badge');
    badge.className = res.grounded ? 'badge badge-pass' : 'badge badge-fail';
    badge.textContent = res.grounded
      ? IS_ZH ? '已引用溯源 (GROUNDED)' : 'GROUNDED'
      : IS_ZH ? '零泄漏拦截 (REFUSED)' : 'REFUSED (ZERO LEAKAGE)';

    byId('s2-reply').textContent = res.reply;
    byId('s2-budget').textContent = `${res.remainingBudget.toLocaleString('en-US')} tok`;
    byId('s2-cost').textContent = `${res.costMicroUsd} micro-USD`;

    const citeBox = byId('s2-citations');
    if (res.citations.length === 0) {
      citeBox.innerHTML = `<div class="citation-item">${IS_ZH ? '当前租户向量分区无匹配片段，已拒绝跨租户读取。' : 'No matching chunks inside active tenant partition. Cross-tenant retrieval is strictly blocked.'}</div>`;
    } else {
      citeBox.innerHTML = res.citations
        .map(
          (c) => `
          <div class="citation-item">
            <div class="citation-meta"><span>${escapeHtml(c.docId)}#c${c.chunkIndex} · ${escapeHtml(c.title)}</span><span>score ${c.score}</span></div>
            <div>${escapeHtml(c.snippet)}</div>
          </div>`,
        )
        .join('');
    }
    byId('s2-console').textContent = res.scrubbedLog;
    updateTenantChrome();
  }

  function triggerErasure(mode) {
    const out = rag.eraseUser(activeTenant, mode);
    byId('s2-console').textContent = JSON.stringify(out, null, 2);
    updateTenantChrome();
  }

  tenantButtons.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTenant = btn.dataset.tenantBtn;
      updateTenantChrome();
      runQuery();
    });
  });

  presetBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      queryInput.value = btn.dataset.s2Preset;
      runQuery();
    });
  });

  runBtn.addEventListener('click', runQuery);
  softBtn.addEventListener('click', () => triggerErasure('soft'));
  hardBtn.addEventListener('click', () => triggerErasure('hard'));
  resetBtn.addEventListener('click', () => {
    rag.reset();
    queryInput.value = 'What does OMEGA-PRICING-9472 allow?';
    updateTenantChrome();
    runQuery();
  });

  updateTenantChrome();
  runQuery();
}

/* ---------------- Mount Sandbox 3: Financial Extractor & MCP JSON-RPC Inspector ---------------- */

function mountMcpSandbox() {
  const docEl = byId('s3-doc');
  const scenarioEl = byId('s3-scenario');
  const toolBtns = Array.from(document.querySelectorAll('[data-s3-tool]'));
  let activeTool = 'extract_document_fields';

  function render() {
    const out = extractAndAuditDocument({
      docKey: docEl.value,
      scenario: scenarioEl.value,
      mcpTool: activeTool,
    });

    byId('s3-raw-source').textContent = out.fixture.rawSnippet;

    const badge = byId('s3-verdict-badge');
    const isRejected = out.verdict !== 'PASS' || !out.claimCheck.grounded;
    badge.className = isRejected ? 'badge badge-fail' : 'badge badge-pass';
    badge.textContent = isRejected
      ? IS_ZH ? `审计拦截 (${out.claimCheck.status})` : `AUDIT BLOCKED (${out.verdict} / ${out.claimCheck.status})`
      : IS_ZH ? 'SCHEMA & 算术全通过 (PASS)' : 'SCHEMA + ARITHMETIC PASS';

    byId('s3-audit-checks').innerHTML = out.arithmeticChecks
      .map(
        (c) => `
        <div class="event-row ${c.passed ? 'ok' : 'error'}">
          <strong>${c.passed ? 'PASS' : 'FAIL'}</strong> · ${escapeHtml(c.check)} (expected ${c.expected}, actual ${c.actual})
        </div>`,
      )
      .join('');

    const claimBox = byId('s3-claim-box');
    claimBox.className = `event-row ${out.claimCheck.grounded ? 'ok' : 'error'}`;
    claimBox.textContent = `[${out.claimCheck.status}] "${out.claimCheck.claim}" -> ${out.claimCheck.reason}`;

    byId('s3-mcp-req').textContent = JSON.stringify(out.mcpRequest, null, 2);
    byId('s3-mcp-res').textContent = JSON.stringify(out.mcpResponse, null, 2);

    toolBtns.forEach((b) => b.classList.toggle('active-tab', b.dataset.s3Tool === activeTool));
  }

  docEl.addEventListener('change', render);
  scenarioEl.addEventListener('change', render);
  toolBtns.forEach((btn) => {
    btn.addEventListener('click', () => {
      activeTool = btn.dataset.s3Tool;
      render();
    });
  });

  render();
}

/* ---------------- Mount Sandbox 4: Antifragile ETL Circuit Breaker & Schema Drift ---------------- */

function mountEtlSandbox() {
  const sim = new EtlCircuitBreakerSim();

  function render(snap) {
    const badge = byId('s4-state-badge');
    if (snap.state === 'CLOSED') {
      badge.className = 'badge badge-pass';
    } else if (snap.state === 'HALF_OPEN') {
      badge.className = 'badge badge-warn';
    } else {
      badge.className = 'badge badge-fail';
    }
    badge.textContent = `${snap.state} (t=${snap.clockSeconds}s)`;

    byId('s4-inserted').textContent = String(snap.metrics.inserted);
    byId('s4-updated').textContent = String(snap.metrics.updated);
    byId('s4-skipped').textContent = String(snap.metrics.skippedUnchanged);
    byId('s4-drift').textContent = String(snap.metrics.driftAlerts);
    byId('s4-fast-rej').textContent = String(snap.metrics.fastRejected);
    byId('s4-jobs').textContent = String(snap.metrics.creativeJobs);

    byId('s4-events').innerHTML = snap.events
      .map((ev) => `<div class="event-row ${ev.type}">[t=${ev.t}s] ${escapeHtml(ev.msg)}</div>`)
      .join('');

    const tbody = byId('s4-sku-rows');
    if (snap.items.length === 0) {
      tbody.innerHTML = `<tr><td colspan="5">${IS_ZH ? '点击「执行正常同步」拉取 5 条多源商品并生成 SHA-256 指纹。' : 'Click "Run Clean Sync" to ingest 5 multi-source SKUs and compute SHA-256 hashes.'}</td></tr>`;
    } else {
      tbody.innerHTML = snap.items
        .map(
          (it) => `
          <tr>
            <td class="mono">${escapeHtml(it.sku)}</td>
            <td>${escapeHtml(it.source)}</td>
            <td class="mono">$${it.finalPrice.toFixed(2)}</td>
            <td class="mono">rev ${it.revision}</td>
            <td class="mono">${escapeHtml(it.hash)}</td>
          </tr>`,
        )
        .join('');
    }
  }

  byId('s4-btn-sync').addEventListener('click', () => render(sim.runCleanSync()));
  byId('s4-btn-spike').addEventListener('click', () => render(sim.injectErrorSpike()));
  byId('s4-btn-cooldown').addEventListener('click', () => render(sim.advanceCooldown(30)));
  byId('s4-btn-drift').addEventListener('click', () => render(sim.injectSchemaDrift()));
  byId('s4-btn-price').addEventListener('click', () => render(sim.simulatePriceDrop()));
  byId('s4-btn-reset').addEventListener('click', () => {
    sim.reset();
    render(sim.snapshot());
  });

  // Boot with 1 clean sync so judges see real SHA-256 deduplicated rows immediately
  render(sim.runCleanSync());
}

/* ---------------- Mount Sandbox 5: Real-Time Webhook & Multi-Agent Triage Firewall ---------------- */

function mountTriageSandbox() {
  const scenarioEl = byId('s5-scenario');
  const tamperEl = byId('s5-tamper');
  const replayEl = byId('s5-replay');

  function render() {
    const out = evaluateWebhookTriage({
      scenarioId: scenarioEl.value,
      tamperSignature: tamperEl.checked,
      simulateReplay: replayEl.checked,
    });

    const badge = byId('s5-action-badge');
    if (out.httpStatus === 401 || out.policyAction === 'BLOCKED_INJECTION') {
      badge.className = 'badge badge-fail';
    } else if (out.policyAction === 'AUTO_DRAFT_READY') {
      badge.className = 'badge badge-pass';
    } else {
      badge.className = 'badge badge-warn';
    }
    badge.textContent =
      out.httpStatus === 401
        ? IS_ZH ? 'HTTP 401 验签拦截' : 'HTTP 401 HMAC REJECTED'
        : out.replayedFromCache
          ? `${out.policyAction} (CACHED)`
          : out.policyAction;

    byId('s5-http-status').textContent = `HTTP ${out.httpStatus}`;
    byId('s5-priority-sla').textContent = `${out.priority} · ${out.slaMinutes}m SLA`;
    byId('s5-queue').textContent = out.routingQueue;
    byId('s5-hmac-header').textContent = `X-Webhook-Signature: ${out.signatureSent.slice(0, 38)}...`;
    byId('s5-sanitized-body').textContent = out.sanitizedBody;

    byId('s5-stages').innerHTML = out.stageTraces
      .map((st) => {
        const cls = st.status === 'blocked' ? 'error' : st.status === 'flagged' ? 'warn' : 'ok';
        return `<div class="event-row ${cls}"><strong>${escapeHtml(st.stage)}</strong> (${st.ms}ms): ${escapeHtml(st.summary)}</div>`;
      })
      .join('');

    byId('s5-receipt').textContent = JSON.stringify(out.auditReceipt, null, 2);
  }

  for (const el of [scenarioEl, tamperEl, replayEl]) {
    el.addEventListener('change', render);
  }
  render();
}

document.addEventListener('DOMContentLoaded', () => {
  if (byId('s1-sku')) mountGiftSandbox();
  if (byId('s2-query')) mountRagSandbox();
  if (byId('s3-doc')) mountMcpSandbox();
  if (byId('s4-btn-sync')) mountEtlSandbox();
  if (byId('s5-scenario')) mountTriageSandbox();
});
