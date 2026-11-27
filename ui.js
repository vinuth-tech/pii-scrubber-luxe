/**
 * ui.js
 * PII Scrubber Luxe — UI orchestration layer.
 * Handles: input, diff view, stats, drag-drop, FileReader, export, toasts,
 * count-up animations, theme toggle, mapping table, synchronized scrolling.
 *
 * No fetch, no XMLHttpRequest, no external dependencies.
 */

'use strict';

import { detect, ENTITY_TYPES, ENTITY_LABELS } from './detectors.js';
import { redact, PseudoMap } from './redactor.js';

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------
const SAMPLE_TEXT = `--- INTERNAL MEMO — ACME FINANCIAL SERVICES ---
Ref: AML-2024-07-REV-003  |  Classification: CONFIDENTIAL

Recipients:
  Priya Mehta   <Priya.Mehta@acmefinancial.in>
  Rohit Sharma  <rohit.sharma@ACMEFINANCIAL.IN>
  Alicia Torres <a.torres@globalfunds.co.uk>

--- CLIENT RECORDS ---

Client 1 — Arjun Kapoor
  Mobile    : +91-98765-43210
  Alternate : 09871234567
  Email     : arjun.kapoor.wealth@gmail.com
  Aadhaar   : 2345 6789 0124     [VALID — Verhoeff OK]
  PAN       : ABCPK1234F
  CC (Visa) : 4111 1111 1111 1111  [VALID — Luhn OK]
  CC (bad)  : 1234 5678 9012 3456  [INVALID — Luhn fails, must be skipped]

Client 2 — Meera Nair
  Mobile    : 7894561230
  Office    : +44 20 7946 0958
  Email     : MEERA.NAIR@HDFC.CO.IN
  Aadhaar   : 999999999999         [INVALID — first digit 9 but Verhoeff fails]
  PAN       : BZNPM9876G
  CC (MC)   : 5500 0000 0000 0004  [VALID — Luhn OK]
  CC (Amex) : 3714 496353 98431    [VALID — Luhn OK]

Client 3 — Duplicate test
  Same email: arjun.kapoor.wealth@gmail.com
  Same PAN  : ABCPK1234F
  Same CC   : 4111 1111 1111 1111

--- NETWORK LOGS ---
Server IPs  : 192.168.1.1, 10.0.0.255, 172.16.254.1
Bad IP      : 999.888.777.666   [INVALID — octets out of range, must be skipped]
Loopback    : 127.0.0.1

--- SHOULD NOT BE DETECTED ---
Random 12 digits : 123456789012   [fails Verhoeff, must be skipped]
Random 16 digits : 1234567890123456  [fails Luhn, must be skipped]
Partial match    : ZZZZY9999Z     [fails PAN 4th-char rule, must be skipped]
Not a phone      : version 9.1.0
Not an email     : user @ host
ZIP code         : 110001

--- CSV STRUCTURE TEST ---
"name","email","phone","amount"
"John Doe","john.doe@testcorp.com","+919988776655","15000"
"Jane Smith","jane.smith@example.org","08123456789","22500"
"Bob Kumar","BOB.KUMAR@WORK.NET","+1-800-555-0199","9800"
`;

const ENTITY_COLORS = {
  EMAIL:       'entity-email',
  PHONE:       'entity-phone',
  IP_ADDRESS:  'entity-ip',
  PAN:         'entity-pan',
  AADHAAR:     'entity-aadhaar',
  CREDIT_CARD: 'entity-card',
};

// ---------------------------------------------------------------------------
// State
// ---------------------------------------------------------------------------
let currentText    = '';
let currentMode    = 'full';
let enabledTypes   = new Set(ENTITY_TYPES);
let lastEntities   = [];
let lastSkipped    = 0;
let pseudoMap      = new PseudoMap();
let debounceTimer  = null;
let currentFileName = 'text.txt';
let revealOriginals = false;
let networkRequests = 0; // Always stays 0

// ---------------------------------------------------------------------------
// Escape HTML (security: never use innerHTML with raw user text)
// ---------------------------------------------------------------------------
function escapeHtml(str) {
  return str
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

// ---------------------------------------------------------------------------
// Count-up animation
// ---------------------------------------------------------------------------
function animateCount(el, target, duration = 600) {
  const start = performance.now();
  const from  = parseInt(el.dataset.current || '0', 10);
  el.dataset.current = target;

  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
    el.textContent = target;
    return;
  }

  function step(now) {
    const elapsed  = now - start;
    const progress = Math.min(elapsed / duration, 1);
    // ease-out cubic
    const ease     = 1 - Math.pow(1 - progress, 3);
    el.textContent = Math.round(from + (target - from) * ease);
    if (progress < 1) requestAnimationFrame(step);
  }
  requestAnimationFrame(step);
}

// ---------------------------------------------------------------------------
// Toast notifications
// ---------------------------------------------------------------------------
function showToast(message, type = 'success') {
  const container = document.getElementById('toast-container');
  const toast     = document.createElement('div');
  toast.className = `toast toast--${type}`;
  toast.setAttribute('role', 'status');
  toast.setAttribute('aria-live', 'polite');

  const icon = type === 'success'
    ? `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><polyline points="20 6 9 17 4 12"/></svg>`
    : `<svg width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" aria-hidden="true"><circle cx="12" cy="12" r="10"/><line x1="12" y1="8" x2="12" y2="12"/><line x1="12" y1="16" x2="12.01" y2="16"/></svg>`;

  const p = document.createElement('p');
  p.textContent = message;

  toast.innerHTML = icon;
  toast.appendChild(p);
  container.appendChild(toast);

  // Animate in
  requestAnimationFrame(() => toast.classList.add('toast--visible'));

  setTimeout(() => {
    toast.classList.remove('toast--visible');
    toast.addEventListener('transitionend', () => toast.remove(), { once: true });
  }, 3000);
}

// ---------------------------------------------------------------------------
// Build highlighted HTML for diff panels
// ---------------------------------------------------------------------------
function buildHighlightedHtml(text, entities, isOriginal) {
  if (entities.length === 0) {
    return `<pre class="diff-pre">${escapeHtml(text)}</pre>`;
  }

  let html   = '<pre class="diff-pre">';
  let cursor = 0;
  let lineNo = 1;

  // Add line number at start
  html += `<span class="line-number" aria-hidden="true">${String(lineNo).padStart(3,' ')}</span>`;

  for (const entity of entities) {
    // Text before entity
    const before = text.slice(cursor, entity.start);
    const beforeLines = before.split('\n');
    beforeLines.forEach((seg, i) => {
      if (i > 0) {
        lineNo++;
        html += `\n<span class="line-number" aria-hidden="true">${String(lineNo).padStart(3,' ')}</span>`;
      }
      html += escapeHtml(seg);
    });

    // Entity highlight
    const colorClass = ENTITY_COLORS[entity.type] || '';
    const tooltipText = escapeHtml(`${ENTITY_LABELS[entity.type]}: ${entity.reason}`);
    const displayText = isOriginal ? escapeHtml(entity.text) : escapeHtml(entity.text);

    html += `<mark class="entity-mark ${colorClass}" data-type="${entity.type}" title="${tooltipText}" tabindex="0" role="mark" aria-label="${ENTITY_LABELS[entity.type]}: ${escapeHtml(entity.text)}">`;
    html += displayText;
    html += `<span class="entity-tooltip" aria-hidden="true"><strong>${escapeHtml(ENTITY_LABELS[entity.type])}</strong><br>${escapeHtml(entity.reason)}</span>`;
    html += `</mark>`;

    cursor = entity.end;
  }

  // Remaining text
  const remaining = text.slice(cursor);
  const remLines  = remaining.split('\n');
  remLines.forEach((seg, i) => {
    if (i > 0) {
      lineNo++;
      html += `\n<span class="line-number" aria-hidden="true">${String(lineNo).padStart(3,' ')}</span>`;
    }
    html += escapeHtml(seg);
  });

  html += '</pre>';
  return html;
}

// Build sanitized diff (replace entity text with redacted form)
function buildSanitizedHtml(text, entities, mode) {
  if (entities.length === 0) {
    return `<pre class="diff-pre">${escapeHtml(text)}</pre>`;
  }

  // We need a fresh pseudoMap read for display (we already applied it in redact)
  // For the highlighted sanitized panel, we show the replaced text highlighted
  let html   = '<pre class="diff-pre">';
  let cursor = 0;
  let lineNo = 1;

  html += `<span class="line-number" aria-hidden="true">${String(lineNo).padStart(3,' ')}</span>`;

  for (const entity of entities) {
    const before = text.slice(cursor, entity.start);
    const beforeLines = before.split('\n');
    beforeLines.forEach((seg, i) => {
      if (i > 0) {
        lineNo++;
        html += `\n<span class="line-number" aria-hidden="true">${String(lineNo).padStart(3,' ')}</span>`;
      }
      html += escapeHtml(seg);
    });

    const colorClass  = ENTITY_COLORS[entity.type] || '';
    const replacement = getReplacementText(entity, mode);
    const tooltipText = escapeHtml(`${ENTITY_LABELS[entity.type]} — redacted`);

    html += `<mark class="entity-mark entity-mark--redacted ${colorClass}" title="${tooltipText}" tabindex="0" role="mark" aria-label="Redacted ${ENTITY_LABELS[entity.type]}">`;
    html += escapeHtml(replacement);
    html += `<span class="entity-tooltip" aria-hidden="true"><strong>Redacted</strong><br>${escapeHtml(ENTITY_LABELS[entity.type])}</span>`;
    html += `</mark>`;

    cursor = entity.end;
  }

  const remaining = text.slice(cursor);
  const remLines  = remaining.split('\n');
  remLines.forEach((seg, i) => {
    if (i > 0) {
      lineNo++;
      html += `\n<span class="line-number" aria-hidden="true">${String(lineNo).padStart(3,' ')}</span>`;
    }
    html += escapeHtml(seg);
  });

  html += '</pre>';
  return html;
}

function getReplacementText(entity, mode) {
  // We use the already-computed pseudoMap state to get placeholder
  if (mode === 'pseudo') {
    // Look up without incrementing count
    return pseudoMap.getPlaceholder(entity.type, entity.text);
  }
  if (mode === 'full') return `[REDACTED_${entity.type}]`;
  // partial — reuse redactor logic by importing partialMask via redact of single char
  // We'll duplicate the logic here for display
  return getPartialMask(entity.type, entity.text);
}

function getPartialMask(type, text) {
  switch (type) {
    case 'EMAIL': {
      const atIdx = text.indexOf('@');
      if (atIdx <= 1) return `***@${text.slice(atIdx + 1)}`;
      return `${text[0]}***@${text.slice(atIdx + 1).toLowerCase()}`;
    }
    case 'PHONE': {
      const digits = text.replace(/\D/g, '');
      return 'X'.repeat(digits.length - 4) + digits.slice(-4);
    }
    case 'CREDIT_CARD': {
      const digits = text.replace(/\D/g, '');
      return 'XXXX-XXXX-XXXX-' + digits.slice(-4);
    }
    case 'AADHAAR': {
      const digits = text.replace(/\D/g, '');
      return `XXXX-XXXX-${digits.slice(-4)}`;
    }
    case 'PAN': {
      const p = text.toUpperCase();
      return `XXXXX${p.slice(5, 9)}X`;
    }
    case 'IP_ADDRESS': {
      const parts = text.split('.');
      return `${parts[0]}.${parts[1]}.X.X`;
    }
    default: return '[REDACTED]';
  }
}

// ---------------------------------------------------------------------------
// Update stats cards
// ---------------------------------------------------------------------------
function updateStats(entities, skipped) {
  const counts = {};
  for (const t of ENTITY_TYPES) counts[t] = 0;
  for (const e of entities) counts[e.type]++;

  const total = entities.length;

  const totalEl = document.getElementById('stat-total');
  if (totalEl) animateCount(totalEl, total);

  const skipEl = document.getElementById('stat-skipped');
  if (skipEl) animateCount(skipEl, skipped);

  for (const t of ENTITY_TYPES) {
    const el = document.getElementById(`stat-${t.toLowerCase().replace('_','-')}`);
    if (el) animateCount(el, counts[t]);
  }
}

// ---------------------------------------------------------------------------
// Update mapping table
// ---------------------------------------------------------------------------
function updateMappingTable() {
  const table    = document.getElementById('mapping-table-body');
  const section  = document.getElementById('mapping-section');
  if (!table || !section) return;

  const mapping = pseudoMap.getMapping();

  if (currentMode !== 'pseudo' || mapping.length === 0) {
    section.classList.add('mapping-hidden');
    return;
  }

  section.classList.remove('mapping-hidden');
  table.innerHTML = '';

  for (const row of mapping) {
    const tr = document.createElement('tr');
    tr.className = `entity-row ${ENTITY_COLORS[row.type] || ''}`;

    const tdPlaceholder = document.createElement('td');
    tdPlaceholder.textContent = row.placeholder;
    tdPlaceholder.className   = 'mapping-placeholder';

    const tdType = document.createElement('td');
    tdType.textContent = ENTITY_LABELS[row.type] || row.type;

    const tdCount = document.createElement('td');
    tdCount.textContent = row.count;
    tdCount.className   = 'mapping-count';

    const tdOriginals = document.createElement('td');
    tdOriginals.className = 'mapping-originals';
    if (revealOriginals) {
      const code = document.createElement('code');
      code.textContent = row.originals.join(', ');
      tdOriginals.appendChild(code);
    } else {
      const span = document.createElement('span');
      span.className   = 'mapping-hidden-text';
      span.textContent = '•••••••••';
      tdOriginals.appendChild(span);
    }

    tr.appendChild(tdPlaceholder);
    tr.appendChild(tdType);
    tr.appendChild(tdCount);
    tr.appendChild(tdOriginals);
    table.appendChild(tr);
  }
}

// ---------------------------------------------------------------------------
// Core process function (debounced)
// ---------------------------------------------------------------------------
function process() {
  const text = currentText;

  if (!text.trim()) {
    showEmptyState();
    return;
  }

  hideEmptyState();

  // Reset pseudoMap each run
  pseudoMap.reset();

  const { entities, skipped } = detect(text, enabledTypes);
  lastEntities = entities;
  lastSkipped  = skipped;

  // Run redaction for sanitized output text
  const sanitized = redact(text, entities, currentMode, pseudoMap);

  // Update diff panels
  const origPanel = document.getElementById('diff-original-content');
  const sanPanel  = document.getElementById('diff-sanitized-content');

  if (origPanel) {
    origPanel.innerHTML = buildHighlightedHtml(text, entities, true);
  }
  if (sanPanel) {
    // pseudoMap is already populated from the redact() call above
    // Build the sanitized diff display using the same populated map
    sanPanel.innerHTML = buildSanitizedHtml(text, entities, currentMode);
  }

  updateStats(entities, skipped);
  updateMappingTable();

  // Store sanitized text for download/copy
  window._sanitizedText    = sanitized;
  window._sanitizedEntities = entities;
}

// ---------------------------------------------------------------------------
// Debounce wrapper
// ---------------------------------------------------------------------------
function scheduleProcess() {
  clearTimeout(debounceTimer);
  debounceTimer = setTimeout(() => {
    process();
  }, 300);
}

// ---------------------------------------------------------------------------
// Empty state
// ---------------------------------------------------------------------------
function showEmptyState() {
  const emptyState = document.getElementById('empty-state');
  const diffView   = document.getElementById('diff-view');
  const statsRow   = document.getElementById('stats-row');
  if (emptyState) emptyState.style.display = '';
  if (diffView)   diffView.style.display   = 'none';
  if (statsRow)   statsRow.style.display   = 'none';
  updateStats([], 0);
}

function hideEmptyState() {
  const emptyState = document.getElementById('empty-state');
  const diffView   = document.getElementById('diff-view');
  const statsRow   = document.getElementById('stats-row');
  if (emptyState) emptyState.style.display = 'none';
  if (diffView)   diffView.style.display   = '';
  if (statsRow)   statsRow.style.display   = '';
}

// ---------------------------------------------------------------------------
// File loading (FileReader only, no fetch)
// ---------------------------------------------------------------------------
function loadFile(file) {
  if (!file) return;
  if (!file.name.match(/\.(txt|csv)$/i)) {
    showToast('Only .txt and .csv files are supported.', 'error');
    return;
  }

  currentFileName = file.name;

  const reader = new FileReader();
  reader.onload = (e) => {
    const text = e.target.result;
    setInputText(text);
    showToast(`File loaded: ${file.name}`);
  };
  reader.onerror = () => showToast('Error reading file.', 'error');
  reader.readAsText(file);
}

function setInputText(text) {
  currentText = text;
  const textarea = document.getElementById('main-input');
  if (textarea) textarea.value = text;
  scheduleProcess();
}

// ---------------------------------------------------------------------------
// Synchronized scrolling between diff panels
// ---------------------------------------------------------------------------
function setupSyncScroll() {
  const leftPanel  = document.getElementById('diff-original');
  const rightPanel = document.getElementById('diff-sanitized');
  if (!leftPanel || !rightPanel) return;

  let syncing = false;

  leftPanel.addEventListener('scroll', () => {
    if (syncing) return;
    syncing = true;
    rightPanel.scrollTop  = leftPanel.scrollTop;
    rightPanel.scrollLeft = leftPanel.scrollLeft;
    syncing = false;
  });

  rightPanel.addEventListener('scroll', () => {
    if (syncing) return;
    syncing = true;
    leftPanel.scrollTop  = rightPanel.scrollTop;
    leftPanel.scrollLeft = rightPanel.scrollLeft;
    syncing = false;
  });
}

// ---------------------------------------------------------------------------
// Theme toggle
// ---------------------------------------------------------------------------
function setupThemeToggle() {
  const btn = document.getElementById('theme-toggle');
  if (!btn) return;

  const root   = document.documentElement;
  let isDark   = true;

  btn.addEventListener('click', () => {
    isDark = !isDark;
    root.setAttribute('data-theme', isDark ? 'obsidian' : 'ivory');
    btn.setAttribute('aria-label', isDark ? 'Switch to light theme' : 'Switch to dark theme');
    btn.querySelector('.theme-icon-sun').style.display  = isDark ? 'none' : 'block';
    btn.querySelector('.theme-icon-moon').style.display = isDark ? 'block' : 'none';
  });
}

// ---------------------------------------------------------------------------
// Mode segmented control
// ---------------------------------------------------------------------------
function setupModeControl() {
  const btns = document.querySelectorAll('[data-mode]');
  btns.forEach(btn => {
    btn.addEventListener('click', () => {
      currentMode = btn.dataset.mode;
      btns.forEach(b => {
        b.classList.toggle('mode-btn--active', b.dataset.mode === currentMode);
        b.setAttribute('aria-pressed', b.dataset.mode === currentMode);
      });
      scheduleProcess();
    });
  });
}

// ---------------------------------------------------------------------------
// Entity toggles
// ---------------------------------------------------------------------------
function setupEntityToggles() {
  const chips = document.querySelectorAll('[data-entity-type]');
  chips.forEach(chip => {
    const type = chip.dataset.entityType;
    chip.setAttribute('aria-pressed', 'true');
    chip.addEventListener('click', () => {
      const isEnabled = enabledTypes.has(type);
      if (isEnabled) {
        enabledTypes.delete(type);
        chip.classList.remove('chip--active');
        chip.setAttribute('aria-pressed', 'false');
      } else {
        enabledTypes.add(type);
        chip.classList.add('chip--active');
        chip.setAttribute('aria-pressed', 'true');
      }
      scheduleProcess();
    });
  });
}

// ---------------------------------------------------------------------------
// Export / Copy / Clear
// ---------------------------------------------------------------------------
function setupExportButtons() {
  // Download
  const dlBtn = document.getElementById('btn-download');
  if (dlBtn) {
    dlBtn.addEventListener('click', () => {
      const text = window._sanitizedText;
      if (!text && !currentText) { showToast('Nothing to download.', 'error'); return; }
      const content  = text || currentText;
      const ext      = currentFileName.match(/\.[^.]+$/)?.[0] || '.txt';
      const baseName = currentFileName.replace(/\.[^.]+$/, '');
      const fname    = `sanitized_${baseName}${ext}`;
      const blob     = new Blob([content], { type: 'text/plain' });
      const url      = URL.createObjectURL(blob);
      const a        = document.createElement('a');
      a.href         = url;
      a.download     = fname;
      a.click();
      URL.revokeObjectURL(url);
      showToast('File downloaded.');
    });
  }

  // Copy
  const copyBtn = document.getElementById('btn-copy');
  if (copyBtn) {
    copyBtn.addEventListener('click', async () => {
      const text = window._sanitizedText || currentText;
      if (!text) { showToast('Nothing to copy.', 'error'); return; }
      try {
        await navigator.clipboard.writeText(text);
        showToast('Copied to clipboard.');
      } catch {
        showToast('Could not access clipboard.', 'error');
      }
    });
  }

  // Clear
  const clearBtn = document.getElementById('btn-clear');
  if (clearBtn) {
    clearBtn.addEventListener('click', () => {
      currentText = '';
      currentFileName = 'text.txt';
      window._sanitizedText = '';
      window._sanitizedEntities = [];
      const textarea = document.getElementById('main-input');
      if (textarea) textarea.value = '';
      pseudoMap.reset();
      showEmptyState();
      updateMappingTable();
    });
  }
}

// ---------------------------------------------------------------------------
// Mapping "Reveal originals" toggle
// ---------------------------------------------------------------------------
function setupRevealToggle() {
  const toggle = document.getElementById('reveal-toggle');
  if (!toggle) return;
  toggle.addEventListener('change', () => {
    revealOriginals = toggle.checked;
    updateMappingTable();
  });
}

// ---------------------------------------------------------------------------
// Mapping collapsible
// ---------------------------------------------------------------------------
function setupMappingCollapsible() {
  const btn  = document.getElementById('mapping-toggle-btn');
  const body = document.getElementById('mapping-body');
  if (!btn || !body) return;

  function toggle() {
    const isOpen = body.style.display !== 'none';
    body.style.display = isOpen ? 'none' : '';
    btn.setAttribute('aria-expanded', !isOpen);
    const chevron = btn.querySelector('.chevron');
    if (chevron) chevron.style.transform = isOpen ? 'rotate(0deg)' : 'rotate(180deg)';
  }

  btn.addEventListener('click', toggle);
  btn.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggle(); }
  });
}

// ---------------------------------------------------------------------------
// Drag and drop
// ---------------------------------------------------------------------------
function setupDragDrop() {
  const zone = document.getElementById('drop-zone');
  if (!zone) return;

  ['dragenter','dragover'].forEach(evt => {
    zone.addEventListener(evt, (e) => {
      e.preventDefault();
      zone.classList.add('drop-zone--active');
    });
  });

  ['dragleave','drop'].forEach(evt => {
    zone.addEventListener(evt, (e) => {
      e.preventDefault();
      zone.classList.remove('drop-zone--active');
    });
  });

  zone.addEventListener('drop', (e) => {
    const file = e.dataTransfer.files[0];
    loadFile(file);
  });

  // Click or keyboard to open file dialog
  const fileInput = document.getElementById('file-input');
  zone.addEventListener('click', (e) => {
    if (e.target === zone || e.target.closest('.drop-zone-inner')) {
      fileInput?.click();
    }
  });
  zone.addEventListener('keydown', (e) => {
    if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); fileInput?.click(); }
  });

  if (fileInput) {
    fileInput.addEventListener('change', () => {
      loadFile(fileInput.files[0]);
      fileInput.value = ''; // reset for re-upload
    });
  }
}

// ---------------------------------------------------------------------------
// Textarea live input
// ---------------------------------------------------------------------------
function setupTextarea() {
  const textarea = document.getElementById('main-input');
  if (!textarea) return;
  textarea.addEventListener('input', () => {
    currentText = textarea.value;
    scheduleProcess();
  });
}

// ---------------------------------------------------------------------------
// Sample text loader
// ---------------------------------------------------------------------------
function setupSampleLoader() {
  const btn = document.getElementById('btn-sample');
  if (!btn) return;
  btn.addEventListener('click', () => {
    currentFileName = 'sample_data.txt';
    setInputText(SAMPLE_TEXT);
    showToast('Sample data loaded.');
  });
}

// ---------------------------------------------------------------------------
// Network counter display (always 0)
// ---------------------------------------------------------------------------
function setupNetworkCounter() {
  const el = document.getElementById('network-counter');
  if (el) el.textContent = '0';
}

// ---------------------------------------------------------------------------
// Staggered fade-up on load
// ---------------------------------------------------------------------------
function setupLoadAnimation() {
  if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) return;
  const els = document.querySelectorAll('.fade-up');
  els.forEach((el, i) => {
    el.style.opacity    = '0';
    el.style.transform  = 'translateY(24px)';
    el.style.transition = `opacity 0.5s cubic-bezier(0.22,1,0.36,1) ${i * 80}ms, transform 0.5s cubic-bezier(0.22,1,0.36,1) ${i * 80}ms`;
    requestAnimationFrame(() => {
      requestAnimationFrame(() => {
        el.style.opacity   = '1';
        el.style.transform = 'translateY(0)';
      });
    });
  });
}

// ---------------------------------------------------------------------------
// Bootstrap
// ---------------------------------------------------------------------------
export function init() {
  setupThemeToggle();
  setupModeControl();
  setupEntityToggles();
  setupDragDrop();
  setupTextarea();
  setupSampleLoader();
  setupSyncScroll();
  setupExportButtons();
  setupRevealToggle();
  setupMappingCollapsible();
  setupNetworkCounter();
  setupLoadAnimation();
  showEmptyState();
}
