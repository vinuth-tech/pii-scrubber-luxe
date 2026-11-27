/**
 * redactor.js
 * PII Scrubber Luxe — Three redaction modes.
 *
 * Modes:
 *  'full'   — Replace with [REDACTED_TYPE]
 *  'partial' — Partial masking preserving last digits / chars
 *  'pseudo'  — Consistent pseudonymization (TYPE_01, TYPE_02, …)
 *
 * No network calls, no external dependencies.
 */

'use strict';

// ---------------------------------------------------------------------------
// Normalize values for pseudonymization key
// ---------------------------------------------------------------------------
function normalizeValue(type, text) {
  switch (type) {
    case 'EMAIL':
      return text.toLowerCase().trim();
    case 'CREDIT_CARD':
    case 'AADHAAR':
    case 'PHONE':
      return text.replace(/[\s\-]/g, '').toLowerCase();
    case 'PAN':
      return text.toUpperCase().trim();
    case 'IP_ADDRESS':
      return text.trim();
    default:
      return text.trim();
  }
}

// ---------------------------------------------------------------------------
// Partial masking per entity type
// ---------------------------------------------------------------------------
function partialMask(type, text) {
  switch (type) {
    case 'EMAIL': {
      const atIdx = text.indexOf('@');
      if (atIdx <= 1) return `***@${text.slice(atIdx + 1)}`;
      return `${text[0]}***@${text.slice(atIdx + 1).toLowerCase()}`;
    }
    case 'PHONE': {
      const digits = text.replace(/\D/g, '');
      const last4  = digits.slice(-4);
      return 'X'.repeat(digits.length - 4) + last4;
    }
    case 'CREDIT_CARD': {
      const digits = text.replace(/\D/g, '');
      const last4  = digits.slice(-4);
      // Preserve original grouping if possible
      const masked = 'XXXX-XXXX-XXXX-' + last4;
      return masked;
    }
    case 'AADHAAR': {
      const digits = text.replace(/\D/g, '');
      const last4  = digits.slice(-4);
      return `XXXX-XXXX-${last4}`;
    }
    case 'PAN': {
      const p = text.toUpperCase();
      // Keep first char, last char, and 4 digits
      return `XXXXX${p.slice(5, 9)}X`;
    }
    case 'IP_ADDRESS': {
      const parts = text.split('.');
      return `${parts[0]}.${parts[1]}.X.X`;
    }
    default:
      return '[REDACTED]';
  }
}

// ---------------------------------------------------------------------------
// PseudoMap class — manages consistent placeholders across a single run
// ---------------------------------------------------------------------------
export class PseudoMap {
  constructor() {
    this._map   = new Map(); // normalizedKey → { placeholder, count, originals: Set }
    this._counters = {};     // type → next index
    for (const t of ['EMAIL','PHONE','CREDIT_CARD','AADHAAR','PAN','IP_ADDRESS']) {
      this._counters[t] = 0;
    }
  }

  getPlaceholder(type, originalText) {
    const key = type + ':' + normalizeValue(type, originalText);
    if (!this._map.has(key)) {
      const idx = ++this._counters[type];
      const label = `${shortLabel(type)}_${String(idx).padStart(2, '0')}`;
      this._map.set(key, { placeholder: label, count: 0, originals: new Set() });
    }
    const entry = this._map.get(key);
    entry.count++;
    entry.originals.add(originalText);
    return entry.placeholder;
  }

  getMapping() {
    // Return array sorted by placeholder name
    const rows = [];
    for (const [key, entry] of this._map.entries()) {
      rows.push({
        placeholder:  entry.placeholder,
        type:         key.split(':')[0],
        count:        entry.count,
        originals:    [...entry.originals],
      });
    }
    rows.sort((a, b) => a.placeholder.localeCompare(b.placeholder));
    return rows;
  }

  reset() {
    this._map.clear();
    for (const t of Object.keys(this._counters)) {
      this._counters[t] = 0;
    }
  }
}

function shortLabel(type) {
  const map = {
    EMAIL: 'EMAIL', PHONE: 'PHONE', CREDIT_CARD: 'CARD',
    AADHAAR: 'AADHAAR', PAN: 'PAN', IP_ADDRESS: 'IP',
  };
  return map[type] || type;
}

// ---------------------------------------------------------------------------
// Main redact function
// entities: sorted non-overlapping array from detectors.js
// mode: 'full' | 'partial' | 'pseudo'
// pseudoMap: PseudoMap instance (caller manages lifecycle across calls)
// ---------------------------------------------------------------------------
export function redact(text, entities, mode, pseudoMap) {
  if (entities.length === 0) return text;

  let result = '';
  let cursor = 0;

  for (const entity of entities) {
    // Append text before this entity
    result += text.slice(cursor, entity.start);

    // Redact the entity
    switch (mode) {
      case 'full':
        result += `[REDACTED_${entity.type}]`;
        break;
      case 'partial':
        result += partialMask(entity.type, entity.text);
        break;
      case 'pseudo':
        result += pseudoMap.getPlaceholder(entity.type, entity.text);
        break;
      default:
        result += '[REDACTED]';
    }
    cursor = entity.end;
  }

  // Append remaining text
  result += text.slice(cursor);
  return result;
}
