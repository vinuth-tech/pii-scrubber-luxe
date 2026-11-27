/**
 * detectors.js
 * PII Scrubber Luxe — Pattern detection and entity classification.
 * Uses validators.js for Luhn, Verhoeff, PAN, IP checks.
 * Resolves overlapping matches by: longest span wins; on equal length, priority order wins.
 */

'use strict';

import { luhnCheck, verhoeffCheck, panCheck, ipCheck } from './validators.js';

// Priority order (lower index = higher priority when overlaps occur)
export const ENTITY_TYPES = ['CREDIT_CARD', 'AADHAAR', 'PAN', 'EMAIL', 'PHONE', 'IP_ADDRESS'];

export const ENTITY_LABELS = {
  CREDIT_CARD: 'Credit Card',
  AADHAAR:     'Aadhaar',
  PAN:         'PAN',
  EMAIL:       'Email',
  PHONE:       'Phone',
  IP_ADDRESS:  'IP Address',
};

// ---------------------------------------------------------------------------
// Raw regex patterns (capturing groups return the full match via exec)
// ---------------------------------------------------------------------------

// Email: standard RFC-ish, case-insensitive
const EMAIL_RE = /\b[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}\b/g;

// Phone: Indian (+91/0 prefix optional) and international (+XX…)
// Indian: optional (+91 or 0) followed by 10 digits starting 6-9
// International: + followed by 7-15 digits (not matching pure Indian already)
const PHONE_RE = /(?:(?:\+91|0)[.\-\s]?)?[6-9]\d{9}|\+(?!91\b)\d{7,14}/g;

// IP Address: four octets (0-255 validated separately)
const IP_RE = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;

// PAN: 5 uppercase letters, 4 digits, 1 uppercase letter
// We'll also match lowercase (convert to upper for validation)
const PAN_RE = /\b[A-Za-z]{5}[0-9]{4}[A-Za-z]\b/g;

// Aadhaar: 12 consecutive digits OR 4-4-4 grouping (space or hyphen separated)
// First digit 2-9, Verhoeff checksum applied
const AADHAAR_RE = /\b[2-9]\d{3}[\s\-]?\d{4}[\s\-]?\d{4}\b/g;

// Credit Card: 13-19 digit sequences, with optional spaces/hyphens between 4-digit groups
const CREDIT_CARD_RE = /\b(?:\d{4}[\s\-]?){3}\d{1,7}\b/g;

// ---------------------------------------------------------------------------
// Helper: normalize match text
// ---------------------------------------------------------------------------
function normalizeDigits(str) {
  return str.replace(/\D/g, '');
}

// ---------------------------------------------------------------------------
// Run all detectors, return raw matches with positions
// ---------------------------------------------------------------------------
function runPatterns(text) {
  const rawMatches = [];
  let m;

  // Credit cards first (highest priority, can overlap with phone/aadhaar)
  const ccRe = new RegExp(CREDIT_CARD_RE.source, 'g');
  while ((m = ccRe.exec(text)) !== null) {
    const digits = normalizeDigits(m[0]);
    if (digits.length >= 13 && digits.length <= 19 && luhnCheck(digits)) {
      rawMatches.push({ type: 'CREDIT_CARD', start: m.index, end: m.index + m[0].length, text: m[0], valid: true });
    } else if (digits.length >= 13 && digits.length <= 19) {
      rawMatches.push({ type: 'CREDIT_CARD', start: m.index, end: m.index + m[0].length, text: m[0], valid: false });
    }
  }

  // Aadhaar (12 digits, Verhoeff)
  const aadRe = new RegExp(AADHAAR_RE.source, 'g');
  while ((m = aadRe.exec(text)) !== null) {
    const digits = normalizeDigits(m[0]);
    if (digits.length === 12 && verhoeffCheck(digits)) {
      rawMatches.push({ type: 'AADHAAR', start: m.index, end: m.index + m[0].length, text: m[0], valid: true });
    } else if (digits.length === 12) {
      rawMatches.push({ type: 'AADHAAR', start: m.index, end: m.index + m[0].length, text: m[0], valid: false });
    }
  }

  // PAN
  const panRe = new RegExp(PAN_RE.source, 'g');
  while ((m = panRe.exec(text)) !== null) {
    if (panCheck(m[0])) {
      rawMatches.push({ type: 'PAN', start: m.index, end: m.index + m[0].length, text: m[0], valid: true });
    } else {
      rawMatches.push({ type: 'PAN', start: m.index, end: m.index + m[0].length, text: m[0], valid: false });
    }
  }

  // Email
  const emailRe = new RegExp(EMAIL_RE.source, 'gi');
  while ((m = emailRe.exec(text)) !== null) {
    rawMatches.push({ type: 'EMAIL', start: m.index, end: m.index + m[0].length, text: m[0], valid: true });
  }

  // Phone
  const phoneRe = new RegExp(PHONE_RE.source, 'g');
  while ((m = phoneRe.exec(text)) !== null) {
    // Avoid matching inside already-detected entities (handled by overlap resolution)
    // Basic length sanity: at least 10 digits
    const digits = normalizeDigits(m[0]);
    if (digits.length >= 7) {
      rawMatches.push({ type: 'PHONE', start: m.index, end: m.index + m[0].length, text: m[0], valid: true });
    }
  }

  // IP Address
  const ipRe = new RegExp(IP_RE.source, 'g');
  while ((m = ipRe.exec(text)) !== null) {
    if (ipCheck(m[0])) {
      rawMatches.push({ type: 'IP_ADDRESS', start: m.index, end: m.index + m[0].length, text: m[0], valid: true });
    } else {
      rawMatches.push({ type: 'IP_ADDRESS', start: m.index, end: m.index + m[0].length, text: m[0], valid: false });
    }
  }

  return rawMatches;
}

// ---------------------------------------------------------------------------
// Overlap resolution: greedy interval cover.
// Sort by start, break ties by: longer span first, then priority index.
// ---------------------------------------------------------------------------
function resolveOverlaps(matches) {
  // Sort: start ASC, then length DESC, then priority ASC
  matches.sort((a, b) => {
    if (a.start !== b.start) return a.start - b.start;
    const aLen = a.end - a.start;
    const bLen = b.end - b.start;
    if (aLen !== bLen) return bLen - aLen;
    return ENTITY_TYPES.indexOf(a.type) - ENTITY_TYPES.indexOf(b.type);
  });

  const accepted = [];
  let lastEnd = -1;

  for (const match of matches) {
    if (match.start >= lastEnd) {
      accepted.push(match);
      lastEnd = match.end;
    } else if (match.end > lastEnd && accepted.length > 0) {
      // Partial overlap: check if this extends further and is higher priority
      const prev = accepted[accepted.length - 1];
      const prevLen = prev.end - prev.start;
      const curLen = match.end - match.start;
      const prevPri = ENTITY_TYPES.indexOf(prev.type);
      const curPri  = ENTITY_TYPES.indexOf(match.type);
      if (curLen > prevLen || (curLen === prevLen && curPri < prevPri)) {
        accepted.pop();
        accepted.push(match);
        lastEnd = match.end;
      }
    }
  }

  return accepted;
}

// ---------------------------------------------------------------------------
// Main detect function
// Returns: { entities: [...], skipped: number }
// entities: sorted array of non-overlapping valid detections with metadata
// ---------------------------------------------------------------------------
export function detect(text, enabledTypes = new Set(ENTITY_TYPES)) {
  const all = runPatterns(text);

  // Split into valid (flag-worthy) and invalid (skipped by checksum)
  const valid   = all.filter(m => m.valid && enabledTypes.has(m.type));
  const skipped = all.filter(m => !m.valid).length;

  const resolved = resolveOverlaps(valid);

  // Annotate with tooltip reason
  for (const entity of resolved) {
    entity.reason = getDetectionReason(entity);
  }

  return { entities: resolved, skipped };
}

function getDetectionReason(entity) {
  switch (entity.type) {
    case 'CREDIT_CARD': return 'Valid Luhn checksum';
    case 'AADHAAR':     return 'Valid Verhoeff checksum, first digit 2–9';
    case 'PAN':         return `Valid PAN — 4th char '${entity.text[3].toUpperCase()}' (${panEntityName(entity.text[3].toUpperCase())})`;
    case 'EMAIL':       return 'Email address pattern';
    case 'PHONE':       return 'Phone number pattern (Indian/international)';
    case 'IP_ADDRESS':  return 'IPv4 address, all octets 0–255';
    default:            return 'Pattern match';
  }
}

function panEntityName(c) {
  const map = { C:'Company', P:'Person', H:'HUF', F:'Firm', A:'AOP', T:'Trust', B:'BOI', L:'Local Authority', J:'Artificial Juridical', G:'Government' };
  return map[c] || 'Entity';
}
