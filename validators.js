/**
 * validators.js
 * PII Scrubber Luxe — Client-side validators
 * Luhn algorithm for credit cards, Verhoeff algorithm for Aadhaar,
 * PAN 4th-character validation, IP octet range check.
 * No network calls, no external dependencies.
 */

'use strict';

// ---------------------------------------------------------------------------
// Luhn Algorithm (credit/debit card validation)
// ---------------------------------------------------------------------------
export function luhnCheck(numStr) {
  const digits = numStr.replace(/\D/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  let sum = 0;
  let shouldDouble = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = parseInt(digits[i], 10);
    if (shouldDouble) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    shouldDouble = !shouldDouble;
  }
  return sum % 10 === 0;
}

// ---------------------------------------------------------------------------
// Verhoeff Algorithm (Aadhaar validation)
// ---------------------------------------------------------------------------
const VERHOEFF_D = [
  [0,1,2,3,4,5,6,7,8,9],
  [1,2,3,4,0,6,7,8,9,5],
  [2,3,4,0,1,7,8,9,5,6],
  [3,4,0,1,2,8,9,5,6,7],
  [4,0,1,2,3,9,5,6,7,8],
  [5,9,8,7,6,0,4,3,2,1],
  [6,5,9,8,7,1,0,4,3,2],
  [7,6,5,9,8,2,1,0,4,3],
  [8,7,6,5,9,3,2,1,0,4],
  [9,8,7,6,5,4,3,2,1,0],
];

const VERHOEFF_P = [
  [0,1,2,3,4,5,6,7,8,9],
  [1,5,7,6,2,8,3,0,9,4],
  [5,8,0,3,7,9,6,1,4,2],
  [8,9,1,6,0,4,3,5,2,7],
  [9,4,5,3,1,2,6,8,7,0],
  [4,2,8,6,5,7,3,9,0,1],
  [2,7,9,3,8,0,6,4,1,5],
  [7,0,4,6,9,1,3,2,5,8],
];

const VERHOEFF_INV = [0,4,3,2,1,9,8,7,6,5];

export function verhoeffCheck(numStr) {
  const digits = numStr.replace(/\D/g, '');
  if (digits.length !== 12) return false;
  // First digit must be 2–9
  const first = parseInt(digits[0], 10);
  if (first < 2) return false;
  let c = 0;
  for (let i = 0; i < digits.length; i++) {
    const d = parseInt(digits[digits.length - 1 - i], 10);
    c = VERHOEFF_D[c][VERHOEFF_P[i % 8][d]];
  }
  return c === 0;
}

// ---------------------------------------------------------------------------
// PAN Validation
// 4th character (index 3) must be a letter corresponding to entity type:
// C=Company, P=Person, H=Hindu Undivided Family, F=Firm, A=AOP, T=Trust,
// B=Body of Individuals, L=Local Authority, J=Artificial Juridical Person, G=Govt
// The regex already enforces [A-Z]{5}[0-9]{4}[A-Z]{1}, just validate 4th char.
// ---------------------------------------------------------------------------
const PAN_VALID_4TH = new Set(['C','P','H','F','A','T','B','L','J','G']);

export function panCheck(panStr) {
  const pan = panStr.toUpperCase().trim();
  if (!/^[A-Z]{5}[0-9]{4}[A-Z]$/.test(pan)) return false;
  return PAN_VALID_4TH.has(pan[3]);
}

// ---------------------------------------------------------------------------
// IP Address — octet range (each octet 0–255)
// ---------------------------------------------------------------------------
export function ipCheck(ipStr) {
  const parts = ipStr.split('.');
  if (parts.length !== 4) return false;
  return parts.every(p => {
    if (!/^\d{1,3}$/.test(p)) return false;
    const n = parseInt(p, 10);
    return n >= 0 && n <= 255;
  });
}
