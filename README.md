# PII Scrubber Luxe

**A premium, browser-only PII detection and redaction tool.**

> All processing happens on your device. No data is ever transmitted to any server.

---

## Features

### Detection Engines

| Entity | Method | Details |
|---|---|---|
| **Email** | Regex | RFC-compliant pattern; case-insensitive |
| **Phone** | Regex | Indian (+91/0 prefix, 10 digits starting 6–9) + international (+XX…) |
| **IP Address** | Regex + Validation | IPv4; each octet validated 0–255 |
| **PAN** | Regex + Validation | 5 letters, 4 digits, 1 letter; 4th char must be a valid entity code |
| **Aadhaar** | Regex + Verhoeff | 12 digits (plain or 4-4-4 grouped); first digit 2–9; Verhoeff checksum |
| **Credit Card** | Regex + Luhn | 13–19 digits (with optional spaces/hyphens); Luhn algorithm checksum |

### Redaction Modes

1. **Full Mask** — Replaces with `[REDACTED_TYPE]`, e.g. `[REDACTED_EMAIL]`
2. **Partial Mask** — Preserves identifying suffix:
   - Email: `j***@example.com`
   - Phone: `XXXXXX3210`
   - Credit Card: `XXXX-XXXX-XXXX-1234`
   - Aadhaar: `XXXX-XXXX-1234`
   - PAN: `XXXXX1234X`
   - IP: `192.168.X.X`
3. **Consistent Pseudonymization** — Same original always gets same placeholder:
   - `EMAIL_01`, `PHONE_01`, `CARD_01`, `AADHAAR_01`, `PAN_01`, `IP_01`
   - Values are normalized before keying (email lowercased, digits stripped of separators)
   - Mapping table shows placeholder, type, occurrence count, hidden originals (with reveal toggle)

### Overlap Resolution
When patterns overlap, the **longest** match wins. On equal length, priority order applies:
`CREDIT_CARD > AADHAAR > PAN > EMAIL > PHONE > IP_ADDRESS`

### Validation — What Gets Skipped

- **Luhn failures**: random 16-digit numbers that fail Luhn are **not** flagged as cards; counted as "skipped"
- **Verhoeff failures**: 12-digit sequences that fail the Verhoeff algorithm are not flagged as Aadhaar
- **IP out-of-range**: octets > 255 are rejected
- **PAN invalid 4th char**: must be one of C, P, H, F, A, T, B, L, J, G

---

## How to Run

No build step required. Serve from any local HTTP server:

```bash
# Python (Python 3)
cd /path/to/hack2
python -m http.server 8080
# Then open: http://localhost:8080

# Node.js (npx)
npx serve .

# Or simply open index.html directly in a modern browser
# (ES modules require a server for file:// — use Chrome with --allow-file-access-from-files
# or Firefox, which allows local ES module imports)
```

Then open `tests.html` on the same server to run unit tests.

---

## Privacy Approach

- **Content Security Policy**: `connect-src 'none'` blocks all network connections at the browser level
- **No fetch / XMLHttpRequest**: Neither API is called anywhere in the codebase
- **FileReader only**: Files are read locally using the HTML5 FileReader API
- **Clipboard API**: Only used to write the sanitized output; never reads clipboard
- **Object URLs**: Used for download; revoked immediately after the anchor click
- **No external resources**: No CDN fonts, scripts, or stylesheets; all CSS is inline or local
- **HTML escaping**: All user text is escaped with `escapeHtml()` before DOM insertion; `innerHTML` is never called with raw user data

---

## Validators Explained

### Luhn Algorithm
A simple checksum formula used to validate credit/debit card numbers. Starting from the rightmost digit, every second digit is doubled (and if > 9, subtract 9). The sum of all digits must be divisible by 10. Any number that fails this check is counted as "skipped" and **not** flagged.

### Verhoeff Algorithm
A more complex checksum using three tables (multiplication, permutation, inverse). The algorithm is robust against all single-digit errors and most adjacent transpositions. It was designed specifically for the Indian Aadhaar system. First digit must be 2–9 per UIDAI specification.

### PAN 4th Character Rule
The 4th character of a valid PAN encodes the taxpayer entity type:
- **C** = Company, **P** = Person (individual), **H** = Hindu Undivided Family
- **F** = Firm, **A** = Association of Persons, **T** = Trust
- **B** = Body of Individuals, **L** = Local Authority
- **J** = Artificial Juridical Person, **G** = Government

Any PAN with an invalid 4th character is rejected.

---

## Design System

- **Obsidian theme** (default): `#0B0C10` base, `#D4B483` champagne gold
- **Ivory theme**: `#F7F4EC` base, `#A8864F` adjusted gold for WCAG AA contrast
- **Typography**: Palatino/Georgia serif for headings; Inter/SF Pro for UI; SF Mono/Consolas for code
- **Entity colors**: Jewel tones — Sapphire (email), Emerald (phone), Teal (IP), Amethyst (PAN), Amber (Aadhaar), Ruby (card)
- **Animations**: `cubic-bezier(0.22, 1, 0.36, 1)` easing; `prefers-reduced-motion` respected throughout

---

## Performance

- Regex matching is O(n) with a single pass per pattern
- Overlap resolution is O(m log m) where m = number of raw matches
- Debounced at 300ms for live textarea input
- 1 MB text processes in < 200ms on modern hardware

---

## Known Limitations

1. **Phone false positives**: Very long numeric sequences near 10 digits can occasionally match phone patterns. The overlap resolver mitigates most cases.
2. **International phone coverage**: Primarily tuned for Indian (+91) and common international formats. Exotic numbering plans may not match.
3. **Aadhaar test vectors**: The Verhoeff algorithm is correct per spec, but publicly known valid Aadhaar numbers are limited (by design — UIDAI does not publish them). The included sample uses a known test vector.
4. **Email edge cases**: Quoted local parts and internationalized domain names (IDN) are not supported.
5. **CSV structure**: The tool preserves CSV structure for redaction output, but does not parse CSV columns — it treats the file as plain text. Column-aware redaction is a future enhancement.
6. **Large files**: Files above ~10 MB may cause UI slowness; the 1 MB target is well within comfort.

---

## File Structure

```
hack2/
├── index.html      — Main application shell
├── styles.css      — Complete design system (Obsidian + Ivory themes)
├── ui.js           — DOM orchestration, state, animations, export
├── detectors.js    — Regex patterns, validation calls, overlap resolution
├── validators.js   — Luhn, Verhoeff, PAN, IP validators
├── redactor.js     — Three redaction modes, PseudoMap
├── tests.html      — Unit test suite (50+ tests, runs in browser)
├── PROMPT_LOG.md   — Prompt history and change log
└── README.md       — This file
```
