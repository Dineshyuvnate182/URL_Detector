# 🔍 ThreatScope — Playwright Behavioral URL Analyzer

**No ML. No guessing. Pure browser behavior.**

Every URL runs in its own isolated Playwright Chromium context.
We observe what it actually does and score it.

## 23 Behavioral Signals

| # | Signal | How Detected |
|---|--------|-------------|
| 1 | Redirect chain | HTTP 3xx responses |
| 2 | Cross-domain hops | Redirect domain comparison |
| 3 | Popup windows | `context.on('page')` |
| 4 | Alert/confirm/prompt dialogs | `page.on('dialog')` |
| 5 | Keylogger listeners | Patched `addEventListener` |
| 6 | Clipboard read/write | Patched `clipboard` API |
| 7 | eval/atob obfuscation | Patched `eval` + `atob` |
| 8 | Cryptomining | Patched `Worker` constructor |
| 9 | Dangerous downloads | `context.on('download')` |
| 10 | Credential forms → external | DOM form analysis |
| 11 | Auto form submit | Patched `form.submit()` |
| 12 | Clickjacking overlays | DOM computed style |
| 13 | Excessive iframes | DOM `<iframe>` count |
| 14 | Suspicious XHR/fetch beacons | Network request filter |
| 15 | Cookie theft | Patched `document.cookie` |
| 16 | LocalStorage credential probe | Patched `localStorage.getItem` |
| 17 | Permission requests | Patched `navigator.permissions` |
| 18 | Fullscreen lock attempt | Patched `requestFullscreen` |
| 19 | Meta-refresh redirect | DOM `<meta http-equiv=refresh>` |
| 20 | Title brand impersonation | Title vs domain mismatch |
| 21 | Brand name in URL path | URL path analysis |
| 22 | Favicon domain mismatch | `<link rel=icon>` analysis |
| 23 | URL static signals | IP host, TLD, @, length, keywords |

## Quick Start

### With Docker
```bash
docker-compose up --build
# Open http://localhost:3000
```

### Local Dev
```bash
# Backend
cd backend
npm install
npx playwright install chromium
node src/index.js

# Frontend
cd frontend
npm install
npm run dev
```

## How Scoring Works

```
Risk Score = Σ weighted behavioral signals

 0–34  → SAFE
35–69  → SUSPICIOUS  
70–100 → MALICIOUS
```

YouTube.com scores ~3 (trusted domain, clean behavior).
A phishing page with keyloggers + popups + credential form → external domain scores 70+.

## Stack
- **Frontend**: React + Tailwind + Recharts
- **Backend**: Node.js + Express
- **Browser**: Playwright (Chromium, isolated context per request)
- **Database**: In-memory (add MongoDB for production)
