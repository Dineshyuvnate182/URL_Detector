/**
 * ThreatScope — Playwright Behavioral Analyzer (Fixed)
 *
 * KEY FIXES for piracy/ad-spam sites:
 *  1. Stealth mode — patches navigator.webdriver, plugins, languages
 *     so sites can't detect headless and suppress popups
 *  2. Patches window.open() BEFORE page loads — counts every call
 *     even if the browser blocks the actual new window
 *  3. Simulates real user interaction after load:
 *     - Mouse move to center
 *     - Scroll down and back up
 *     - Click on body (triggers click-gated popups)
 *     - Hover over links
 *  4. Extended wait (6s after interaction) to catch delayed ad popups
 *  5. Counts window.open calls independently of actual new pages opened
 */

import { chromium } from 'playwright'
import { performPrecheck } from './precheck.js'
import { checkThreatIntel } from './threatIntel.js'
import path from 'path'
import { fileURLToPath } from 'url'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const TRUSTED = new Set([
  'google.com', 'youtube.com', 'facebook.com', 'twitter.com', 'x.com',
  'instagram.com', 'linkedin.com', 'github.com', 'microsoft.com', 'apple.com',
  'amazon.com', 'wikipedia.org', 'reddit.com', 'netflix.com', 'spotify.com',
  'stackoverflow.com', 'cloudflare.com', 'twimg.com', 'fbcdn.net',
  'gstatic.com', 'googleapis.com', 'ytimg.com', 'ggpht.com', 'googlevideo.com',
  'akamaized.net', 'fastly.net', 'cloudfront.net', 'jsdelivr.net',
  'cdnjs.cloudflare.com', 'bootstrapcdn.com', 'jquery.com', 'unpkg.com',
])

const SUSPICIOUS_TLDS = new Set([
  'xyz', 'click', 'gq', 'cf', 'tk', 'ml', 'ga', 'pw', 'top', 'work', 'party',
  'loan', 'download', 'accountant', 'stream', 'trade', 'review', 'cricket',
  'win', 'bid', 'racing', 'date', 'faith', 'men', 'cam', 'ninja', 'icu', 'vip',
])

const DANGEROUS_EXTS = new Set([
  '.exe', '.bat', '.msi', '.dmg', '.apk', '.ps1', '.vbs',
  '.sh', '.cmd', '.scr', '.jar', '.deb', '.rpm', '.pif', '.hta',
])

const PHISHING_KEYWORDS = [
  'verify', 'confirm', 'update', 'secure', 'account', 'login', 'signin',
  'password', 'credential', 'billing', 'suspended', 'locked', 'unusual',
  'alert', 'warning', 'limited', 'expire', 'validate',
]

const BRAND_NAMES = [
  'paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix',
  'facebook', 'instagram', 'bank', 'chase', 'wellsfargo', 'citibank', 'ebay',
]

function rootDomain(url) {
  try {
    const h = new URL(url.startsWith('http') ? url : 'https://' + url)
      .hostname.replace(/^www\./, '')
    const p = h.split('.')
    return p.length >= 2 ? p.slice(-2).join('.') : h
  } catch { return '' }
}

function isTrusted(domain) {
  if (!domain) return false
  const rd = rootDomain('https://' + domain)
  return TRUSTED.has(rd) || TRUSTED.has(domain.replace(/^www\./, ''))
}

export async function analyzeUrl(targetUrl) {
  let parsed
  try {
    parsed = new URL(targetUrl)
    if (!['http:', 'https:'].includes(parsed.protocol))
      throw new Error('Only HTTP/HTTPS allowed')
  } catch (e) { throw new Error('Invalid URL: ' + e.message) }

  const originDomain = rootDomain(targetUrl)
  const startMs = Date.now()

  const B = {
    url: targetUrl, domain: originDomain,
    finalUrl: targetUrl, pageTitle: '', loadTimeMs: 0, screenshot: null,
    redirectChain: [],
    // Popup tracking split into two:
    popupAttempts: 0,       // window.open() calls (even if blocked)
    popupWindowsOpened: 0,  // actual new pages that got through
    dialogAttempts: [],
    keyloggerListeners: [], clipboardAttempts: [], evalAbuse: [],
    cryptomining: [], downloads: [], credentialForms: [],
    autoSubmitForms: [], clickjackingOverlays: [], iframes: [],
    suspiciousBeacons: [], cookieTheft: [], localStorageProbe: [],
    permissionRequests: [], externalScripts: [], metaRefresh: null,
    fullscreenAttempt: false, titleImpersonation: null, faviconMismatch: false,
    networkRequests: [], suspiciousRequests: [],
    adNetworkDomains: [],   // domains matching ad network patterns
    urlSignals: {},
    precheckFindings: [],
    threatIntelFindings: [],
    riskScore: 0, riskLevel: 'safe', signals: [],
  }

  // ── Pre-check Layer ──────────────────────────────────────────────────────
  const precheck = performPrecheck(targetUrl)
  B.precheckFindings = precheck.findings

  // ── Threat Intelligence Layer ─────────────────────────────────────────────
  const intel = await checkThreatIntel(targetUrl)
  B.threatIntelFindings = intel.matchedDatabases

  // If already found in blacklist, aggressively score and optionally skip sandbox
  // But we still return static signal observations
  let skipSandbox = false;
  if (intel.isBlacklisted) {
    skipSandbox = true;
    B.signals.push(`URL found in threat Intelligence blacklists: ${intel.matchedDatabases.join(', ')}`);
  }
  B.sandboxSkipped = skipSandbox;

  // ── Static URL analysis ──────────────────────────────────────────────────
  const urlLow = targetUrl.toLowerCase()
  const tld = originDomain.split('.').pop()
  B.urlSignals = {
    hasHttps: parsed.protocol === 'https:',
    isIPHost: /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname),
    suspiciousTld: SUSPICIOUS_TLDS.has(tld),
    atSymbol: targetUrl.includes('@'),
    urlLength: targetUrl.length,
    subdomainDepth: parsed.hostname.split('.').length - 2,
    phishingKeywords: PHISHING_KEYWORDS.filter(k => urlLow.includes(k)),
    isTrustedDomain: isTrusted(originDomain),
    brandInPath: BRAND_NAMES.filter(b => urlLow.includes(b) && !originDomain.includes(b)),
  }

  // Combine precheck signals
  if (precheck.findings.length > 0) {
    B.signals.push(...precheck.findings)
  }

  // Compute initial score impacts from fast layers before sandbox
  let baseScore = precheck.scoreImpact + intel.scoreImpact;

  let browser = null
  if (!skipSandbox) {
    try {
      browser = await chromium.launch({
        headless: true,
        args: [
          '--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage',
          '--disable-gpu', '--disable-extensions', '--disable-plugins',
          '--no-first-run', '--disable-background-networking',
          '--disable-sync', '--disable-translate',
          // Don't block popups at browser level — we want to count them
          '--disable-popup-blocking',
        ],
      })

      const context = await browser.newContext({
        // ── STEALTH: look like a real Chrome user ──────────────────────────
        userAgent: 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36',
        viewport: { width: 1280, height: 800 },
        ignoreHTTPSErrors: true,
        permissions: [],
        // Real browser locale/timezone
        locale: 'en-US',
        timezoneId: 'America/New_York',
        // Disable popup blocking in context too
        javaScriptEnabled: true,
        recordVideo: { dir: path.join(__dirname, '../../videos/'), size: { width: 1280, height: 800 } }
      })

      // Download blocking
      context.on('download', dl => {
        const name = dl.suggestedFilename()
        const ext = ('.' + name.split('.').pop()).toLowerCase()
        B.downloads.push({ filename: name, ext, dangerous: DANGEROUS_EXTS.has(ext) })
        dl.cancel()
      })

      // Count actual new pages/tabs opened (context level)
      context.on('page', newPage => {
        B.popupWindowsOpened++
        // Close quickly so it doesn't load and affect analysis
        newPage.close().catch(() => { })
      })

      const page = await context.newPage()

      // ── STEALTH: patch webdriver detection flags ─────────────────────────
      // Must be done before addInitScript so it runs first
      await page.addInitScript(() => {
        // Remove webdriver flag — the #1 way sites detect headless
        Object.defineProperty(navigator, 'webdriver', { get: () => false })

        // Fake plugins (real browsers have these)
        Object.defineProperty(navigator, 'plugins', {
          get: () => [
            { name: 'Chrome PDF Plugin', filename: 'internal-pdf-viewer' },
            { name: 'Chrome PDF Viewer', filename: 'mhjfbmdgcfjbbpaeojofohoefgiehjai' },
            { name: 'Native Client', filename: 'internal-nacl-plugin' },
          ]
        })

        // Fake languages
        Object.defineProperty(navigator, 'languages', { get: () => ['en-US', 'en'] })

        // Fake hardware concurrency (headless often returns 2)
        Object.defineProperty(navigator, 'hardwareConcurrency', { get: () => 8 })

        // Fake screen dimensions
        Object.defineProperty(screen, 'width', { get: () => 1920 })
        Object.defineProperty(screen, 'height', { get: () => 1080 })

        // Remove headless-specific properties
        delete window.chrome
        window.chrome = {
          runtime: {},
          loadTimes: function () { },
          csi: function () { },
          app: {}
        }
      })

      // ── Behavior monitor init script ─────────────────────────────────────
      await page.addInitScript(() => {
        const TS = window.__TS__ = {
          windowOpenCalls: [],  // Every window.open() call, even blocked ones
          keyloggers: [], clipboard: [], evalAbuse: [], workers: [],
          cookieReads: [], lsProbes: [], permReqs: [],
          formSubmits: [], fullscreen: false,
          adNetworkHits: [],
        }

        // ── CRITICAL FIX: Patch window.open BEFORE page code runs ─────────
        // This catches EVERY popup attempt, even ones the browser blocks
        const _open = window.open.bind(window)
        window.open = function (url, target, features) {
          TS.windowOpenCalls.push({
            url: (url || '').slice(0, 200),
            target: target || '',
            features: features || '',
            timestamp: Date.now(),
          })
          // Actually call it so we also get context 'page' event for real opens
          return _open(url, target, features)
        }

        // Also patch location assignments that simulate popups
        const _origAssign = window.location.assign.bind(window.location)
        try {
          window.location.assign = function (url) {
            // Track as potential redirect
            return _origAssign(url)
          }
        } catch (_) { }

        // Keyloggers
        const _ael = EventTarget.prototype.addEventListener
        EventTarget.prototype.addEventListener = function (type, fn, opts) {
          if (['keydown', 'keypress', 'keyup', 'input'].includes(type))
            TS.keyloggers.push({ event: type, tag: this.tagName || this.nodeName || 'unknown' })
          return _ael.call(this, type, fn, opts)
        }

        // eval / atob
        const _eval = window.eval
        window.eval = function (code) {
          if (typeof code === 'string' && code.length > 30)
            TS.evalAbuse.push({ chars: code.length, snippet: code.slice(0, 60) })
          return _eval.call(this, code)
        }
        const _atob = window.atob
        window.atob = function (s) {
          TS.evalAbuse.push({ chars: s.length, snippet: 'atob() — base64 decode' })
          return _atob.call(this, s)
        }

        // Clipboard
        if (navigator.clipboard) {
          if (navigator.clipboard.readText) {
            navigator.clipboard.readText = function () {
              TS.clipboard.push({ op: 'read', detail: 'clipboard.readText()' })
              return Promise.reject('blocked')
            }
          }
          if (navigator.clipboard.writeText) {
            const _w = navigator.clipboard.writeText.bind(navigator.clipboard)
            navigator.clipboard.writeText = function (t) {
              TS.clipboard.push({ op: 'write', detail: 'clipboard.writeText(' + String(t).slice(0, 40) + ')' })
              return _w(t)
            }
          }
        }

        // Workers (cryptomining)
        const _W = window.Worker
        window.Worker = function (src, opts) {
          TS.workers.push({ workerSrc: String(src).slice(0, 120) })
          return new _W(src, opts)
        }

        // Cookie reads
        const _cd = Object.getOwnPropertyDescriptor(Document.prototype, 'cookie')
        if (_cd) {
          Object.defineProperty(document, 'cookie', {
            get() { TS.cookieReads.push({ at: 'read' }); return _cd.get.call(this) },
            set(v) { return _cd.set.call(this, v) },
            configurable: true,
          })
        }

        // localStorage probing
        const _lsGet = Storage.prototype.getItem
        Storage.prototype.getItem = function (k) {
          if (/pass|token|auth|cred|secret|session/i.test(k)) TS.lsProbes.push({ key: k })
          return _lsGet.call(this, k)
        }

        // Permissions
        if (navigator.permissions?.query) {
          const _q = navigator.permissions.query.bind(navigator.permissions)
          navigator.permissions.query = function (d) { TS.permReqs.push(d.name); return _q(d) }
        }
        if (navigator.geolocation?.getCurrentPosition) {
          const _g = navigator.geolocation.getCurrentPosition.bind(navigator.geolocation)
          navigator.geolocation.getCurrentPosition = function (...a) { TS.permReqs.push('geolocation'); return _g(...a) }
        }

        // Fullscreen
        Element.prototype.requestFullscreen = function () {
          TS.fullscreen = true
          return Promise.reject('blocked by ThreatScope')
        }

        // Auto form submit
        const _sub = HTMLFormElement.prototype.submit
        HTMLFormElement.prototype.submit = function () {
          TS.formSubmits.push({ action: this.action, method: this.method })
          return _sub.call(this)
        }
      })

      // Dialog interception
      page.on('dialog', async dlg => {
        B.dialogAttempts.push({ type: dlg.type(), message: dlg.message().slice(0, 120) })
        await dlg.dismiss().catch(() => { })
      })

      // Network tracking
      page.on('request', req => {
        const url = req.url(), type = req.resourceType()
        const rd = rootDomain(url)
        const trusted = isTrusted(rd)
        const crossDomain = rd !== originDomain && rd !== ''

        // Ad network pattern detection
        const isAdNetwork = /doubleclick|googlesyndication|adnxs|pubmatic|rubiconproject|openx|adsystem|adserver|adtech|taboola|outbrain|revcontent|mgid|popads|popcash|propellerads|exoclick|trafficjunky|juicyads|adsterra|hilltopads|plugrush/i.test(url)
        if (isAdNetwork && rd) {
          B.adNetworkDomains.push(rd)
        }

        const suspicious = !trusted && crossDomain &&
          (type === 'fetch' || type === 'xhr' ||
            /track|beacon|pixel|log|harvest|exfil|steal|keylog|collect/i.test(url))

        const entry = { url: url.slice(0, 180), type, domain: rd, trusted, crossDomain, suspicious }
        B.networkRequests.push(entry)
        if (suspicious) { B.suspiciousBeacons.push({ url: url.slice(0, 180), type }); B.suspiciousRequests.push(entry) }
        if (type === 'script' && crossDomain && !trusted) B.externalScripts.push({ src: url.slice(0, 180), domain: rd })
      })

      // Redirect tracking
      page.on('response', resp => {
        const s = resp.status()
        if (s >= 300 && s < 400) {
          const loc = resp.headers()['location'] || ''
          const fromRd = rootDomain(resp.url())
          const toRd = rootDomain(loc.startsWith('http') ? loc : targetUrl)
          B.redirectChain.push({
            from: resp.url().slice(0, 200), to: loc.slice(0, 200),
            status: s, crossDomain: fromRd !== toRd,
          })
        }
      })

      // ── Navigate ─────────────────────────────────────────────────────────
      try {
        await page.goto(targetUrl, { waitUntil: 'domcontentloaded', timeout: 22000 })
      } catch (_) { /* partial load ok */ }

      // ── SIMULATE REAL USER INTERACTION ───────────────────────────────────
      // Piracy sites gate popups behind user gestures. We simulate them.
      try {
        // 1. Move mouse to center of page (triggers mousemove listeners)
        await page.mouse.move(640, 400)
        await page.waitForTimeout(500)

        // 2. Scroll down slowly (triggers scroll-based ad loaders)
        await page.mouse.wheel(0, 300)
        await page.waitForTimeout(400)
        await page.mouse.wheel(0, 300)
        await page.waitForTimeout(400)
        await page.mouse.wheel(0, 300)
        await page.waitForTimeout(500)

        // 3. Scroll back up
        await page.mouse.wheel(0, -300)
        await page.waitForTimeout(300)

        // 4. Click on body — this is the BIG one for piracy sites.
        //    Most ad popups require a real click to open (browser popup policy).
        //    We click on the main content area, NOT on a link, to simulate
        //    a user landing on the page.
        await page.mouse.click(640, 400)
        await page.waitForTimeout(800)

        // 5. Move mouse around more (triggers hover-based listeners)
        await page.mouse.move(400, 300)
        await page.waitForTimeout(300)
        await page.mouse.move(800, 500)
        await page.waitForTimeout(300)

        // 6. Click a second time (some sites need multiple interactions)
        await page.mouse.click(640, 300)
        await page.waitForTimeout(600)

        // 7. Try pressing Escape (some sites open popups on Escape — exit-intent)
        await page.keyboard.press('Escape')
        await page.waitForTimeout(400)

      } catch (_) { /* interaction errors are non-fatal */ }

      // Wait for all delayed popups/beacons/timers to fire without throwing if context closes
      await new Promise(r => setTimeout(r, 5000));

      // Safely extract final URL and title
      if (!page.isClosed()) {
        B.finalUrl = page.url()
        B.pageTitle = await page.title().catch(() => '')
      }
      B.loadTimeMs = Date.now() - startMs

      // Screenshot and Video
      if (!page.isClosed()) {
        B.screenshot = await page.screenshot({ type: 'jpeg', quality: 70, fullPage: false })
          .then(b => b.toString('base64')).catch(() => null)

        try {
          const vid = await page.video()
          if (vid) {
            const p = await vid.path()
            B.videoUrl = `/videos/${path.basename(p)}`
          }
        } catch (_) { }
      }

      // Harvest monitor (only if page still open, otherwise use defaults)
      let TS = {}
      if (!page.isClosed()) {
        TS = await page.evaluate(() => window.__TS__).catch(() => ({}))
      }

      B.popupAttempts = (TS.windowOpenCalls || []).length  // ALL window.open calls
      B.windowOpenDetails = TS.windowOpenCalls || []
      B.keyloggerListeners = TS.keyloggers || []
      B.clipboardAttempts = TS.clipboard || []
      B.evalAbuse = TS.evalAbuse || []
      B.cryptomining = TS.workers || []
      B.cookieTheft = TS.cookieReads || []
      B.localStorageProbe = TS.lsProbes || []
      B.permissionRequests = [...new Set(TS.permReqs || [])]
      B.fullscreenAttempt = TS.fullscreen || false
      B.autoSubmitForms = TS.formSubmits || []

      // De-duplicate ad network domains
      B.adNetworkDomains = [...new Set(B.adNetworkDomains)]

      // DOM analysis
      let dom = { forms: [], iframes: [], overlays: [], metaRefresh: null, titleBrand: null, faviconSrc: null }
      if (!page.isClosed()) {
        dom = await page.evaluate((od) => {
          const r = { forms: [], iframes: [], overlays: [], metaRefresh: null, titleBrand: null, faviconSrc: null }

          document.querySelectorAll('form').forEach(f => {
            let ad = ''
            try { ad = new URL(f.action).hostname.replace(/^www\./, '') } catch { }
            r.forms.push({
              action: f.action || '', method: f.method || 'get',
              hasPassword: !!f.querySelector('input[type="password"]'),
              hasEmailUser: !!(f.querySelector('input[type="email"]') || f.querySelector('input[name*="user"]') || f.querySelector('input[name*="email"]') || f.querySelector('input[name*="login"]')),
              externalAction: !!(ad && !ad.includes(od)),
              inputCount: f.querySelectorAll('input').length,
            })
          })

          document.querySelectorAll('iframe').forEach(fr => {
            r.iframes.push({ src: (fr.src || '').slice(0, 120), sandboxed: fr.hasAttribute('sandbox') })
          })

          document.querySelectorAll('div,a,button,span').forEach(el => {
            const s = window.getComputedStyle(el), rc = el.getBoundingClientRect()
            if (rc.width > 400 && rc.height > 400 &&
              (parseFloat(s.opacity) < 0.05 || s.visibility === 'hidden') &&
              (parseInt(s.zIndex) > 100 || s.position === 'fixed' || s.position === 'absolute')) {
              r.overlays.push({ tag: el.tagName, opacity: s.opacity, zIndex: s.zIndex })
            }
          })

          const meta = document.querySelector('meta[http-equiv="refresh"]')
          if (meta) {
            const c = meta.content || '', delay = parseInt(c) || 0
            const um = c.match(/url=(.+)/i)
            r.metaRefresh = { delay, target: um ? um[1].slice(0, 120) : null }
          }

          const brands = ['paypal', 'apple', 'google', 'microsoft', 'amazon', 'netflix', 'facebook', 'instagram', 'bank', 'chase', 'ebay']
          const title = document.title.toLowerCase()
          for (const b of brands) { if (title.includes(b)) { r.titleBrand = b; break } }

          const fav = document.querySelector('link[rel*="icon"]')
          if (fav) r.faviconSrc = fav.href || null

          return r
        }, originDomain).catch(() => ({ forms: [], iframes: [], overlays: [], metaRefresh: null, titleBrand: null, faviconSrc: null }))
      }

      B.credentialForms = dom.forms.filter(f => f.hasPassword || f.hasEmailUser)
      B.clickjackingOverlays = dom.overlays
      B.iframes = dom.iframes
      B.metaRefresh = dom.metaRefresh

      if (dom.titleBrand && !originDomain.includes(dom.titleBrand))
        B.titleImpersonation = dom.titleBrand

      if (dom.faviconSrc) {
        const fd = rootDomain(dom.faviconSrc)
        if (fd && fd !== originDomain && !isTrusted(fd)) B.faviconMismatch = true
      }

    } catch (err) {
      console.error('Playwright error:', err.message)
    } finally {
      if (browser) await browser.close().catch(() => { })
    }
  } else {
    // Skipped sandbox
    B.signals.push('Sandbox execution skipped because threat intelligence already flagged this URL as dangerous.');
  }

  // --- ML Microservice Predictor Extraction ---
  let mlScore = 0;
  let mlPrediction = 'Benign';
  try {
    const chars = targetUrl;
    const countOccurrences = (str, char) => (str.split(char).length - 1);
    const domainPart = originDomain || '';

    // Feature vector layout matching exact training signature:
    const fVec = [
      targetUrl.length,
      (targetUrl.match(/[a-zA-Z]/g) || []).length,
      (targetUrl.match(/\d/g) || []).length,
      countOccurrences(chars, '@'), countOccurrences(chars, '?'),
      countOccurrences(chars, '-'), countOccurrences(chars, '='), countOccurrences(chars, '.'),
      countOccurrences(chars, '#'), countOccurrences(chars, '%'), countOccurrences(chars, '+'),
      countOccurrences(chars, '$'), countOccurrences(chars, '!'), countOccurrences(chars, '*'),
      countOccurrences(chars, ','), countOccurrences(chars, '//'),

      // abnormal_url: no letters in domain, or no dot
      (domainPart.length === 0 || !domainPart.includes('.')) ? 1 : 0,
      // https flag
      parsed.protocol === 'https:' ? 1 : 0,
      // having_ip_address
      /^\d{1,3}(\.\d{1,3}){3}$/.test(parsed.hostname) ? 1 : 0,
      // phish_has_redirect
      B.redirectChain.length > 0 ? 1 : 0,
      // has_password fields
      B.credentialForms.some(f => f.hasPassword) ? 1 : 0,
      // web_has_login fields
      B.credentialForms.length > 0 ? 1 : 0
    ];

    const controller = new AbortController();
    const timeoutId = setTimeout(() => controller.abort(), 3000);

    const mlResp = await fetch('http://ml-sandbox:5001/predict', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ features: fVec }),
      signal: controller.signal
    });

    clearTimeout(timeoutId);
    if (mlResp.ok) {
      const mlResult = await mlResp.json();
      mlScore = mlResult.ml_score_100 || 0;
      mlPrediction = mlResult.prediction || 'Benign';
    }
  } catch (err) {
    console.error('ML API Interaction failed:', err.message);
  }
  // --- End ML Predictor ---

  const scored = computeScore(B, baseScore)

  // Blend Rule Score with ML AI Score 
  B.riskScore = Math.max(scored.score, mlScore);

  // Update risk level threshold based on the blended score
  B.riskLevel = B.riskScore >= 70 ? 'Dangerous' : B.riskScore >= 30 ? 'Suspicious' : 'Safe';

  if (mlScore >= 50 && mlPrediction !== 'Benign') {
    scored.signals.push(`Machine Learning AI Prediction: ${mlPrediction} Detected! (Confidence: ${mlScore}%)`);
  }

  B.mlScore = mlScore;
  B.mlPrediction = mlPrediction;
  B.signals = [...new Set([...B.signals, ...scored.signals])] // Deduplicate
  return B
}

function computeScore(B, baseScore) {
  const signals = [], us = B.urlSignals
  let score = baseScore || 0;

  // Trusted domain shortcut
  if (us.isTrustedDomain) {
    const bad = B.cryptomining.length > 0 || B.downloads.some(d => d.dangerous) ||
      B.clipboardAttempts.length > 0 || B.autoSubmitForms.length > 0
    if (!bad) return { score: 3, level: 'safe', signals: ['Recognized trusted domain — behavior clean'] }
  }

  // URL static
  if (!us.hasHttps) { score += 12; signals.push('No HTTPS — unencrypted connection') }
  if (us.isIPHost) { score += 28; signals.push('IP address used as hostname (evasion technique)') }
  if (us.suspiciousTld) { score += 18; signals.push(`High-risk TLD detected: .${B.domain.split('.').pop()}`) }
  if (us.atSymbol) { score += 18; signals.push('@ symbol in URL — true destination is hidden') }
  if (us.urlLength > 120) { score += 10; signals.push(`Abnormally long URL (${us.urlLength} chars)`) }
  else if (us.urlLength > 80) { score += 5; signals.push(`Long URL (${us.urlLength} chars)`) }
  if (us.subdomainDepth > 3) { score += 10; signals.push(`Deep subdomain nesting (${us.subdomainDepth} levels)`) }
  if (us.phishingKeywords.length >= 2) {
    score += Math.min(us.phishingKeywords.length * 7, 21)
    signals.push(`Phishing keywords in URL: ${us.phishingKeywords.slice(0, 4).join(', ')}`)
  }
  if (us.brandInPath?.length > 0) {
    score += 15; signals.push(`Brand spoofing: "${us.brandInPath[0]}" in URL path but not in domain`)
  }

  // Redirects
  const crossR = B.redirectChain.filter(r => r.crossDomain).length
  if (crossR >= 2) { score += 18; signals.push(`${crossR} cross-domain redirect hops`) }
  else if (crossR === 1) { score += 8; signals.push('Cross-domain redirect detected') }
  else if (B.redirectChain.length >= 2) { score += 5; signals.push(`${B.redirectChain.length} same-domain redirects`) }

  // Meta refresh
  if (B.metaRefresh) {
    score += B.metaRefresh.delay < 3 ? 14 : 7
    signals.push(`Meta-refresh auto-redirect (${B.metaRefresh.delay}s delay)`)
  }

  // ── POPUPS (now counts window.open calls directly) ────────────────────
  const totalPopups = B.popupAttempts  // from patched window.open
  if (totalPopups >= 5) { score += 35; signals.push(`${totalPopups} popup windows attempted (aggressive ad spam)`) }
  else if (totalPopups >= 3) { score += 25; signals.push(`${totalPopups} popup windows attempted`) }
  else if (totalPopups >= 1) { score += 12; signals.push(`${totalPopups} popup window(s) attempted`) }

  // Also score actual new tabs that slipped through
  if (B.popupWindowsOpened > B.popupAttempts) {
    score += 5; signals.push(`${B.popupWindowsOpened} new tab(s) actually opened`)
  }

  // Ad networks (common on piracy sites)
  const uniqueAdNets = [...new Set(B.adNetworkDomains)]
  if (uniqueAdNets.length >= 3) {
    score += 15; signals.push(`${uniqueAdNets.length} ad/tracking networks detected: ${uniqueAdNets.slice(0, 3).join(', ')}`)
  } else if (uniqueAdNets.length > 0) {
    score += 5; signals.push(`Ad network detected: ${uniqueAdNets.join(', ')}`)
  }

  // Dialogs
  if (B.dialogAttempts.length >= 2) { score += 12; signals.push(`${B.dialogAttempts.length} alert/confirm dialogs triggered`) }
  else if (B.dialogAttempts.length === 1) { score += 5; signals.push('Alert dialog triggered on page load') }

  // Keyloggers
  if (B.keyloggerListeners.length > 0) {
    score += Math.min(B.keyloggerListeners.length * 9, 27)
    const evts = [...new Set(B.keyloggerListeners.map(k => k.event))].join(', ')
    signals.push(`Keylogger patterns: keyboard event listeners (${evts})`)
  }

  // Clipboard
  if (B.clipboardAttempts.filter(c => c.op === 'read').length > 0) { score += 18; signals.push('Clipboard read attempt — stealing copied data') }
  if (B.clipboardAttempts.filter(c => c.op === 'write').length > 0) { score += 10; signals.push('Clipboard write attempt') }

  // Eval abuse
  if (B.evalAbuse.length > 0) {
    score += Math.min(B.evalAbuse.length * 6, 18)
    signals.push(`Obfuscated JavaScript: ${B.evalAbuse.length} eval/atob call(s)`)
  }

  // Cryptomining
  if (B.cryptomining.length > 0) { score += 30; signals.push(`Cryptomining: ${B.cryptomining.length} Web Worker(s) spawned`) }

  // Downloads
  const dangerDl = B.downloads.filter(d => d.dangerous)
  if (dangerDl.length > 0) { score += 35; signals.push(`Dangerous download: ${dangerDl.map(d => d.filename).join(', ')}`) }
  else if (B.downloads.length > 0) { score += 8; signals.push(`File download attempted: ${B.downloads.map(d => d.filename).join(', ')}`) }

  // Credential forms
  const extCred = B.credentialForms.filter(f => f.externalAction)
  if (extCred.length > 0) { score += 28; signals.push('Credential form posts to external domain (phishing)') }
  else if (B.credentialForms.filter(f => f.hasPassword).length > 0 && !us.isTrustedDomain) {
    score += 8; signals.push('Login/password form on untrusted domain')
  }

  // Auto submit
  if (B.autoSubmitForms.length > 0) { score += 20; signals.push(`Form auto-submitted without user interaction (${B.autoSubmitForms.length})`) }

  // Clickjacking
  if (B.clickjackingOverlays.length > 0) { score += 20; signals.push('Invisible overlay detected — possible clickjacking') }

  // iframes
  if (B.iframes.length >= 5) { score += 12; signals.push(`Excessive iframes (${B.iframes.length})`) }
  else if (B.iframes.length >= 3) { score += 6; signals.push(`Multiple iframes (${B.iframes.length})`) }

  // Suspicious beacons
  if (B.suspiciousBeacons.length >= 3) { score += 15; signals.push(`${B.suspiciousBeacons.length} suspicious network beacons`) }
  else if (B.suspiciousBeacons.length > 0) { score += 7; signals.push(`${B.suspiciousBeacons.length} suspicious outbound request(s)`) }

  // Cookie theft
  if (B.cookieTheft.length > 0) { score += 15; signals.push(`document.cookie read ${B.cookieTheft.length}x`) }

  // localStorage
  if (B.localStorageProbe.length > 0) { score += 12; signals.push(`LocalStorage probed: ${B.localStorageProbe.map(p => p.key).join(', ')}`) }

  // Permissions
  if (B.permissionRequests.length > 0) {
    score += B.permissionRequests.length * 10
    signals.push(`Browser permissions requested: ${B.permissionRequests.join(', ')}`)
  }

  // Fullscreen
  if (B.fullscreenAttempt) { score += 8; signals.push('Fullscreen mode requested (browser lock-in)') }

  // External scripts
  const unkScripts = B.externalScripts.filter(s => !isTrusted(s.domain))
  if (unkScripts.length > 4) { score += 8; signals.push(`${unkScripts.length} scripts from unknown external domains`) }

  // Title impersonation
  if (B.titleImpersonation) { score += 18; signals.push(`Page impersonates "${B.titleImpersonation}" (title/domain mismatch)`) }

  // Favicon mismatch
  if (B.faviconMismatch) { score += 8; signals.push('Favicon from different domain — brand impersonation') }

  score = Math.max(0, Math.min(Math.round(score), 100))
  const level = score >= 70 ? 'Dangerous' : score >= 30 ? 'Suspicious' : 'Safe'
  if (score === 0 && signals.length === 0) signals.push('No suspicious behavior detected — page appears clean')
  return { score, level, signals }
}
