export function performPrecheck(targetUrl) {
  const result = {
    findings: [],
    scoreImpact: 0,
    isIpAddress: false,
    httpsMissing: false
  }

  let parsed = null;
  try {
    parsed = new URL(targetUrl);
  } catch (err) {
    throw new Error("Invalid URL for precheck");
  }

  // 1. HTTPS Check
  if (parsed.protocol !== 'https:') {
    result.findings.push('Missing HTTPS — connection is unencrypted');
    result.scoreImpact += 10;
    result.httpsMissing = true;
  }

  // 2. URL Length
  if (targetUrl.length > 75) {
    result.findings.push(`URL length exceeds 75 characters (${targetUrl.length} chars)`);
    result.scoreImpact += 10;
  }

  // 3. IP instead of Domain
  const ipRegex = /^\d{1,3}(\.\d{1,3}){3}$/;
  if (ipRegex.test(parsed.hostname)) {
    result.findings.push('Direct IP address used instead of hostname (obfuscation)');
    result.scoreImpact += 20;
    result.isIpAddress = true;
  }

  // 4. Suspicious Keywords
  const keywords = ['login', 'verify', 'bank', 'secure', 'account', 'credential', 'update'];
  const foundKeywords = keywords.filter(k => targetUrl.toLowerCase().includes(k));
  if (foundKeywords.length > 0) {
    result.findings.push(`Suspicious keywords found: ${foundKeywords.join(', ')}`);
    result.scoreImpact += 15;
  }

  // 5. Simulate WHOIS (Domain Age)
  // Instead of an actual API which requires keys, we simulate domain age detection deterministically.
  // Real implementers would call: fetch(`https://some-whois-api.com...`)
  const hash = Array.from(parsed.hostname).reduce((acc, char) => acc + char.charCodeAt(0), 0);
  const domainAgeDays = hash % 2000;
  if (domainAgeDays < 30 && !result.isIpAddress) {
    result.findings.push(`Newly registered domain (Age: ~${domainAgeDays} days)`);
    result.scoreImpact += 25;
  }

  return result;
}
