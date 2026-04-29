import fs from 'fs';
import path from 'path';
import axios from 'axios';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export async function checkThreatIntel(targetUrl) {
  let hostname;
  try {
    hostname = new URL(targetUrl).hostname.replace(/^www\./, '');
  } catch {
    return { isBlacklisted: false, matchedDatabases: [], scoreImpact: 0 };
  }

  const matchedDatabases = [];
  let scoreImpact = 0;
  
  // 1. Static Local Blacklist Check
  try {
    const blacklistPath = path.resolve(__dirname, '../../blacklist.txt');
    if (fs.existsSync(blacklistPath)) {
      const db = fs.readFileSync(blacklistPath, 'utf8').split('\n').map(l => l.trim()).filter(Boolean);
      if (db.includes(hostname)) {
        matchedDatabases.push('Local Blacklist');
        scoreImpact += 100;
      }
    }
  } catch (err) {
    console.error('Error reading blacklist:', err.message);
  }

  // 2. VirusTotal API Check (If not already found malicious)
  if (matchedDatabases.length === 0) {
    const vtApiKey = process.env.VT_API_KEY;
    if (vtApiKey) {
      try {
        const base64Url = Buffer.from(targetUrl).toString('base64').replace(/=/g, '').replace(/\+/g, '-').replace(/\//g, '_');
        const response = await axios.get(`https://www.virustotal.com/api/v3/urls/${base64Url}`, {
          headers: { 'x-apikey': vtApiKey }
        });
        
        const stats = response.data.data.attributes.last_analysis_stats;
        if (stats.malicious > 0 || stats.suspicious > 0) {
          matchedDatabases.push('VirusTotal');
          scoreImpact += 70;
        }
      } catch (err) {
        if (err.response && err.response.status === 404) {
          // URL not in VT
        } else {
          console.error('VT API Error:', err.message);
        }
      }
    } else {
      // Mock VT List (fallback)
      const mockVT = ['testmalicious.com', 'suspicious-site.example.com', 'evil-malware-drop.net'];
      if (mockVT.includes(hostname)) {
        matchedDatabases.push('VirusTotal (Mock)');
        scoreImpact += 70;
      }
    }
  }

  const isBlacklisted = matchedDatabases.length > 0;

  return {
    isBlacklisted,
    matchedDatabases,
    scoreImpact
  };
}
