import express from 'express'
import cors from 'cors'
import { v4 as uuid } from 'uuid'
import rateLimit from 'express-rate-limit'
import { analyzeUrl } from './services/analyzer.js'
import path from 'path'
import { fileURLToPath } from 'url'

const __filename = fileURLToPath(import.meta.url)
const __dirname = path.dirname(__filename)

const app = express()
const PORT = process.env.PORT || 5000

app.use(cors())     
app.use(express.json())
app.use('/videos', express.static(path.join(__dirname, '../../videos')))

// In-memory store (replace with MongoDB/Redis for production)
const reports = new Map()
const jobs = new Map() // Tracks job status: pending, processing, completed, failed

const analyzeLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 10,
  message: { error: 'Too many requests. Please wait a minute.' }
})

const jobQueue = [];
let isProcessingQueue = false;

async function processQueue() {
  if (isProcessingQueue || jobQueue.length === 0) return;
  isProcessingQueue = true;

  while(jobQueue.length > 0) {
    const jobId = jobQueue.shift();
    const jobData = jobs.get(jobId);
    if (!jobData) continue;
    
    jobData.status = 'processing';
    jobs.set(jobId, jobData);
    console.log(`[${jobId}] Started processing: ${jobData.url}`);

    try {
      const result = await analyzeUrl(jobData.url)
      const report = { id: jobId, ...result, analyzedAt: new Date().toISOString() }
      reports.set(jobId, report)
      
      jobData.status = 'completed';
      jobData.result = report;
      jobs.set(jobId, jobData);
      
      console.log(`[${jobId}] Done — score: ${result.riskScore} (${result.riskLevel})`)
    } catch (err) {
      console.error(`[${jobId}] Error:`, err.message)
      jobData.status = 'failed';
      jobData.error = err.message || 'Analysis failed';
      jobs.set(jobId, jobData);
    }
  }

  isProcessingQueue = false;
}

// ── POST /api/analyze ──────────────────────────────────────────────────────
app.post('/api/analyze', analyzeLimiter, async (req, res) => {
  const { url } = req.body
  if (!url) return res.status(400).json({ error: 'URL is required' })

  try {
    new URL(url)
  } catch {
    return res.status(400).json({ error: 'Invalid URL format. Include https://' })
  }

  // Caching mechanism: Check if we recently scanned it
  // Find report with same URL in last hour
  const recentReport = Array.from(reports.values()).find(r => r.url === url && (Date.now() - new Date(r.analyzedAt).getTime() < 3600000));
  if (recentReport) {
     return res.json({ id: recentReport.id, status: 'completed', report: recentReport });
  }

  const id = uuid()
  jobs.set(id, { id, url, status: 'pending', createdAt: new Date().toISOString() })
  jobQueue.push(id)
  
  // Kick off queue processing if not running
  processQueue()

  res.json({ id, status: 'pending', message: 'URL added to scan queue' })
})

// ── GET /api/status/:id ────────────────────────────────────────────────────
app.get('/api/status/:id', (req, res) => {
  const job = jobs.get(req.params.id)
  if (!job) return res.status(404).json({ error: 'Job not found' })
  res.json(job)
})

// ── GET /api/report/:id ────────────────────────────────────────────────────
app.get('/api/report/:id', (req, res) => {
  const report = reports.get(req.params.id)
  if (!report) return res.status(404).json({ error: 'Report not found' })
  res.json(report)
})

// ── GET /api/history ────────────────────────────────────────────────────────
app.get('/api/history', (req, res) => {
  const list = Array.from(reports.values())
    .sort((a, b) => new Date(b.analyzedAt) - new Date(a.analyzedAt))
    .slice(0, 50)
    .map(r => ({
      id: r.id, url: r.url, riskScore: r.riskScore,
      riskLevel: r.riskLevel, analyzedAt: r.analyzedAt,
    }))
  res.json(list)
})

// ── GET /api/stats ──────────────────────────────────────────────────────────
app.get('/api/stats', (req, res) => {
  const allReports = Array.from(reports.values())
  const total = allReports.length
  const safe = allReports.filter(r => r.riskLevel.toLowerCase() === 'safe').length
  const suspicious = allReports.filter(r => r.riskLevel.toLowerCase() === 'suspicious').length
  const dangerous = allReports.filter(r => r.riskLevel.toLowerCase() === 'dangerous' || r.riskLevel.toLowerCase() === 'malicious').length
  
  res.json({ total, safe, suspicious, dangerous })
})

app.get('/api/health', (_, res) => res.json({ status: 'ok' }))

app.listen(PORT, () => console.log(`🚀 ThreatScope backend on http://localhost:${PORT}`))
