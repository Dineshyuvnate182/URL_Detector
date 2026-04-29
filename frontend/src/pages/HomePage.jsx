import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import axios from 'axios'
import { Shield, Search, Globe, Zap, Eye, Lock, ChevronRight, Clock, AlertTriangle, CheckCircle, XCircle, LayoutDashboard } from 'lucide-react'
import SandboxLoader from '../components/SandboxLoader'

const FEATURES = [
  { icon: Eye,    title: 'Real Browser Sandbox',   desc: 'Every URL runs in a fully isolated Playwright Chromium instance. No shared state between requests.',    color: 'var(--accent)' },
  { icon: Zap,    title: 'Live Behavior Capture',   desc: 'Keylogger detection, eval abuse, clipboard access, cryptomining, redirect chains — all captured live.', color: 'var(--safe)' },
  { icon: Lock,   title: 'Threat Intel Layers',     desc: 'Pre-check and Blacklists checked before sandbox to quickly identify known threats.',            color: 'var(--warn)' },
  { icon: Shield, title: 'Intelligent Scoring',   desc: 'Rule-based scoring accurately weighs domains, behavior, and threat intelligence logic.',          color: 'var(--threat)' },
]

const STATUS_MAP = {
  safe:       { color: 'var(--safe)',   Icon: CheckCircle, bg: 'var(--safe-dim)' },
  suspicious: { color: 'var(--warn)',   Icon: AlertTriangle, bg: 'var(--warn-dim)' },
  malicious:  { color: 'var(--threat)', Icon: XCircle, bg: 'var(--threat-dim)' },
  dangerous:  { color: 'var(--threat)', Icon: XCircle, bg: 'var(--threat-dim)' },
}

export default function HomePage() {
  const [url, setUrl]         = useState('')
  const [loading, setLoading] = useState(false)
  const [error, setError]     = useState('')
  const [history, setHistory] = useState([])
  const [jobId, setJobId]     = useState(null)
  const [jobStatus, setJobStatus] = useState('')
  const navigate = useNavigate()

  useEffect(() => {
    let interval;
    if (jobId) {
      interval = setInterval(async () => {
        try {
          const { data } = await axios.get(`/api/status/${jobId}`)
          setJobStatus(data.status)
          
          if (data.status === 'completed') {
            clearInterval(interval)
            setJobId(null)
            
            // Add to local history
            setHistory(h => [{ 
              id: data.result.id, 
              url: data.url, 
              riskScore: data.result.riskScore, 
              riskLevel: data.result.riskLevel 
            }, ...h.slice(0,9)])
            
            navigate(`/report/${data.result.id}`, { state: { report: data.result } })
          } else if (data.status === 'failed') {
            clearInterval(interval)
            setJobId(null)
            setError(data.error || 'Analysis failed during processing.')
            setLoading(false)
          }
        } catch (err) {
          clearInterval(interval)
          setJobId(null)
          setError('Failed to fetch job status.')
          setLoading(false)
        }
      }, 2000)
    }

    return () => clearInterval(interval)
  }, [jobId, navigate])

  useEffect(() => {
    // Load fresh history on mount
    axios.get('/api/history').then(res => setHistory(res.data)).catch(console.error)
  }, [])

  const handleAnalyze = async () => {
    if (!url.trim()) { setError('Please enter a URL'); return }
    let normalized = url.trim()
    if (!/^https?:\/\//i.test(normalized)) normalized = 'https://' + normalized

    try { new URL(normalized) } catch { setError('Invalid URL format'); return }

    setError('')
    setLoading(true)
    setJobStatus('Queuing...')

    try {
      const { data } = await axios.post('/api/analyze', { url: normalized })
      if (data.status === 'completed') {
        // Cached result returned immediately
        navigate(`/report/${data.id}`, { state: { report: data.report } })
      } else {
        // Enqueued
        setJobId(data.id)
        setJobStatus('Waiting in queue...')
      }
    } catch (err) {
      setError(err.response?.data?.error || 'Analysis failed. Is the backend running?')
      setLoading(false)
      setJobId(null)
    }
  }

  const handleKey = e => { if (e.key === 'Enter') handleAnalyze() }

  return (
    <div className="min-h-screen" style={{ background: 'var(--void)' }}>
      {/* ── Navbar ───────────────────────────────────────────────────────── */}
      <nav className="absolute top-0 w-full px-6 py-4 flex justify-between items-center z-10">
        <div className="flex items-center gap-2">
          <Shield size={18} style={{ color: 'var(--accent)' }}/>
          <span className="font-ui font-700 text-md tracking-widest" style={{ color: 'var(--text-1)' }}>
            THREAT<span style={{ color: 'var(--accent)' }}>SCOPE</span>
          </span>
        </div>
        <button onClick={() => navigate('/dashboard')} className="flex items-center gap-2 text-sm font-ui" style={{ color: 'var(--text-2)' }}>
          <LayoutDashboard size={14} /> Dashboard
        </button>
      </nav>

      {/* ── Hero ─────────────────────────────────────────────────────────── */}
      <section className="relative min-h-screen flex flex-col items-center justify-center px-6 py-24 overflow-hidden">
        {/* Grid */}
        <div className="absolute inset-0 bg-grid opacity-60" style={{ backgroundSize: '48px 48px' }}/>
        {/* Glow orbs */}
        <div className="absolute top-1/3 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[600px] h-[400px] rounded-full"
          style={{ background: 'radial-gradient(ellipse, rgba(0,212,255,.07) 0%, transparent 70%)' }}/>
        <div className="absolute bottom-1/4 right-1/4 w-80 h-80 rounded-full"
          style={{ background: 'radial-gradient(ellipse, rgba(255,58,92,.05) 0%, transparent 70%)' }}/>

        <div className="relative w-full max-w-3xl text-center">
          {/* Headline */}
          <h1 className="font-display text-[clamp(4rem,12vw,8rem)] leading-none tracking-wide mb-6">
            <span style={{ color: 'var(--text-1)' }}>ANALYZE</span><br/>
            <span className="glow-accent" style={{ color: 'var(--accent)' }}>THREATS</span>
            <span style={{ color: 'var(--text-1)' }}> SAFELY</span>
          </h1>

          <p className="font-body text-lg mb-10 max-w-xl mx-auto leading-relaxed"
            style={{ color: 'var(--text-2)' }}>
            Check URLs via Multi-layer Threat Intelligence and isolated Playwright Sandbox. 
            We capture real behavior and score it honestly.
          </p>

          {/* Analyzer Box */}
          {!loading ? (
            <div className="panel panel-hi rounded-2xl p-6">
              <div className="flex gap-3">
                <div className="relative flex-1">
                  <Globe size={16} className="absolute left-4 top-1/2 -translate-y-1/2"
                    style={{ color: 'var(--text-3)' }}/>
                  <input
                    type="text"
                    value={url}
                    onChange={e => { setUrl(e.target.value); setError('') }}
                    onKeyDown={handleKey}
                    placeholder="https://suspicious-site.example.com"
                    className="ts-input w-full pl-11 pr-4 py-4 rounded-xl text-sm font-mono"
                  />
                </div>
                <button onClick={handleAnalyze} className="btn-primary px-7 py-4 rounded-xl text-sm flex items-center gap-2 whitespace-nowrap">
                  <Search size={15}/> Analyze
                </button>
              </div>
              {error && (
                <p className="mt-3 text-xs font-mono text-center" style={{ color: 'var(--threat)' }}>{error}</p>
              )}
            </div>
          ) : (
            <div className="flex flex-col items-center gap-4">
              <SandboxLoader url={url} />
              <p className="font-mono text-xs mt-2" style={{ color: 'var(--accent)' }}>
                {jobStatus === 'pending' ? 'Job queued, waiting for worker...' : 'Processing URL Behavior...'}
              </p>
            </div>
          )}

        </div>
      </section>

      {/* ── Features ─────────────────────────────────────────────────────── */}
      <section className="py-24 px-6">
        <div className="max-w-5xl mx-auto">
          <div className="mb-12 text-center">
            <p className="font-mono text-xs tracking-widest mb-3" style={{ color: 'var(--text-3)' }}>HOW IT WORKS</p>
            <h2 className="font-ui font-800 text-4xl" style={{ color: 'var(--text-1)' }}>
              Pure Behavior. <span style={{ color: 'var(--accent)' }}>No Guessing.</span>
            </h2>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {FEATURES.map(f => (
              <div key={f.title} className="panel panel-hi rounded-xl p-6 group hover:border-[var(--border-hi)] transition-all duration-300">
                <div className="w-10 h-10 rounded-lg flex items-center justify-center mb-4 transition-transform duration-300 group-hover:scale-110"
                  style={{ background: `${f.color}18`, border: `1px solid ${f.color}30` }}>
                  <f.icon size={18} style={{ color: f.color }}/>
                </div>
                <h3 className="font-ui font-700 mb-2" style={{ color: 'var(--text-1)' }}>{f.title}</h3>
                <p className="text-sm leading-relaxed" style={{ color: 'var(--text-2)' }}>{f.desc}</p>
              </div>
            ))}
          </div>
        </div>
      </section>
    </div>
  )
}
