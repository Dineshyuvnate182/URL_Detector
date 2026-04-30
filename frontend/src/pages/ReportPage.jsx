import { useEffect, useState } from 'react'
import { useParams, useLocation, useNavigate } from 'react-router-dom'
import axios from 'axios'
import { BarChart, Bar, XAxis, YAxis, Tooltip, ResponsiveContainer, Cell } from 'recharts'
import {
  ArrowLeft, Globe, Shield, AlertTriangle, CheckCircle, XCircle,
  Network, Code2, Download, Link2, Eye, Clock, ExternalLink,
  FileWarning, MousePointerClick, Wifi, Key, Clipboard, Cpu,
  MonitorPlay, Layers, Box, RefreshCw, Maximize2, Crosshair, Cookie,
} from 'lucide-react'
import RiskGauge from '../components/RiskGauge'

const LEVEL = {
  safe:       { color: 'var(--safe)',   Icon: CheckCircle,   label: 'SAFE',       bg: 'var(--safe-dim)' },
  suspicious: { color: 'var(--warn)',   Icon: AlertTriangle, label: 'SUSPICIOUS', bg: 'var(--warn-dim)' },
  malicious:  { color: 'var(--threat)', Icon: XCircle,       label: 'MALICIOUS',  bg: 'var(--threat-dim)' },
  dangerous:  { color: 'var(--threat)', Icon: XCircle,       label: 'DANGEROUS',  bg: 'var(--threat-dim)' },
}

// ── Sub-components ────────────────────────────────────────────────────────────
function Sec({ icon: Icon, title, color='var(--accent)', badge, children }) {
  return (
    <div className="panel panel-hi rounded-xl overflow-hidden">
      <div className="flex items-center justify-between px-5 py-3.5 border-b" style={{ borderColor:'var(--border)' }}>
        <div className="flex items-center gap-2.5">
          <div className="w-6 h-6 rounded flex items-center justify-center"
            style={{ background:`${color}15`, border:`1px solid ${color}28` }}>
            <Icon size={13} style={{ color }}/>
          </div>
          <span className="font-ui font-700 text-sm" style={{ color:'var(--text-1)' }}>{title}</span>
        </div>
        {badge !== undefined && (
          <span className="font-mono text-xs px-2 py-0.5 rounded"
            style={{ color: badge > 0 ? 'var(--threat)' : 'var(--safe)', background: badge > 0 ? 'var(--threat-dim)' : 'var(--safe-dim)', border:`1px solid ${badge>0?'rgba(255,58,92,.2)':'rgba(0,232,122,.2)'}` }}>
            {badge}
          </span>
        )}
      </div>
      <div className="p-5">{children}</div>
    </div>
  )
}

function Row({ label, value, valueColor, mono=true }) {
  return (
    <div className="flex items-center justify-between py-2 border-b last:border-0 text-xs" style={{ borderColor:'var(--border)' }}>
      <span className="font-mono" style={{ color:'var(--text-3)' }}>{label}</span>
      <span className={mono ? 'font-mono' : 'font-ui font-600'} style={{ color: valueColor||'var(--text-1)' }}>{value}</span>
    </div>
  )
}

function Empty() {
  return (
    <div className="flex items-center gap-2">
      <CheckCircle size={13} style={{ color:'var(--safe)' }}/>
      <span className="font-mono text-xs" style={{ color:'var(--safe)' }}>None detected</span>
    </div>
  )
}

function SignalItem({ text, score }) {
  const isHigh = score >= 70 || /dangerous|cryptomin|keylog|clipboard read|credential form post|auto-submit|impersonat|clickjack/i.test(text)
  const isMed  = !isHigh && score >= 35
  const color  = isHigh ? 'var(--threat)' : isMed ? 'var(--warn)' : 'var(--safe)'
  const Icon   = isHigh ? XCircle : isMed ? AlertTriangle : CheckCircle
  return (
    <div className="flex items-start gap-2.5 py-2.5 border-b last:border-0" style={{ borderColor:'var(--border)' }}>
      <Icon size={13} style={{ color, flexShrink:0, marginTop:2 }}/>
      <span className="text-sm leading-snug" style={{ color:'var(--text-2)' }}>{text}</span>
    </div>
  )
}

function StatCard({ label, value, color='var(--accent)', sub }) {
  return (
    <div className="panel panel-hi rounded-xl p-4">
      <div className="font-mono text-[10px] tracking-widest mb-2 uppercase" style={{ color:'var(--text-3)' }}>{label}</div>
      <div className="font-display text-4xl leading-none mb-1" style={{ color }}>{value}</div>
      {sub && <div className="font-mono text-[10px]" style={{ color:'var(--text-3)' }}>{sub}</div>}
    </div>
  )
}

// ── Main ──────────────────────────────────────────────────────────────────────
export default function ReportPage() {
  const { id }       = useParams()
  const { state }    = useLocation()
  const navigate     = useNavigate()
  const [R, setR]    = useState(state?.report || null)
  const [loading, setLoading] = useState(!state?.report)

  useEffect(() => {
    if (!R) {
      axios.get(`/api/report/${id}`)
        .then(r => setR(r.data))
        .finally(() => setLoading(false))
    }
  }, [id])

  if (loading) return (
    <div className="min-h-screen flex items-center justify-center" style={{ background:'var(--void)' }}>
      <span className="pulse-dot w-2.5 h-2.5 rounded-full inline-block mr-3" style={{ background:'var(--accent)' }}/>
      <span className="font-mono text-sm" style={{ color:'var(--text-2)' }}>Loading report…</span>
    </div>
  )
  if (!R) return (
    <div className="min-h-screen flex items-center justify-center" style={{ background:'var(--void)' }}>
      <div className="text-center">
        <p className="font-ui font-700 text-xl mb-4" style={{ color:'var(--text-1)' }}>Report not found</p>
        <button onClick={()=>navigate('/')} className="btn-primary px-6 py-2.5 rounded-lg text-sm">Go Home</button>
      </div>
    </div>
  )

  const normLevel = (R.riskLevel || 'safe').toLowerCase()
  const cfg = LEVEL[normLevel] || LEVEL.safe

  // Network chart
  const netTypes = {}
  ;(R.networkRequests||[]).forEach(r => { netTypes[r.type] = (netTypes[r.type]||0)+1 })
  const netChart = Object.entries(netTypes).map(([type,count]) => ({ type, count }))

  return (
    <div className="min-h-screen py-8 px-4 md:px-8" style={{ background:'var(--void)' }}>
      <div className="max-w-6xl mx-auto">

        <button onClick={()=>navigate('/')} className="flex items-center gap-2 mb-8 text-sm transition-colors"
          style={{ color:'var(--text-2)' }}>
          <ArrowLeft size={15}/> Back to Analyzer
        </button>

        {/* ── Header ─────────────────────────────────────────────────────── */}
        <div className="panel panel-hi rounded-2xl p-6 md:p-8 mb-6 relative overflow-hidden">
          <div className="absolute inset-0 pointer-events-none"
            style={{ background:`radial-gradient(ellipse at top right, ${cfg.color}08 0%, transparent 55%)` }}/>
          <div className="relative flex flex-col lg:flex-row gap-8 items-start lg:items-center justify-between">
            <div className="flex-1 min-w-0">
              <div className="flex items-center gap-2 mb-3">
                <cfg.Icon size={15} style={{ color:cfg.color }}/>
                <span className="font-mono text-xs tracking-widest" style={{ color:cfg.color }}>{cfg.label} — BEHAVIOR ANALYSIS</span>
              </div>
              <h1 className="font-ui font-800 text-2xl mb-3" style={{ color:'var(--text-1)' }}>Sandbox Analysis Report</h1>
              <div className="flex items-start gap-2 mb-1.5">
                <Globe size={13} style={{ color:'var(--text-3)', flexShrink:0, marginTop:2 }}/>
                <code className="font-mono text-xs break-all" style={{ color:'var(--accent)' }}>{R.url}</code>
              </div>
              {R.finalUrl && R.finalUrl !== R.url && (
                <div className="flex items-start gap-2 mb-1.5">
                  <ExternalLink size={13} style={{ color:'var(--warn)', flexShrink:0, marginTop:2 }}/>
                  <code className="font-mono text-xs break-all" style={{ color:'var(--warn)' }}>Redirected → {R.finalUrl}</code>
                </div>
              )}
              {R.pageTitle && <p className="text-xs mt-1" style={{ color:'var(--text-2)' }}>Title: <em>"{R.pageTitle}"</em></p>}
              <div className="flex items-center gap-2 mt-3">
                <Clock size={12} style={{ color:'var(--text-3)' }}/>
                <span className="font-mono text-xs" style={{ color:'var(--text-3)' }}>
                  {new Date(R.analyzedAt).toLocaleString()} · Load: {R.loadTimeMs}ms
                </span>
              </div>
            </div>
            <div className="flex-shrink-0">
              <RiskGauge score={R.riskScore} level={R.riskLevel} size={170}/>
            </div>
          </div>
        </div>

        {R.sandboxSkipped && (
          <div className="panel panel-hi rounded-2xl p-6 mb-6"
            style={{ border: '1px solid var(--threat)', background: 'var(--threat-dim)' }}>
            <div className="flex items-center gap-4">
              <div className="w-10 h-10 rounded flex items-center justify-center" style={{ background: 'rgba(255,58,92,.15)' }}>
                <Shield size={20} style={{ color: 'var(--threat)' }} />
              </div>
              <div>
                <h2 className="font-ui font-800 text-lg mb-1" style={{ color: 'var(--threat)' }}>
                  ⚠️ MALICIOUS — Flagged by Threat Intelligence
                </h2>
                <p className="font-mono text-sm" style={{ color: 'var(--text-2)' }}>
                  ⛔ Sandbox execution was skipped for this URL.
                </p>
              </div>
            </div>
          </div>
        )}

        {/* ── Stats row ──────────────────────────────────────────────────── */}
        <div className="grid grid-cols-2 md:grid-cols-6 gap-3 mb-6">
          <StatCard label="Final Risk"   value={`${R.riskScore}%`} color={cfg.color}/>
          <StatCard label="ML AI Score"  value={`${R.mlScore||0}%`} color={(R.mlScore||0)>=50?'var(--threat)':'var(--safe)'} sub={R.mlPrediction || 'Benign'}/>
          <StatCard label="Popup Calls"  value={R.popupAttempts||0} color={(R.popupAttempts||0)>0?'var(--threat)':'var(--text-2)'} sub={`${R.popupWindowsOpened||0} opened`}/>
          <StatCard label="Dialogs"      value={(R.dialogAttempts||[]).length} color={(R.dialogAttempts||[]).length>0?'var(--warn)':'var(--text-2)'}/>
          <StatCard label="JS Anomalies" value={(R.jsAnomalies||R.evalAbuse||[]).length + (R.keyloggerListeners||[]).length} color={(R.evalAbuse||[]).length+(R.keyloggerListeners||[]).length>0?'var(--threat)':'var(--text-2)'}/>
          <StatCard label="Redirects"    value={(R.redirectChain||[]).length} color={(R.redirectChain||[]).length>1?'var(--warn)':'var(--text-2)'}/>
        </div>

        {/* ── Signals + Screenshot ───────────────────────────────────────── */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 mb-5">
          <Sec icon={Shield} title="Behavioral Signals" color={cfg.color}>
            {(R.signals||[]).map((s,i) => <SignalItem key={i} text={s} score={R.riskScore}/>)}
          </Sec>

          {R.videoUrl ? (
            <div className="panel panel-hi rounded-xl overflow-hidden">
              <div className="flex items-center gap-2.5 px-5 py-3.5 border-b" style={{ borderColor:'var(--border)' }}>
                <div className="w-6 h-6 rounded flex items-center justify-center"
                  style={{ background:'var(--accent-dim)', border:'1px solid rgba(0,212,255,.28)' }}>
                  <MonitorPlay size={13} style={{ color:'var(--accent)' }}/>
                </div>
                <span className="font-ui font-700 text-sm" style={{ color:'var(--text-1)' }}>Sandbox Video Preview</span>
              </div>
              <div className="p-4 bg-black/20">
                <video src={`http://localhost:5000${R.videoUrl}`} controls autoPlay loop muted className="w-full rounded-lg shadow-lg" style={{ border:'1px solid var(--border-hi)' }} />
              </div>
            </div>
          ) : R.screenshot ? (
            <div className="panel panel-hi rounded-xl overflow-hidden">
              <div className="flex items-center gap-2.5 px-5 py-3.5 border-b" style={{ borderColor:'var(--border)' }}>
                <div className="w-6 h-6 rounded flex items-center justify-center"
                  style={{ background:'var(--accent-dim)', border:'1px solid rgba(0,212,255,.28)' }}>
                  <MonitorPlay size={13} style={{ color:'var(--accent)' }}/>
                </div>
                <span className="font-ui font-700 text-sm" style={{ color:'var(--text-1)' }}>Page Screenshot (Sandbox)</span>
              </div>
              <div className="p-4">
                <img src={`data:image/jpeg;base64,${R.screenshot}`} alt="Sandbox screenshot"
                  className="w-full rounded-lg" style={{ border:'1px solid var(--border-hi)' }}/>
              </div>
            </div>
          ) : (
            <Sec icon={Network} title="Network Activity" color="var(--accent)" badge={(R.suspiciousBeacons||[]).length}>
              {netChart.length > 0 ? (
                <>
                  <ResponsiveContainer width="100%" height={160}>
                    <BarChart data={netChart} barSize={20}>
                      <XAxis dataKey="type" tick={{ fill:'var(--text-3)', fontSize:10, fontFamily:'JetBrains Mono' }} axisLine={false} tickLine={false}/>
                      <YAxis tick={{ fill:'var(--text-3)', fontSize:10 }} axisLine={false} tickLine={false}/>
                      <Tooltip contentStyle={{ background:'var(--panel)', border:'1px solid var(--border-hi)', borderRadius:8, fontFamily:'JetBrains Mono', fontSize:11, color:'var(--text-1)' }}/>
                      <Bar dataKey="count" radius={[3,3,0,0]}>
                        {netChart.map((e,i) => (
                          <Cell key={i} fill={e.type==='fetch'||e.type==='xhr'?'#ff3a5c44':'#00d4ff22'} stroke={e.type==='fetch'||e.type==='xhr'?'var(--threat)':'var(--accent)'} strokeWidth={1}/>
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                  <div className="mt-3 space-y-1">
                    {(R.suspiciousBeacons||[]).slice(0,3).map((b,i) => (
                      <div key={i} className="flex items-center gap-2">
                        <span className="w-1.5 h-1.5 rounded-full flex-shrink-0" style={{ background:'var(--threat)' }}/>
                        <code className="font-mono text-xs truncate" style={{ color:'var(--threat)' }}>{b.url}</code>
                      </div>
                    ))}
                  </div>
                </>
              ) : <Empty/>}
            </Sec>
          )}
        </div>

        {/* Row 2: Redirects + Popups & Dialogs */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 mb-5">
          <Sec icon={Link2} title="Redirect Chain" color="var(--warn)" badge={(R.redirectChain||[]).length}>
            {(R.redirectChain||[]).length > 0 ? (
              <div className="space-y-3">
                {(R.redirectChain||[]).map((r,i) => (
                  <div key={i} className="p-3 rounded-lg" style={{ background:r.crossDomain?'var(--warn-dim)':'var(--border)', border:`1px solid ${r.crossDomain?'rgba(255,200,64,.2)':'var(--border-hi)'}` }}>
                    <div className="flex items-center gap-2 mb-1.5">
                      <span className="font-mono text-[10px] px-1.5 py-0.5 rounded" style={{ color:r.crossDomain?'var(--warn)':'var(--text-3)', background:r.crossDomain?'var(--warn-dim)':'var(--border)' }}>
                        HOP {i+1} {r.crossDomain ? '⚠ CROSS-DOMAIN' : 'SAME DOMAIN'}
                      </span>
                      <span className="font-mono text-[10px]" style={{ color:'var(--text-3)' }}>{r.status}</span>
                    </div>
                    <code className="block font-mono text-[10px] truncate mb-0.5" style={{ color:'var(--text-3)' }}>{r.from}</code>
                    <code className="block font-mono text-[10px] truncate" style={{ color:r.crossDomain?'var(--warn)':'var(--text-2)' }}>→ {r.to}</code>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <div className="flex flex-col gap-5">
            <Sec icon={Layers} title="Popup Attempts (window.open)" color="var(--threat)" badge={R.popupAttempts||0}>
              {(R.popupAttempts||0) > 0 ? (
                <div className="space-y-2">
                  <div className="p-3 rounded-lg" style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.2)' }}>
                    <p className="font-mono text-sm mb-1" style={{ color:'var(--threat)' }}>
                      {R.popupAttempts} window.open() call{R.popupAttempts>1?'s':''} detected
                    </p>
                    <p className="font-mono text-[10px]" style={{ color:'var(--text-3)' }}>
                      {R.popupWindowsOpened||0} actually opened · rest blocked by browser policy
                    </p>
                  </div>
                  {(R.windowOpenDetails||[]).slice(0,6).map((w,i) => (
                    <div key={i} className="p-2 rounded" style={{ background:'var(--border)' }}>
                      <p className="font-mono text-[10px] truncate" style={{ color:'var(--text-2)' }}>
                        {w.url || '(no url)'}
                      </p>
                      {w.target && <p className="font-mono text-[10px]" style={{ color:'var(--text-3)' }}>target: {w.target}</p>}
                    </div>
                  ))}
                  {(R.windowOpenDetails||[]).length > 6 && (
                    <p className="font-mono text-[10px]" style={{ color:'var(--text-3)' }}>
                      +{(R.windowOpenDetails||[]).length - 6} more…
                    </p>
                  )}
                </div>
              ) : <Empty/>}
            </Sec>
            {/* Ad Networks */}
            {(R.adNetworkDomains||[]).length > 0 && (
              <Sec icon={Network} title="Ad/Tracking Networks" color="var(--warn)" badge={(R.adNetworkDomains||[]).length}>
                <div className="space-y-1.5">
                  {(R.adNetworkDomains||[]).map((d,i) => (
                    <div key={i} className="flex items-center gap-2 p-2 rounded" style={{ background:'var(--warn-dim)', border:'1px solid rgba(255,200,64,.15)' }}>
                      <AlertTriangle size={11} style={{ color:'var(--warn)', flexShrink:0 }}/>
                      <code className="font-mono text-xs" style={{ color:'var(--warn)' }}>{d}</code>
                    </div>
                  ))}
                </div>
              </Sec>
            )}
            <Sec icon={AlertTriangle} title="Alert / Confirm Dialogs" color="var(--warn)" badge={(R.dialogAttempts||[]).length}>
              {(R.dialogAttempts||[]).length > 0 ? (
                <div className="space-y-2">
                  {(R.dialogAttempts||[]).map((d,i) => (
                    <div key={i} className="p-3 rounded-lg" style={{ background:'var(--warn-dim)', border:'1px solid rgba(255,200,64,.2)' }}>
                      <span className="font-mono text-[10px] uppercase mr-2" style={{ color:'var(--warn)' }}>{d.type}</span>
                      <span className="font-mono text-xs" style={{ color:'var(--text-2)' }}>{d.message||'(empty)'}</span>
                    </div>
                  ))}
                </div>
              ) : <Empty/>}
            </Sec>
          </div>
        </div>

        {/* Row 3: JS Anomalies + Keyloggers + Clipboard */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 mb-5">
          <Sec icon={Code2} title="Eval / Obfuscation" color="var(--threat)" badge={(R.evalAbuse||[]).length}>
            {(R.evalAbuse||[]).length > 0 ? (
              <div className="space-y-2">
                {(R.evalAbuse||[]).slice(0,4).map((e,i) => (
                  <div key={i} className="p-2.5 rounded-lg" style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <p className="font-mono text-[10px] mb-0.5" style={{ color:'var(--threat)' }}>{e.chars} chars</p>
                    <p className="font-mono text-[10px] truncate" style={{ color:'var(--text-2)' }}>{e.snippet}</p>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={Key} title="Keylogger Listeners" color="var(--threat)" badge={(R.keyloggerListeners||[]).length}>
            {(R.keyloggerListeners||[]).length > 0 ? (
              <div className="space-y-1.5">
                {Object.entries(
                  (R.keyloggerListeners||[]).reduce((acc,k) => { acc[k.event]=(acc[k.event]||0)+1; return acc }, {})
                ).map(([evt,cnt]) => (
                  <div key={evt} className="flex items-center justify-between p-2.5 rounded-lg"
                    style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <span className="font-mono text-xs" style={{ color:'var(--threat)' }}>{evt}</span>
                    <span className="font-mono text-xs" style={{ color:'var(--text-3)' }}>{cnt}x</span>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={Clipboard} title="Clipboard Access" color="var(--threat)" badge={(R.clipboardAttempts||[]).length}>
            {(R.clipboardAttempts||[]).length > 0 ? (
              <div className="space-y-2">
                {(R.clipboardAttempts||[]).map((c,i) => (
                  <div key={i} className="p-2.5 rounded-lg" style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <span className="font-mono text-[10px] uppercase mr-2" style={{ color:c.op==='read'?'var(--threat)':'var(--warn)' }}>{c.op}</span>
                    <span className="font-mono text-xs" style={{ color:'var(--text-2)' }}>{c.detail}</span>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>
        </div>

        {/* Row 4: Downloads + Creds + Forms */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 mb-5">
          <Sec icon={Download} title="Download Attempts" color="var(--threat)" badge={(R.downloads||[]).length}>
            {(R.downloads||[]).length > 0 ? (
              <div className="space-y-2">
                {(R.downloads||[]).map((d,i) => (
                  <div key={i} className="flex items-center gap-3 p-3 rounded-lg"
                    style={{ background:d.dangerous?'var(--threat-dim)':'var(--border)', border:`1px solid ${d.dangerous?'rgba(255,58,92,.2)':'var(--border-hi)'}` }}>
                    <FileWarning size={14} style={{ color:d.dangerous?'var(--threat)':'var(--warn)' }}/>
                    <div className="flex-1 min-w-0">
                      <p className="font-mono text-xs truncate" style={{ color:d.dangerous?'var(--threat)':'var(--text-1)' }}>{d.filename}</p>
                      <p className="font-mono text-[10px]" style={{ color:'var(--text-3)' }}>{d.dangerous?'DANGEROUS — BLOCKED':'BLOCKED'}</p>
                    </div>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={MousePointerClick} title="Credential Forms" color="var(--warn)" badge={(R.credentialForms||[]).length}>
            {(R.credentialForms||[]).length > 0 ? (
              <div className="space-y-2">
                {(R.credentialForms||[]).map((f,i) => (
                  <div key={i} className="p-3 rounded-lg" style={{ background:f.externalAction?'var(--threat-dim)':'var(--border)', border:`1px solid ${f.externalAction?'rgba(255,58,92,.2)':'var(--border-hi)'}` }}>
                    <Row label="Password field" value={f.hasPassword?'YES':'No'} valueColor={f.hasPassword?'var(--warn)':'var(--safe)'}/>
                    <Row label="User/Email field" value={f.hasEmailUser?'YES':'No'} valueColor={f.hasEmailUser?'var(--warn)':'var(--text-2)'}/>
                    <Row label="Posts to external" value={f.externalAction?'⚠ YES':'No'} valueColor={f.externalAction?'var(--threat)':'var(--safe)'}/>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={Box} title="Auto-Submit + Fullscreen" color="var(--threat)">
            <div className="space-y-2">
              {(R.autoSubmitForms||[]).length > 0 ? (
                (R.autoSubmitForms||[]).map((f,i) => (
                  <div key={i} className="p-2.5 rounded-lg" style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <p className="font-mono text-[10px]" style={{ color:'var(--threat)' }}>Auto-submit → {(f.action||'').slice(0,60)}</p>
                  </div>
                ))
              ) : (
                <div className="flex items-center gap-2 mb-2">
                  <CheckCircle size={13} style={{ color:'var(--safe)' }}/>
                  <span className="font-mono text-xs" style={{ color:'var(--safe)' }}>No auto-submit</span>
                </div>
              )}
              <div className="flex items-center gap-2 pt-1">
                {R.fullscreenAttempt
                  ? <><Maximize2 size={13} style={{ color:'var(--warn)' }}/><span className="font-mono text-xs" style={{ color:'var(--warn)' }}>Fullscreen requested (blocked)</span></>
                  : <><CheckCircle size={13} style={{ color:'var(--safe)' }}/><span className="font-mono text-xs" style={{ color:'var(--safe)' }}>No fullscreen attempt</span></>
                }
              </div>
            </div>
          </Sec>
        </div>

        {/* Row 5: Cryptomining + Cookies + Permissions */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 mb-5">
          <Sec icon={Cpu} title="Cryptomining" color="var(--threat)" badge={(R.cryptomining||[]).length}>
            {(R.cryptomining||[]).length > 0 ? (
              <div className="space-y-2">
                {(R.cryptomining||[]).map((w,i) => (
                  <div key={i} className="p-2.5 rounded-lg" style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <p className="font-mono text-[10px]" style={{ color:'var(--threat)' }}>Worker: {w.workerSrc.slice(0,70)}</p>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={Cookie} title="Cookie & Storage Probing" color="var(--warn)" badge={(R.cookieTheft||[]).length+(R.localStorageProbe||[]).length}>
            {(R.cookieTheft||[]).length+(R.localStorageProbe||[]).length > 0 ? (
              <div className="space-y-1.5">
                {(R.cookieTheft||[]).length > 0 && (
                  <div className="p-2.5 rounded-lg" style={{ background:'var(--warn-dim)', border:'1px solid rgba(255,200,64,.18)' }}>
                    <p className="font-mono text-xs" style={{ color:'var(--warn)' }}>document.cookie read {(R.cookieTheft||[]).length}x</p>
                  </div>
                )}
                {(R.localStorageProbe||[]).map((p,i) => (
                  <div key={i} className="p-2.5 rounded-lg" style={{ background:'var(--warn-dim)', border:'1px solid rgba(255,200,64,.18)' }}>
                    <p className="font-mono text-xs" style={{ color:'var(--warn)' }}>localStorage["{p.key}"]</p>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={Wifi} title="Permission Requests" color="var(--threat)" badge={(R.permissionRequests||[]).length}>
            {(R.permissionRequests||[]).length > 0 ? (
              <div className="space-y-1.5">
                {(R.permissionRequests||[]).map((p,i) => (
                  <div key={i} className="flex items-center gap-2 p-2.5 rounded-lg"
                    style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <AlertTriangle size={12} style={{ color:'var(--threat)' }}/>
                    <span className="font-mono text-xs capitalize" style={{ color:'var(--threat)' }}>{p}</span>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>
        </div>

        {/* Row 6: Clickjacking + iframes + meta-refresh */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-5 mb-5">
          <Sec icon={Crosshair} title="Clickjacking Overlays" color="var(--threat)" badge={(R.clickjackingOverlays||[]).length}>
            {(R.clickjackingOverlays||[]).length > 0 ? (
              <div className="space-y-2">
                {(R.clickjackingOverlays||[]).map((o,i) => (
                  <div key={i} className="p-2.5 rounded-lg" style={{ background:'var(--threat-dim)', border:'1px solid rgba(255,58,92,.18)' }}>
                    <Row label="Tag"      value={o.tag}       valueColor="var(--threat)"/>
                    <Row label="Opacity"  value={o.opacity}   valueColor="var(--warn)"/>
                    <Row label="z-index"  value={o.zIndex}    valueColor="var(--text-2)"/>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={Layers} title={`iframes (${(R.iframes||[]).length})`} color="var(--warn)" badge={(R.iframes||[]).length}>
            {(R.iframes||[]).length > 0 ? (
              <div className="space-y-1.5 max-h-40 overflow-y-auto">
                {(R.iframes||[]).map((f,i) => (
                  <div key={i} className="p-2 rounded" style={{ background:'var(--border)' }}>
                    <p className="font-mono text-[10px] truncate" style={{ color:'var(--text-2)' }}>{f.src||'(no src)'}</p>
                    <p className="font-mono text-[10px]" style={{ color:f.sandboxed?'var(--safe)':'var(--warn)' }}>
                      {f.sandboxed ? 'sandboxed ✓' : 'NOT sandboxed ⚠'}
                    </p>
                  </div>
                ))}
              </div>
            ) : <Empty/>}
          </Sec>

          <Sec icon={RefreshCw} title="Meta-Refresh Redirect" color="var(--warn)">
            {R.metaRefresh ? (
              <div className="p-3 rounded-lg" style={{ background:'var(--warn-dim)', border:'1px solid rgba(255,200,64,.2)' }}>
                <Row label="Delay" value={`${R.metaRefresh.delay}s`} valueColor={R.metaRefresh.delay<3?'var(--threat)':'var(--warn)'}/>
                <Row label="Target" value={(R.metaRefresh.target||'none').slice(0,50)} valueColor="var(--warn)"/>
              </div>
            ) : <Empty/>}
          </Sec>
        </div>

        {/* URL static signals */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 mb-5">
          <Sec icon={Eye} title="URL Static Analysis" color="var(--accent)">
            {R.urlSignals && (
              <div>
                <Row label="HTTPS"            value={R.urlSignals.hasHttps?'✓ Encrypted':'✗ Plain HTTP'}   valueColor={R.urlSignals.hasHttps?'var(--safe)':'var(--threat)'}/>
                <Row label="Trusted Domain"   value={R.urlSignals.isTrustedDomain?'✓ Yes':'No'}            valueColor={R.urlSignals.isTrustedDomain?'var(--safe)':'var(--text-2)'}/>
                <Row label="IP as Hostname"   value={R.urlSignals.isIPHost?'⚠ Yes':'No'}                   valueColor={R.urlSignals.isIPHost?'var(--threat)':'var(--text-2)'}/>
                <Row label="Suspicious TLD"   value={R.urlSignals.suspiciousTld?'⚠ Yes':'No'}              valueColor={R.urlSignals.suspiciousTld?'var(--threat)':'var(--text-2)'}/>
                <Row label="@ Symbol in URL"  value={R.urlSignals.atSymbol?'⚠ Yes':'No'}                   valueColor={R.urlSignals.atSymbol?'var(--threat)':'var(--text-2)'}/>
                <Row label="URL Length"       value={`${R.urlSignals.urlLength} chars`}                     valueColor={R.urlSignals.urlLength>100?'var(--warn)':'var(--text-2)'}/>
                <Row label="Subdomain Depth"  value={R.urlSignals.subdomainDepth}                           valueColor={R.urlSignals.subdomainDepth>3?'var(--warn)':'var(--text-2)'}/>
                {(R.urlSignals.phishingKeywords||[]).length > 0 && (
                  <Row label="Phish Keywords" value={(R.urlSignals.phishingKeywords||[]).slice(0,4).join(', ')} valueColor="var(--threat)"/>
                )}
                {(R.urlSignals.brandInPath||[]).length > 0 && (
                  <Row label="Brand in Path"  value={(R.urlSignals.brandInPath||[]).join(', ')}             valueColor="var(--threat)"/>
                )}
              </div>
            )}
          </Sec>

          <Sec icon={Network} title="Network Requests" color="var(--accent)" badge={(R.suspiciousBeacons||[]).length}>
            {netChart.length > 0 ? (
              <>
                <ResponsiveContainer width="100%" height={150}>
                  <BarChart data={netChart} barSize={18}>
                    <XAxis dataKey="type" tick={{ fill:'var(--text-3)', fontSize:10, fontFamily:'JetBrains Mono' }} axisLine={false} tickLine={false}/>
                    <YAxis tick={{ fill:'var(--text-3)', fontSize:10 }} axisLine={false} tickLine={false}/>
                    <Tooltip contentStyle={{ background:'var(--panel)', border:'1px solid var(--border-hi)', borderRadius:8, fontFamily:'JetBrains Mono', fontSize:11, color:'var(--text-1)' }}/>
                    <Bar dataKey="count" radius={[3,3,0,0]}>
                      {netChart.map((e,i)=>(
                        <Cell key={i} fill={e.type==='fetch'||e.type==='xhr'?'#ff3a5c44':'#00d4ff22'} stroke={e.type==='fetch'||e.type==='xhr'?'var(--threat)':'var(--accent)'} strokeWidth={1}/>
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
                <div className="mt-3 space-y-1">
                  {(R.suspiciousBeacons||[]).slice(0,4).map((b,i)=>(
                    <div key={i} className="flex items-center gap-2">
                      <span className="w-1.5 h-1.5 rounded-full flex-shrink-0" style={{ background:'var(--threat)' }}/>
                      <code className="font-mono text-[10px] truncate" style={{ color:'var(--threat)' }}>{b.url}</code>
                    </div>
                  ))}
                </div>
              </>
            ) : <Empty/>}
          </Sec>
        </div>

        {/* Scoring legend */}
        <div className="panel panel-hi rounded-xl p-5 mb-2 flex flex-col md:flex-row gap-4 items-start md:items-center justify-between">
          <div>
            <p className="font-mono text-[10px] mb-2" style={{ color:'var(--text-3)' }}>SCORING METHOD</p>
            <p className="font-mono text-xs" style={{ color:'var(--text-2)' }}>
              Risk = Max( Rule-based Expected Score, Machine Learning AI Probability )
            </p>
            <p className="font-mono text-xs mt-1" style={{ color:'var(--text-3)' }}>
              0–29 = SAFE &nbsp;·&nbsp; 30–69 = SUSPICIOUS &nbsp;·&nbsp; 70–100 = DANGEROUS
            </p>
          </div>
          <div className="flex items-center gap-3 px-4 py-3 rounded-lg" style={{ background: 'var(--accent-dim)', border: '1px solid var(--accent)' }}>
            <Cpu size={24} style={{ color: 'var(--accent)' }}/>
            <div>
              <p className="font-ui font-700 text-sm" style={{ color: 'var(--accent)' }}>Hybrid ML Pipeline Active</p>
              <p className="font-mono text-[10px]" style={{ color: 'var(--text-1)' }}>Model: Random Forest Classifier</p>
            </div>
          </div>
        </div>

      </div>
    </div>
  )
}
