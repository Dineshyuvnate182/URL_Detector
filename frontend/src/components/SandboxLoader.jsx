import { useEffect, useState } from 'react'

const STEPS = [
  { label: 'Spawning isolated browser context...', ms: 1600 },
  { label: 'Injecting behavioral monitor scripts...', ms: 1200 },
  { label: 'Navigating to target URL...', ms: 2200 },
  { label: 'Intercepting network requests...', ms: 1800 },
  { label: 'Monitoring JavaScript execution...', ms: 2000 },
  { label: 'Detecting redirect chains...', ms: 1200 },
  { label: 'Scanning for credential forms...', ms: 1000 },
  { label: 'Analyzing DOM for hidden elements...', ms: 900 },
  { label: 'Capturing behavioral fingerprint...', ms: 1100 },
  { label: 'Computing risk score...', ms: 800 },
]

export default function SandboxLoader({ url }) {
  const [step, setStep] = useState(0)
  const [done, setDone] = useState([])

  useEffect(() => {
    let idx = 0
    const tick = () => {
      if (idx >= STEPS.length) return
      const current = idx
      setTimeout(() => {
        setDone(d => [...d, current])
        idx++
        setStep(idx)
        tick()
      }, STEPS[current].ms)
    }
    tick()
  }, [])

  const progress = Math.round((done.length / STEPS.length) * 100)

  return (
    <div className="panel panel-hi rounded-2xl p-8 w-full max-w-md mx-auto">
      {/* Header */}
      <div className="flex items-center gap-3 mb-5">
        <span className="pulse-dot w-2.5 h-2.5 rounded-full bg-[var(--accent)] inline-block"/>
        <span className="font-ui text-xs text-[var(--text-2)] tracking-[.15em] uppercase">
          Sandbox Running
        </span>
      </div>

      {/* URL */}
      <div className="bg-[var(--void)] border border-[var(--border)] rounded-lg px-4 py-2.5 mb-5">
        <p className="font-mono text-xs text-[var(--accent)] truncate">{url}</p>
      </div>

      {/* Progress bar */}
      <div className="mb-5">
        <div className="flex justify-between text-[10px] font-mono text-[var(--text-3)] mb-1.5">
          <span>ANALYSIS PROGRESS</span><span>{progress}%</span>
        </div>
        <div className="h-1 bg-[var(--border-hi)] rounded-full overflow-hidden">
          <div className="h-full bg-[var(--accent)] rounded-full bar-fill transition-all duration-500"
            style={{ width: `${progress}%` }}/>
        </div>
      </div>

      {/* Steps */}
      <div className="space-y-2">
        {STEPS.map((s, i) => {
          const finished = done.includes(i)
          const active = step === i
          return (
            <div key={i}
              className={`flex items-center gap-2.5 text-[11px] transition-all duration-300 ${
                finished ? 'opacity-35' : active ? 'opacity-100 fade-up' : 'opacity-15'
              }`}>
              <div className={`w-4 h-4 rounded flex-shrink-0 flex items-center justify-center ${
                finished ? 'bg-[var(--safe-dim)]' : active ? 'bg-[var(--accent-dim)]' : 'bg-[var(--border)]'
              }`}>
                {finished
                  ? <svg width="9" height="9" viewBox="0 0 9 9"><path d="M1.5 4.5l2 2L7.5 2" stroke="#00e87a" strokeWidth="1.5" fill="none" strokeLinecap="round" strokeLinejoin="round"/></svg>
                  : active
                    ? <span className="pulse-dot w-1.5 h-1.5 rounded-full bg-[var(--accent)] block"/>
                    : <span className="w-1 h-1 rounded-full bg-[var(--text-3)] block"/>
                }
              </div>
              <span className={`font-mono ${active ? 'text-[var(--accent)]' : 'text-[var(--text-2)]'}`}>
                {s.label}
              </span>
            </div>
          )
        })}
      </div>
    </div>
  )
}
