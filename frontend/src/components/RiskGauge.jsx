import { useEffect, useState } from 'react'

const COLOR = { safe: '#00e87a', suspicious: '#ffc840', malicious: '#ff3a5c', dangerous: '#ff3a5c' }
const LABEL = { safe: 'SAFE', suspicious: 'SUSPICIOUS', malicious: 'MALICIOUS', dangerous: 'DANGEROUS' }

export default function RiskGauge({ score = 0, level = 'safe', size = 180 }) {
  const [displayed, setDisplayed] = useState(0)
  const R = 70
  const circ = 2 * Math.PI * R
  const offset = circ - (displayed / 100) * circ
  const normLevel = (level || 'safe').toLowerCase()
  const color = COLOR[normLevel] || '#00e87a'

  useEffect(() => {
    let frame
    let current = 0
    const step = () => {
      current = Math.min(current + 2, score)
      setDisplayed(current)
      if (current < score) frame = requestAnimationFrame(step)
    }
    frame = requestAnimationFrame(step)
    return () => cancelAnimationFrame(frame)
  }, [score])

  return (
    <div className="flex flex-col items-center gap-3">
      <svg width={size} height={size} viewBox="0 0 160 160">
        {/* Track */}
        <circle cx="80" cy="80" r={R} fill="none" stroke="var(--border-hi)" strokeWidth="10"/>
        {/* Arc */}
        <circle
          cx="80" cy="80" r={R}
          fill="none"
          stroke={color}
          strokeWidth="10"
          strokeLinecap="round"
          strokeDasharray={circ}
          strokeDashoffset={offset}
          transform="rotate(-90 80 80)"
          style={{ filter: `drop-shadow(0 0 8px ${color}88)`, transition: 'stroke-dashoffset .05s' }}
        />
        {/* Score */}
        <text x="80" y="74" textAnchor="middle" fill={color}
          fontSize="32" fontFamily="Bebas Neue" letterSpacing="1">
          {displayed}
        </text>
        <text x="80" y="92" textAnchor="middle" fill="var(--text-3)"
          fontSize="9" fontFamily="JetBrains Mono">
          RISK SCORE
        </text>
      </svg>

      <span className="tag font-ui font-700 tracking-widest text-xs"
        style={{ color, background: `${color}18`, border: `1px solid ${color}30` }}>
        {LABEL[normLevel] || 'SAFE'}
      </span>
    </div>
  )
}
