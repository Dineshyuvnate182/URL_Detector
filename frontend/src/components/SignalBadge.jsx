import { AlertTriangle, CheckCircle, XCircle, Info } from 'lucide-react'

export function SignalBadge({ signal, level }) {
  const Icon = level === 'malicious' ? XCircle : level === 'suspicious' ? AlertTriangle : CheckCircle
  const color = level === 'malicious' ? 'var(--threat)' : level === 'suspicious' ? 'var(--warn)' : 'var(--safe)'
  return (
    <div className="flex items-start gap-2.5 py-2.5 border-b border-[var(--border)] last:border-0">
      <Icon size={14} style={{ color, flexShrink: 0, marginTop: 2 }}/>
      <span className="font-body text-sm text-[var(--text-2)] leading-snug">{signal}</span>
    </div>
  )
}

export function StatCard({ label, value, color = 'var(--accent)', sub }) {
  return (
    <div className="panel panel-hi rounded-xl p-5">
      <div className="font-mono text-[10px] text-[var(--text-3)] tracking-widest mb-2 uppercase">{label}</div>
      <div className="font-display text-4xl leading-none mb-1 count-up" style={{ color }}>{value}</div>
      {sub && <div className="font-mono text-[10px] text-[var(--text-3)]">{sub}</div>}
    </div>
  )
}
