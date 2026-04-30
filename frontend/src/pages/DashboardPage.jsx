import { useState, useEffect } from 'react'
import { useNavigate } from 'react-router-dom'
import axios from 'axios'
import { Shield, ChevronLeft, LayoutDashboard, Clock, Activity, Key, BarChart3, Database } from 'lucide-react'
import { PieChart, Pie, Cell, Tooltip, ResponsiveContainer, BarChart, Bar, XAxis, YAxis } from 'recharts'

const COLORS = {
  safe: 'var(--safe)',
  suspicious: 'var(--warn)',
  malicious: 'var(--threat)',
  dangerous: 'var(--threat)'
}

export default function DashboardPage() {
  const navigate = useNavigate()
  const [stats, setStats] = useState({ total: 0, safe: 0, suspicious: 0, dangerous: 0 })
  const [history, setHistory] = useState([])

  useEffect(() => {
    axios.get('/api/stats').then(res => setStats(res.data)).catch(console.error)
    axios.get('/api/history').then(res => setHistory(res.data)).catch(console.error)
  }, [])

  const pieData = [
    { name: 'Safe', value: stats.safe },
    { name: 'Suspicious', value: stats.suspicious },
    { name: 'Dangerous', value: stats.dangerous }
  ].filter(d => d.value > 0)

  const barData = history.slice(0, 10).map(h => ({ name: h.url.substring(0,20), score: h.riskScore }))

  return (
    <div className="min-h-screen pb-20" style={{ background: 'var(--void)' }}>
      {/* ── Navbar ───────────────────────────────────────────────────────── */}
      <nav className="sticky top-0 w-full px-6 py-4 flex justify-between items-center z-10 bg-black/50 backdrop-blur-md border-b border-[var(--border)]">
        <div className="flex items-center gap-4">
          <button onClick={() => navigate('/')} className="btn-icon">
            <ChevronLeft size={18} />
          </button>
          <div className="flex items-center gap-2">
            <Shield size={18} style={{ color: 'var(--accent)' }}/>
            <span className="font-ui font-700 text-md tracking-widest" style={{ color: 'var(--text-1)' }}>
              THREAT<span style={{ color: 'var(--accent)' }}>SCOPE</span>
            </span>
          </div>
        </div>
      </nav>

      <div className="max-w-6xl mx-auto px-6 py-12">
        <h1 className="text-3xl font-ui font-800 flex items-center gap-3 mb-8">
          <LayoutDashboard size={28} style={{ color: 'var(--accent)' }}/> Dashboard Overview
        </h1>

        <div className="grid grid-cols-1 md:grid-cols-4 gap-4 mb-8">
          <div className="panel p-6 rounded-xl text-center">
            <div className="text-4xl font-display mb-2">{stats.total}</div>
            <div className="text-sm font-mono text-[var(--text-3)]">Total Scans</div>
          </div>
          <div className="panel p-6 rounded-xl text-center border-b-4 border-[var(--safe)]">
            <div className="text-4xl font-display mb-2 text-[var(--safe)]">{stats.safe}</div>
            <div className="text-sm font-mono text-[var(--text-3)]">Safe</div>
          </div>
          <div className="panel p-6 rounded-xl text-center border-b-4 border-[var(--warn)]">
            <div className="text-4xl font-display mb-2 text-[var(--warn)]">{stats.suspicious}</div>
            <div className="text-sm font-mono text-[var(--text-3)]">Suspicious</div>
          </div>
          <div className="panel p-6 rounded-xl text-center border-b-4 border-[var(--threat)]">
            <div className="text-4xl font-display mb-2 text-[var(--threat)]">{stats.dangerous}</div>
            <div className="text-sm font-mono text-[var(--text-3)]">Dangerous</div>
          </div>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 gap-8 mb-8">
          <div className="panel p-6 rounded-xl">
            <h3 className="font-ui font-700 mb-6 flex items-center gap-2"><PieChart size={18} /> Scan Results Distribution</h3>
            <div className="h-[250px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <PieChart> 
                  <Pie data={pieData} cx="50%" cy="50%" innerRadius={60} outerRadius={80} dataKey="value">
                    {pieData.map((entry, index) => (
                      <Cell key={`cell-${index}`} fill={COLORS[entry.name.toLowerCase()]} />
                    ))}
                  </Pie>
                  <Tooltip contentStyle={{ background: '#000', border: '1px solid var(--border)' }} />
                </PieChart>
              </ResponsiveContainer>
            </div>
          </div>

          <div className="panel p-6 rounded-xl">
            <h3 className="font-ui font-700 mb-6 flex items-center gap-2"><BarChart3 size={18} /> Recent Risk Scores</h3>
            <div className="h-[250px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={barData}>
                  <XAxis dataKey="name" stroke="var(--text-3)" fontSize={10} />
                  <Bar dataKey="score" fill="var(--accent)" radius={[4, 4, 0, 0]} />
                  <Tooltip contentStyle={{ background: '#000', border: '1px solid var(--border)' }} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>

        {/* ── API Integration ──────────────────────────────────────────────────────── */}
        <div className="panel p-6 rounded-xl mb-8 border border-[var(--accent)] bg-[var(--accent-dim)]">
           <h3 className="font-ui font-700 mb-4 flex items-center gap-2 text-[var(--accent)]"><Database size={18} /> API Integration Available</h3>
           <p className="text-sm text-[var(--text-2)] mb-4">You can integrate ThreatScope into your own services perfectly using our REST API endpoint.</p>
           
           <div className="bg-black p-4 rounded-lg font-mono text-sm overflow-w-auto">
             <span className="text-green-500">POST</span> /api/analyze<br/>
             <span className="text-[var(--text-3)]">// Add item to async analysis queue</span><br/>
             {`{ "url": "https://example.com" }`}
           </div>
        </div>

        {/* ── History Table ──────────────────────────────────────────────────────── */}
        <div className="panel p-6 rounded-xl">
          <h3 className="font-ui font-700 mb-6 flex items-center gap-2"><Clock size={18} /> Full Scan History</h3>
          <div className="w-full overflow-hidden rounded-lg border border-[var(--border)]">
            <table className="w-full text-left text-sm">
              <thead className="bg-[#111] font-mono text-xs text-[var(--text-3)] border-b border-[var(--border)]">
                <tr>
                  <th className="px-4 py-3">URL</th>
                  <th className="px-4 py-3">Score</th>
                  <th className="px-4 py-3">Level</th>
                  <th className="px-4 py-3">Date</th>
                  <th className="px-4 py-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[var(--border)]">
                {history.map(h => (
                  <tr key={h.id} className="hover:bg-[#1a1a1a] transition-colors">
                    <td className="px-4 py-3 font-mono truncate max-w-[200px]" style={{ color: 'var(--text-2)' }}>{h.url}</td>
                    <td className="px-4 py-3">{h.riskScore}%</td>
                    <td className="px-4 py-3">
                      <span className="tag" style={{ color: COLORS[(h.riskLevel||'safe').toLowerCase()] || 'var(--safe)', border: `1px solid ${COLORS[(h.riskLevel||'safe').toLowerCase()] || 'var(--safe)'}30` }}>
                        {h.riskLevel.toUpperCase()}
                      </span>
                    </td>
                    <td className="px-4 py-3 text-[var(--text-3)]">{new Date(h.analyzedAt).toLocaleString()}</td>
                    <td className="px-4 py-3 text-right">
                      <button onClick={() => navigate(`/report/${h.id}`)} className="text-[var(--accent)] hover:underline">View Report</button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

      </div>
    </div>
  )
}
