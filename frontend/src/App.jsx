import { Routes, Route } from 'react-router-dom'
import HomePage from './pages/HomePage'
import ReportPage from './pages/ReportPage'
import DashboardPage from './pages/DashboardPage'

export default function App() {
  return (
    <>
      <div className="scan-beam" />
      <Routes>
        <Route path="/" element={<HomePage />} />
        <Route path="/dashboard" element={<DashboardPage />} />
        <Route path="/report/:id" element={<ReportPage />} />
      </Routes>
    </>
  )
}
