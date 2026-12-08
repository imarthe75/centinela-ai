import axios from 'axios'
import { useQuery, keepPreviousData } from '@tanstack/react-query'
import { API_BASE } from '../components/dashboard/shared'

export async function downloadReportBlob(path, { openInTab = false } = {}) {
  try {
    const res = await axios.get(`${API_BASE}${path}${path.includes('?') ? '&' : '?'}t=${Date.now()}`, { responseType: 'blob' })
    const blob = new Blob([res.data], { type: res.headers['content-type'] || 'application/octet-stream' })
    const url = URL.createObjectURL(blob)
    if (openInTab) {
      window.open(url, '_blank')
    } else {
      const m = /filename="?([^";]+)"?/.exec(res.headers['content-disposition'] || '')
      const a = document.createElement('a')
      a.href = url
      a.download = m ? m[1] : 'reporte'
      document.body.appendChild(a)
      a.click()
      a.remove()
    }
    setTimeout(() => URL.revokeObjectURL(url), 60000)
  } catch (err) {
    console.error('Error descargando reporte:', err)
    alert('No se pudo descargar el reporte: ' + (err.response?.status === 401 ? 'sesión no válida, vuelve a iniciar sesión.' : (err.message || 'error')))
  }
}

export function useDashboardMetrics({ isAuthenticated, assetFilter, soarCategoryFilter, soarStatusFilter }) {
  const POLL_MS = 20000

  const fetchCore = async () => {
    const p = new URLSearchParams()
    if (assetFilter) p.set('asset', assetFilter)
    if (soarCategoryFilter && soarCategoryFilter !== 'ALL') p.set('category', soarCategoryFilter)
    if (soarStatusFilter === 'REMEDIADO') p.set('status_scope', 'all')
    const q = p.toString()
    const remediationQuery = q ? `?${q}` : ''

    const [resStats, resVulns, resMap, resAlerts, resRisk, resInv, resRem] = await Promise.all([
      axios.get(`${API_BASE}/stats/extended`),
      axios.get(`${API_BASE}/stats`),
      axios.get(`${API_BASE}/map`),
      axios.get(`${API_BASE}/alerts/runtime`),
      axios.get(`${API_BASE}/risk-distribution`),
      axios.get(`${API_BASE}/inventory`),
      axios.get(`${API_BASE}/remediation${remediationQuery}`),
    ])
    return { resStats, resVulns, resMap, resAlerts, resRisk, resInv, resRem }
  }

  const fetchSecondary = async () => {
    const [resHealth, resDaily, resTops, resRoi, resCmmi, resIso, resCharts, resSeverityCat] = await Promise.all([
      axios.get(`${API_BASE}/health`),
      axios.get(`${API_BASE}/stats/daily-detections`),
      axios.get(`${API_BASE}/stats/tops`),
      axios.get(`${API_BASE}/stats/soar-roi`),
      axios.get(`${API_BASE}/audit/cmmi-v3-report`),
      axios.get(`${API_BASE}/audit/iso27001-report`),
      axios.get(`${API_BASE}/stats/dashboard-charts`),
      axios.get(`${API_BASE}/stats/severity-by-category`),
    ])
    return { resHealth, resDaily, resTops, resRoi, resCmmi, resIso, resCharts, resSeverityCat }
  }

  const coreQuery = useQuery({
    queryKey: ['dashboard-core', assetFilter, soarCategoryFilter, soarStatusFilter],
    queryFn: fetchCore,
    enabled: !!isAuthenticated,
    refetchInterval: POLL_MS,
    placeholderData: keepPreviousData,
  })

  const secondaryQuery = useQuery({
    queryKey: ['dashboard-secondary'],
    queryFn: fetchSecondary,
    enabled: !!isAuthenticated,
    refetchInterval: POLL_MS,
  })

  return { coreQuery, secondaryQuery }
}
