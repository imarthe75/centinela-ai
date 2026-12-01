import { useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import axios from 'axios'
import { KeyRound, Plus, Trash2, Copy, AlertTriangle, RefreshCw } from 'lucide-react'

const API_BASE = '/api'
export const ROLES = ['Viewer', 'Auditor', 'Analyst', 'Admin']

/** Estado visible de un token: vigente, vencido o revocado (la API ya calcula `active`; esto solo distingue el motivo). */
export function tokenStatus(t) {
  if (t.revoked_at) return { label: 'Revocado', tone: 'slate' }
  if (!t.active) return { label: 'Vencido', tone: 'amber' }
  return { label: 'Vigente', tone: 'emerald' }
}

const TONE = {
  emerald: 'bg-emerald-500/15 text-emerald-400 border-emerald-500/30',
  amber: 'bg-amber-500/15 text-amber-400 border-amber-500/30',
  slate: 'bg-slate-700/40 text-slate-400 border-slate-700',
}
const when = (iso) => (iso ? new Date(iso).toLocaleString('es-MX', { hour12: false }) : '—')

/** Tokens de API por persona (ADR-0026): para scripts y agentes. El token se muestra una sola vez al crearlo. */
export default function ApiTokensView() {
  const qc = useQueryClient()
  const [name, setName] = useState('')
  const [role, setRole] = useState('')
  const [days, setDays] = useState(30)
  const [created, setCreated] = useState(null)
  const [error, setError] = useState(null)
  const [busy, setBusy] = useState(false)

  const query = useQuery({
    queryKey: ['api-tokens'],
    queryFn: async () => (await axios.get(`${API_BASE}/api-tokens`)).data,
  })
  const tokens = query.data?.tokens ?? []

  const create = async (e) => {
    e.preventDefault()
    setBusy(true)
    setError(null)
    try {
      const body = { name: name.trim(), expires_in_days: Number(days) }
      if (role) body.role = role
      const res = await axios.post(`${API_BASE}/api-tokens`, body)
      setCreated(res.data)
      setName('')
      qc.invalidateQueries({ queryKey: ['api-tokens'] })
    } catch (err) {
      setError(err.response?.data?.detail || err.message)
    } finally {
      setBusy(false)
    }
  }

  const revoke = async (t) => {
    if (!window.confirm(`¿Revocar el token «${t.name}»? Dejará de funcionar de inmediato.`)) return
    try {
      await axios.delete(`${API_BASE}/api-tokens/${t.id}`)
      qc.invalidateQueries({ queryKey: ['api-tokens'] })
    } catch (err) {
      setError(err.response?.data?.detail || err.message)
    }
  }

  return (
    <div className="space-y-6 animate-in fade-in duration-300">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-white font-bold text-2xl flex items-center gap-3">
            <KeyRound className="text-[#06B6D4]" size={28} /> Tokens de API
          </h2>
          <p className="text-slate-400 text-sm mt-1 max-w-2xl">
            Para scripts y agentes. Actúan con tu rol (nunca uno mayor) y tu alcance de datos, caducan y se revocan al instante. Un token no puede crear ni revocar tokens.
          </p>
        </div>
        <button onClick={() => query.refetch()} className="flex items-center gap-2 px-3 py-2 rounded-lg border border-slate-700 text-slate-300 hover:text-white text-sm">
          <RefreshCw size={14} className={query.isFetching ? 'animate-spin' : ''} /> Actualizar
        </button>
      </div>

      {created && (
        <div className="p-4 rounded-xl border border-amber-500/40 bg-amber-500/10 space-y-2" role="alert">
          <div className="flex items-center gap-2 text-amber-300 font-semibold text-sm">
            <AlertTriangle size={16} /> Copia el token ahora: no se vuelve a mostrar.
          </div>
          <div className="flex items-center gap-2">
            <code data-testid="new-token" className="flex-1 bg-[#0B1120] border border-slate-800 rounded px-3 py-2 text-emerald-300 text-xs break-all">{created.token}</code>
            <button onClick={() => navigator.clipboard?.writeText(created.token)} className="p-2 rounded border border-slate-700 text-slate-300 hover:text-white" aria-label="Copiar token">
              <Copy size={14} />
            </button>
          </div>
          <p className="text-slate-400 text-xs">«{created.name}» · {created.role} · vence {when(created.expires_at)}. Úsalo como <code>Authorization: Bearer …</code> o en <code>CENTINELA_API_TOKEN</code>.</p>
          <button onClick={() => setCreated(null)} className="text-xs text-slate-400 hover:text-white underline">Ya lo copié</button>
        </div>
      )}

      <form onSubmit={create} className="p-4 rounded-xl border border-slate-800 bg-[#0F172A] flex flex-wrap items-end gap-3">
        <label className="flex flex-col text-xs text-slate-400 gap-1">
          Nombre
          <input value={name} onChange={(e) => setName(e.target.value)} required maxLength={100} placeholder="mi-agente"
            className="bg-[#0B1120] border border-slate-700 rounded px-3 py-2 text-white text-sm w-56" />
        </label>
        <label className="flex flex-col text-xs text-slate-400 gap-1">
          Rol
          <select value={role} onChange={(e) => setRole(e.target.value)} className="bg-[#0B1120] border border-slate-700 rounded px-3 py-2 text-white text-sm">
            <option value="">El mío (por omisión)</option>
            {ROLES.map((r) => <option key={r} value={r}>{r}</option>)}
          </select>
        </label>
        <label className="flex flex-col text-xs text-slate-400 gap-1">
          Vigencia (días, máx. 365)
          <input type="number" min={1} max={365} value={days} onChange={(e) => setDays(e.target.value)}
            className="bg-[#0B1120] border border-slate-700 rounded px-3 py-2 text-white text-sm w-28" />
        </label>
        <button type="submit" disabled={busy || !name.trim()} className="flex items-center gap-2 px-4 py-2 rounded-lg bg-[#06B6D4] text-black font-semibold text-sm disabled:opacity-50">
          <Plus size={14} /> Crear token
        </button>
      </form>

      {error && <div className="p-3 rounded-lg border border-red-500/30 bg-red-500/10 text-red-300 text-sm">{error}</div>}

      <div className="rounded-xl border border-slate-800 overflow-hidden">
        <table className="w-full text-sm">
          <thead className="bg-[#0F172A] text-slate-400 text-xs uppercase">
            <tr><th className="text-left p-3">Nombre</th><th className="text-left p-3">Rol</th><th className="text-left p-3">Prefijo</th><th className="text-left p-3">Vence</th><th className="text-left p-3">Último uso</th><th className="text-left p-3">Estado</th><th className="p-3" /></tr>
          </thead>
          <tbody>
            {tokens.length === 0 && (
              <tr><td colSpan={7} className="p-6 text-center text-slate-500">{query.isLoading ? 'Cargando…' : 'Aún no tienes tokens.'}</td></tr>
            )}
            {tokens.map((t) => {
              const st = tokenStatus(t)
              return (
                <tr key={t.id} className="border-t border-slate-800 text-slate-200">
                  <td className="p-3 font-medium">{t.name}</td>
                  <td className="p-3">{t.role}</td>
                  <td className="p-3"><code className="text-xs text-slate-400">{t.token_prefix}…</code></td>
                  <td className="p-3">{when(t.expires_at)}</td>
                  <td className="p-3">{when(t.last_used_at)}</td>
                  <td className="p-3"><span className={`px-2 py-0.5 rounded-full border text-xs ${TONE[st.tone]}`}>{st.label}</span></td>
                  <td className="p-3 text-right">
                    {t.active && (
                      <button onClick={() => revoke(t)} className="p-2 rounded border border-slate-700 text-red-400 hover:text-red-300" aria-label={`Revocar ${t.name}`}>
                        <Trash2 size={14} />
                      </button>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </div>
  )
}
