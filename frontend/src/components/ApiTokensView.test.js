import { describe, it, expect } from 'vitest'
import { tokenStatus, ROLES } from './ApiTokensView'

describe('tokenStatus', () => {
  it('tells active, expired and revoked tokens apart', () => {
    expect(tokenStatus({ active: true, revoked_at: null }).label).toBe('Vigente')
    expect(tokenStatus({ active: false, revoked_at: null }).label).toBe('Vencido')
    expect(tokenStatus({ active: false, revoked_at: '2026-11-30T00:00:00Z' }).label).toBe('Revocado')
  })
  it('a revoked token is never shown as active even if the flag says so', () => {
    expect(tokenStatus({ active: true, revoked_at: '2026-11-30T00:00:00Z' }).label).toBe('Revocado')
  })
  it('offers exactly the four roles the API knows', () => {
    expect(ROLES).toEqual(['Viewer', 'Auditor', 'Analyst', 'Admin'])
  })
})
