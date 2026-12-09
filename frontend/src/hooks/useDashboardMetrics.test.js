import { describe, expect, it } from 'vitest'
import { remediationTotals } from './useDashboardMetrics'

describe('remediationTotals', () => {
  it('uses the real total the backend declares, not the page length', () => {
    const res = { data: new Array(3).fill({}), headers: { 'x-total-count': '33495', 'x-truncated': 'true' } }
    expect(remediationTotals(res)).toEqual({ total: 33495, shown: 3, truncated: true })
  })

  it('falls back to the page length when the header is missing', () => {
    expect(remediationTotals({ data: [{}, {}], headers: {} })).toEqual({ total: 2, shown: 2, truncated: false })
    expect(remediationTotals(undefined)).toEqual({ total: 0, shown: 0, truncated: false })
  })
})
