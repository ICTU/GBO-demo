// What Hypotheek-BV asks consent for: its income data sets, for 90 days. The
// name and purpose the citizen sees come from Hypotheek-BV's registration,
// not from this request.

import type { ConsentRequest } from './consentFlow'

export function hypotheekConsentRequest(now = new Date()): ConsentRequest {
  const validUntil = new Date(now.getTime() + 90 * 24 * 3600 * 1000).toISOString()
  return { service: 'aangiftegegevens', scopes: ['bd:ib:2025', 'bd:ib:2024'], valid_until: validUntil }
}
