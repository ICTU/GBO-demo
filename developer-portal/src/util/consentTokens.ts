const PREFIX = 'gbo.consent-token.'

// Shown where the use form would fill in a consent token that has expired:
// the consent register gives a proof of a few minutes (exp), so a consent
// issued earlier in the session needs a new issuance to be usable again.
export const PROOF_EXPIRED_MESSAGE = 'Bewijs verlopen: geef opnieuw toestemming'

export function storeConsentToken(consentId: string, token: string): void {
  if (consentId && token) sessionStorage.setItem(PREFIX + consentId, token)
}

function storedConsentToken(consentId: string): string {
  return consentId ? sessionStorage.getItem(PREFIX + consentId) ?? '' : ''
}

// proofExpiry gives the exp of a consent token in milliseconds since the
// epoch, read from the JWT payload; null when the token has no readable exp.
// The portal only reads the claim to decide what to fill in: the PDP
// verifies the signature and exp itself.
export function proofExpiry(token: string): number | null {
  const payload = token.split('.')[1]
  if (!payload) return null
  try {
    const json = atob(payload.replace(/-/g, '+').replace(/_/g, '/'))
    const exp = (JSON.parse(json) as { exp?: unknown }).exp
    return typeof exp === 'number' ? exp * 1000 : null
  } catch {
    return null
  }
}

export function proofExpired(token: string, now: number = Date.now()): boolean {
  const expiry = proofExpiry(token)
  return expiry !== null && expiry <= now
}

// consentTokenFor gives the stored consent token of a consent, or '' when
// there is none or it has expired: an expired token would only give
// CONSENT_TOKEN_EXPIRED instead of the outcome a scenario is about.
export function consentTokenFor(consentId: string, now: number = Date.now()): string {
  const token = storedConsentToken(consentId)
  return token && !proofExpired(token, now) ? token : ''
}

// proofExpiredMessage gives PROOF_EXPIRED_MESSAGE when the use form cannot
// use a valid proof of its consent: the token in the form has expired, or
// the form is empty because the stored token of the chosen consent has.
export function proofExpiredMessage(consentId: string, token: string, now: number = Date.now()): string {
  const candidate = token || storedConsentToken(consentId)
  return candidate && proofExpired(candidate, now) ? PROOF_EXPIRED_MESSAGE : ''
}
