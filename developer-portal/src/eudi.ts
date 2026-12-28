import { issuerLinksFrom, type IssuerLinks } from './lib/issuerLinks'

export type IssuanceOffer = {
  key: string
  label: string
  description?: string
  attestation_type: string
  source_id: string
  source_oin: string
  type_id: string
  /* 'organisation' for an offer to a company, which needs a business wallet. */
  subject?: string
  parameters: Record<string, string | number | boolean>
}

export async function loadIssuanceOffers(): Promise<IssuanceOffer[]> {
  const response = await fetch('/eudi-offers.json', { cache: 'no-store' })
  if (!response.ok) throw new Error(`issuance-aanbod is niet beschikbaar (HTTP ${response.status})`)
  const offers = (await response.json()) as IssuanceOffer[]
  if (!Array.isArray(offers) || offers.length === 0) {
    throw new Error('issuance-aanbod bevat geen producten')
  }
  // The portal asks as a citizen, by BSN.
  return offers.filter((offer) => offer.subject !== 'organisation')
}

export function adapterPathFor(offer: IssuanceOffer): string {
  const query = new URLSearchParams()
  for (const [name, value] of Object.entries(offer.parameters)) query.set(name, String(value))
  const suffix = query.size > 0 ? `?${query.toString()}` : ''
  return `/eudi-api/attestations/${encodeURIComponent(offer.source_id)}/${encodeURIComponent(offer.type_id)}${suffix}`
}

/* The credential issuer lists the fixed links of its disclosure offers. */
const ISSUER_PUBLIC_URL = (
  window.__GBO_RUNTIME_CONFIG__?.ownIssuerPublicUrl ||
  import.meta.env.VITE_OWN_ISSUER_PUBLIC_URL ||
  ''
).replace(/\/$/, '')

export const issuerConfigured = ISSUER_PUBLIC_URL !== ''

export type { IssuerLinks }

export async function loadIssuerLinks(): Promise<IssuerLinks> {
  if (!issuerConfigured) return new Map()
  try {
    const response = await fetch(`${ISSUER_PUBLIC_URL}/disclosure-offers`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(5000),
    })
    if (!response.ok) return new Map()
    return issuerLinksFrom(await response.json())
  } catch {
    // The panel says that there is no link.
    return new Map()
  }
}

/** The links of an offer per wallet; empty when there is none. */
export function walletLinksFor(offer: IssuanceOffer, links: IssuerLinks) {
  const own = links.get(`${offer.source_id}/${offer.key}`)
  return { nl: own?.nl ?? '', eu: own?.eu ?? '', euLogin: own?.euLogin ?? '' }
}
