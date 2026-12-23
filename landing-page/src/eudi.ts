import { eudi } from './config'

/* Met een eigen uitgever (eudi-credential-issuer) komt de link van de NL
   Wallet uit diens lijst GET /disclosure-offers. Anders stelt de pagina hem
   zelf samen, voor de issuance-server: bij het scannen
   POST de wallet naar request_uri en opent de issuance-server daar zelf
   een sessie. Deze pagina hoeft dus niets voor te bereiden en heeft geen
   backend nodig.

   Zelfde constructie als in developer-portal/src/eudi.ts
   (walletLinksFor). Bewust gedupliceerd: de frontends in deze repo
   staan los van elkaar, met een eigen package.json en zonder gedeeld
   pakket. Wijzigt het linkformaat, dan moeten beide mee. */

export type WalletUsecase = {
  /* Wordt door onboarding gegenereerd uit offers[] van de bron en komt
     overeen met [disclosure_settings.<key>] in issuance_server.toml. */
  key: string
  label: string
  description?: string
  attestation_type: string
  source_id: string
  source_oin: string
  type_id: string
  parameters: Record<string, string | number | boolean>
}

const walletSourceNames = new Map([
  ['centric', 'Centric'],
  ['enable-u', 'Enable-U'],
])
// Earlier entries come first. Omit the key to order all offers from a source together.
const walletOfferOrder: ReadonlyArray<{ sourceId: string; key?: string }> = [
  { sourceId: 'belastingdienst', key: 'inkomensverklaring_2024' },
  { sourceId: 'belastingdienst', key: 'inkomensverklaring_2025' },
  { sourceId: 'rvig', key: 'akte_van_overlijden' },
  { sourceId: 'centric' },
  { sourceId: 'enable-u' },
]
const walletOfferCollator = new Intl.Collator('nl', { numeric: true })

function walletOfferRank(offer: WalletUsecase): number {
  const index = walletOfferOrder.findIndex(
    ({ sourceId, key }) => sourceId === offer.source_id && (key === undefined || key === offer.key),
  )
  return index < 0 ? walletOfferOrder.length : index
}

export async function loadWalletUsecases(): Promise<WalletUsecase[]> {
  const response = await fetch('/eudi-offers.json', { cache: 'no-store' })
  if (!response.ok) throw new Error(`issuance-aanbod is niet beschikbaar (HTTP ${response.status})`)
  const offers = (await response.json()) as WalletUsecase[]
  if (!Array.isArray(offers) || offers.length === 0) {
    throw new Error('issuance-aanbod bevat geen producten')
  }

  return offers
    .map((offer) => {
      const sourceName = walletSourceNames.get(offer.source_id)
      if (!sourceName) return offer

      const suffix = ` (${sourceName})`
      return offer.label.endsWith(suffix) ? offer : { ...offer, label: offer.label + suffix }
    })
    .sort(
      (a, b) => walletOfferRank(a) - walletOfferRank(b) || walletOfferCollator.compare(a.label, b.label),
    )
}

export type SessionType = 'same_device' | 'cross_device'

/* De NL Wallet-links van de eigen uitgever, per bron en aanbod. */
export type IssuerLinks = Map<string, string>

/* Een lege lijst als er geen eigen uitgever is, of als hij niet antwoordt:
   de pagina zegt dan dat er geen QR is, en valt niet terug op de
   issuance-server. */
export async function loadIssuerLinks(): Promise<IssuerLinks> {
  const links: IssuerLinks = new Map()
  if (!eudi.ownIssuerUrl) return links
  try {
    const response = await fetch(`${eudi.ownIssuerUrl}/disclosure-offers`, {
      cache: 'no-store',
      signal: AbortSignal.timeout(5000),
    })
    const offers: unknown = response.ok ? await response.json() : []
    for (const offer of Array.isArray(offers) ? offers : []) {
      const link = offer.profiles?.nl?.link
      if (link) links.set(`${offer.provider}/${offer.key}`, link)
    }
  } catch {
    // Geen antwoord: geen links.
  }
  return links
}

export function walletLinkFor(offer: WalletUsecase, links: IssuerLinks, sessionType: SessionType): string {
  if (eudi.ownIssuerUrl) return links.get(`${offer.source_id}/${offer.key}`) ?? ''
  return walletUniversalLink(offer.key, sessionType)
}

function walletUniversalLink(usecase: string, sessionType: SessionType): string {
  if (!eudi.publicUrl) return ''
  const base = eudi.publicUrl.replace(/\/$/, '')
  const params = new URLSearchParams({
    request_uri: `${base}/disclosure/${usecase}/request_uri?session_type=${sessionType}`,
    request_uri_method: 'post',
    client_id: eudi.clientId,
  })
  return `${eudi.ulBase}?${params.toString()}`
}
