import { issuerUrl } from './config'

/* De link van de NL Wallet komt uit de lijst van de uitgever, GET
   /disclosure-offers. Deze pagina hoeft niets voor te bereiden en heeft geen
   backend nodig.

   Zelfde lijst als in developer-portal/src/eudi.ts (walletLinksFor). Bewust
   gedupliceerd: de frontends in deze repo staan los van elkaar, met een
   eigen package.json en zonder gedeeld pakket. */

export type WalletUsecase = {
  /* Wordt door onboarding gegenereerd uit offers[] van de bron en is
     ook de sleutel van het aanbod bij de uitgever. */
  key: string
  label: string
  description?: string
  attestation_type: string
  source_id: string
  source_oin: string
  type_id: string
  /* 'organisation' bij een aanbod voor een bedrijf, met een business wallet. */
  subject?: string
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
  const answer = (await response.json()) as WalletUsecase[]
  // Deze pagina is voor burgers.
  const offers = Array.isArray(answer) ? answer.filter((offer) => offer.subject !== 'organisation') : []
  if (offers.length === 0) {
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

/* De NL Wallet-links van de uitgever, per bron en aanbod. */
export type IssuerLinks = Map<string, string>

/* Een lege lijst als er geen uitgever is ingesteld, of als hij niet
   antwoordt: de pagina zegt dan dat er geen QR is. */
export async function loadIssuerLinks(): Promise<IssuerLinks> {
  const links: IssuerLinks = new Map()
  if (!issuerUrl) return links
  try {
    const response = await fetch(`${issuerUrl}/disclosure-offers`, {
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

export function walletLinkFor(offer: WalletUsecase, links: IssuerLinks): string {
  return links.get(`${offer.source_id}/${offer.key}`) ?? ''
}
