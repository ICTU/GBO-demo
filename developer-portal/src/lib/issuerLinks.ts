/* The fixed links of the own credential issuer's offers (GET
   /disclosure-offers): per offer the link that starts with a PID
   disclosure, for the NL Wallet and for the EU-wallet, and the EU-wallet's
   login link of the authorization code flow, where the citizen logs in
   instead. */

export type DisclosureOfferLinks = {
  provider: string
  key: string
  profiles: Record<string, { link?: string; login_link?: string }>
}

/** The links of one offer; empty when the issuer does not serve that wallet. */
export type IssuerLink = { nl: string; eu: string; euLogin: string }

/** Links by source and offer key. */
export type IssuerLinks = Map<string, IssuerLink>

export function issuerLinksFrom(offers: unknown): IssuerLinks {
  const links: IssuerLinks = new Map()
  for (const offer of Array.isArray(offers) ? (offers as DisclosureOfferLinks[]) : []) {
    const nl = offer.profiles?.nl?.link ?? ''
    const eu = offer.profiles?.eudi?.link ?? ''
    if (nl || eu) links.set(`${offer.provider}/${offer.key}`, { nl, eu, euLogin: offer.profiles?.eudi?.login_link ?? '' })
  }
  return links
}
