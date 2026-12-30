export type IssuanceOffer = {
  key: string
  label: string
  description?: string
  attestation_type: string
  source_id: string
  source_oin: string
  type_id: string
  parameters: Record<string, string | number | boolean>
  /** The key of the same offer as an ISO mdoc, when the source has one. */
  mdoc_key?: string
}

/** The published offers, each followed by its mdoc as an offer of its own.
    Only this portal offers the mdoc; the landing page does not. The issuer
    issues an mdoc only behind https. */
export function withMDocOffers(offers: IssuanceOffer[], issuerUrl: string): IssuanceOffer[] {
  return offers.flatMap(({ mdoc_key: key, ...offer }) =>
    key && issuerUrl.startsWith('https://') ? [offer, { ...offer, key, label: `${offer.label} (mdoc)` }] : [offer],
  )
}
