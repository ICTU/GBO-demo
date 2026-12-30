/** The offers the portal can ask for: it asks as a citizen, by BSN, so those to
    a company are left out. An error when none is left. */
export function citizenOffers<T extends { subject?: string }>(body: unknown): T[] {
  const offers = Array.isArray(body) ? (body as T[]).filter((offer) => offer.subject !== 'organisation') : []
  if (offers.length === 0) throw new Error('issuance-aanbod bevat geen producten')
  return offers
}
