import { test } from 'node:test'
import assert from 'node:assert/strict'
import { withMDocOffers, type IssuanceOffer } from '../src/lib/issuanceOffers.ts'

const income: IssuanceOffer = {
  key: 'inkomensverklaring_2025', label: 'Inkomensverklaring 2025', attestation_type: 'https://types/inkomensverklaring',
  source_id: 'belastingdienst', source_oin: '99999999900000000200', type_id: 'inkomensverklaring', parameters: { jaar: 2025 },
}

test('an offer with an mdoc is followed by the mdoc as an offer of its own', () => {
  assert.deepEqual(withMDocOffers([{ ...income, mdoc_key: 'inkomensverklaring_2025-mdoc' }], 'https://issuer.test'), [
    income,
    { ...income, key: 'inkomensverklaring_2025-mdoc', label: 'Inkomensverklaring 2025 (mdoc)' },
  ])
})

test('an issuer without https gives no mdoc', () => {
  assert.deepEqual(withMDocOffers([{ ...income, mdoc_key: 'inkomensverklaring_2025-mdoc' }], 'http://localhost:9429'), [income])
})

test('an offer without an mdoc stays one offer', () => {
  assert.deepEqual(withMDocOffers([income], 'https://issuer.test'), [income])
})
