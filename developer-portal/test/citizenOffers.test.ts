import assert from 'node:assert/strict'
import { test } from 'node:test'

import { citizenOffers } from '../src/lib/citizenOffers.ts'

test('offers to a company are left out', () => {
  const income = { key: 'inkomen-2025' }
  assert.deepEqual(citizenOffers([{ key: 'btw_nummer', subject: 'organisation' }, income]), [income])
})

test('without an offer to a citizen there is an error to show, not an empty list', () => {
  for (const body of [[], [{ key: 'btw_nummer', subject: 'organisation' }], {}]) {
    assert.throws(() => citizenOffers(body), /geen producten/)
  }
})
