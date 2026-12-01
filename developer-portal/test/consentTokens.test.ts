import { test } from 'node:test'
import assert from 'node:assert/strict'

const store = new Map<string, string>()
globalThis.sessionStorage = {
  getItem: (k: string) => store.get(k) ?? null,
  setItem: (k: string, v: string) => { store.set(k, v) },
  removeItem: (k: string) => { store.delete(k) },
  clear: () => store.clear(),
  key: () => null,
  get length() { return store.size },
} as Storage

const {
  consentTokenFor, proofExpired, proofExpiredMessage, proofExpiry, storeConsentToken, PROOF_EXPIRED_MESSAGE,
} = await import('../src/util/consentTokens.ts')

const b64url = (v: object) => Buffer.from(JSON.stringify(v)).toString('base64url')
const jwt = (claims: object) => `${b64url({ alg: 'ES256', typ: 'JWT' })}.${b64url(claims)}.sig`

const now = Date.UTC(2026, 10, 10, 12, 0, 0)
const iat = now / 1000
const valid = jwt({ iat, exp: iat + 300, consent_id: 'c-valid' })
const expired = jwt({ iat: iat - 600, exp: iat - 300, consent_id: 'c-expired' })

test('the exp of a consent token is read from its payload', () => {
  assert.equal(proofExpiry(valid), (iat + 300) * 1000)
  assert.equal(proofExpiry('not-a-jwt'), null)
  assert.equal(proofExpiry('a.%%%.c'), null)
  assert.equal(proofExpiry(jwt({ iat })), null)
})

test('a token is expired from its exp on', () => {
  assert.equal(proofExpired(valid, now), false)
  assert.equal(proofExpired(valid, (iat + 300) * 1000), true)
  assert.equal(proofExpired(expired, now), true)
  assert.equal(proofExpired('not-a-jwt', now), false)
})

test('consentTokenFor gives a valid stored token and nothing for an expired one', () => {
  storeConsentToken('c-valid', valid)
  storeConsentToken('c-expired', expired)
  assert.equal(consentTokenFor('c-valid', now), valid)
  assert.equal(consentTokenFor('c-expired', now), '')
  assert.equal(consentTokenFor('c-unknown', now), '')
  assert.equal(consentTokenFor('', now), '')
  assert.equal(consentTokenFor('c-valid', (iat + 301) * 1000), '')
})

test('the form says the proof expired when its token or the stored one has', () => {
  assert.equal(PROOF_EXPIRED_MESSAGE, 'Bewijs verlopen: geef opnieuw toestemming')
  assert.equal(proofExpiredMessage('c-expired', '', now), PROOF_EXPIRED_MESSAGE)
  assert.equal(proofExpiredMessage('c-valid', expired, now), PROOF_EXPIRED_MESSAGE)
  assert.equal(proofExpiredMessage('c-valid', '', now), '')
  assert.equal(proofExpiredMessage('c-expired', valid, now), '')
  assert.equal(proofExpiredMessage('c-unknown', '', now), '')
})
