import { test } from 'node:test'
import assert from 'node:assert/strict'
import { issuerLinksFrom } from '../src/lib/issuerLinks.ts'

test('an offer for both wallets gets the link of each, and the login link', () => {
  const links = issuerLinksFrom([
    { provider: 'belastingdienst', key: 'inkomensverklaring_2025', profiles: {
      nl: { link: 'https://ul/disclosure_based_issuance?x' },
      eudi: { link: 'openid4vp://?x', login_link: 'openid-credential-offer://?y' },
    } },
  ])
  assert.deepEqual(links.get('belastingdienst/inkomensverklaring_2025'), {
    nl: 'https://ul/disclosure_based_issuance?x', eu: 'openid4vp://?x', euLogin: 'openid-credential-offer://?y',
  })
})

test('a wallet the issuer does not serve has no link', () => {
  const links = issuerLinksFrom([
    { provider: 'rvig', key: 'eu_only', profiles: { eudi: { link: 'openid4vp://?z' } } },
    { provider: 'rvig', key: 'nl_only', profiles: { nl: { link: 'https://ul' } } },
    { provider: 'rvig', key: 'neither', profiles: { wallet: { link: 'openid4vp://?w' } } },
  ])
  assert.deepEqual(links.get('rvig/eu_only'), { nl: '', eu: 'openid4vp://?z', euLogin: '' })
  assert.deepEqual(links.get('rvig/nl_only'), { nl: 'https://ul', eu: '', euLogin: '' })
  assert.equal(links.has('rvig/neither'), false)
})

test('an answer that is not a list gives no links', () => {
  assert.equal(issuerLinksFrom({} as unknown).size, 0)
})
