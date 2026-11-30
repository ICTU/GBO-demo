import assert from 'node:assert/strict'
import { readFile } from 'node:fs/promises'
import test from 'node:test'
import { checkOwnership, outcomeOf } from '../src/lib/ownership.ts'

const VBO = '0632010000099412'

test('LVG answering with the requested VBO-id confirms ownership', () => {
  assert.equal(outcomeOf({ allowed: true, data: { data: { vbo: { vboId: VBO } } } }, VBO), 'owner')
})

test('LVG answering null means the citizen does not own it', () => {
  assert.equal(outcomeOf({ allowed: true, data: { data: { vbo: null } } }, VBO), 'not-owner')
})

test('a refusal by the PDP leaves ownership unconfirmed', () => {
  assert.equal(outcomeOf({ allowed: false }, VBO), 'unconfirmed')
})

test('a null that comes with GraphQL errors is not a "not the owner"', () => {
  assert.equal(outcomeOf({ allowed: true, data: { data: { vbo: null }, errors: [{ message: 'boom' }] } }, VBO), 'unconfirmed')
})

test('an answer IR cannot read releases nothing', () => {
  assert.equal(outcomeOf({ allowed: true, data: {} }, VBO), 'unconfirmed')
  assert.equal(outcomeOf({ allowed: true, data: { data: { vbo: { vboId: 'other' } } } }, VBO), 'unconfirmed')
})

test('consent_ended is its own outcome, not an unconfirmed ownership', async () => {
  const ended = { allowed: false, error: 'consent_ended', error_description: 'the consent was revoked or has ended' }
  assert.equal(outcomeOf(ended, VBO), 'consent-ended')
  const fetchImpl = async () =>
    new Response(JSON.stringify(ended), { status: 403, headers: { 'Content-Type': 'application/json' } })
  assert.deepEqual(await checkOwnership(VBO, fetchImpl), { outcome: 'consent-ended', traceId: undefined })

  const unavailable = async () =>
    new Response(JSON.stringify({ allowed: false, error: 'consent_portal_unavailable' }), { status: 502 })
  assert.equal((await checkOwnership(VBO, unavailable)).outcome, 'unconfirmed')
})

test('the approval screen shows the message with the button that asks consent again', async () => {
  const screen = await readFile(new URL('../src/screens/eigenaar.tsx', import.meta.url), 'utf8')
  const card = screen.slice(screen.indexOf("check === 'consent-ended'"))
  assert.match(card, /^check === 'consent-ended'\) \{[\s\S]*?\{CONSENT_ENDED_MESSAGE\}[\s\S]*?onClick=\{portal\.start\}[\s\S]*?Opnieuw via MijnOverheid/)
  assert.match(screen, /await restartConsent\(ownershipConsentRequest\(\)\)/)
})
