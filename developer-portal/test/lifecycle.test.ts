import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  byTime, describe, lifecycleEventsFrom, lifecycleMessage, lifecycleSettingsFrom, sessionChains, skewFrom, wholeNumber,
  type LifecycleEvent,
} from '../src/lib/lifecycle.ts'

const at = (minute: number) => `2026-11-25T12:${String(minute).padStart(2, '0')}:00Z`

const event = (minute: number, kind: string, session: string, extra: Partial<LifecycleEvent> = {}): LifecycleEvent => ({
  at: at(minute), kind, provider: 'test-pid', profile: 'eudi', session, ...extra,
})

test('a backend without the lifecycle routes hides the block', () => {
  assert.deepEqual(lifecycleSettingsFrom(404, {}), { enabled: false })
})

test('the settings fill the block; a failure shows the block with the reason', () => {
  const body = { providers: [{ name: 'test-pid', batch_size: 4, overridden: false }], configurations: [] }
  assert.deepEqual(lifecycleSettingsFrom(200, body), { enabled: true, error: '', clock: null, ...body })
  const failed = lifecycleSettingsFrom(502, { error: 'issuer_unavailable' })
  assert.equal(failed.enabled && failed.error, lifecycleMessage(502, { error: 'issuer_unavailable' }))
})

test('A4: a refused setting shows the issuer\'s reason', () => {
  assert.equal(
    lifecycleMessage(400, { error: 'invalid_setting', error_description: 'the batch size of a reuse policy must be 2 or more' }),
    'De issuer weigert deze instelling: the batch size of a reuse policy must be 2 or more',
  )
  assert.equal(lifecycleMessage(null, undefined), 'De portal-backend is niet bereikbaar.')
})

test('the events answer', () => {
  assert.deepEqual(lifecycleEventsFrom(200, { events: [] }), [])
  assert.ok('error' in (lifecycleEventsFrom(503, { error: 'events_unavailable' }) as object))
})

test('form fields take whole numbers from a minimum', () => {
  assert.equal(wholeNumber('3', 2), 3)
  assert.equal(wholeNumber('1', 2), null)
  assert.equal(wholeNumber('2.5', 1), null)
  assert.equal(wholeNumber('', 0), null)
  assert.equal(wholeNumber('0', 0), 0)
})

test('C3: a refresh joins the chain of the session it continues; latest chain first', () => {
  const events = [
    event(0, 'session_started', 'a'),
    event(1, 'session_started', 'b'),
    event(2, 'token_issued', 'a'),
    event(3, 'credential_issued', 'a'),
    event(10, 'token_issued', 'a2', { previous_session: 'a', grant_type: 'refresh_token' }),
    event(11, 'credential_issued', 'a2'),
    event(20, 'token_issued', 'a3', { previous_session: 'a2', grant_type: 'refresh_token' }),
  ]
  const chains = sessionChains(events)
  assert.equal(chains.length, 2)
  assert.deepEqual(chains[0].sessions, ['a', 'a2', 'a3'])
  assert.equal(chains[0].events.length, 6)
  assert.deepEqual(chains[1].sessions, ['b'])
})

test('C1: an issuance says how many copies, keys and which batch size, and where it comes from', () => {
  assert.equal(
    describe(event(0, 'credential_issued', 'a', {
      configuration: 'test-pid-pid', credentials: 3, keys_offered: 3, batch_size: 3, batch_size_from: 'reuse_policy',
      proof_type: 'attestation',
    })),
    '3 exemplaren van test-pid-pid · 3 sleutels aangeboden · batch size 3 (beleid van het type) · attestation proof (key attestation)',
  )
  assert.equal(
    describe(event(0, 'credential_refused', 'a', {
      error: 'invalid_proof', error_description: 'at most 3 keys per request', keys_offered: 4, batch_size: 3,
      batch_size_from: 'reuse_policy',
    })),
    'invalid_proof: at most 3 keys per request · 4 sleutels aangeboden · batch size 3 (beleid van het type)',
  )
  assert.equal(
    describe(event(0, 'token_issued', 'a', { grant_type: 'refresh_token', wallet_provider: 'eudi-reference' })),
    'refresh token · wallet provider eudi-reference',
  )
})

test('a notification names the type and format of the copies it is about', () => {
  const note = { configuration: 'test-pid-pid', notification: 'credential_accepted' }
  assert.equal(describe(event(0, 'notification_received', 'a', { ...note, format: 'mso_mdoc' })), 'test-pid-pid (mdoc): credential_accepted')
  assert.equal(describe(event(0, 'notification_received', 'a', { ...note, format: 'dc+sd-jwt' })), 'test-pid-pid (SD-JWT VC): credential_accepted')
  assert.equal(describe(event(0, 'notification_received', 'a', { notification: 'credential_accepted' })), 'credential_accepted')
})

test('#737: a backend without the test relying party hides its form', async () => {
  const { rpCatalogFrom } = await import('../src/lib/lifecycle.ts')
  assert.deepEqual(rpCatalogFrom(404, {}), { enabled: false })
  const body = { relying_parties: [{ id: 'a', name: 'GBO testpartij A', client_id: 'x509_hash:x' }], credentials: [] }
  assert.deepEqual(rpCatalogFrom(200, body), { enabled: true, error: '', parties: body.relying_parties, credentials: [] })
})

test('#737 D1: a request gives a link; a refusal says why', async () => {
  const { rpRequestFrom } = await import('../src/lib/lifecycle.ts')
  assert.deepEqual(rpRequestFrom(201, { link: 'openid4vp://?x', expires_at: at(5), session: 'r1' }), { link: 'openid4vp://?x', expires_at: at(5), session: 'r1' })
  assert.deepEqual(rpRequestFrom(400, { error: 'invalid_claims' }), { error: 'Kies een of meer claims, elk één keer.' })
})

test('#737 D2/D3: a presented copy is found in the issuance it came from', async () => {
  const { copyOrigin, describeRP, sessionChains } = await import('../src/lib/lifecycle.ts')
  const chains = sessionChains([
    event(0, 'session_started', 'a'),
    event(1, 'credential_issued', 'a', { configuration: 'test-pid-pid', key_fingerprints: ['fp1', 'fp2', 'fp3'] }),
  ])
  const presented = {
    at: at(5), kind: 'presented', session: 'r1', relying_party: 'b', relying_party_name: 'GBO testpartij B',
    configuration: 'test-pid-pid', vct: 'urn:eudi:pid:nl:1', claims: ['birthdate'], key_fingerprint: 'fp2', status: 'valid',
  }
  const origin = copyOrigin(chains, presented)
  assert.ok(origin && 'chain' in origin)
  assert.equal(origin.copy, 2)
  assert.equal(origin.of, 3)
  assert.equal(describeRP(presented, origin), 'getoond aan GBO testpartij B: test-pid-pid (birthdate) · exemplaar 2 van 3 · geldig')
  assert.equal(copyOrigin(chains, { ...presented, key_fingerprint: 'unknown' }), null)
  assert.equal(describeRP({ ...presented, status: 'revoked', key_fingerprint: 'x' }, null),
    'getoond aan GBO testpartij B: test-pid-pid (birthdate) · uitgifte niet in de tijdlijn · ingetrokken')
  // A short-lived copy without a status reference.
  assert.equal(describeRP({ ...presented, status: 'short_lived', key_fingerprint: 'x' }, null),
    'getoond aan GBO testpartij B: test-pid-pid (birthdate) · uitgifte niet in de tijdlijn · geldig · zonder status (kortlevend)')
})

test('#737 D5/D8: declined and rejected presentations', async () => {
  const { describeRP } = await import('../src/lib/lifecycle.ts')
  const base = { at: at(1), session: 'r1', relying_party: 'a', relying_party_name: 'GBO testpartij A', configuration: 'test-pid-pid', vct: 'v', claims: ['birthdate'] }
  assert.equal(describeRP({ ...base, kind: 'declined', error: 'access_denied' }, null), 'geweigerd door de wallet voor GBO testpartij A: test-pid-pid (birthdate) (access_denied)')
  assert.equal(describeRP({ ...base, kind: 'rejected', error: 'invalid_presentation', error_description: 'oid4vp: nonce mismatch' }, null), 'afgewezen door GBO testpartij A: oid4vp: nonce mismatch')
})

test('#737: an answered request loses its link; so does an expired one', async () => {
  const { requestState } = await import('../src/lib/lifecycle.ts')
  const req = { session: 'r1', expires_at: at(5) }
  const presented = { at: at(2), kind: 'presented', session: 'r1', relying_party: 'a', relying_party_name: 'GBO testpartij A',
    configuration: 'test-pid-pid', vct: 'v', claims: ['birthdate'], key_fingerprint: 'fp', status: 'valid' }
  assert.deepEqual(requestState(req, [], new Date(at(1))), { state: 'open' })
  assert.deepEqual(requestState(req, [{ ...presented, session: 'other' }], new Date(at(1))), { state: 'open' })
  assert.deepEqual(requestState(req, [presented], new Date(at(3))), { state: 'answered', event: presented })
  assert.deepEqual(requestState(req, [], new Date(at(5))), { state: 'expired' })
})

test('a refused refresh says why, in the session it would continue', () => {
  assert.equal(
    describe(event(0, 'token_refused', 'a', { grant_type: 'refresh_token', error: 'invalid_grant', error_description: 'the deferral has expired' })),
    'refresh token · invalid_grant: the deferral has expired',
  )
})

test('#737 review: a copy is matched by fingerprint, type and time; two candidates are ambiguous', async () => {
  const { copyOrigin, describeRP, sessionChains } = await import('../src/lib/lifecycle.ts')
  const chains = sessionChains([
    event(0, 'credential_issued', 'old', { configuration: 'test-pid-pid', key_fingerprints: ['k1', 'k2'] }),
    event(10, 'credential_issued', 'new', { configuration: 'test-pid-pid', key_fingerprints: ['k3', 'k1'] }),
    event(12, 'credential_issued', 'other', { configuration: 'income', key_fingerprints: ['k1'] }),
  ])
  const presented = (minute: number, fp: string, configuration = 'test-pid-pid') => ({
    at: at(minute), kind: 'presented', session: 'r', relying_party: 'a', relying_party_name: 'GBO testpartij A',
    configuration, vct: 'v', claims: ['bsn'], key_fingerprint: fp, status: 'valid',
  })
  // Before the newer issuance only the older one can be the origin.
  const early = copyOrigin(chains, presented(5, 'k1'))
  assert.ok(early && 'chain' in early && early.chain.sessions[0] === 'old' && early.copy === 1)
  // After both, the same key is in two issuances of the type: ambiguous.
  assert.deepEqual(copyOrigin(chains, presented(15, 'k1')), { ambiguous: 2 })
  assert.equal(describeRP(presented(15, 'k1'), { ambiguous: 2 }),
    'getoond aan GBO testpartij A: test-pid-pid (bsn) · exemplaar in 2 uitgiftes, niet eenduidig · geldig')
  // Another type with the same key does not count.
  const income = copyOrigin(chains, presented(15, 'k1', 'income'))
  assert.ok(income && 'chain' in income && income.chain.sessions[0] === 'other')
  // A presentation before any issuance of it has no origin.
  assert.equal(copyOrigin(chains, presented(-1, 'k1')), null)
})

test('#737 review: a copy is matched by the verified VCT, across configurations of one type', async () => {
  const { copyOrigin, sessionChains } = await import('../src/lib/lifecycle.ts')
  const vctOf = (configuration: string) =>
    ({ 'income-2024': 'urn:income', 'income-2025': 'urn:income', pid: 'urn:pid' } as Record<string, string>)[configuration]
  const chains = sessionChains([
    event(0, 'credential_issued', 's25', { configuration: 'income-2025', key_fingerprints: ['k1'] }),
    event(1, 'credential_issued', 'spid', { configuration: 'pid', key_fingerprints: ['k2'] }),
  ])
  const presented = (minute: number, fp: string, configuration: string, vct: string) => ({
    at: at(minute), kind: 'presented', session: 'r', relying_party: 'a', relying_party_name: 'GBO testpartij A',
    configuration, vct, claims: ['jaar'], key_fingerprint: fp, status: 'valid',
  })
  // Asked as 2024, presented the 2025 statement: the same VCT, so the same copy.
  const origin = copyOrigin(chains, presented(5, 'k1', 'income-2024', 'urn:income'), vctOf)
  assert.ok(origin && 'chain' in origin && origin.chain.sessions[0] === 's25' && origin.copy === 1)
  // A key of another type does not match.
  assert.equal(copyOrigin(chains, presented(5, 'k2', 'income-2024', 'urn:income'), vctOf), null)
  // Before the issuance there is no origin.
  assert.equal(copyOrigin(chains, presented(-1, 'k1', 'income-2024', 'urn:income'), vctOf), null)
})

test('review: times are compared as instants, not text; equal times keep their order', () => {
  // As text, 10:00:00.100Z sorts before 10:00:00Z.
  const events = [
    { at: '2026-11-25T10:00:00Z', kind: 'session_started', provider: 'p', profile: 'eudi', session: 'a' },
    { at: '2026-11-25T10:00:00.100Z', kind: 'token_issued', provider: 'p', profile: 'eudi', session: 'a2', previous_session: 'a', grant_type: 'refresh_token' },
    { at: '2026-11-25T10:00:00Z', kind: 'credential_issued', provider: 'p', profile: 'eudi', session: 'a' },
  ]
  const chains = sessionChains(events)
  assert.equal(chains.length, 1)
  assert.deepEqual(chains[0].sessions, ['a', 'a2'])
  assert.deepEqual(chains[0].events.map((e) => e.kind), ['session_started', 'credential_issued', 'token_issued'])
})

test('review: a presentation finds its issuance by instant, also when the texts sort the other way', async () => {
  const { copyOrigin, sessionChains } = await import('../src/lib/lifecycle.ts')
  const chains = sessionChains([
    { at: '2026-11-25T10:00:00Z', kind: 'credential_issued', provider: 'p', profile: 'eudi', session: 's', configuration: 'pid', key_fingerprints: ['k1'] },
  ])
  const presented = { at: '2026-11-25T10:00:00.100Z', configuration: 'pid', vct: 'urn:pid', key_fingerprint: 'k1' }
  const origin = copyOrigin(chains, presented)
  assert.ok(origin && 'chain' in origin && origin.copy === 1)
})

test('review: a failed poll keeps the presentations known so far and says so', async () => {
  const { nextRPEvents } = await import('../src/lib/lifecycle.ts')
  const known = [{ at: at(1), kind: 'presented', session: 'r1', relying_party: 'a', relying_party_name: 'A', configuration: 'pid', vct: 'v', claims: ['bsn'] }]
  assert.deepEqual(nextRPEvents(known, { error: 'De portal-backend is niet bereikbaar.' }), { events: known, error: 'De portal-backend is niet bereikbaar.' })
  assert.deepEqual(nextRPEvents(known, []), { events: [], error: '' })
})

test('review: times are compared beyond the millisecond', () => {
  assert.ok(byTime('2026-11-25T10:00:00.0001Z', '2026-11-25T10:00:00.0002Z') < 0)
  assert.ok(byTime('2026-11-25T10:00:00.000200Z', '2026-11-25T10:00:00.0001Z') > 0)
  assert.equal(byTime('2026-11-25T10:00:00.5Z', '2026-11-25T10:00:00.500000000Z'), 0)
  assert.ok(byTime('2026-11-25T11:00:00.0001+01:00', '2026-11-25T10:00:00.0002Z') < 0)
  assert.ok(byTime('2026-11-25T10:00:00Z', '2026-11-25T10:00:00.000000001Z') < 0)
})

test('review: the answer of an older poll does not overwrite that of a newer one', async () => {
  const { pollOrder } = await import('../src/lib/lifecycle.ts')
  const polls = pollOrder()
  const first = polls.start()
  const second = polls.start()
  assert.equal(polls.apply(second), true)
  assert.equal(polls.apply(first), false)
  assert.equal(polls.apply(polls.start()), true)
})

test('review: an issuance a fraction of a millisecond after the presentation is not its origin', async () => {
  const { copyOrigin, sessionChains } = await import('../src/lib/lifecycle.ts')
  const chains = sessionChains([
    { at: '2026-11-25T10:00:00.0002Z', kind: 'credential_issued', provider: 'p', profile: 'eudi', session: 's', configuration: 'pid', key_fingerprints: ['k1'] },
  ])
  assert.equal(copyOrigin(chains, { at: '2026-11-25T10:00:00.0001Z', configuration: 'pid', vct: 'urn:pid', key_fingerprint: 'k1' }), null)
  assert.ok(copyOrigin(chains, { at: '2026-11-25T10:00:00.0003Z', configuration: 'pid', vct: 'urn:pid', key_fingerprint: 'k1' }))
})

test('skewFrom reads how far the server clock is ahead from its Date header', () => {
  const local = Date.parse('2026-12-15T10:00:00.400Z')
  assert.equal(skewFrom('Tue, 15 Dec 2026 10:02:00 GMT', local, 0), 119_600)
  assert.equal(skewFrom('Tue, 15 Dec 2026 09:59:00 GMT', local, 0), -60_400)
  // Within a second the header cannot tell.
  assert.equal(skewFrom('Tue, 15 Dec 2026 10:00:00 GMT', local, 5000), 0)
  // Missing or unreadable: the previous skew stays.
  assert.equal(skewFrom(null, local, 5000), 5000)
  assert.equal(skewFrom('gisteren', local, 5000), 5000)
})

test('#740: the answer to a request names the status the test relying party read', async () => {
  const { answerText } = await import('../src/lib/lifecycle.ts')
  const base = { at: '2026-12-16T13:28:01Z', session: 's', relying_party: 'a', relying_party_name: 'GBO testpartij A', configuration: 'test-pid-pid', vct: 'v', claims: ['bsn'] }
  for (const [status, want] of [
    ['revoked', 'de wallet toonde een exemplaar · ingetrokken'],
    ['expired', 'de wallet toonde een exemplaar · verlopen'],
    ['valid', 'de wallet toonde een exemplaar · geldig'],
    ['short_lived', 'de wallet toonde een exemplaar · geldig · zonder status (kortlevend)'],
    [undefined, 'de wallet toonde een exemplaar'],
  ] as const) {
    assert.equal(answerText({ ...base, kind: 'presented', status }), want, String(status))
  }
  assert.equal(answerText({ ...base, kind: 'declined', error: 'access_denied' }), 'de wallet weigerde')
  assert.equal(answerText({ ...base, kind: 'rejected', error: 'invalid_presentation' }), 'de testpartij wees de presentatie af')
})

test('#743: an mdoc presentation is matched to the mdoc issuance by its doctype, and says it is an mdoc', async () => {
  const { copyOrigin, credentialType, describeRP, sessionChains } = await import('../src/lib/lifecycle.ts')
  const catalog = [
    { id: 'test-pid-pid', name: 'PID', format: 'dc+sd-jwt', vct: 'urn:eudi:pid:nl:1', claims: [['birthdate']] },
    { id: 'test-pid-pid-mdoc', name: 'PID (mdoc)', format: 'mso_mdoc', doctype: 'eu.europa.ec.eudi.pid.1', claims: [['eu.europa.ec.eudi.pid.1', 'family_name']] },
  ]
  const typeOf = (id: string) => {
    const c = catalog.find((c) => c.id === id)
    return c ? credentialType(c) : undefined
  }
  // One issuance of both formats; the same key fingerprint in both, so only
  // the type tells them apart.
  const chains = sessionChains([
    event(0, 'session_started', 'a'),
    event(1, 'credential_issued', 'a', { configuration: 'test-pid-pid', format: 'dc+sd-jwt', key_fingerprints: ['fp1'] }),
    event(1, 'credential_issued', 'a', { configuration: 'test-pid-pid-mdoc', format: 'mso_mdoc', key_fingerprints: ['fp9', 'fp1'] }),
  ])
  const presented = {
    at: at(5), kind: 'presented', session: 'r1', relying_party: 'a', relying_party_name: 'GBO testpartij A',
    configuration: 'test-pid-pid-mdoc', format: 'mso_mdoc', doctype: 'eu.europa.ec.eudi.pid.1', claims: ['family_name'], key_fingerprint: 'fp1', status: 'valid',
  }
  const origin = copyOrigin(chains, presented, typeOf)
  assert.ok(origin && 'chain' in origin)
  assert.equal(origin.copy, 2)
  assert.equal(origin.of, 2)
  assert.equal(describeRP(presented, origin), 'getoond aan GBO testpartij A: test-pid-pid-mdoc (mdoc: family_name) · exemplaar 2 van 2 · geldig')
  const sdjwt = { ...presented, configuration: 'test-pid-pid', format: 'dc+sd-jwt', doctype: undefined, vct: 'urn:eudi:pid:nl:1', claims: ['birthdate'] }
  const fromSDJWT = copyOrigin(chains, sdjwt, typeOf)
  assert.ok(fromSDJWT && 'chain' in fromSDJWT)
  assert.equal(fromSDJWT.of, 1)
  assert.equal(describeRP(sdjwt, fromSDJWT), 'getoond aan GBO testpartij A: test-pid-pid (SD-JWT VC: birthdate) · exemplaar 1 van 1 · geldig')
})

test('#743: the type of a credential is its vct, or its doctype marked as an mdoc', async () => {
  const { claimText, credentialType } = await import('../src/lib/lifecycle.ts')
  assert.equal(credentialType({ vct: 'urn:x' }), 'urn:x')
  assert.equal(credentialType({ format: 'dc+sd-jwt', vct: 'urn:x' }), 'urn:x')
  assert.equal(credentialType({ format: 'mso_mdoc', doctype: 'eu.europa.ec.eudi.pid.1' }), 'mso_mdoc:eu.europa.ec.eudi.pid.1')
  assert.equal(credentialType({ format: 'mso_mdoc', vct: 'urn:x' }), undefined)
  assert.equal(credentialType({ vct: '' }), undefined)
  // The form shows an mdoc element without its namespace.
  assert.equal(claimText(['eu.europa.ec.eudi.pid.1', 'family_name'], 'mso_mdoc'), 'family_name')
  assert.equal(claimText(['address', 'city'], 'dc+sd-jwt'), 'address.city')
  assert.equal(claimText(['address', 'city']), 'address.city')
})

test('#903: a claim has a Dutch name in both formats, or none', async () => {
  const { claimName } = await import('../src/lib/lifecycle.ts')
  const sdjwt = { claim_names: { bsn: 'BSN', 'address.locality': 'Stad' } }
  assert.equal(claimName(sdjwt, ['bsn']), 'BSN')
  assert.equal(claimName(sdjwt, ['address', 'locality']), 'Stad')
  const mdoc = { claim_names: { 'eu.europa.ec.eudi.pid.1.personal_administrative_number': 'BSN' } }
  assert.equal(claimName(mdoc, ['eu.europa.ec.eudi.pid.1', 'personal_administrative_number']), 'BSN')
  // A claim without a name, and a configuration from before the names.
  assert.equal(claimName(sdjwt, ['age_over_18']), '')
  assert.equal(claimName({}, ['bsn']), '')
  // Names that every JavaScript object has are no Dutch names.
  assert.equal(claimName(sdjwt, ['__proto__']), '')
  assert.equal(claimName(sdjwt, ['constructor']), '')
})
