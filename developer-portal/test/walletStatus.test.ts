import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describe, kindLabel, sessionChains, walletStatusWarning, type LifecycleEvent } from '../src/lib/lifecycle.ts'
import { chainSummary } from '../src/lib/lifecycleView.ts'
import {
  changeSessions, chainMarked, chainRefs, chainSessions, liftEntries, orphanMarks, overrideSessions, roundText, walletOverridesFrom, walletRoundFrom, type WalletOverride,
} from '../src/lib/walletStatus.ts'

// The wallet provider's status of the WIA and key attestations in the
// credential lifecycle block (#740): the timeline (T1 to T5), the demo
// buttons per session (K1 to K4) and "nu controleren" (N1, N2).

const at = (minute: number) => `2026-12-16T12:${String(minute).padStart(2, '0')}:00Z`

const ev = (minute: number, kind: string, session: string, extra: Partial<LifecycleEvent> = {}): LifecycleEvent => ({
  at: at(minute), kind, provider: 'test-pid', profile: 'eudi', session, ...extra,
})

const WIA = { uri: 'https://wallet-provider.test/wia', idx: 1 }
const KA1 = { uri: 'https://wallet-provider.test/ka', idx: 2 }
const KA2 = { uri: 'https://wallet-provider.test/ka', idx: 3 }

test('T1: a token names the WIA status it checked; one it could not check is a warning', () => {
  const valid = ev(1, 'token_issued', 's1', { grant_type: 'refresh_token', wia_status: 'valid', wia_status_ref: WIA })
  assert.equal(describe(valid), 'refresh token · WIA-status geldig')
  assert.equal(walletStatusWarning(valid), '')
  const missing = ev(1, 'token_issued', 's1', { grant_type: 'refresh_token', wia_status: 'missing' })
  assert.equal(describe(missing), 'refresh token')
  assert.equal(walletStatusWarning(missing), 'WIA-status niet te controleren')
  assert.equal(describe(ev(1, 'token_issued', 's1', { grant_type: 'refresh_token' })), 'refresh token', 'not checked: nothing said')
})

test('T2: an issuance names the KA status, and the status that shortened a PID', () => {
  const base = { configuration: 'pid', credentials: 1, keys_offered: 1, proof_type: 'attestation' }
  assert.equal(describe(ev(1, 'credential_issued', 's1', { ...base, ka_status: 'valid', ka_status_refs: [KA1], expires_capped_by: 'wia' })),
    '1 exemplaar van pid · 1 sleutels aangeboden · attestation proof (key attestation) · KA-status geldig · geldigheid afgekapt vóór einde WIA-status')
  assert.match(describe(ev(1, 'credential_issued', 's1', { ...base, expires_capped_by: 'ka' })), /afgekapt vóór einde KA-status$/)
  assert.equal(walletStatusWarning(ev(1, 'credential_issued', 's1', { ...base, ka_status: 'missing' })), 'KA-status niet te controleren')
})

test('T3: copies revoked for the wallet provider\'s status', () => {
  const wia = ev(5, 'credential_revoked', 's1', { configuration: 'pid', credentials: 2, reason: 'wallet_instance_revoked' })
  assert.equal(kindLabel(wia.kind), 'ingetrokken')
  assert.equal(describe(wia), '2 exemplaren van pid ingetrokken: Wallet Instance ingetrokken door de wallet provider')
  assert.equal(describe(ev(5, 'credential_revoked', 's1', { configuration: 'pid', credentials: 1, reason: 'key_storage_revoked' })),
    '1 exemplaar van pid ingetrokken: sleutelopslag ingetrokken door de wallet provider')
})

test('copies revoked at a re-issuance', () => {
  const revoked = (reason: string) => describe(ev(5, 'credential_revoked', 's1', { configuration: 'pid', credentials: 2, reason }))
  assert.equal(revoked('reissued'), '2 exemplaren van pid ingetrokken: vervangen door een nieuwe uitgifte')
  assert.equal(revoked('no_data'), '2 exemplaren van pid ingetrokken: de bron heeft geen gegevens meer')
})

test('T4: a round that could not read a list', () => {
  const e = ev(5, 'wallet_status_unavailable', 's1', { configuration: 'pid', credentials: 3, error: 'temporarily_unavailable' })
  assert.equal(kindLabel(e.kind), 'status onbekend')
  assert.equal(describe(e), 'statuslijst niet te lezen, 3 exemplaren van pid · volgende ronde opnieuw')
})

test('T5: the summary of a session counts the revoked copies', () => {
  const chain = sessionChains([
    ev(1, 'credential_issued', 's1', { configuration: 'pid', credentials: 3 }),
    ev(5, 'credential_revoked', 's1', { configuration: 'pid', credentials: 2, reason: 'key_storage_revoked' }),
  ])[0]
  assert.match(chainSummary(chain, 0), / · 3 exemplaren · 2 ingetrokken$/)
})

const chain = sessionChains([
  ev(1, 'token_issued', 's1', { wia_status: 'valid', wia_status_ref: WIA }),
  ev(2, 'credential_issued', 's1', { ka_status: 'valid', ka_status_refs: [KA1] }),
  ev(3, 'token_issued', 's2', { previous_session: 's1', wia_status: 'valid', wia_status_ref: WIA }),
  ev(4, 'credential_issued', 's2', { ka_status: 'valid', ka_status_refs: [KA2] }),
])[0]

test('K1: the buttons follow the entries the timeline shows, over the whole chain', () => {
  const refs = chainRefs(chain)
  assert.deepEqual(refs.wia, { refs: [WIA], sessions: ['s1', 's2'] })
  assert.deepEqual(refs.ka, { refs: [KA1, KA2], sessions: ['s1', 's2'] })
  const none = chainRefs(sessionChains([ev(1, 'token_issued', 'x', { wia_status: 'missing' })])[0])
  assert.deepEqual(none, { wia: { refs: [], sessions: [] }, ka: { refs: [], sessions: [] } }, 'no entry: no button')
})

test('K2: one click marks every session of the chain; K3: the first refusal is shown', async () => {
  const sent: unknown[] = []
  const marks: WalletOverride[] = [{ ...WIA, attestation: 'wia', sessions: ['s1', 's2'] }]
  const ok = async (body: unknown) => { sent.push(body); return { status: 200, body: { overrides: marks } } }
  assert.deepEqual(await overrideSessions(ok, ['s1', 's2'], 'wia', true), { error: '', overrides: marks })
  assert.deepEqual(sent, [{ session: 's1', attestation: 'wia', revoked: true }, { session: 's2', attestation: 'wia', revoked: true }])
  const refused = async () => ({ status: 400, body: { error: 'no_status_reference', error_description: 'the timeline shows no status entry' } })
  assert.deepEqual(await overrideSessions(refused, ['s1'], 'ka', true),
    { error: 'De tijdlijn toont voor deze sessie geen statusvermelding van de wallet provider: the timeline shows no status entry', overrides: null })
  assert.deepEqual(await overrideSessions(async () => ({ status: null, body: undefined }), ['s1'], 'ka', false),
    { error: 'De portal-backend is niet bereikbaar.', overrides: null })
})

test('K4: the tag and "herstellen" follow the overrides the issuer reports', () => {
  const overrides: WalletOverride[] = [{ ...KA1, attestation: 'ka' }, { ...KA2, attestation: 'ka' }]
  assert.equal(chainMarked(chain, overrides, 'ka'), 'all')
  assert.equal(chainMarked(chain, overrides, 'wia'), 'none')
  assert.equal(chainMarked(chain, [{ ...WIA, idx: 9, attestation: 'wia' }], 'wia'), 'none', 'another entry')
  assert.equal(chainMarked(chain, [], 'ka'), 'none', 'after a restart of the issuer')
  assert.deepEqual(walletOverridesFrom(200, { overrides }), overrides)
  assert.deepEqual(walletOverridesFrom(502, { error: 'issuer_unavailable' }),
    { error: 'De credential issuer is niet bereikbaar. Draait het profiel eudi?' })
})

test('N1: "nu controleren" says what the round did; N2: why it failed', () => {
  const round = walletRoundFrom(200, { checked: 4, revoked: 2, failed: 0 })
  assert.deepEqual(round, { checked: 4, revoked: 2, failed: 0 })
  assert.equal(roundText({ checked: 4, revoked: 2, failed: 0 }), '4 gecontroleerd · 2 ingetrokken')
  assert.equal(roundText({ checked: 3, revoked: 0, failed: 1 }), '3 gecontroleerd · 0 ingetrokken · 1 niet te lezen')
  assert.deepEqual(walletRoundFrom(500, { error: 'check_failed' }), { error: 'De controle bij de wallet provider mislukte.' })
  assert.deepEqual(walletRoundFrom(200, {}), { error: 'Mislukt (HTTP 200).' })
})

// Review of #846.

test('R2: a mark that reached one session of two is partial, so both buttons stay', async () => {
  assert.equal(chainMarked(chain, [{ ...KA1, attestation: 'ka' }], 'ka'), 'some')
  // The first session is marked, the second refused: the marks of the
  // first answer are kept, with the reason of the refusal.
  let n = 0
  const second = async () => (++n === 1
    ? { status: 200, body: { overrides: [{ ...KA1, attestation: 'ka', sessions: ['s1'] }] } }
    : { status: 502, body: { error: 'issuer_unavailable' } })
  const result = await overrideSessions(second, ['s1', 's2'], 'ka', true)
  assert.deepEqual(result.overrides, [{ ...KA1, attestation: 'ka', sessions: ['s1'] }])
  assert.match(result.error, /niet bereikbaar/)
  assert.equal(chainMarked(chain, result.overrides!, 'ka'), 'some')
})

test('R5: a session whose issuance has left the timeline shows no copy count', () => {
  const revokedOnly = sessionChains([
    ev(1, 'credential_revoked', 's1', { configuration: 'pid', credentials: 2, reason: 'wallet_instance_revoked' }),
  ])[0]
  assert.match(chainSummary(revokedOnly, 0), / · uitgifte niet meer in de tijdlijn · 2 ingetrokken$/)
  const notifiedOnly = sessionChains([
    ev(1, 'notification_received', 's1', { configuration: 'pid', notification: 'credential_accepted' }),
  ])[0]
  assert.match(chainSummary(notifiedOnly, 0), / · uitgifte niet meer in de tijdlijn$/)
  const refusedOnly = sessionChains([ev(1, 'token_refused', 's1', { error: 'invalid_client_attestation' })])[0]
  assert.match(chainSummary(refusedOnly, 0), / · 0 exemplaren · 1 geweigerd$/, 'nothing revoked: the count stays')
})

test('R6: a mark counts by entry, whichever attestation it was marked for', () => {
  const shared = sessionChains([
    ev(1, 'token_issued', 's1', { wia_status: 'valid', wia_status_ref: WIA }),
    ev(2, 'credential_issued', 's1', { ka_status: 'valid', ka_status_refs: [WIA] }),
  ])[0]
  assert.equal(chainMarked(shared, [{ ...WIA, attestation: 'wia' }], 'ka'), 'all')
})

test('R7: a refusal for a revoked Wallet Instance or key storage says so', () => {
  assert.equal(describe(ev(1, 'token_refused', 's1', { grant_type: 'refresh_token', error: 'invalid_client_attestation', wia_status: 'revoked', wia_status_ref: WIA })),
    'refresh token · invalid_client_attestation · WIA-status ingetrokken')
  assert.equal(describe(ev(1, 'credential_refused', 's1', { error: 'invalid_proof', keys_offered: 1, ka_status: 'revoked', ka_status_refs: [KA1] })),
    'invalid_proof · 1 sleutels aangeboden · KA-status ingetrokken')
  assert.equal(describe(ev(1, 'credential_refused', 's1', { error: 'temporarily_unavailable', ka_status_refs: [KA1] })),
    'temporarily_unavailable', 'a list that could not be read: no status')
})

// Review of #846, second round.

test('P1: a mark stays reachable after the token and issuance left the timeline', () => {
  const roundOnly = sessionChains([
    ev(30, 'credential_revoked', 's1', { configuration: 'pid', credentials: 2, reason: 'key_storage_revoked' }),
  ])[0]
  const marks: WalletOverride[] = [{ ...KA1, attestation: 'ka', sessions: ['s1'] }]
  assert.equal(chainMarked(roundOnly, marks, 'ka'), 'all')
  assert.deepEqual(chainSessions(roundOnly, marks, 'ka'), ['s1'], 'herstellen sends the session of the mark')
  assert.equal(chainMarked(roundOnly, marks, 'wia'), 'none')
  assert.deepEqual(chainSessions(roundOnly, marks, 'wia'), [], 'no entry and no mark: no button')
  assert.deepEqual(orphanMarks([roundOnly], marks, true), [], 'the chain explains the mark')
})

test('P2: marks of sessions no longer in the timeline get a row of their own', () => {
  const marks: WalletOverride[] = [
    { ...WIA, attestation: 'wia', sessions: ['gone1', 'gone2'] },
    { ...KA1, attestation: 'ka', sessions: ['s1'] },
    { uri: KA2.uri, idx: 9, attestation: 'ka', sessions: ['gone1'] },
  ]
  assert.deepEqual(orphanMarks([chain], marks, true), [{ uri: KA2.uri, idx: 9 }],
    'the WIA entry is in the chain, marked through other sessions: the chain shows it, so no row')
  assert.deepEqual(orphanMarks([], marks.slice(0, 1), true), [WIA])
})

test('P3: a round that could not read the status of copies no longer in the timeline', () => {
  const unknownOnly = sessionChains([
    ev(30, 'wallet_status_unavailable', 's1', { configuration: 'pid', credentials: 2, error: 'temporarily_unavailable' }),
  ])[0]
  assert.match(chainSummary(unknownOnly, 0), /^\d\d:\d\d · uitgifte niet meer in de tijdlijn$/)
})

test('P4: a deferred request that waits for a status list says so', () => {
  assert.equal(describe(ev(1, 'credential_deferred', 's1', { configuration: 'pid', keys_offered: 1, error: 'temporarily_unavailable' })),
    'pid: wallet-status niet te lezen · 1 sleutels aangeboden')
  assert.equal(describe(ev(1, 'credential_deferred', 's1', { configuration: 'pid', keys_offered: 1 })),
    'pid: de bron antwoordde nog niet · 1 sleutels aangeboden')
})

// Review of #846, third round.

test('Q3: sessions that share a mark are each sent, and a lift with nothing left is no error', async () => {
  const sent: unknown[] = []
  const issuer = async (body: unknown) => { sent.push(body); return { status: 200, body: { overrides: [] } } }
  assert.deepEqual(await overrideSessions(issuer, ['gone1', 'gone2'], 'wia', false), { error: '', overrides: [] })
  assert.equal(sent.length, 2)
})

test('Q4: an older key attestation marked through the chain counts, though only the newer is in the timeline', () => {
  const refreshed = sessionChains([
    ev(40, 'token_issued', 's2', { previous_session: 's1', wia_status: 'valid', wia_status_ref: WIA }),
    ev(41, 'credential_issued', 's2', { ka_status: 'valid', ka_status_refs: [KA2] }),
  ])[0]
  const chainOf = { ...refreshed, sessions: ['s1', 's2'] }
  const marks: WalletOverride[] = [{ ...KA1, attestation: 'ka', sessions: ['s1'] }]
  assert.equal(chainMarked(chainOf, marks, 'ka'), 'some')
  assert.deepEqual(chainSessions(chainOf, marks, 'ka'), ['s2', 's1'], 'herstellen also sends the session of the older mark')
  assert.equal(chainMarked(chainOf, [...marks, { ...KA2, attestation: 'ka', sessions: ['s2'] }], 'ka'), 'all')
})

test('Q5: a timeline that could not be read makes no mark an orphan', () => {
  const marks: WalletOverride[] = [{ ...WIA, attestation: 'wia', sessions: ['s1'] }]
  assert.deepEqual(orphanMarks([], marks, false), [])
  assert.equal(orphanMarks([], marks, true).length, 1)
})

// Review of #846, fourth round.

test('S2: "intrekken" sends only the sessions whose entry the timeline shows; "herstellen" also those of older marks', () => {
  const refreshed = { ...sessionChains([
    ev(40, 'token_issued', 's2', { previous_session: 's1', wia_status: 'valid', wia_status_ref: WIA }),
    ev(41, 'credential_issued', 's2', { ka_status: 'valid', ka_status_refs: [KA2] }),
  ])[0], sessions: ['s1', 's2'] }
  const marks: WalletOverride[] = [{ ...KA1, attestation: 'ka', sessions: ['s1'] }]
  assert.deepEqual(changeSessions(refreshed, marks, 'ka', true), ['s2'])
  assert.deepEqual(changeSessions(refreshed, marks, 'ka', false), ['s2', 's1'])
})

test('S3: an old session with two marks, one still in the timeline: only the other is an orphan, lifted by its entry', async () => {
  const marks: WalletOverride[] = [
    { ...WIA, attestation: 'wia', sessions: ['gone'] },
    { uri: KA1.uri, idx: 9, attestation: 'ka', sessions: ['gone'] },
  ]
  const shown = sessionChains([ev(1, 'token_issued', 'other', { wia_status: 'valid', wia_status_ref: WIA })])
  const orphans = orphanMarks(shown, marks, true)
  assert.deepEqual(orphans, [{ uri: KA1.uri, idx: 9 }])
  const sent: unknown[] = []
  const issuer = async (body: unknown) => { sent.push(body); return { status: 200, body: { overrides: [marks[0]] } } }
  assert.deepEqual(await liftEntries(issuer, orphans), { error: '', overrides: [marks[0]] })
  assert.deepEqual(sent, [{ uri: KA1.uri, idx: 9, revoked: false }], 'by entry, not by session: the WIA mark stays')
})

test('an mdoc event names its format, and a copy shortened by the Document Signer certificate says so', () => {
  const mdoc = { configuration: 'test-pid-pid-mdoc', format: 'mso_mdoc', credentials: 1, keys_offered: 1 }
  assert.equal(describe(ev(1, 'credential_issued', 's1', { ...mdoc, expires_capped_by: 'document_signer' })),
    '1 exemplaar van test-pid-pid-mdoc (mdoc) · 1 sleutels aangeboden · geldigheid afgekapt vóór einde Document Signer-certificaat')
  assert.equal(describe(ev(2, 'credential_issued', 's1', { configuration: 'test-pid-pid', format: 'dc+sd-jwt', credentials: 1, keys_offered: 1 })),
    '1 exemplaar van test-pid-pid (SD-JWT VC) · 1 sleutels aangeboden')
  assert.equal(describe(ev(3, 'credential_revoked', 's1', { ...mdoc, reason: 'key_storage_revoked' })),
    '1 exemplaar van test-pid-pid-mdoc (mdoc) ingetrokken: sleutelopslag ingetrokken door de wallet provider')
  assert.equal(describe(ev(4, 'credential_refused', 's1', { ...mdoc, error: 'invalid_proof' })),
    'test-pid-pid-mdoc (mdoc) · invalid_proof · 1 sleutels aangeboden')
})
