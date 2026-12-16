import { test } from 'node:test'
import assert from 'node:assert/strict'
import { describe, kindLabel, sessionChains, walletStatusWarning, type LifecycleEvent } from '../src/lib/lifecycle.ts'
import { chainSummary } from '../src/lib/lifecycleView.ts'
import {
  chainOverridden, chainRefs, overrideSessions, roundText, walletOverridesFrom, walletRoundFrom, type WalletOverride,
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
  const ok = async (body: unknown) => { sent.push(body); return { status: 200, body: { overrides: [] } } }
  assert.equal(await overrideSessions(ok, ['s1', 's2'], 'wia', true), '')
  assert.deepEqual(sent, [{ session: 's1', attestation: 'wia', revoked: true }, { session: 's2', attestation: 'wia', revoked: true }])
  const refused = async () => ({ status: 400, body: { error: 'no_status_reference', error_description: 'the timeline shows no status entry' } })
  assert.equal(await overrideSessions(refused, ['s1'], 'ka', true), 'De tijdlijn toont voor deze sessie geen statusvermelding van de wallet provider: the timeline shows no status entry')
  assert.equal(await overrideSessions(async () => ({ status: null, body: undefined }), ['s1'], 'ka', false), 'De portal-backend is niet bereikbaar.')
})

test('K4: the tag and "herstellen" follow the overrides the issuer reports', () => {
  const overrides: WalletOverride[] = [{ ...KA2, attestation: 'ka' }]
  assert.equal(chainOverridden(chain, overrides, 'ka'), true)
  assert.equal(chainOverridden(chain, overrides, 'wia'), false)
  assert.equal(chainOverridden(chain, [{ ...WIA, idx: 9, attestation: 'wia' }], 'wia'), false, 'another entry')
  assert.equal(chainOverridden(chain, [], 'ka'), false, 'after a restart of the issuer')
  assert.deepEqual(walletOverridesFrom(200, { overrides }), overrides)
  assert.deepEqual(walletOverridesFrom(502, { error: 'issuer_unavailable' }),
    { error: 'De credential issuer is niet bereikbaar. Draait het compose-profiel credential-issuer?' })
})

test('N1: "nu controleren" says what the round did; N2: why it failed', () => {
  const round = walletRoundFrom(200, { checked: 4, revoked: 2, failed: 0 })
  assert.deepEqual(round, { checked: 4, revoked: 2, failed: 0 })
  assert.equal(roundText({ checked: 4, revoked: 2, failed: 0 }), '4 gecontroleerd · 2 ingetrokken')
  assert.equal(roundText({ checked: 3, revoked: 0, failed: 1 }), '3 gecontroleerd · 0 ingetrokken · 1 niet te lezen')
  assert.deepEqual(walletRoundFrom(500, { error: 'check_failed' }), { error: 'De controle bij de wallet provider mislukte.' })
  assert.deepEqual(walletRoundFrom(200, {}), { error: 'Mislukt (HTTP 200).' })
})
