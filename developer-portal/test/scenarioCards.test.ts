import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  card, cardBlockers, cardChanges, cardSteps, evaluateCard, RESTORE_STEPS, rollbackSteps, type CardId, type CardInput,
} from '../src/lib/scenarioCards.ts'
import type { ConfigurationSettings, LifecycleEvent, RPEvent } from '../src/lib/lifecycle.ts'

// Scenario cards (#738): per card a run that passes, for C and D a run in
// which the wallet falls back on the base method, and a run that fails.

const CONFIG = 'test-pid-pid'
const VCT = 'urn:eudi:pid:1'
const START = '2026-12-15T10:00:00Z'

const at = (minutes: number, seconds = 0) => new Date(Date.parse(START) + minutes * 60_000 + seconds * 1000).toISOString()

function issued(minute: number, session: string, fps: string[], extra: Partial<LifecycleEvent> = {}): LifecycleEvent {
  return {
    at: at(minute), kind: 'credential_issued', provider: 'pid', profile: 'eudi', session, configuration: CONFIG,
    credentials: fps.length, key_fingerprints: fps, batch_size: 3, batch_size_from: 'reuse_policy', ...extra,
  }
}

const started = (minute: number, session: string): LifecycleEvent =>
  ({ at: at(minute), kind: 'session_started', provider: 'pid', profile: 'eudi', session, configurations: [CONFIG] })

// A token: its access token expires 10 minutes later by the issuer's clock,
// which runs offset seconds ahead.
const granted = (minute: number, session: string, offset = 0): LifecycleEvent =>
  ({ at: at(minute), kind: 'token_issued', provider: 'pid', profile: 'eudi', session, grant_type: 'urn:ietf:params:oauth:grant-type:pre-authorized_code',
    token_expires_at: at(minute + 10, offset), clock_offset_seconds: offset || undefined })

const refreshed = (minute: number, session: string, previous: string, offset = 0): LifecycleEvent =>
  ({ at: at(minute), kind: 'token_issued', provider: 'pid', profile: 'eudi', session, previous_session: previous, grant_type: 'refresh_token',
    token_expires_at: at(minute + 10, offset), clock_offset_seconds: offset || undefined })

function shown(minute: number, party: 'a' | 'b', fp: string, extra: Partial<RPEvent> = {}): RPEvent {
  return {
    at: at(minute), kind: 'presented', session: `rp-${minute}`, relying_party: party, relying_party_name: `GBO testpartij ${party.toUpperCase()}`,
    configuration: CONFIG, vct: VCT, claims: ['given_name'], key_fingerprint: fp, ...extra,
  }
}

function run(id: CardId, issuer: LifecycleEvent[], presentations: RPEvent[], now = at(60)): ReturnType<typeof evaluateCard> {
  const input: CardInput = { run: { card: id, configuration: CONFIG, start: START }, issuer, presentations, vct: VCT, now: new Date(now) }
  return evaluateCard(input)
}

const states = (r: ReturnType<typeof evaluateCard>) => r.checks.map((c) => c.state)

test('S1 A passes: 3 copies, three different ones shown, a new batch of 3 after the 2nd presentation', () => {
  const r = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), issued(4, 's1', ['k4', 'k5', 'k6'])],
    [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(5, 'a', 'k3')])
  assert.deepEqual(states(r), ['passed', 'passed', 'passed'])
})

test('S2 A stays open until the steps are taken', () => {
  const r = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'a', 'k1')])
  assert.deepEqual(states(r), ['passed', 'open', 'open'])
  assert.equal(r.checks[1].note, '1 van 3 presentaties')
})

test('S3 A fails on a copy shown twice and on a first issuance of another size', () => {
  const r = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3', 'k4'])], [shown(2, 'a', 'k1'), shown(3, 'b', 'k1')])
  assert.deepEqual(states(r), ['failed', 'failed', 'open'])
  assert.equal(r.checks[0].note, '4 exemplaren, verwacht 3')
})

test('S4 a refusal fails the first open check with the issuer\'s reason', () => {
  const refused: LifecycleEvent = {
    at: at(12), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's2', configuration: CONFIG,
    error: 'invalid_credential_request', error_description: 'name the credential_identifier',
  }
  const r = run('R', [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), refreshed(12, 's2', 's1'), refused],
    [shown(2, 'a', 'k1'), shown(11, 'b', 'k2')])
  assert.deepEqual(states(r), ['passed', 'passed', 'failed'])
  assert.equal(r.checks[2].note, 'credential geweigerd: invalid_credential_request: name the credential_identifier')
})

test('S5 R passes: after the access token expired, a refresh token continues the session, then a new batch of 3', () => {
  const base = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const r = run('R', [...base, refreshed(14, 's2', 's1'), issued(14, 's2', ['k4', 'k5', 'k6'])], [shown(2, 'a', 'k1'), shown(13, 'b', 'k2')])
  assert.deepEqual(states(r), ['passed', 'passed', 'passed'])
  // The refresh is seen before the new session issues anything.
  const refreshOnly = run('R', [...base, refreshed(14, 's2', 's1')], [shown(2, 'a', 'k1'), shown(13, 'b', 'k2')])
  assert.deepEqual(states(refreshOnly), ['passed', 'passed', 'open'])
  // A new session by pre-authorized code is not a refresh.
  const r2 = run('R', [...base, started(14, 's3'), granted(14, 's3')], [shown(2, 'a', 'k1'), shown(13, 'b', 'k2')])
  assert.deepEqual(states(r2), ['passed', 'open', 'open'])  // A refresh in the same session, as for a deferred issuance, re-issues nothing.
  const sameSession: LifecycleEvent = { ...refreshed(14, 's1', ''), previous_session: undefined }
  const r3 = run('R', [...base, sameSession], [shown(2, 'a', 'k1'), shown(13, 'b', 'k2')])
  assert.deepEqual(states(r3), ['passed', 'open', 'open'])
})

test('S6 B passes on a new copy before the exp the issuer gave, and fails when none came in time', () => {
  const first = issued(1, 's1', ['k1'], { expires_at: at(31) })
  const ok = run('B', [started(1, 's1'), granted(1, 's1'), first, refreshed(6, 's2', 's1'), issued(6, 's2', ['k2'])], [], at(10))
  assert.deepEqual(states(ok), ['passed', 'passed'])
  assert.equal(ok.checks[1].note, '25 minuten vóór het verlopen')
  const waiting = run('B', [started(1, 's1'), first], [], at(20))
  assert.deepEqual(states(waiting), ['passed', 'open'])
  const late = run('B', [started(1, 's1'), first], [], at(31))
  assert.deepEqual(states(late), ['passed', 'failed'])
})

test('S7 C: reuse without a new batch is rotating-batch, a new batch without reuse the fallback on once_only', () => {
  const issuance = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const rotating = run('C', issuance, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(4, 'a', 'k1'), shown(5, 'b', 'k3')])
  assert.deepEqual(states(rotating), ['passed', 'passed'])
  assert.equal(rotating.method, 'rotating-batch')
  const fallback = run('C', [...issuance, issued(4, 's1', ['k4', 'k5', 'k6'])],
    [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(5, 'a', 'k3'), shown(6, 'b', 'k4')])
  assert.deepEqual(states(fallback), ['passed', 'passed'])
  assert.equal(fallback.method, 'once_only')
  const neither = run('C', [...issuance, issued(4, 's1', ['k4', 'k5', 'k6'])],
    [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(5, 'a', 'k1'), shown(6, 'b', 'k4')])
  assert.deepEqual(states(neither), ['passed', 'failed'])
})

test('S8 D: one fixed copy per party is per-relying-party, one copy for both the fallback on limited_time', () => {
  const perParty = run('D', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'a', 'k1'), shown(3, 'a', 'k1'), shown(4, 'b', 'k2')])
  assert.deepEqual(states(perParty), ['passed', 'passed'])
  assert.equal(perParty.method, 'per-relying-party')
  const fallback = run('D', [started(1, 's1'), issued(1, 's1', ['k1'])], [shown(2, 'a', 'k1'), shown(3, 'a', 'k1'), shown(4, 'b', 'k1')])
  assert.deepEqual(states(fallback), ['passed', 'passed'])
  assert.equal(fallback.method, 'limited_time')
  const sameFromBatch = run('D', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'a', 'k1'), shown(3, 'a', 'k1'), shown(4, 'b', 'k1')])
  assert.deepEqual(states(sameFromBatch), ['passed', 'failed'])
  const wrong = run('D', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'a', 'k1'), shown(3, 'a', 'k2'), shown(4, 'b', 'k3')])
  assert.deepEqual(states(wrong), ['passed', 'failed'])
})

test('S9 only events after the start, of the run\'s type, count', () => {
  const before = issued(-5, 's0', ['k0', 'k9'])
  const other: LifecycleEvent = { ...issued(1, 's9', ['x1']), configuration: 'income' }
  const r = run('A', [before, other, started(1, 's1'), issued(2, 's1', ['k1', 'k2', 'k3'])],
    [shown(-1, 'a', 'k0'), shown(3, 'a', 'k1', { vct: 'urn:other' })])
  assert.deepEqual(states(r), ['passed', 'open', 'open'])
  assert.equal(r.checks[1].note, '0 van 3 presentaties')
})

test('S10 a card first clears the policy, then sets validity, refresh and policy; herstel resets all three', () => {
  assert.deepEqual(cardSteps(card('B')).map((s) => s.setting), ['policy', 'validity', 'refresh', 'policy'])
  assert.equal(cardSteps(card('B'))[0].value, null)
  assert.deepEqual(cardSteps(card('B'))[1].value, { kind: 'minutes', minutes: 30 })
  assert.equal(cardSteps(card('A'))[1].value, null)
  assert.deepEqual(RESTORE_STEPS.map((s) => [s.setting, s.value]), [['policy', null], ['validity', null], ['refresh', null]])
})

test('S11 the confirmation lists what the card changes', () => {
  const current: ConfigurationSettings = {
    id: CONFIG, provider: 'pid', name: 'Test PID', reuse_policy: null, batch_size: 4, overridden: false,
    validity: { kind: 'days', days: 365 }, validity_overridden: false, refresh: { enabled: false }, refresh_overridden: false,
  }
  assert.deepEqual(cardChanges(card('B'), current), [
    'beleid: geen beleid → limited_time · trigger looptijd 25 minuten',
    'geldigheid: 365 dagen · met status → 30 minuten · zonder status (demo)',
    'refresh: uit → aan · 1 dag',
  ])
  assert.deepEqual(cardChanges(card('A'), { ...current, reuse_policy: card('A').settings.policy, refresh: { enabled: true, lifetime_seconds: 86400 } }), [])
})

// The cases of the review of #828.

test('S12 R: a refresh without credentials and another wallet\'s batch do not pass', () => {
  const r = run('R', [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), refreshed(14, 's2', 's1'),
    started(15, 's9'), granted(15, 's9'), issued(15, 's9', ['x1', 'x2', 'x3'])], [shown(2, 'a', 'k1'), shown(13, 'b', 'k2')])
  assert.deepEqual(states(r), ['passed', 'passed', 'open'])
})

test('S13 D: presentations of copies the run\'s wallet was not issued do not count', () => {
  const earlier = issued(-5, 's0', ['k0', 'k8', 'k9'])
  // The first issuance after the start is the run's wallet; a later one is another wallet.
  const other = issued(3, 's9', ['x1', 'x2', 'x3'])
  const r = run('D', [earlier, started(1, 's1'), issued(2, 's1', ['k1', 'k2', 'k3']), started(3, 's9'), other],
    [shown(3, 'a', 'k0'), shown(4, 'a', 'k0'), shown(5, 'b', 'x1')])
  assert.deepEqual(states(r), ['passed', 'open'])
  assert.equal(r.checks[1].note, '0 van 3 presentaties')
})

test('S14 B: the exp fixed at the offer counts, not the time of the first issuance', () => {
  // Offer at 10:00:35, so exp 10:30:00; fetched at 10:02, again at 10:30:31.
  const r = run('B', [started(0, 's1'), issued(2, 's1', ['k1'], { expires_at: at(30) }), refreshed(30, 's2', 's1'),
    { ...issued(30, 's2', ['k2']), at: at(30, 31) }], [], at(31))
  assert.deepEqual(states(r), ['passed', 'failed'])
  assert.equal(r.checks[1].note, 'geen nieuwe uitgifte vóór het verlopen')
})

test('S15 R: a refresh while the access token was still valid fails; the test clock may expire it', () => {
  const base = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const early = run('R', [...base, refreshed(2, 's2', 's1'), issued(2, 's2', ['k4', 'k5', 'k6'])], [shown(1, 'a', 'k1'), shown(2, 'b', 'k2')])
  assert.deepEqual(states(early), ['passed', 'failed', 'open'])
  assert.equal(early.checks[1].note, 'refresh terwijl het access token nog geldig was: zet de testklok vooruit')
  const clock = run('R', [...base, refreshed(3, 's2', 's1', 660), issued(3, 's2', ['k4', 'k5', 'k6'])], [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')])
  assert.deepEqual(states(clock), ['passed', 'passed', 'passed'])
})

test('S16 A: three presentations to the same party fail', () => {
  const r = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'a', 'k1'), shown(3, 'a', 'k2'), shown(4, 'a', 'k3')])
  assert.deepEqual(states(r), ['passed', 'failed', 'open'])
  assert.equal(r.checks[1].note, 'presentatie 2 ging naar dezelfde partij als de vorige')
})

test('S17 C: a new batch before the 2nd presentation is a new batch too', () => {
  const r = run('C', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), issued(2, 's1', ['k4', 'k5', 'k6'])],
    [shown(2, 'a', 'k1'), shown(3, 'b', 'k4'), shown(4, 'a', 'k4'), shown(5, 'b', 'k5')])
  assert.deepEqual(states(r), ['passed', 'failed'])
  assert.equal(r.checks[1].note, 'een exemplaar hergebruikt én een nieuwe batch')
})

const SETTINGS: ConfigurationSettings = {
  id: CONFIG, provider: 'test-pid', name: 'GBO test-PID', reuse_policy: null, batch_size: 4, overridden: false,
  validity: { kind: 'days', days: 365 }, validity_overridden: false, refresh: { enabled: true, lifetime_seconds: 2592000 }, refresh_overridden: false,
}

test('S18 a card does not start on a source batch below its own, or without test relying parties when it presents', () => {
  const rp = { parties: 2, knowsType: true }
  assert.deepEqual(cardBlockers(card('A'), SETTINGS, 2, rp),
    ['De bron test-pid heeft batch size 2; kaart A vraagt 3. Zet de bron eerst op 3 of meer.'])
  assert.deepEqual(cardBlockers(card('A'), SETTINGS, 3, rp), [])
  assert.deepEqual(cardBlockers(card('B'), SETTINGS, 1, { parties: 0, knowsType: false }), [])
  for (const id of ['A', 'C', 'D', 'R'] as const) {
    assert.deepEqual(cardBlockers(card(id), SETTINGS, 4, { parties: 0, knowsType: false }),
      [`Kaart ${id} heeft twee testpartijen nodig; de testpartij is niet geconfigureerd of heeft er minder.`])
  }
  assert.deepEqual(cardBlockers(card('A'), SETTINGS, 4, { parties: 2, knowsType: false }),
    ['De testpartijen zijn niet geregistreerd voor GBO test-PID.'])
})

test('S19 after a refusal halfway the type gets its own overrides back, not the configuration', () => {
  const before: ConfigurationSettings = {
    ...SETTINGS, reuse_policy: { methods: ['limited_time'], reissue_trigger_lifetime_left: 600 }, overridden: true,
    validity: { kind: 'minutes', minutes: 60 }, validity_overridden: true,
  }
  assert.deepEqual(rollbackSteps(before), [
    { setting: 'policy', value: null },
    { setting: 'validity', value: { kind: 'minutes', minutes: 60 } },
    { setting: 'refresh', value: null },
    { setting: 'policy', value: { methods: ['limited_time'], reissue_trigger_lifetime_left: 600 } },
  ])
  assert.deepEqual(rollbackSteps(SETTINGS), [
    { setting: 'policy', value: null }, { setting: 'validity', value: null }, { setting: 'refresh', value: null },
  ])
})
