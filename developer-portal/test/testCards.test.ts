import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  card, cardBlockers, cardChanges, cardProgress, cardSteps, evaluateCard, nextLast, RESTORE_STEPS, rollbackSteps, runFrom, runStore, type CardId, type CardInput,
} from '../src/lib/testCards.ts'
import type { ConfigurationSettings, LifecycleEvent, RPEvent } from '../src/lib/lifecycle.ts'

// Test cards (#738): per card a run that passes, for C and D a run in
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
  const input: CardInput = { run: { card: id, configuration: CONFIG, start: START }, issuer, presentations, vct: VCT, now: new Date(now), timeline: true }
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
  const first = issued(1, 's1', ['k1'], { not_before: at(1), expires_at: at(31) })
  const ok = run('B', [started(1, 's1'), granted(1, 's1'), first, refreshed(6, 's2', 's1'), issued(6, 's2', ['k2'])], [], at(10))
  assert.deepEqual(states(ok), ['passed', 'passed'])
  assert.equal(ok.checks[1].note, '25 minuten vóór het verlopen')
  const waiting = run('B', [started(1, 's1'), first], [], at(20))
  assert.deepEqual(states(waiting), ['passed', 'open'])
  // A reissue just before exp may not have been read yet: a few polls' grace.
  const atExp = run('B', [started(1, 's1'), first], [], at(31))
  assert.deepEqual(states(atExp), ['passed', 'open'])
  const late = run('B', [started(1, 's1'), first], [], at(32))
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

test('S9 an mdoc presentation counts for the run of its type, by doctype', () => {
  const mdoc = { configuration: 'test-pid-pid-mdoc' }
  const presented = (minute: number, fp: string, extra: Partial<RPEvent> = {}) =>
    shown(minute, 'a', fp, { ...mdoc, format: 'mso_mdoc', vct: undefined, doctype: 'eu.europa.ec.eudi.pid.1', ...extra })
  const r = evaluateCard({ run: { card: 'A', configuration: mdoc.configuration, start: START },
    issuer: [started(1, 's1'), issued(2, 's1', ['k1', 'k2', 'k3'], mdoc)],
    presentations: [presented(3, 'k1'), presented(4, 'k2', { doctype: 'org.iso.18013.5.1.mDL' })],
    vct: 'mso_mdoc:eu.europa.ec.eudi.pid.1', now: new Date(at(60)), timeline: true })
  assert.equal(r.checks[1].note, '1 van 3 presentaties')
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
  const r = run('B', [started(0, 's1'), issued(2, 's1', ['k1'], { not_before: at(0), expires_at: at(30) }), refreshed(30, 's2', 's1'),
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

// The cases of the second review of #828.

test('S20 a run stays with its wallet after the timeline drops it, and shows its last result', () => {
  const runB = { card: 'B' as const, configuration: CONFIG, start: START }
  const first = issued(1, 's1', ['k1'], { not_before: at(1), expires_at: at(31) })
  const failedB = evaluateCard({ run: runB, issuer: [started(1, 's1'), first], presentations: [], vct: VCT, now: new Date(at(32)), timeline: true })
  assert.deepEqual(failedB.checks.map((c) => c.state), ['passed', 'failed'])
  assert.equal(failedB.root?.session, 's1')
  // 50 minutes on: only another wallet's issuances are left.
  const later = [started(40, 's9'), issued(40, 's9', ['x1'], { not_before: at(70 - 30), expires_at: at(70) }), issued(45, 's9', ['x2'], { not_before: at(70 - 30), expires_at: at(70) })]
  const kept = evaluateCard({ run: { ...runB, root: 's1', last: failedB }, issuer: later, presentations: [], vct: VCT, now: new Date(at(52)), timeline: true })
  assert.equal(kept.lost, true)
  assert.deepEqual(kept.checks.map((c) => c.state), ['passed', 'failed'])
  // With the root pinned, an issuance of another wallet that came first does
  // not become the run's.
  const before = issued(0.5, 's9', ['x0'], { not_before: at(30.5 - 30), expires_at: at(30.5) })
  const unpinned = evaluateCard({ run: runB, issuer: [before, started(1, 's1'), first, ...later], presentations: [], vct: VCT, now: new Date(at(46)), timeline: true })
  assert.equal(unpinned.root?.session, 's9')
  const pinned = evaluateCard({ run: { ...runB, root: 's1' }, issuer: [before, started(1, 's1'), first, ...later], presentations: [], vct: VCT, now: new Date(at(46)), timeline: true })
  assert.equal(pinned.root?.session, 's1')
  // The first issuance is gone but a later event of its session is not:
  // the card shows the last result, and the other wallet does not count.
  const passedB = { checks: [{ state: 'passed' as const, note: '1 exemplaar' }, { state: 'passed' as const, note: '25 minuten vóór het verlopen' }], method: '' }
  const note: LifecycleEvent = { at: at(41), kind: 'notification_received', provider: 'pid', profile: 'eudi', session: 's1', notification: 'credential_accepted' }
  const reissue = { ...issued(6, 's2', ['k2'], { not_before: at(36 - 30), expires_at: at(36) }), previous_session: 's1' }
  const partly = evaluateCard({ run: { ...runB, root: 's1', last: passedB }, issuer: [note, reissue, ...later], presentations: [], vct: VCT, now: new Date(at(52)), timeline: true })
  assert.equal(partly.lost, true)
  assert.deepEqual(partly.checks.map((c) => c.state), ['passed', 'passed'])
})

test('S21 a second refresh from the same earlier session belongs to the run', () => {
  // s1 before the start; its refresh s2 issues first after the start; the
  // wallet refreshes again with the same refresh token: s1 → s3.
  const r = run('R', [started(-20, 's1'), granted(-20, 's1'), refreshed(1, 's2', 's1'), issued(1, 's2', ['k1', 'k2', 'k3']),
    refreshed(14, 's3', 's1'), issued(14, 's3', ['k4', 'k5', 'k6'])], [shown(2, 'a', 'k1'), shown(13, 'b', 'k2')])
  assert.deepEqual(states(r), ['passed', 'passed', 'passed'])
})

test('S22 a rejected presentation of another wallet, or of no known copy, does not fail the card', () => {
  const rejected = (minute: number, fp?: string): RPEvent =>
    ({ ...shown(minute, 'a', fp ?? ''), kind: 'rejected', key_fingerprint: fp, error: 'invalid_presentation' })
  const b = run('B', [started(1, 's1'), issued(1, 's1', ['k1'], { not_before: at(1), expires_at: at(31) })], [rejected(2, 'x1'), rejected(3)], at(10))
  assert.deepEqual(states(b), ['passed', 'open'])
  const a = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [rejected(2, 'x1'), shown(3, 'a', 'k1')])
  assert.deepEqual(states(a), ['passed', 'open', 'open'])
  // The test relying party cannot say whose copy a rejected one was: the
  // card notes it on the first open check.
  assert.equal(a.checks[1].note, '1 van 3 presentaties; een presentatie van dit type werd afgewezen: invalid_presentation')
  // Even one that names a copy of the run is no presentation of it.
  const own = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [rejected(2, 'k1')])
  assert.deepEqual(states(own), ['passed', 'open', 'open'])
  assert.equal(own.checks[1].note, '0 van 3 presentaties; een presentatie van dit type werd afgewezen: invalid_presentation')
})

test('S23 a refusal before the run\'s first issuance, perhaps another wallet\'s, is noted but fails nothing', () => {
  const refused: LifecycleEvent = { at: at(1), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's9', configuration: CONFIG, error: 'invalid_proof' }
  const r = run('A', [started(1, 's9'), refused], [])
  assert.deepEqual(states(r), ['open', 'open', 'open'])
  assert.equal(r.checks[0].note, 'een wallet kreeg: credential geweigerd: invalid_proof')
})

// The cases of the third review of #828.

test('S24 A: a batch before the 2nd presentation fails, once that presentation is known', () => {
  const issuance = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), issued(3, 's1', ['k4', 'k5', 'k6'])]
  // The batch shows before the 2nd presentation is read: not yet a verdict.
  assert.deepEqual(states(run('A', issuance, [shown(2, 'a', 'k1')])), ['passed', 'open', 'open'])
  assert.deepEqual(states(run('A', issuance, [shown(2, 'a', 'k1'), shown(4, 'b', 'k2')])), ['passed', 'open', 'failed'])
})

test('S25 B: a first copy with a longer validity than the card sets fails: the offer was made before Start', () => {
  const r = run('B', [started(1, 's1'), issued(1, 's1', ['k1'], { not_before: at(0), expires_at: at(60 * 24 * 365) })], [], at(5))
  assert.deepEqual(states(r), ['passed', 'failed'])
})

test('S26 a refusal for another type in the session does not fail the card', () => {
  // After the issuance of the run's type, so no issuance of it follows.
  const other: LifecycleEvent = { at: at(3), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's1', configuration: 'other', error: 'no_data' }
  const r = run('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), other], [])
  assert.deepEqual(states(r), ['passed', 'open', 'open'])
})

test('S27 a verdict stays: a later event does not undo it, and without the timeline the last result shows', () => {
  const runA = { card: 'A' as const, configuration: CONFIG, start: START }
  const events = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), issued(5, 's1', ['k4', 'k5', 'k6'])]
  const done = [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(4, 'a', 'k3')]
  const first = evaluateCard({ run: runA, issuer: events, presentations: done, vct: VCT, now: new Date(at(6)), timeline: true })
  assert.deepEqual(first.checks.map((c) => c.state), ['passed', 'passed', 'passed'])
  const last = { checks: first.checks, method: first.method }
  // The test relying party no longer has the presentations; the issuer still
  // has its timeline: the checks that needed them keep their verdict.
  const gone = evaluateCard({ run: { ...runA, root: 's1', last }, issuer: events, presentations: [], vct: VCT, now: new Date(at(8)), timeline: true })
  assert.deepEqual(gone.checks.map((c) => c.state), ['passed', 'passed', 'passed'])
  const unread = evaluateCard({ run: { ...runA, root: 's1', last }, issuer: [], presentations: [], vct: VCT, now: new Date(at(8)), timeline: false })
  assert.equal(unread.lost, false)
  assert.deepEqual(unread.checks.map((c) => c.state), ['passed', 'passed', 'passed'])
})

test('S28 another wallet can be followed instead: the set-aside lineage no longer counts', () => {
  const runA = { card: 'A' as const, configuration: CONFIG, start: START, skip: ['x1'] }
  const events = [started(1, 'x1'), issued(1, 'x1', ['x', 'y']), refreshed(2, 'x2', 'x1'), issued(2, 'x2', ['z']),
    started(3, 's1'), issued(3, 's1', ['k1', 'k2', 'k3'])]
  const r = evaluateCard({ run: runA, issuer: events, presentations: [], vct: VCT, now: new Date(at(4)), timeline: true })
  assert.equal(r.root?.session, 's1')
  assert.deepEqual(r.checks.map((c) => c.state), ['passed', 'open', 'open'])
})

// The cases of the fourth review of #828.

test('S29 a refusal the wallet got past does not fail the card; one it did not, after a few polls, does', () => {
  const refused = (minute: number, session: string): LifecycleEvent =>
    ({ at: at(minute), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session, configuration: CONFIG, error: 'invalid_nonce' })
  const retried = [started(1, 's1'), refused(1, 's1'), issued(1.1, 's1', ['k1', 'k2', 'k3'])]
  assert.deepEqual(states(run('A', retried, [], at(10))), ['passed', 'open', 'open'])
  // A wallet that asks again with a valid access token, then refreshes.
  const reissue = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), refused(4, 's1'),
    refreshed(4.1, 's2', 's1'), issued(4.1, 's2', ['k4', 'k5', 'k6'])]
  assert.deepEqual(states(run('A', reissue, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')], at(10))), ['passed', 'open', 'passed'])
  // Not got past: a note for a few polls, then a verdict.
  const stuck = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), refused(4, 's1')]
  const soon = run('A', stuck, [], new Date(Date.parse(at(4)) + 5_000).toISOString())
  assert.deepEqual(states(soon), ['passed', 'open', 'open'])
  assert.equal(soon.checks[1].note, '0 van 3 presentaties; credential geweigerd: invalid_nonce')
  assert.deepEqual(states(run('A', stuck, [], at(5))), ['passed', 'failed', 'open'])
})

test('S30 after following another wallet, the set-aside one is not judged while the next is awaited', () => {
  const runB = { card: 'B' as const, configuration: CONFIG, start: START, skip: ['x1'] }
  const events = [started(1, 'x1'), issued(1, 'x1', ['x'], { not_before: at(1), expires_at: at(31) })]
  const r = evaluateCard({ run: runB, issuer: events, presentations: [], vct: VCT, now: new Date(at(40)), timeline: true })
  assert.equal(r.root, undefined)
  assert.deepEqual(r.checks.map((c) => c.state), ['open', 'open'])
})

test('S31 the stored result only grows: a tab adds verdicts, not notes', () => {
  const stored = { checks: [{ state: 'passed' as const, note: '3 exemplaren' }, { state: 'open' as const, note: '1 van 3 presentaties' }, { state: 'open' as const, note: '' }], method: '' }
  // Another tab, a poll behind: nothing to add.
  assert.equal(nextLast(stored, { checks: [{ state: 'passed', note: '3 exemplaren' }, { state: 'open', note: '0 van 3 presentaties' }, { state: 'open', note: '' }], method: '' }), undefined)
  // A tab ahead adds a verdict; a verdict stored stays.
  const ahead = nextLast(stored, { checks: [{ state: 'open', note: '' }, { state: 'passed', note: 'klaar' }, { state: 'open', note: '' }], method: '' })
  assert.deepEqual(ahead?.checks.map((c) => c.state), ['passed', 'passed', 'open'])
  assert.deepEqual(nextLast(undefined, stored), stored)
})

test('S32 a rejected presentation is noted next to a refusal note', () => {
  const refusedFirst: LifecycleEvent = { at: at(1), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's9', configuration: CONFIG, error: 'invalid_proof' }
  const rejected: RPEvent = { ...shown(2, 'a', ''), kind: 'rejected', key_fingerprint: undefined, error: 'invalid_presentation' }
  const r = run('A', [started(1, 's9'), refusedFirst], [rejected])
  assert.equal(r.checks[0].note, 'een wallet kreeg: credential geweigerd: invalid_proof; een presentatie van dit type werd afgewezen: invalid_presentation')
})

// The cases of the fifth review of #828.

test('S33 C: no new batch up to the 4th presentation counts only in a timeline read after it', () => {
  const first = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const four = [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(4, 'a', 'k1'), shown(5, 'b', 'k3')]
  // The issuer was read just before a batch at 4:30; the presentations after the 4th.
  assert.deepEqual(states(run('C', first, four, at(5, 5))), ['passed', 'open'])
  // A later read shows the batch: reuse and a new batch.
  assert.deepEqual(states(run('C', [...first, issued(4.5, 's1', ['k4', 'k5', 'k6'])], four, at(6))), ['passed', 'failed'])
  // Read well after the 4th and still no batch: rotating-batch.
  assert.deepEqual(states(run('C', first, four, at(6))), ['passed', 'passed'])
})

test('S34 A: the same timeline gives the same verdict, however it was polled: a reuse after the third presentation does not count', () => {
  const issuance = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), issued(3.5, 's1', ['k4', 'k5', 'k6'])]
  const r = run('A', issuance, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2'), shown(4, 'a', 'k3'), shown(5, 'b', 'k1')])
  assert.deepEqual(states(r), ['passed', 'passed', 'passed'])
})

test('S35 D: copies of another type in the same offer, with the same VCT, do not count', () => {
  const offer = [started(1, 's1'), issued(1, 's1', ['m1', 'm2', 'm3']),
    issued(1, 's1', ['k1', 'k2', 'k3'], { configuration: 'other' })]
  const r = run('D', offer, [shown(2, 'a', 'k1'), shown(3, 'a', 'k1'), shown(4, 'b', 'k2')])
  assert.deepEqual(states(r), ['passed', 'open'])
  assert.equal(r.checks[1].note, '0 van 3 presentaties')
})

test('S36 B: a copy with a shorter validity than the card sets fails too; an offer made after Start and scanned later passes', () => {
  // Offer made before Start, with 10 minutes: exp at minute 10.
  const old = run('B', [started(1, 's1'), issued(1, 's1', ['k1'], { not_before: at(0), expires_at: at(10) }), issued(3, 's1', ['k2'])], [], at(5))
  assert.deepEqual(states(old), ['passed', 'failed'])
  // Offer made at minute 1, scanned at minute 9: exp at minute 31.
  const late = run('B', [started(9, 's1'), issued(9, 's1', ['k1'], { not_before: at(1), expires_at: at(31) })], [], at(12))
  assert.deepEqual(states(late), ['passed', 'open'])
})

test('S37 B: the validity is nbf to exp, so an offer made before Start with a validity close to 30 minutes fails', () => {
  // Offer a minute before Start with 32 minutes: exp at minute 31, as a
  // copy of an offer made after Start would have.
  const r = run('B', [started(1, 's1'), issued(1, 's1', ['k1'], { not_before: at(-1), expires_at: at(31) }), issued(3, 's1', ['k2'])], [], at(5))
  assert.deepEqual(states(r), ['passed', 'failed'])
  // Without nbf the card cannot tell.
  const unknown = run('B', [started(1, 's1'), issued(1, 's1', ['k1'], { expires_at: at(31) })], [], at(5))
  assert.deepEqual(states(unknown), ['passed', 'open'])
  assert.equal(unknown.checks[1].note, 'de issuer gaf geen nbf en exp mee')
})

/* ── Step progress ────────────────────────────────────────────────────── */

const progress = (id: CardId, issuer: LifecycleEvent[], presentations: RPEvent[], clock: number | null = null, clockMovedAt?: string) =>
  cardProgress({ run: { card: id, configuration: CONFIG, start: START, clockMovedAt }, issuer, presentations, vct: VCT }, clock)
const done = (p: ReturnType<typeof progress>) => p.map((s) => s.done)

test('P1 no issuance after the start: no step is done', () => {
  assert.deepEqual(done(progress('A', [started(1, 's1')], [shown(2, 'a', 'k1')])), [false, false, false, false])
})

test('P2 the first issuance after the start makes step 1 done, at its time', () => {
  const p = progress('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [])
  assert.deepEqual(p[0], { done: true, at: at(1) })
  assert.deepEqual(done(p), [true, false, false, false])
})

test('P3 card A shown to A, then B: steps 2 and 3 are done at their times, step 4 is open', () => {
  const p = progress('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')])
  assert.deepEqual(p.slice(1), [{ done: true, at: at(2) }, { done: true, at: at(3) }, { done: false }])
})

test('P4 a presentation to the other party is not a step: B, then A makes only step 2 done', () => {
  const p = progress('A', [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])], [shown(2, 'b', 'k1'), shown(3, 'a', 'k2')])
  assert.deepEqual(done(p), [true, true, false, false])
  assert.equal(p[1].at, at(3))
})

test('P5 a copy of another wallet, another type or shown before the start does not count', () => {
  const issuer = [started(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), started(2, 's2'), issued(2, 's2', ['x1', 'x2', 'x3'])]
  const p = progress('A', issuer, [
    shown(-1, 'a', 'k1'),
    shown(3, 'a', 'x1'),
    shown(4, 'a', 'k2', { configuration: 'other', vct: 'urn:other' }),
  ])
  assert.deepEqual(done(p), [true, false, false, false])
})

test('P6a card R: the card moved the clock at t; a presentation to B after t makes step 4 done', () => {
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const p = progress('R', issuer, [shown(2, 'a', 'k1'), shown(4, 'b', 'k2')], 660, at(3))
  assert.deepEqual(p.slice(2), [{ done: true, at: at(3) }, { done: true, at: at(4) }])
})

test('P6b card R: B shown before the card moved the clock does not count; B after it does', () => {
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const before = [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')]
  assert.deepEqual(done(progress('R', issuer, before, 660, at(4))), [true, true, true, false])
  const p = progress('R', issuer, [...before, shown(5, 'b', 'k3')], 660, at(4))
  assert.deepEqual(p[3], { done: true, at: at(5) })
})

test('P6c card R: the clock moved by the clock bar, so no moment known: B after A counts', () => {
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const p = progress('R', issuer, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')], 660)
  assert.deepEqual(p.slice(2), [{ done: true }, { done: true, at: at(3) }])
})

test('P6d card R: the clock less than 11 minutes ahead: steps 3 and 4 open', () => {
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3'])]
  const shownAll = [shown(2, 'a', 'k1'), shown(4, 'b', 'k2')]
  assert.deepEqual(done(progress('R', issuer, shownAll, 600, at(3))), [true, true, false, false])
  assert.deepEqual(done(progress('R', issuer, shownAll, null)), [true, true, false, false])
})

test('K1 card R: an expired access token refused (invalid_token) is noted, and the card passes once the wallet refreshes', () => {
  const tokenRefused: LifecycleEvent = {
    at: at(6), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's1',
    error: 'invalid_token', error_description: 'the access token is unknown or expired', clock_offset_seconds: 660,
  }
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), tokenRefused]
  const shownAll = [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')]
  // Five minutes later, still waiting: noted, not failed.
  const waiting = run('R', issuer, shownAll, at(11))
  assert.deepEqual(states(waiting), ['passed', 'open', 'open'])
  assert.match(waiting.checks[1].note, /invalid_token.*wacht op een refresh/)
  const after = run('R', [...issuer, refreshed(11, 's2', 's1', 660), issued(11, 's2', ['k4', 'k5', 'k6'], { clock_offset_seconds: 660 })], shownAll, at(12))
  assert.deepEqual(states(after), ['passed', 'passed', 'passed'])
})

test('K2 another refusal the wallet does not get past still fails after a few polls', () => {
  const proofRefused: LifecycleEvent = { at: at(6), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's1', configuration: CONFIG, error: 'invalid_proof' }
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), proofRefused]
  assert.deepEqual(states(run('R', issuer, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')], at(7))), ['passed', 'failed', 'open'])
})

test('P7 card B: waiting is done at the second issuance of the type', () => {
  const first = [started(1, 's1'), issued(1, 's1', ['k1'])]
  assert.deepEqual(done(progress('B', first, [])), [true, false])
  const p = progress('B', [...first, issued(6, 's1', ['k2'])], [])
  assert.deepEqual(p[1], { done: true, at: at(6) })
})

test('K3 a later refusal the wallet does not get past is not hidden behind an earlier invalid_token', () => {
  const tokenRefused: LifecycleEvent = { at: at(6), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's1', error: 'invalid_token' }
  const requestRefused: LifecycleEvent = {
    at: at(11), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's2', configuration: CONFIG,
    error: 'invalid_credential_request', error_description: 'ask for a credential_identifier from the token response',
  }
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), tokenRefused, refreshed(11, 's2', 's1', 660), requestRefused]
  const r = run('R', issuer, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')], at(12))
  const failedCheck = r.checks.find((c) => c.state === 'failed')
  assert.ok(failedCheck, JSON.stringify(r.checks))
  assert.match(failedCheck.note, /invalid_credential_request/)
  assert.ok(!r.checks.some((c) => /wacht op een refresh/.test(c.note)), JSON.stringify(r.checks))
})

test('R1 a stored run keeps when the card moved the clock; a field of the wrong type is dropped', () => {
  const stored = { card: 'R', configuration: CONFIG, start: START, clockMovedAt: at(4) }
  assert.equal(runFrom(JSON.stringify(stored))?.clockMovedAt, at(4))
  assert.equal(runFrom(JSON.stringify({ ...stored, clockMovedAt: 4 }))?.clockMovedAt, undefined)
  assert.equal(runFrom('not json'), null)
})

test('R2 with storage the browser blocks, the run is kept in the tab: read back, updated and ended', () => {
  const blocked = { getItem: () => { throw new Error('SecurityError') }, setItem: () => { throw new Error('SecurityError') }, removeItem: () => { throw new Error('SecurityError') } }
  const runs = runStore(() => blocked, 'k')
  assert.equal(runs.read(), null)
  const r: CardRun = { card: 'R', configuration: CONFIG, start: START }
  runs.write(r)
  assert.deepEqual(runs.read(), r)
  runs.write({ ...r, clockMovedAt: at(4) })
  assert.equal(runs.read()?.clockMovedAt, at(4))
  runs.write(null)
  assert.equal(runs.read(), null)
})

test('R3 with storage that only refuses writes, the tab\'s run goes before the stale stored one', () => {
  const items = new Map<string, string>([['k', JSON.stringify({ card: 'A', configuration: CONFIG, start: START })]])
  const full = { getItem: (k: string) => items.get(k) ?? null, setItem: () => { throw new Error('QuotaExceededError') }, removeItem: () => { throw new Error('QuotaExceededError') } }
  const runs = runStore(() => full, 'k')
  assert.equal(runs.read()?.card, 'A')
  runs.write(null)
  assert.equal(runs.read(), null)
})

test('R4 with working storage, the run is in it, so other tabs see it', () => {
  const items = new Map<string, string>()
  const storage = { getItem: (k: string) => items.get(k) ?? null, setItem: (k: string, v: string) => { items.set(k, v) }, removeItem: (k: string) => { items.delete(k) } }
  runStore(() => storage, 'k').write({ card: 'R', configuration: CONFIG, start: START })
  assert.equal(runStore(() => storage, 'k').read()?.card, 'R')
})

test('K4 card R: once the wallet refreshed after an invalid_token, the note "wacht op een refresh" goes, also before the new issuance', () => {
  const tokenRefused: LifecycleEvent = { at: at(6), kind: 'credential_refused', provider: 'pid', profile: 'eudi', session: 's1', error: 'invalid_token' }
  const issuer = [started(1, 's1'), granted(1, 's1'), issued(1, 's1', ['k1', 'k2', 'k3']), tokenRefused, refreshed(11, 's2', 's1', 660)]
  const r = run('R', issuer, [shown(2, 'a', 'k1'), shown(3, 'b', 'k2')], at(11.5))
  assert.ok(!r.checks.some((c) => /wacht op een refresh/.test(c.note)), JSON.stringify(r.checks))
  assert.equal(r.checks[1].state, 'passed')
  assert.equal(r.checks[2].state, 'open')
})
