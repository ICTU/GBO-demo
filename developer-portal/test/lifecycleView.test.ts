import { test } from 'node:test'
import assert from 'node:assert/strict'
import { lifetimeDraftOf, policyDraftOf, sessionChains, type ConfigurationSettings, type LifecycleEvent, type RPEvent } from '../src/lib/lifecycle.ts'
import {
  chainsOfType, chainSummary, chainTypes, saveSteps, unplacedPresentations, type SettingsDraft,
} from '../src/lib/lifecycleView.ts'

// The credential lifecycle block per attestation type: one save of a
// type's settings, and the timeline of a type.

const PROVIDER = { name: 'test-pid', batch_size: 4, overridden: false }

const configured: ConfigurationSettings = {
  id: 'pid', provider: 'test-pid', name: 'PID', reuse_policy: null, batch_size: 4, overridden: false,
  validity: { kind: 'days', days: 365 }, validity_overridden: false,
  refresh: { enabled: true, lifetime_seconds: 30 * 86400 }, refresh_overridden: false,
}

const withPolicy: ConfigurationSettings = {
  ...configured, overridden: true, batch_size: 3,
  reuse_policy: { methods: ['limited_time'], reissue_trigger_lifetime_left: 1500 },
}

const draftOf = (c: ConfigurationSettings): SettingsDraft => ({ batch: '4', policy: policyDraftOf(c), lifetime: lifetimeDraftOf(c) })
const settings = (r: ReturnType<typeof saveSteps>) => ('steps' in r ? r.steps.map((s) => s.setting) : r.error)

test('S1 nothing changed: nothing is sent', () => {
  assert.deepEqual(saveSteps(configured, PROVIDER, draftOf(configured)), { steps: [] })
  assert.deepEqual(saveSteps(withPolicy, PROVIDER, draftOf(withPolicy)), { steps: [] })
})

test('S2 only refresh changed: only refresh is sent', () => {
  const d = draftOf(configured)
  const r = saveSteps(configured, PROVIDER, { ...d, lifetime: { ...d.lifetime, refresh: false } })
  assert.deepEqual(r, { steps: [{ setting: 'refresh', value: { enabled: false } }] })
})

test('S3 a new validity on a type with a policy: policy off, validity, the same policy again', () => {
  const d = draftOf(withPolicy)
  const r = saveSteps(withPolicy, PROVIDER, { ...d, lifetime: { ...d.lifetime, kind: 'minutes', amount: '30' } })
  assert.deepEqual(r, { steps: [
    { setting: 'policy', value: null },
    { setting: 'validity', value: { kind: 'minutes', minutes: 30 } },
    { setting: 'policy', value: withPolicy.reuse_policy },
  ] })
})

test('S4 a new validity and a new policy: policy off, validity, the new policy', () => {
  const d = draftOf(withPolicy)
  const r = saveSteps(withPolicy, PROVIDER, {
    ...d, policy: { ...d.policy, base: 'once_only', batch: '3', trigger: '1' }, lifetime: { ...d.lifetime, kind: 'minutes', amount: '30' },
  })
  assert.deepEqual(r, { steps: [
    { setting: 'policy', value: null },
    { setting: 'validity', value: { kind: 'minutes', minutes: 30 } },
    { setting: 'policy', value: { methods: ['once_only'], batch_size: 3, reissue_trigger_unused: 1 } },
  ] })
})

test('S5 a new validity without a policy: only the validity', () => {
  const d = draftOf(configured)
  assert.deepEqual(settings(saveSteps(configured, PROVIDER, { ...d, lifetime: { ...d.lifetime, kind: 'short' } })), ['validity'])
})

test('S6 a new batch size of the source goes first', () => {
  const d = draftOf(configured)
  const r = saveSteps(configured, PROVIDER, { ...d, batch: '5', lifetime: { ...d.lifetime, refresh: false } })
  assert.deepEqual(settings(r), ['batch', 'refresh'])
  assert.deepEqual('steps' in r && r.steps[0], { setting: 'batch', value: 5 })
})

test('S7 "geen beleid" switches the policy off', () => {
  const d = draftOf(withPolicy)
  assert.deepEqual(saveSteps(withPolicy, PROVIDER, { ...d, policy: { ...d.policy, base: 'none' } }), { steps: [{ setting: 'policy', value: null }] })
})

test('S8 a number that is not whole: a message, and nothing is sent', () => {
  const d = draftOf(withPolicy)
  for (const bad of [
    { ...d, batch: 'vier' },
    { ...d, policy: { ...d.policy, left: '2.5' } },
    { ...d, lifetime: { ...d.lifetime, amount: '' } },
    { ...d, lifetime: { ...d.lifetime, lifetime: 'x' } },
  ]) {
    const r = saveSteps(withPolicy, PROVIDER, bad)
    assert.ok('error' in r, JSON.stringify(bad))
  }
})

/* ── Timeline per type ────────────────────────────────────────────────── */

const T0 = '2026-12-15T10:00:00Z'
const at = (minutes: number) => new Date(Date.parse(T0) + minutes * 60_000).toISOString()
const ev = (minute: number, kind: string, session: string, extra: Partial<LifecycleEvent> = {}): LifecycleEvent =>
  ({ at: at(minute), kind, provider: 'p', profile: 'eudi', session, ...extra })
const rp = (minute: number, kind: string, extra: Partial<RPEvent> = {}): RPEvent => ({
  at: at(minute), kind, session: `rp-${minute}`, relying_party: 'a', relying_party_name: 'GBO testpartij A',
  configuration: 'pid', vct: 'urn:pid', claims: ['bsn'], ...extra,
})
const VCTS: Record<string, string> = { pid: 'urn:pid', ib: 'urn:ib' }
const vctOf = (c: string) => VCTS[c]

const events = [
  ev(1, 'session_started', 'offer', { configurations: ['pid'] }),
  ev(2, 'session_started', 'issued', { configurations: ['ib'] }),
  ev(3, 'credential_issued', 'issued', { configuration: 'pid', credentials: 2, key_fingerprints: ['k1', 'k2'] }),
  ev(4, 'session_started', 'refused', { configurations: ['ib'] }),
  ev(5, 'credential_refused', 'refused', { configuration: 'pid', error: 'invalid_proof' }),
  ev(6, 'session_started', 'other', { configurations: ['ib'] }),
]

test('T1 a session is about a type its offer names, or that it was issued or refused', () => {
  const chains = sessionChains(events)
  const of = (c: string) => chainsOfType(chains, c).map((x) => x.sessions[0]).sort()
  assert.deepEqual(of('pid'), ['issued', 'offer', 'refused'])
  assert.deepEqual(of('ib'), ['issued', 'other', 'refused'])
  assert.deepEqual([...chainTypes(chains.find((c) => c.sessions[0] === 'issued')!)].sort(), ['ib', 'pid'])
})

test('T2 all types: every session', () => {
  assert.equal(chainsOfType(sessionChains(events), null).length, 4)
})

test('T3 without an issuance in the timeline: declined, rejected, or a copy with no (unambiguous) issuance, of the type by VCT', () => {
  const chains = sessionChains(events)
  const presentations = [
    rp(7, 'presented', { key_fingerprint: 'k1' }),
    rp(8, 'presented', { key_fingerprint: 'gone' }),
    rp(9, 'declined'),
    rp(10, 'rejected', { error: 'invalid_presentation' }),
    rp(11, 'declined', { configuration: 'ib', vct: 'urn:ib' }),
    // Another configuration of the same VCT is the same type.
    rp(12, 'rejected', { configuration: 'pid-2', vct: 'urn:pid' }),
  ]
  const kinds = (c: string | null) => unplacedPresentations(chains, presentations, vctOf, c).map((e) => `${e.kind}@${e.at.slice(14, 16)}`)
  assert.deepEqual(kinds('pid'), ['rejected@12', 'rejected@10', 'declined@09', 'presented@08'])
  assert.deepEqual(kinds('ib'), ['declined@11'])
  assert.equal(kinds(null).length, 5)
  // A key in two issuances of the type is ambiguous: not placed.
  const twice = sessionChains([...events, ev(13, 'credential_issued', 'again', { configuration: 'pid', credentials: 1, key_fingerprints: ['k1'] })])
  assert.ok(unplacedPresentations(twice, [rp(14, 'presented', { key_fingerprint: 'k1' })], vctOf, 'pid').length === 1)
})

test('T3 an mdoc presentation is of the type of its doctype, not of the SD-JWT VC of the same attestation', () => {
  const chains = sessionChains(events)
  const types: Record<string, string> = { pid: 'urn:pid', 'pid-mdoc': 'mso_mdoc:eu.pid' }
  const declined = rp(13, 'declined', { configuration: 'pid-mdoc-2', format: 'mso_mdoc', vct: undefined, doctype: 'eu.pid' })
  const of = (c: string) => unplacedPresentations(chains, [declined], (x) => types[x], c).length
  assert.equal(of('pid-mdoc'), 1)
  assert.equal(of('pid'), 0)
})

test('T4 a session in one line: time, the session it continues, copies, presentations, refusals', () => {
  const chain = sessionChains([
    ev(1, 'token_issued', 's2', { previous_session: 's1abcdefgh', grant_type: 'refresh_token' }),
    ev(2, 'credential_issued', 's2', { configuration: 'pid', credentials: 3, key_fingerprints: ['a', 'b', 'c'] }),
    ev(3, 'credential_refused', 's2', { configuration: 'pid', error: 'invalid_nonce' }),
  ])[0]
  const time = new Date(at(1)).toLocaleTimeString('nl-NL', { hour: '2-digit', minute: '2-digit' })
  assert.equal(chainSummary(chain, 2), `${time} · refresh van s1abcdef · 3 exemplaren · 2 keer getoond · 1 geweigerd`)
  const one = sessionChains([ev(1, 'credential_issued', 'x', { configuration: 'pid', credentials: 1, key_fingerprints: ['a'] })])[0]
  assert.equal(chainSummary(one, 0), `${new Date(at(1)).toLocaleTimeString('nl-NL', { hour: '2-digit', minute: '2-digit' })} · 1 exemplaar`)
})
