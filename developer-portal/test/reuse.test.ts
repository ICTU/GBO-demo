import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  lifecycleSettingsFrom, policyBody, policyDraftOf, reusePolicyFrom, type ConfigurationSettings, type PolicyDraft, type ReusePolicy,
} from '../src/lib/lifecycle.ts'

// #733: the other reuse methods. The form sends only the fields the chosen
// methods need, the base method last; the issuer validates the rest.

const draft = (patch: Partial<PolicyDraft>): PolicyDraft =>
  ({ base: 'once_only', extra: '', batch: '4', trigger: '1', left: '1', unit: 'uren', ...patch })

test('H1: once_only sends a batch size and a trigger on unused', () => {
  assert.deepEqual(policyBody(draft({})), { methods: ['once_only'], batch_size: 4, reissue_trigger_unused: 1 })
})

test('H2: limited_time sends only the trigger on lifetime left, in seconds', () => {
  assert.deepEqual(policyBody(draft({ base: 'limited_time', left: '2' })),
    { methods: ['limited_time'], reissue_trigger_lifetime_left: 7200 })
})

test('H3, H4: the preferred methods come before the base method, with all fields they need', () => {
  assert.deepEqual(policyBody(draft({ extra: 'rotating-batch', left: '60', unit: 'minuten' })),
    { methods: ['rotating-batch', 'once_only'], batch_size: 4, reissue_trigger_unused: 1, reissue_trigger_lifetime_left: 3600 })
  assert.deepEqual(policyBody(draft({ base: 'limited_time', extra: 'per-relying-party,rotating-batch', left: '1', unit: 'dagen' })),
    { methods: ['per-relying-party', 'rotating-batch', 'limited_time'], batch_size: 4, reissue_trigger_unused: 1, reissue_trigger_lifetime_left: 86400 })
})

test('a needed number that is not whole stops the form; an unneeded one does not count', () => {
  assert.equal(policyBody(draft({ base: 'limited_time', left: '1.5' })), null)
  assert.equal(policyBody(draft({ extra: 'per-relying-party', trigger: '' })), null)
  assert.deepEqual(policyBody(draft({ base: 'limited_time', batch: 'x', trigger: 'y', left: '3' })),
    { methods: ['limited_time'], reissue_trigger_lifetime_left: 10800 })
})

test('no policy sends nothing: the type gets the configuration back', () => {
  assert.equal(policyBody(draft({ base: 'none', extra: 'rotating-batch' })), null)
})

test('the form shows the policy in force, the lifetime left in the largest whole unit', () => {
  const of = (reuse_policy: ReusePolicy | null) => policyDraftOf({ reuse_policy } as ConfigurationSettings)
  assert.deepEqual(of({ methods: ['per-relying-party', 'rotating-batch', 'once_only'], batch_size: 5, reissue_trigger_unused: 2, reissue_trigger_lifetime_left: 7200 }),
    { base: 'once_only', extra: 'per-relying-party,rotating-batch', batch: '5', trigger: '2', left: '2', unit: 'uren' })
  assert.deepEqual(of({ methods: ['limited_time'], reissue_trigger_lifetime_left: 172800 }),
    { base: 'limited_time', extra: '', batch: '3', trigger: '1', left: '2', unit: 'dagen' })
  assert.equal(of(null).base, 'none')
})

test('a lifetime left in seconds comes back exactly, and is saved unchanged', () => {
  const d = policyDraftOf({ reuse_policy: { methods: ['limited_time'], reissue_trigger_lifetime_left: 90 } } as ConfigurationSettings)
  assert.deepEqual([d.left, d.unit], ['90', 'seconden'])
  assert.deepEqual(policyBody(d), { methods: ['limited_time'], reissue_trigger_lifetime_left: 90 })
  assert.deepEqual(policyBody(draft({ base: 'limited_time', left: '45', unit: 'seconden' })), { methods: ['limited_time'], reissue_trigger_lifetime_left: 45 })
})

test('an issuer from before the other methods sends one method; the portal reads it as a list of one', () => {
  const older = { id: 'income-2024', provider: 'bd', name: '', batch_size: 3, overridden: true,
    reuse_policy: { method: 'once_only', batch_size: 3, reissue_trigger_unused: 1 } }
  const loaded = lifecycleSettingsFrom(200, { providers: [], configurations: [older] })
  assert.ok(loaded.enabled)
  const c = loaded.configurations[0]
  assert.deepEqual(c.reuse_policy, { methods: ['once_only'], batch_size: 3, reissue_trigger_unused: 1 })
  assert.deepEqual(policyDraftOf(c), { base: 'once_only', extra: '', batch: '3', trigger: '1', left: '1', unit: 'uren' })
})

test('a policy shape the portal does not know reads as no policy instead of breaking the panel', () => {
  assert.equal(reusePolicyFrom({ details: ['once_only'] }), null)
  assert.equal(reusePolicyFrom({ methods: [1] }), null)
  assert.equal(reusePolicyFrom(null), null)
})
