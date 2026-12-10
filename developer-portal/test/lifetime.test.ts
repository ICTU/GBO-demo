import { test } from 'node:test'
import assert from 'node:assert/strict'
import {
  clockNote, durationText, hasLifetimeSettings, lifecycleSettingsFrom, refreshBody, refreshText, validityBody, validityText,
} from '../src/lib/lifecycle.ts'

// #733: validity and refresh per attestation type, and the test clock.

test('P1: the settings carry the test clock', () => {
  const body = { providers: [], configurations: [], clock: { offset_seconds: 7200 } }
  const loaded = lifecycleSettingsFrom(200, body)
  assert.equal(loaded.enabled && loaded.clock?.offset_seconds, 7200)
})

test('L1: an older issuer gives no clock and no validity or refresh, so the portal shows neither', () => {
  const configuration = { id: 'income-2024', provider: 'bd', name: '', reuse_policy: null, batch_size: 4, overridden: false }
  const older = lifecycleSettingsFrom(200, { providers: [], configurations: [configuration] })
  assert.ok(older.enabled)
  assert.equal(older.clock, null)
  assert.equal(hasLifetimeSettings(older.configurations), false)
  const newer = { ...configuration, validity: { kind: 'days', days: 365 }, validity_overridden: false, refresh: { enabled: true, lifetime_seconds: 60 }, refresh_overridden: false }
  const loaded = lifecycleSettingsFrom(200, { providers: [], configurations: [newer], clock: { offset_seconds: 0 } })
  assert.ok(loaded.enabled)
  assert.equal(hasLifetimeSettings(loaded.configurations), true)
  // One type without them is enough to leave the table out.
  assert.equal(hasLifetimeSettings([...loaded.configurations, ...older.configurations]), false)
})

test('durations read as days, hours and minutes', () => {
  assert.equal(durationText(0), '0 minuten')
  assert.equal(durationText(60), '1 minuut')
  assert.equal(durationText(90 * 60), '1 uur 30 minuten')
  assert.equal(durationText(2 * 3600), '2 uur')
  assert.equal(durationText(30 * 86400), '30 dagen')
  assert.equal(durationText(86400 + 3 * 3600), '1 dag 3 uur')
  assert.equal(durationText(45), '45 seconden')
})

test('P1: a validity says how long and whether it has a status reference', () => {
  assert.equal(validityText({ kind: 'days', days: 365 }), '365 dagen · met status')
  assert.equal(validityText({ kind: 'days', days: 1 }), '1 dag · met status')
  assert.equal(validityText({ kind: 'short' }), '24 uur · zonder status')
  assert.equal(validityText({ kind: 'minutes', minutes: 15 }), '15 minuten · zonder status (demo)')
})

test('P1: a refresh says whether it is on and for how long', () => {
  assert.equal(refreshText({ enabled: true, lifetime_seconds: 30 * 86400 }), 'aan · 30 dagen')
  assert.equal(refreshText({ enabled: false }), 'uit')
})

test('the validity form gives the body the issuer takes, or null', () => {
  assert.deepEqual(validityBody('days', '30'), { kind: 'days', days: 30 })
  assert.deepEqual(validityBody('minutes', '15'), { kind: 'minutes', minutes: 15 })
  assert.deepEqual(validityBody('short', ''), { kind: 'short' })
  assert.equal(validityBody('days', ''), null)
  assert.equal(validityBody('minutes', '2.5'), null)
  // The issuer decides the bounds; the form only asks for a whole number.
  assert.deepEqual(validityBody('minutes', '0'), { kind: 'minutes', minutes: 0 })
})

test('the refresh form gives the lifetime in seconds, or null', () => {
  assert.deepEqual(refreshBody(true, '2', 'uren'), { enabled: true, lifetime_seconds: 7200 })
  assert.deepEqual(refreshBody(true, '30', 'dagen'), { enabled: true, lifetime_seconds: 30 * 86400 })
  assert.deepEqual(refreshBody(true, '10', 'minuten'), { enabled: true, lifetime_seconds: 600 })
  assert.deepEqual(refreshBody(false, '', 'uren'), { enabled: false })
  assert.equal(refreshBody(true, '', 'uren'), null)
})

test('P2: an event under a moved clock says so; the real time stays the time shown', () => {
  assert.equal(clockNote({ at: '2026-12-09T12:00:00Z', kind: 'token_refused', provider: 'p', profile: 'eudi', session: 's', clock_offset_seconds: 7200 }),
    'testklok +2 uur')
  assert.equal(clockNote({ at: '2026-12-09T12:00:00Z', kind: 'token_refused', provider: 'p', profile: 'eudi', session: 's' }), '')
})
