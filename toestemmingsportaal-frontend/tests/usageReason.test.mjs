import assert from 'node:assert/strict'
import test from 'node:test'
import { groupByOrganisation, grondslagSoortLabel, reasonNotice, serviceProviderActivityName } from '../src/data/usageReason.ts'

const activity = (organisation, role, name, id = name) => ({
  role,
  organisation,
  uri: `https://example.test/verwerkingsactiviteiten/${id}/v1`,
  id: name ? id : '',
  version: name ? 'v1' : '',
  name,
  verantwoordelijke: name ? organisation : '',
  doel: '',
  grondslag: '',
  grondslag_soort: '',
  categorieen_betrokkenen: [],
  categorieen_persoonsgegevens: [],
  ontvangers: [],
})

const use = (activities, notices = []) => ({
  used_at: '2026-12-02T10:00:00Z',
  service_provider_oin: '99999999900000000300',
  service_provider: 'Hypotheek-BV',
  source: 'Belastingdienst',
  activities,
  notices,
})

test('groups the activities per organisation in the order the register gives', () => {
  const groups = groupByOrganisation([
    activity('Hypotheek-BV', 'dienstverlener', 'Opvragen'),
    activity('Belastingdienst', 'bron', 'Ontsleuteling'),
    activity('Belastingdienst', 'bron', 'Levering'),
  ])
  assert.deepEqual(
    groups.map((g) => [g.organisation, g.role, g.activities.length]),
    [
      ['Hypotheek-BV', 'dienstverlener', 1],
      ['Belastingdienst', 'bron', 2],
    ],
  )
})

test('the line names what the service provider did', () => {
  const u = use([activity('Hypotheek-BV', 'dienstverlener', 'Opvragen'), activity('Belastingdienst', 'bron', 'Levering')])
  assert.equal(serviceProviderActivityName(u), 'Opvragen')
  assert.equal(serviceProviderActivityName(use([activity('Belastingdienst', 'bron', 'Levering')])), null)
})

test('no notice when the whole reason is there', () => {
  assert.equal(reasonNotice(use([activity('Hypotheek-BV', 'dienstverlener', 'Opvragen')])), null)
})

test('a reason that cannot be fetched keeps the use and says so', () => {
  assert.equal(
    reasonNotice(use([activity('Belastingdienst', 'bron', '')], ['activity_unavailable'])),
    'De reden van dit gebruik kan nu niet worden opgehaald.',
  )
  assert.equal(
    reasonNotice(use([activity('Belastingdienst', 'bron', 'Levering')], ['chain_incomplete'])),
    'Een deel van de reden van dit gebruik kan nu niet worden opgehaald.',
  )
})

test('an answer without activities does not break the line', () => {
  const u = { ...use([]), activities: undefined, notices: undefined }
  assert.equal(serviceProviderActivityName(u), null)
  assert.equal(reasonNotice(u), null)
})

test('names each AVG ground with its article', () => {
  assert.equal(grondslagSoortLabel('toestemming'), 'Toestemming (AVG art. 6 lid 1 sub a)')
  assert.equal(grondslagSoortLabel('wettelijke_verplichting'), 'Wettelijke verplichting (AVG art. 6 lid 1 sub c)')
  assert.equal(grondslagSoortLabel('algemeen_belang_of_openbaar_gezag'), 'Algemeen belang of openbaar gezag (AVG art. 6 lid 1 sub e)')
  assert.equal(grondslagSoortLabel('gerechtvaardigd_belang'), 'Gerechtvaardigd belang (AVG art. 6 lid 1 sub f)')
})

test('an unknown ground shows as itself, an empty one as nothing', () => {
  assert.equal(grondslagSoortLabel('iets_anders'), 'iets_anders')
  assert.equal(grondslagSoortLabel(''), '')
})
