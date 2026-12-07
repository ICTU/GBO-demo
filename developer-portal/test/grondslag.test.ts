import { test } from 'node:test'
import assert from 'node:assert/strict'
import { grondslagSoortLabel } from '../src/lib/grondslag.ts'

test('the LDV panel names each AVG ground with its article', () => {
  assert.equal(grondslagSoortLabel('toestemming'), 'Toestemming (AVG art. 6 lid 1 sub a)')
  assert.equal(grondslagSoortLabel('overeenkomst'), 'Uitvoering van een overeenkomst (AVG art. 6 lid 1 sub b)')
  assert.equal(grondslagSoortLabel('vitaal_belang'), 'Vitaal belang (AVG art. 6 lid 1 sub d)')
})

test('an unknown ground shows as itself, an empty one as nothing', () => {
  assert.equal(grondslagSoortLabel('iets_anders'), 'iets_anders')
  assert.equal(grondslagSoortLabel(''), '')
})
