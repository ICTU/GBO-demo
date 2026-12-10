import assert from 'node:assert/strict'
import { readFile, readdir } from 'node:fs/promises'
import test from 'node:test'
import {
  CONSENT_ENDED_MESSAGE,
  completeConsent,
  ConsentFlowError,
  consentEnded,
  portalAddress,
  readPortalReturn,
  restartConsent,
  startConsent,
  startFailure,
} from '../src/lib/consentFlow.ts'
import { hypotheekConsentRequest } from '../src/lib/consentRequest.ts'

const portal = 'https://toestemmingsportaal.example/toestemming/start?client_id=99999999900000000300&request_uri=urn%3Aietf%3Aparams%3Aoauth%3Arequest_uri%3Aabc'

function fakeFetch(answers) {
  const calls = []
  const fetchImpl = async (path, init) => {
    calls.push({ path, init })
    const { status = 200, body = {} } = answers.shift()
    return new Response(JSON.stringify(body), { status, headers: { 'Content-Type': 'application/json' } })
  }
  return { calls, fetchImpl }
}

test('start asks the backend to push the request and answers with the portal address', async () => {
  const { calls, fetchImpl } = fakeFetch([{ body: { redirect_to: portal } }])
  const request = { service: 'aangiftegegevens', scopes: ['bd:ib:2025', 'bd:ib:2024'], valid_until: '2027-01-01T00:00:00Z' }
  assert.equal(await startConsent(request, fetchImpl), portal)
  assert.equal(calls.length, 1)
  assert.equal(calls[0].path, '/api/consent/start')
  assert.equal(calls[0].init.method, 'POST')
  assert.equal(calls[0].init.headers['Content-Type'], 'application/json')
  assert.deepEqual(JSON.parse(calls[0].init.body), request)
})

test('a refused start or a portal address that is not http(s) is an error, not a redirect', async () => {
  const refused = fakeFetch([{ status: 400, body: { error: 'invalid_scope', reason: 'UNKNOWN_SCOPE' } }])
  await assert.rejects(startConsent({ service: 's', scopes: ['x'] }, refused.fetchImpl), (err) => {
    assert.ok(err instanceof ConsentFlowError)
    assert.equal(err.status, 400)
    assert.equal(err.code, 'invalid_scope')
    return true
  })
  for (const redirect_to of ['javascript:alert(1)', '/toestemming/start', '', undefined]) {
    const broken = fakeFetch([{ body: { redirect_to } }])
    await assert.rejects(startConsent({ service: 's', scopes: ['x'] }, broken.fetchImpl), ConsentFlowError)
  }
  assert.equal(portalAddress('http://localhost:9002/toestemming/start'), 'http://localhost:9002/toestemming/start')
})

test('a refused start carries the reason and the description of the consent portal, as they came', async () => {
  const body = {
    error: 'invalid_scope',
    reason: 'SCOPE_NOT_REGISTERED',
    error_description: 'data set "bd:ib:2024" is not registered for service "aangiftegegevens" of 99999999900000000300',
  }
  const refused = fakeFetch([{ status: 400, body }])
  const err = await startConsent({ service: 's', scopes: ['x'] }, refused.fetchImpl).catch((e) => e)
  assert.ok(err instanceof ConsentFlowError)
  assert.equal(err.reason, body.reason)
  assert.equal(err.description, body.error_description)
  assert.deepEqual(startFailure(err), {
    retry: false,
    details: { status: 400, error: body.error, reason: body.reason, description: body.error_description },
  })
})

test('a refusal has details whatever its status, and only an unavailable portal asks to try again', async () => {
  const cases = [
    { status: 502, body: { error: 'unauthorized_client', reason: 'PARTY_NOT_ACTIVE', error_description: 'not active' }, retry: false },
    { status: 502, body: { error: 'invalid_request', reason: 'RETURN_URL_NOT_REGISTERED' }, retry: false },
    { status: 400, body: { error: 'invalid_request', error_description: 'only a description' }, retry: false },
    { status: 503, body: { error: 'temporarily_unavailable', reason: 'ADMISSION_REGISTER_UNAVAILABLE' }, retry: true },
  ]
  for (const { status, body, retry } of cases) {
    const refused = fakeFetch([{ status, body }])
    const err = await startConsent({ service: 's', scopes: ['x'] }, refused.fetchImpl).catch((e) => e)
    assert.deepEqual(startFailure(err), {
      retry,
      details: { status, error: body.error, reason: body.reason ?? '', description: body.error_description ?? '' },
    })
  }
})

test('a failure without a reason or a description has no details and asks to try again', async () => {
  const cases = [
    { status: 502, body: { error: 'consent_portal_unavailable' } },
    { status: 500, body: { error: 'server_error' } },
    { status: 400, body: { reason: 42, error_description: ['not', 'text'] } },
    { status: 200, body: { redirect_to: 'javascript:alert(1)' } },
  ]
  for (const answer of cases) {
    const failed = fakeFetch([answer])
    const err = await startConsent({ service: 's', scopes: ['x'] }, failed.fetchImpl).catch((e) => e)
    assert.deepEqual(startFailure(err), { retry: true, details: null })
  }
  const offline = async () => {
    throw new TypeError('Failed to fetch')
  }
  const err = await startConsent({ service: 's', scopes: ['x'] }, offline).catch((e) => e)
  assert.deepEqual(startFailure(err), { retry: true, details: null })
  assert.deepEqual(startFailure(undefined), { retry: true, details: null })
})

test('every start shows the refusal in a closed block marked as demo-only, as text', async () => {
  const src = new URL('../src/', import.meta.url)
  const component = await readFile(new URL('components/startFailed.tsx', src), 'utf8')
  assert.match(component, /role="alert"/)
  assert.match(component, /\{failure\.retry && ' Probeer het later opnieuw\.'\}/)
  assert.match(component, /\{failure\.details && <DemoRefusalDetails details=\{failure\.details\} \/>\}/)
  assert.match(component, /<details className="hb-demo-details">\s*<summary>\s*<span className="hb-demo-tag">Alleen voor de demo<\/span>/)
  assert.doesNotMatch(component, /<details[^>]*\bopen\b/)
  assert.match(component, /Een\s+echte dienstverlener toont dit niet aan de burger/)
  for (const field of ['error', 'reason', 'error_description']) assert.match(component, new RegExp(`\\['${field}', details\\.`))

  const start = await readFile(new URL('pages/Start.tsx', src), 'utf8')
  assert.match(start, /setFailure\(startFailure\(err\)\)/)
  assert.match(start, /<StartFailed what="Het ophalen" failure=\{failure\} \/>/)
  const back = await readFile(new URL('pages/Return.tsx', src), 'utf8')
  assert.match(back, /setFailure\(startFailure\(err\)\)/)
  assert.match(back, /<StartFailed what="Opnieuw toestemming vragen" failure=\{failure\} \/>/)

  const files = await readdir(src, { recursive: true })
  for (const file of files.filter((f) => /\.tsx?$/.test(f))) {
    const source = await readFile(new URL(file, src), 'utf8')
    assert.doesNotMatch(source, /dangerouslySetInnerHTML|innerHTML/, `${file} renders a value as HTML`)
    if (file !== 'components/startFailed.tsx') {
      assert.doesNotMatch(source, /Probeer het later opnieuw/, `${file} has a start message of its own`)
    }
  }
})

test('the return carries a code or an error, with the state; nothing else counts', () => {
  assert.deepEqual(readPortalReturn('?code=c-1&state=s-1'), { code: 'c-1', state: 's-1' })
  assert.deepEqual(readPortalReturn('?error=access_denied&state=s-1'), { error: 'access_denied', state: 's-1' })
  assert.equal(readPortalReturn('?code=c-1'), null)
  assert.equal(readPortalReturn('?code=c-1&error=access_denied&state=s-1'), null)
  assert.equal(readPortalReturn('?status=ok&consent_id=c-1'), null)
  assert.equal(readPortalReturn(''), null)
})

test('complete hands the code and state to the backend, which keeps the token', async () => {
  const { calls, fetchImpl } = fakeFetch([{ body: { outcome: 'granted', consent_id: 'c-1', scopes: ['bd:ib:2025'] } }])
  assert.deepEqual(await completeConsent({ code: 'code-1', state: 's-1' }, fetchImpl), {
    outcome: 'granted',
    consent_id: 'c-1',
    scopes: ['bd:ib:2025'],
  })
  assert.equal(calls[0].path, '/api/consent/complete')
  assert.deepEqual(JSON.parse(calls[0].init.body), { code: 'code-1', state: 's-1' })

  const denied = fakeFetch([{ body: { outcome: 'denied' } }])
  assert.equal((await completeConsent({ error: 'access_denied', state: 's-1' }, denied.fetchImpl)).outcome, 'denied')
  const odd = fakeFetch([{ body: { outcome: 'something' } }])
  assert.equal((await completeConsent({ error: 'server_error', state: 's-1' }, odd.fetchImpl)).outcome, 'failed')
  const mismatch = fakeFetch([{ status: 400, body: { error: 'state_mismatch' } }])
  await assert.rejects(completeConsent({ code: 'c', state: 'other' }, mismatch.fetchImpl), ConsentFlowError)
})

test('the app keeps no consent token or code in browser storage and never sends a token', async () => {
  const src = new URL('../src/', import.meta.url)
  const files = await readdir(src, { recursive: true })
  for (const file of files.filter((f) => /\.tsx?$/.test(f))) {
    const source = await readFile(new URL(file, src), 'utf8')
    assert.doesNotMatch(source, /sessionStorage|localStorage/, `${file} uses browser storage`)
    assert.doesNotMatch(source, /consent_token|consentToken/, `${file} handles a consent token`)
  }
})

test('the return page takes the code out of the address bar and completes once', async () => {
  const source = await readFile(new URL('../src/pages/Return.tsx', import.meta.url), 'utf8')
  assert.match(source, /history\.replaceState\(window\.history\.state, '', window\.location\.pathname\)/)
  assert.match(source, /completeConsent\(back\)/)
  assert.equal([...source.matchAll(/completeConsent\(/g)].length, 1)
  assert.match(source, /completedRef\.current = true/)
})

test('an answer with consent_ended is told apart from every other answer', () => {
  assert.equal(consentEnded({ allowed: false, error: 'consent_ended', error_description: 'x' }), true)
  for (const other of [
    { allowed: false, denial_code: 'UNAVAILABLE' },
    { allowed: false, error: 'consent_portal_unavailable' },
    { allowed: true, data: {} },
    { error: 'CONSENT_ENDED' },
    null,
    undefined,
    'consent_ended',
  ]) {
    assert.equal(consentEnded(other), false, JSON.stringify(other))
  }
  assert.equal(CONSENT_ENDED_MESSAGE, 'De toestemming is beëindigd. Vraag opnieuw toestemming.')
})

test('the button next to the message starts a new consent request and goes to the portal', async () => {
  const { calls, fetchImpl } = fakeFetch([{ body: { redirect_to: portal } }])
  const visited = []
  const request = hypotheekConsentRequest(new Date('2026-11-30T12:00:00Z'))
  await restartConsent(request, fetchImpl, (url) => visited.push(url))
  assert.deepEqual(visited, [portal])
  assert.equal(calls[0].path, '/api/consent/start')
  assert.deepEqual(JSON.parse(calls[0].init.body), {
    service: 'aangiftegegevens',
    scopes: ['bd:ib:2025', 'bd:ib:2024'],
    valid_until: '2027-02-28T12:00:00.000Z',
  })

  const refused = fakeFetch([{ status: 502, body: { error: 'consent_portal_unavailable' } }])
  await assert.rejects(restartConsent(request, refused.fetchImpl, (url) => visited.push(url)), ConsentFlowError)
  assert.equal(visited.length, 1)
})

test('the return page shows the message with that button on consent_ended', async () => {
  const page = await readFile(new URL('../src/pages/Return.tsx', import.meta.url), 'utf8')
  assert.match(page, /consentEnded\(response\) \? \(\s*<ConsentEnded \/>/)
  assert.match(page, /\{CONSENT_ENDED_MESSAGE\}/)
  assert.match(page, /restartConsent\(hypotheekConsentRequest\(\)\)/)
})
