import { useEffect, useState } from 'react'
import { QRCodeSVG } from 'qrcode.react'
import { createTestPidOffer, loadTestPersons, requestPresentation } from '../api/devClient'
import { answerText, claimText, requestState, type RPEvent, type RPRequest } from '../lib/lifecycle'
import { personLabel, type TestPersons, type TestPidOffer } from '../lib/testPid'
import { OFFERS_CHANGED } from '../lib/revocation'

/** The source of the test PID: its offers come from the test PID routes. */
export const TEST_PID_PROVIDER = 'test-pid'

/** A QR with a same-device link and the command that opens it in an iOS simulator. */
export function QrBlock({ link, lines }: { link: string; lines: React.ReactNode[] }) {
  return (
    <div className="lc-qr">
      <QRCodeSVG value={link} size={150} bgColor="#ffffff" fgColor="#000000" includeMargin />
      <div className="lc-qr-t">
        <a href={link}>Openen in de wallet op dit apparaat</a>
        {lines.map((l, i) => <span key={i}>{l}</span>)}
        <code className="mono">xcrun simctl openurl booted '{link}'</code>
      </div>
    </div>
  )
}

// An offer of the attestation type for a wallet. The portal makes offers
// itself for the test PID only; any other type comes from its source and
// takes the EUDI request at the top of the page. With a configuration the
// offer has only that type, as a test card that follows one type needs.
export function OfferQr({ provider, label, configuration }: { provider: string; label: string; configuration?: string }) {
  const [persons, setPersons] = useState<TestPersons>({ enabled: false })
  const [bsn, setBsn] = useState('')
  const [busy, setBusy] = useState(false)
  const [offer, setOffer] = useState<TestPidOffer | null>(null)
  const testPid = provider === TEST_PID_PROVIDER

  useEffect(() => {
    if (!testPid) return
    let active = true
    void loadTestPersons().then((loaded) => {
      if (!active) return
      setPersons(loaded)
      if (loaded.enabled && loaded.persons.length > 0) setBsn(loaded.persons[0].bsn)
    })
    return () => { active = false }
  }, [testPid])

  if (!testPid || !persons.enabled) {
    return <div className="lc-note">Haal {label} op via het EUDI-verzoek bovenaan de pagina.</div>
  }
  if (persons.error) return <div className="lc-err">{persons.error}</div>

  const make = async () => {
    setBusy(true)
    setOffer(null)
    const made = await createTestPidOffer(bsn, configuration)
    setOffer(made)
    setBusy(false)
    if ('reference' in made) window.dispatchEvent(new Event(OFFERS_CHANGED))
  }

  return (
    <div className="lc-qr-wrap">
      <div className="lc-row">
        <label className="sr-only" htmlFor="lc-person">testpersoon</label>
        <select id="lc-person" className="lc-sel" value={bsn} onChange={(e) => { setBsn(e.target.value); setOffer(null) }}>
          {persons.persons.map((p) => <option key={p.bsn} value={p.bsn}>{personLabel(p)}</option>)}
        </select>
        <button className="mini pri" disabled={busy || !bsn} onClick={() => void make()}>{busy ? 'bezig…' : offer && 'link' in offer ? 'Nieuwe QR' : 'Maak QR'}</button>
      </div>
      <div aria-live="polite">
        {offer && 'error' in offer && <div className="lc-err">{offer.error}</div>}
        {offer && 'link' in offer && <QrBlock link={offer.link} lines={['Scan met de EUDI-referentiewallet. 5 minuten geldig, één keer te gebruiken.']} />}
      </div>
    </div>
  )
}

// A presentation request of a test relying party. The request is answered
// once; then the timeline shows what the wallet did.
export function PresentQr({ party, partyName, credential, format, claims, events, label, autoStart }: {
  /** Ask for a presentation at once, as a step's button already did. */
  autoStart?: boolean
  party: string
  partyName: string
  credential: string
  /** The format of the credential, so an mdoc's claims show as elements. */
  format?: string
  claims: string[][]
  events: RPEvent[]
  label?: string
}) {
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState<RPRequest | null>(null)
  // Ticks each second, so an open request turns expired on time.
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    if (!result || !('link' in result)) return
    const timer = window.setInterval(() => setNow(new Date()), 1000)
    return () => window.clearInterval(timer)
  }, [result])
  // Another party, type or claims: the request shown is not for them.
  const key = `${party}|${credential}|${JSON.stringify(claims)}`
  useEffect(() => { setResult(null) }, [key])
  // Shown by a step's button: ask once, when shown.
  useEffect(() => { if (autoStart) void ask() }, [])

  const ask = async () => {
    setBusy(true)
    setResult(await requestPresentation(party, credential, claims))
    setBusy(false)
  }

  const state = result && 'link' in result ? requestState(result, events, now) : null
  return (
    <div className="lc-qr-wrap">
      <button className="mini pri" disabled={busy || claims.length === 0} onClick={() => void ask()}>
        {busy ? 'bezig…' : label ?? `QR voor ${partyName}`}
      </button>
      <div aria-live="polite">
        {result && 'error' in result && <div className="lc-err">{result.error}</div>}
        {state?.state === 'answered' && (
          <div className="lc-note">Beantwoord: {answerText(state.event)}. Een verzoek geldt één keer.</div>
        )}
        {state?.state === 'expired' && <div className="lc-note">Verlopen zonder antwoord. Vraag een nieuwe.</div>}
        {state?.state === 'open' && result && 'link' in result && (
          <QrBlock link={result.link} lines={[`${partyName} vraagt ${claims.map((c) => claimText(c, format)).join(', ')}.`,
            `Geldig tot ${new Date(result.expires_at).toLocaleTimeString('nl-NL')}.`]} />
        )}
      </div>
    </div>
  )
}
