import { useEffect, useState } from 'react'
import { QRCodeSVG } from 'qrcode.react'
import { createTestPidOffer, loadTestPersons } from '../api/devClient'
import { personLabel, type TestPersons, type TestPidOffer } from '../lib/testPid'
import { OFFERS_CHANGED } from '../lib/revocation'

// A test PID for the EUDI reference wallet, which has no PID the demo
// trusts. EU-wallet only: the NL Wallet takes its PID from its own
// pre-production issuer. Hidden when the backend has no test PID routes.
export default function TestPidPanel() {
  const [persons, setPersons] = useState<TestPersons>({ enabled: false })
  const [bsn, setBsn] = useState('')
  const [busy, setBusy] = useState(false)
  const [offer, setOffer] = useState<TestPidOffer | null>(null)

  useEffect(() => {
    let active = true
    void loadTestPersons().then((loaded) => {
      if (!active) return
      setPersons(loaded)
      if (loaded.enabled && loaded.persons.length > 0) setBsn(loaded.persons[0].bsn)
    })
    return () => {
      active = false
    }
  }, [])

  if (!persons.enabled) return null

  const makeOffer = async () => {
    setBusy(true)
    setOffer(null)
    const made = await createTestPidOffer(bsn)
    setOffer(made)
    setBusy(false)
    if ('reference' in made) window.dispatchEvent(new Event(OFFERS_CHANGED))
  }

  return (
    <div className="panel">
      <div className="panel-h">
        <span className="t">Test-PID · EU-wallet</span>
      </div>
      <div className="panel-b">
        <p className="pr-lead">
          Een PID van een BRP-mockpersoon voor de GBO-testbuild van de EUDI-referentiewallet, om daarna een product
          op te halen of in te loggen. Niet voor de NL Wallet.
        </p>
        {persons.error ? (
          <div className="lc-err">{persons.error}</div>
        ) : (
          <div className="lc-row">
            <label className="sr-only" htmlFor="test-pid-person">Testpersoon</label>
            <select
              id="test-pid-person"
              className="lc-sel mono pr-person"
              value={bsn}
              onChange={(e) => {
                setBsn(e.target.value)
                setOffer(null)
              }}
            >
              {persons.persons.map((person) => (
                <option key={person.bsn} value={person.bsn}>{personLabel(person)}</option>
              ))}
            </select>
            <button className="mini pri" onClick={makeOffer} disabled={busy || !bsn}>
              {busy ? 'bezig…' : offer && 'link' in offer ? 'Nieuwe QR' : 'Maak QR'}
            </button>
          </div>
        )}
        <div aria-live="polite">
          {offer && 'error' in offer && <div className="lc-err">{offer.error}</div>}
          {offer && 'link' in offer && (
            <div className="pr-qr">
              <QRCodeSVG value={offer.link} size={150} bgColor="#ffffff" fgColor="#000000" includeMargin />
              <div className="lc-mute">
                <div>Scan met de EUDI-referentiewallet. De QR is 5 minuten geldig en eenmalig te gebruiken.</div>
                <a className="mini" href={offer.link} style={{ display: 'inline-block', margin: '8px 0' }}>same-device link</a>
                {offer.reference && (
                  <div>
                    Kenmerk <code className="mono">{offer.reference}</code>: hierop trekt de issuer deze uitgifte in.
                  </div>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  )
}
