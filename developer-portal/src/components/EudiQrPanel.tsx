import { useEffect, useState } from 'react'
import { QRCodeSVG } from 'qrcode.react'
import {
  adapterPathFor,
  loadIssuerLinks,
  ownIssuerConfigured,
  walletLinksFor,
  type IssuanceOffer,
  type IssuerLinks,
} from '../eudi'
import { createAttestationOffer, loadRevocationOffers } from '../api/devClient'
import { OFFERS_CHANGED, type AttestationOffer } from '../lib/revocation'

type Wallet = 'nl' | 'eu'

type Props = {
  usecaseKey: string
  offers: IssuanceOffer[]
  onCancel: () => void
  // Playground toggle: tells App that a curl is running so the watch-mode
  // callback doesn't jump to the result-panel (which would hide the user's
  // own response).
  onPlaygroundToggle?: (active: boolean) => void
}

// Show the wallet link of an offer as QR + a same-device link: the own
// credential issuer's when it is configured, else one assembled here.
// Supports both same-device (open on this phone) and cross-device (scan
// with another device) — mirrors what demo-issuer's <nl-wallet-button>
// would render, but without a tab-switch.
//
// There is deliberately no link to the demo-issuer's own QR page: that
// service is not in docker-compose, and its usecase keys never gained the
// year suffix (let alone akte_van_overlijden), so the link 404'd.
export default function EudiQrPanel({ usecaseKey, offers, onCancel, onPlaygroundToggle }: Props) {
  const offer = offers.find((candidate) => candidate.key === usecaseKey)
  const [bsn, setBsn] = useState('999991772')
  const [busy, setBusy] = useState(false)
  const [response, setResponse] = useState<string | null>(null)
  const [error, setError] = useState<string | null>(null)
  const [issuerLinks, setIssuerLinks] = useState<IssuerLinks | null>(null)
  const [chosenWallet, setChosenWallet] = useState<Wallet>('nl')
  // An offer with a reference, which the revocation block can revoke; only
  // when the backend makes revocable offers.
  const [revocable, setRevocable] = useState(false)
  const [referenceBsn, setReferenceBsn] = useState('999991772')
  const [referenceBusy, setReferenceBusy] = useState(false)
  const [referenceOffer, setReferenceOffer] = useState<AttestationOffer | null>(null)

  useEffect(() => {
    let active = true
    void loadIssuerLinks().then((links) => {
      if (active) setIssuerLinks(links)
    })
    void loadRevocationOffers().then((loaded) => {
      if (active) setRevocable(loaded.enabled)
    })
    return () => {
      active = false
    }
  }, [])

  if (!offer) return null

  // euLogin is the same offer with a login instead of PID disclosure
  // (authorization code flow), when the issuer offers it.
  const links = walletLinksFor(offer, issuerLinks ?? new Map())
  const loading = ownIssuerConfigured && issuerLinks === null
  // Only an offer with a link for both wallets gives a choice.
  const wallet: Wallet = links.eu && (chosenWallet === 'eu' || !links.nl) ? 'eu' : 'nl'
  const crossDeviceUl = wallet === 'eu' ? links.eu : links.nl
  const sameDeviceUl = wallet === 'eu' ? links.eu : links.nlSameDevice

  const makeReferenceOffer = async () => {
    // The issuer asks the source while it makes the offer; that run must not
    // swap this panel for the result panel, or the QR is gone before the
    // wallet scans it. The same flag keeps the panel for the playground.
    onPlaygroundToggle?.(true)
    setReferenceBusy(true)
    setReferenceOffer(null)
    const made = await createAttestationOffer(offer.source_id, offer.key, referenceBsn)
    setReferenceOffer(made)
    setReferenceBusy(false)
    if ('reference' in made) window.dispatchEvent(new Event(OFFERS_CHANGED))
  }

  const runCurl = async () => {
    setBusy(true); setError(null); setResponse(null)
    onPlaygroundToggle?.(true)
    try {
      const res = await fetch(adapterPathFor(offer), {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify([{
          attestations: [{
            attestation_type: offer.attestation_type,
            attributes: { bsn },
          }],
          id: 'dev-portal-playground',
        }]),
      })
      const text = await res.text()
      try {
        setResponse(JSON.stringify(JSON.parse(text), null, 2))
      } catch {
        setResponse(text)
      }
      if (!res.ok) setError(`HTTP ${res.status}`)
    } catch (e) {
      setError((e as Error).message)
    } finally {
      setBusy(false)
      // playgroundActive stays on until the user clicks 'cancel' — the
      // flag keeps the QR-panel open (gate in App.tsx) so the response
      // stays visible. Late spans are safe: the watch-callback only
      // updates the arch-strip, not the result-panel.
    }
  }

  return (
    <div className="panel">
      <div className="panel-h">
        <span className="t">
          <span className="n">3.3</span>Wallet-QR · wacht op scan
        </span>
        <button className="mini" onClick={onCancel} style={{ marginLeft: 'auto' }}>
          annuleren
        </button>
      </div>
      <div className="panel-b" style={{ display: 'flex', flexDirection: 'column', gap: 12, alignItems: 'center' }}>
        {links.nl && links.eu && (
          <>
            <div className="seg" role="group" aria-label="Kies met welke wallet je scant">
              {(['nl', 'eu'] as const).map((w) => (
                <button
                  key={w}
                  type="button"
                  className={`seg-btn${wallet === w ? ' on' : ''}`}
                  aria-pressed={wallet === w}
                  onClick={() => setChosenWallet(w)}
                >
                  {w === 'nl' ? 'NL Wallet' : 'EU-wallet'}
                </button>
              ))}
            </div>
          </>
        )}
        {!crossDeviceUl ? (
          <div className="empty" style={{ padding: 20, textAlign: 'center' }} aria-live="polite">
            {loading ? (
              'De wallet-link wordt opgehaald…'
            ) : ownIssuerConfigured ? (
              <>
                De eigen uitgever geeft geen link voor deze verklaring. Start hem
                met <code className="mono">make credential-issuer-up</code> en kijk of de verklaring in de actieve
                bronrelease zit.
              </>
            ) : (
              <>
                <b>EUDI_PUBLIC_URL</b> is niet gezet — kan QR niet samenstellen.
                Zet 'm in <code className="mono">.env</code> en herstart de compose.
              </>
            )}
          </div>
        ) : (
          <>
            <QRCodeSVG value={crossDeviceUl} size={220} bgColor="#ffffff" fgColor="#000000" includeMargin />
            <div style={{ fontSize: 12, color: 'var(--mute)', textAlign: 'center' }} aria-live="polite">
              {wallet === 'eu'
                ? 'Scan met de GBO-testbuild van de EUDI-referentiewallet van de Europese Commissie; alleen die build vertrouwt de GBO-ontwikkelcertificaten. Deel de BSN uit je test-PID; kent de bron die niet, dan opent de wallet een pagina "Geen gegevens gevonden".'
                : ownIssuerConfigured
                  ? 'Scan met de NL Wallet. Deel de BSN uit je PID; kent de bron die niet, dan meldt de wallet dat er niets toe te voegen is.'
                  : 'Scan met TestFlight-wallet (cross-device). PID-disclosure met een BSN die de bron kent — anders 404 aan het eind.'}
            </div>
            <div style={{ display: 'flex', gap: 10, flexWrap: 'wrap', justifyContent: 'center' }}>
              <a className="btn mini" href={sameDeviceUl} target="_blank" rel="noopener noreferrer">
                same-device link
              </a>
            </div>
            {wallet === 'eu' && links.euLogin && (
              <div style={{
                width: '100%', marginTop: 8, paddingTop: 12, borderTop: '1px solid var(--border)',
                display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'center',
              }}>
                <div style={{ fontSize: 13, fontWeight: 600 }}>Met inloggen in plaats van PID delen</div>
                <QRCodeSVG value={links.euLogin} size={220} bgColor="#ffffff" fgColor="#000000" includeMargin />
                <div style={{ fontSize: 12, color: 'var(--mute)', textAlign: 'center' }}>
                  De wallet opent een inlogpagina van GBO (DigiD-mock of NL Wallet); daarna haalt de bron de gegevens op.
                </div>
                <a className="btn mini" href={links.euLogin} target="_blank" rel="noopener noreferrer">
                  same-device link
                </a>
              </div>
            )}

            {wallet === 'eu' && revocable && (
              <div style={{
                width: '100%', marginTop: 8, paddingTop: 12, borderTop: '1px solid var(--border)',
                display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'center',
              }}>
                <div style={{ fontSize: 13, fontWeight: 600 }}>Aanbod met kenmerk (om in te trekken)</div>
                <div style={{ fontSize: 12, color: 'var(--mute)', textAlign: 'center' }}>
                  Een aanbod voor het BSN van een testpersoon, zonder PID te delen of in te loggen. Het krijgt een kenmerk,
                  zodat je de uitgifte in het blok Intrekken kunt intrekken.
                </div>
                <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                  <label htmlFor="reference-bsn" style={{ fontSize: 12 }}>BSN</label>
                  <input
                    id="reference-bsn"
                    className="input mono"
                    style={{
                      maxWidth: 140, color: 'var(--fg)', background: 'var(--bg-alt)',
                      border: '1px solid var(--border)', borderRadius: 4, padding: '4px 8px', fontFamily: 'monospace',
                    }}
                    value={referenceBsn}
                    onChange={(e) => { setReferenceBsn(e.target.value); setReferenceOffer(null) }}
                  />
                  <button className="btn mini" onClick={() => void makeReferenceOffer()} disabled={referenceBusy || !referenceBsn}>
                    {referenceBusy ? 'bezig…' : 'Maak QR met kenmerk'}
                  </button>
                </div>
                <div aria-live="polite" style={{ display: 'flex', flexDirection: 'column', gap: 8, alignItems: 'center' }}>
                  {referenceOffer && 'error' in referenceOffer && (
                    <div style={{ color: 'var(--danger, #d33)', fontSize: 12 }}>{referenceOffer.error}</div>
                  )}
                  {referenceOffer && 'link' in referenceOffer && (
                    <>
                      <QRCodeSVG value={referenceOffer.link} size={220} bgColor="#ffffff" fgColor="#000000" includeMargin />
                      <div style={{ fontSize: 12, color: 'var(--mute)', textAlign: 'center' }}>
                        5 minuten geldig, eenmalig. Kenmerk <code className="mono">{referenceOffer.reference}</code>.
                      </div>
                      <a className="btn mini" href={referenceOffer.link}>same-device link</a>
                    </>
                  )}
                </div>
              </div>
            )}

            {/* Mini-playground: bypass the wallet, curl the adapter
                directly — shows the raw attestation-response that would
                otherwise only go to the wallet. Handy for demo or
                debugging without a phone. */}
            <div style={{
              width: '100%', marginTop: 16, paddingTop: 12,
              borderTop: '1px solid var(--border)',
            }}>
              <div style={{ fontSize: 12, color: 'var(--mute)', marginBottom: 8 }}>
                Of test zonder wallet — direct curl naar adapter:
              </div>
              <div style={{ display: 'flex', gap: 8, alignItems: 'center' }}>
                <label style={{ fontSize: 12 }}>BSN</label>
                <input
                  className="input mono"
                  style={{
                    flex: 1, maxWidth: 180,
                    color: 'var(--fg)', background: 'var(--bg-alt)',
                    border: '1px solid var(--border)', borderRadius: 4,
                    padding: '4px 8px', fontFamily: 'monospace',
                  }}
                  value={bsn}
                  onChange={(e) => setBsn(e.target.value)}
                  placeholder="999991772"
                />
                <button className="btn mini" onClick={runCurl} disabled={busy}>
                  {busy ? 'bezig…' : 'verstuur'}
                </button>
              </div>
              {error && (
                <div style={{ color: 'var(--danger, #d33)', fontSize: 12, marginTop: 6 }}>
                  {error}
                </div>
              )}
              {response && (
                <pre style={{
                  marginTop: 8, padding: 10, background: 'var(--bg-alt)',
                  border: '1px solid var(--border)', borderRadius: 4,
                  maxHeight: 300, overflow: 'auto', fontSize: 11,
                }}>
                  {response}
                </pre>
              )}
            </div>
          </>
        )}
      </div>
    </div>
  )
}
