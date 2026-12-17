import { useCallback, useEffect, useState } from 'react'
import { loadRevocationOffers, loadStatusLists, revokeEntry, revokeOffer } from '../api/devClient'
import {
  OFFERS_CHANGED, confirmRevocation, entryFrom, offerLists, revokedSummary,
  type RevocationOffers, type StatusListView } from '../lib/revocation'

// Revocation of what the portal had the own credential issuer offer, a
// single status list entry, and the public status lists of those offers.
// Hidden when the backend has no revocation routes.
export default function RevocationPanel() {
  const [offers, setOffers] = useState<RevocationOffers>({ enabled: false })
  const [lists, setLists] = useState<StatusListView[] | { error: string }>([])
  const [busy, setBusy] = useState('')
  const [message, setMessage] = useState('')
  const [entry, setEntry] = useState({ provider: 'test-pid', list: 'pid', index: '' })
  const [showAll, setShowAll] = useState(false)
  const [drawer, setDrawer] = useState<'' | 'lists' | 'entry'>('')

  const reload = useCallback(async () => {
    const loaded = await loadRevocationOffers()
    setOffers(loaded)
    if (loaded.enabled) setLists(await loadStatusLists())
  }, [])

  useEffect(() => {
    void reload()
    const onChange = () => void reload()
    window.addEventListener(OFFERS_CHANGED, onChange)
    return () => window.removeEventListener(OFFERS_CHANGED, onChange)
  }, [reload])

  if (!offers.enabled) return null

  const revoke = async (reference: string) => {
    const offer = offers.offers.find((o) => o.reference === reference)
    if (!offer || !window.confirm(confirmRevocation(offer))) return
    setBusy(reference)
    const outcome = await revokeOffer(reference)
    setMessage('error' in outcome ? outcome.error : `${outcome.offer.label}: ${revokedSummary(outcome.offer)}.`)
    setBusy('')
    await reload()
  }

  const revokeOne = async () => {
    const parsed = entryFrom(entry.provider, entry.list, entry.index)
    if ('error' in parsed) {
      setMessage(parsed.error)
      return
    }
    if (!window.confirm(`Plek ${parsed.index} van ${parsed.provider}/${parsed.list} intrekken?\n\nIntrekken is definitief en niet terug te draaien. Andere kopieën uit dezelfde uitgifte blijven geldig.`)) return
    setBusy('entry')
    const error = await revokeEntry(parsed.provider, parsed.list, parsed.index)
    setMessage(error || `Plek ${parsed.index} van ${parsed.provider}/${parsed.list} is ingetrokken.`)
    setBusy('')
    await reload()
  }

  const sorted = offers.error ? [] : [...offers.offers].sort((a, b) => Date.parse(b.offered_at) - Date.parse(a.offered_at))
  const shown = showAll ? sorted : sorted.slice(0, SHOWN)
  const toggle = (d: 'lists' | 'entry') => setDrawer(drawer === d ? '' : d)

  return (
    <div className="panel">
      <div className="panel-h">
        <span className="t">Intrekken · status lists</span>
        <button className="mini" onClick={() => void reload()} style={{ marginLeft: 'auto' }}>vernieuwen</button>
      </div>
      <div className="panel-b">
        <p className="pr-lead">
          Aanbiedingen van dit portal. Intrekken treft alle exemplaren van de uitgifte en is definitief. Demo: iedereen
          die het portal bereikt kan intrekken; in het echt doet alleen de aanbieder dat. Het portal onthoudt de
          aanbiedingen tot het herstart.
        </p>
        {message && <div aria-live="polite" className="lc-note" style={{ margin: '0 0 10px' }}>{message}</div>}

        {offers.error ? (
          <div className="lc-err">{offers.error}</div>
        ) : sorted.length === 0 ? (
          <div className="empty" style={{ padding: 12 }}>Nog geen aanbiedingen met kenmerk. Maak er een via de test-PID of de EU-wallet-QR.</div>
        ) : (
          <table className="pr-table">
            <thead>
              <tr><th>Aanbod</th><th>Lijst</th><th>Kenmerk</th><th>Status</th><th><span className="sr-only">Actie</span></th></tr>
            </thead>
            <tbody>
              {shown.map((o) => (
                <tr key={o.reference}>
                  <td>{o.label}<span className="pr-sub">{time(o.offered_at, true)} · bsn {o.bsn}</span></td>
                  <td className="mono">{offerLists(o)}</td>
                  <td><div className="pr-ref" title={o.reference}>{o.reference}</div></td>
                  <td>
                    {o.revoked_at ? (
                      <>
                        <span className="pr-gone">ingetrokken {time(o.revoked_at)}</span>
                        <span className="pr-sub" style={{ fontFamily: 'inherit' }}>
                          {o.revoked_entries === 0
                            ? 'nog niet opgehaald; er wordt niets meer uitgegeven'
                            : `${o.revoked_entries} ${o.revoked_entries === 1 ? 'plek' : 'plekken'}`}
                        </span>
                      </>
                    ) : (
                      <span className="pr-ok">geldig</span>
                    )}
                  </td>
                  <td style={{ textAlign: 'right' }}>
                    {!o.revoked_at && (
                      <button className="mini danger" onClick={() => void revoke(o.reference)} disabled={busy !== ''}>
                        {busy === o.reference ? 'bezig…' : 'Intrekken'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}

        <div className="pr-foot">
          {sorted.length > SHOWN && (
            <button className="ghost" onClick={() => setShowAll(!showAll)}>
              {showAll ? `toon de nieuwste ${SHOWN}` : `toon alle ${sorted.length}`}
            </button>
          )}
          {'error' in lists ? (
            <span className="lc-fail">{lists.error}</span>
          ) : lists.length === 0 ? (
            <span>Nog geen status lists: die verschijnen bij de eerste aanbieding.</span>
          ) : (
            lists.map((l) => (
              <span key={l.uri}>
                Lijst <span className="mono">{l.provider}/{l.list}</span>
                {l.error ? <span className="lc-fail">: {l.error}</span> : (
                  <> · {l.revoked.length} van {l.size} plekken ingetrokken · ttl {l.ttl ?? '–'} s · verloopt {l.exp ? time(l.exp) : '–'}</>
                )}
              </span>
            ))
          )}
          <span className="lc-row" style={{ marginLeft: 'auto' }}>
            {!('error' in lists) && lists.length > 0 && (
              <button className="mini" aria-expanded={drawer === 'lists'} onClick={() => toggle('lists')}>Lijstdetails</button>
            )}
            <button className="mini" aria-expanded={drawer === 'entry'} onClick={() => toggle('entry')}>Losse plek intrekken</button>
          </span>
        </div>

        {drawer === 'lists' && !('error' in lists) && (
          <div className="pr-drawer">
            {lists.map((l) => (
              <div key={l.uri} className="pr-list">
                <div className="mono">{l.uri}</div>
                {!l.error && (
                  <>
                    <div className="lc-mute">
                      publiek, gedecodeerd, niet geverifieerd · {l.bits} bit per plek · iat {l.iat ? time(l.iat, true) : '–'} ·
                      exp {l.exp ? time(l.exp, true) : '–'} · {l.offers} aanbieding(en) van dit portal
                    </div>
                    {l.revoked.length > 0 && (
                      <div className="mono" style={{ wordBreak: 'break-word' }}>ingetrokken: {l.revoked.join(', ')}</div>
                    )}
                  </>
                )}
              </div>
            ))}
          </div>
        )}

        {drawer === 'entry' && (
          <div className="pr-drawer">
            <div className="lc-row">
              <label htmlFor="revoke-provider">aanbieder</label>
              <input id="revoke-provider" className="lc-sel mono" style={{ width: 130 }} value={entry.provider}
                onChange={(e) => setEntry({ ...entry, provider: e.target.value })} />
              <label htmlFor="revoke-list">lijst</label>
              <input id="revoke-list" className="lc-sel mono" style={{ width: 110 }} value={entry.list}
                onChange={(e) => setEntry({ ...entry, list: e.target.value })} />
              <label htmlFor="revoke-index">plek</label>
              <input id="revoke-index" className="lc-sel mono" style={{ width: 80 }} inputMode="numeric" value={entry.index}
                onChange={(e) => setEntry({ ...entry, index: e.target.value })} />
              <button className="mini danger" onClick={() => void revokeOne()} disabled={busy !== ''}>
                {busy === 'entry' ? 'bezig…' : 'Intrekken'}
              </button>
            </div>
            <div className="lc-mute" style={{ marginTop: 6 }}>Alleen deze plek; andere exemplaren van dezelfde uitgifte blijven geldig.</div>
          </div>
        )}
      </div>
    </div>
  )
}

// The newest offers shown before "toon alle".
const SHOWN = 3

const time = (at: string, seconds = false) =>
  new Date(at).toLocaleTimeString('nl-NL', seconds ? undefined : { hour: '2-digit', minute: '2-digit' })
