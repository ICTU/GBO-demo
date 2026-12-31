import { useEffect, useState } from 'react'
import { claimLabel, claimName, claimText, formatText, type RPCatalog, type RPEvent } from '../lib/lifecycle'
import { OfferQr, PresentQr } from './WalletQr'

type Catalog = Extract<RPCatalog, { enabled: true }>

// Testing by hand, for the type the block shows: fetch it with a wallet,
// and have a test relying party ask for it. A fictional party asks for an
// attestation of the issuer; the timeline shows which copy the wallet
// showed, to whom and with which status. The party keeps no claim values.
export default function TestRelyingPartyForm({ catalog, events, configuration, provider, label }: {
  catalog: Catalog | null
  events: RPEvent[]
  configuration: string
  /** The source of the type; null without the issuer's settings. */
  provider: string | null
  label: string
}) {
  const [party, setParty] = useState(catalog?.parties[0]?.id ?? '')
  const cred = catalog?.credentials.find((c) => c.id === configuration)
  const [chosen, setChosen] = useState<string[]>([])

  // Another type: ask for its first claim.
  useEffect(() => {
    setChosen(cred?.claims[0] ? [claimLabel(cred.claims[0])] : [])
  }, [cred])

  const toggle = (l: string) => setChosen(chosen.includes(l) ? chosen.filter((c) => c !== l) : [...chosen, l])
  const claims = cred ? cred.claims.filter((p) => chosen.includes(claimLabel(p))) : []
  const partyName = catalog?.parties.find((p) => p.id === party)?.name ?? party

  return (
    <div className="lc-self">
      <div className="lc-note">
        Kaart: <b>{label}</b>{cred?.format && ` · formaat ${formatText(cred.format)}`}. Een andere kaart kies je bovenaan dit blok.
      </div>
      {provider !== null && (
        <div className="lc-self-part">
          <div className="lc-sub">Ophalen</div>
          <OfferQr key={configuration} provider={provider} label={label} configuration={configuration} />
        </div>
      )}
      {catalog && (
        <div className="lc-self-part">
          <div className="lc-sub">Tonen aan een testpartij</div>
          {catalog.error && <div className="lc-err">{catalog.error}</div>}
          {!cred ? (
            <div className="lc-note">De testpartijen zijn niet geregistreerd voor {label}.</div>
          ) : (<>
            <div className="lc-row">
              <label className="sr-only" htmlFor="rp-party">testpartij</label>
              <select id="rp-party" className="lc-sel" value={party} onChange={(e) => setParty(e.target.value)}>
                {catalog.parties.map((p) => <option key={p.id} value={p.id}>{p.name}</option>)}
              </select>
            </div>
            <div className="lc-claims" role="group" aria-label="claims">
              {cred.claims.map((p) => {
                const l = claimLabel(p)
                const name = claimName(cred, p)
                return (
                  <button key={l} className={chosen.includes(l) ? 'lc-claim on' : 'lc-claim'} aria-pressed={chosen.includes(l)} onClick={() => toggle(l)}>
                    {name && <><span className="lc-claim-name">{name}</span>{' '}</>}{claimText(p, cred.format)}
                  </button>
                )
              })}
            </div>
            <PresentQr party={party} partyName={partyName} credential={cred.id} format={cred.format} claims={claims} events={events} label="Presentatie-QR" />
          </>)}
        </div>
      )}
    </div>
  )
}
