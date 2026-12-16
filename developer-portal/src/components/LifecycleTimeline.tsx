import { useEffect, useState } from 'react'
import {
  byTime, clockNote, copyOrigin, describe, describeRP, kindLabel, sessionChains, type LifecycleEvent, type RPEvent, type SessionChain,
} from '../lib/lifecycle'
import { chainPresentations, chainsOfType, chainSummary, unplacedPresentations } from '../lib/lifecycleView'

// A colour per key fingerprint, so a copy is recognisable across events.
function fingerprintColour(fp: string): string {
  let h = 0
  for (const c of fp) h = (h * 31 + c.charCodeAt(0)) % 360
  return `hsl(${h} 55% 45%)`
}

function kindClass(kind: string): string {
  switch (kind) {
    case 'credential_issued': return 'iss'
    case 'credential_refused': case 'token_refused': case 'rejected': return 'bad'
    case 'credential_deferred': case 'declined': return 'warn'
    case 'presented': return 'show'
    default: return 'mute'
  }
}

const RP_KIND_LABELS: Record<string, string> = { presented: 'getoond', declined: 'geweigerd', rejected: 'afgewezen' }

function FingerprintChip({ fp }: { fp: string }) {
  return <span className="lc-fp mono" title="vingerafdruk van de sleutel van dit exemplaar" style={{ background: fingerprintColour(fp) }}>{fp}</span>
}

const time = (at: string) => new Date(at).toLocaleTimeString('nl-NL')

type Row = { at: string; issuer?: LifecycleEvent; rp?: RPEvent }

function Rows({ rows, chains, vctOf }: { rows: Row[]; chains: SessionChain[]; vctOf: (c: string) => string | undefined }) {
  return (
    <>
      {rows.map((row, i) => row.issuer ? (
        <div className="lc-ev" key={`${row.at}-${i}`}>
          <span className="t">{time(row.issuer.at)}</span>
          <span className={`k ${kindClass(row.issuer.kind)}`}>{kindLabel(row.issuer.kind)}</span>
          <span className="d">
            {describe(row.issuer)}
            {clockNote(row.issuer) && <span className="lc-warn-t"> · {clockNote(row.issuer)}</span>}
            {(row.issuer.key_fingerprints ?? []).length > 0 && (
              <span className="lc-fps">{row.issuer.key_fingerprints!.map((fp) => <FingerprintChip key={fp} fp={fp} />)}</span>
            )}
          </span>
        </div>
      ) : (
        <div className="lc-ev" key={`${row.at}-rp-${i}`}>
          <span className="t">{time(row.rp!.at)}</span>
          <span className={`k ${kindClass(row.rp!.kind)}`}>{RP_KIND_LABELS[row.rp!.kind] ?? row.rp!.kind}</span>
          <span className="d">
            {describeRP(row.rp!, copyOrigin(chains, row.rp!, vctOf))}
            {row.rp!.key_fingerprint && <span className="lc-fps"><FingerprintChip fp={row.rp!.key_fingerprint} /></span>}
          </span>
        </div>
      ))}
    </>
  )
}

// What happened, per wallet session: the issuer's events and the
// presentations of the copies it issued, by time. Only the sessions of the
// chosen type, unless all are asked for. The latest session is open, the
// others folded; presentations no issuance in the timeline explains
// (declined, rejected, or of a copy whose issuance is gone) are a group of
// their own.
export default function LifecycleTimeline({ events, presentations, presentationsError, configuration, vctOf, followed }: {
  events: LifecycleEvent[] | { error: string } | null
  presentations: RPEvent[]
  presentationsError: string
  /** The type the block shows; null when it shows no type. */
  configuration: string | null
  vctOf: (configuration: string) => string | undefined
  /** The session a running test card follows: kept open. */
  followed?: string
}) {
  const [allTypes, setAllTypes] = useState(false)
  // Sessions folded or opened by hand, by their first session.
  const [toggled, setToggled] = useState<Set<string>>(new Set())
  useEffect(() => { setToggled(new Set()) }, [configuration, allTypes])

  const all = Array.isArray(events) ? sessionChains(events) : []
  const chains = chainsOfType(all, allTypes ? null : configuration)
  const unplaced = unplacedPresentations(all, presentations, vctOf, allTypes ? null : configuration)
  const openByDefault = (c: SessionChain, i: number) => (followed ? c.sessions.includes(followed) : i === 0)
  const isOpen = (key: string, byDefault: boolean) => byDefault !== toggled.has(key)
  const toggle = (key: string) => setToggled((t) => { const n = new Set(t); if (n.has(key)) n.delete(key); else n.add(key); return n })

  const rowsOf = (chain: SessionChain): Row[] => [
    ...chain.events.map((e) => ({ at: e.at, issuer: e })),
    ...chainPresentations(chain, all, presentations, vctOf).map((e) => ({ at: e.at, rp: e })),
  ].sort((a, b) => byTime(a.at, b.at))

  return (
    <div className="lc-timeline">
      {configuration && (
        <div className="seg lc-tl-filter" role="group" aria-label="welke sessies">
          <button className={allTypes ? 'seg-btn' : 'seg-btn on'} aria-pressed={!allTypes} onClick={() => setAllTypes(false)}>dit type</button>
          <button className={allTypes ? 'seg-btn on' : 'seg-btn'} aria-pressed={allTypes} onClick={() => setAllTypes(true)}>alle types</button>
        </div>
      )}
      {events && !Array.isArray(events) && <div className="lc-err">{events.error}</div>}
      {presentationsError && <div className="lc-err">Presentaties niet bijgewerkt: {presentationsError} Hieronder de laatst bekende stand.</div>}
      {Array.isArray(events) && chains.length === 0 && unplaced.length === 0 && (
        <div className="lc-empty">Nog niets in de laatste 50 minuten{allTypes || !configuration ? '' : ' voor dit type'}. Haal het credential op met een wallet.</div>
      )}
      {chains.map((chain, i) => {
        const key = chain.sessions[0]
        const open = isOpen(key, openByDefault(chain, i))
        const shown = chainPresentations(chain, all, presentations, vctOf).length
        return (
          <div key={key} className={open ? 'lc-sess open' : 'lc-sess'}>
            <button className="lc-sess-h" aria-expanded={open} onClick={() => toggle(key)}>
              <span className="mono">{chain.provider}/{chain.profile}</span>
              <span className="mono lc-mute">sessie {chain.sessions.map((s) => s.slice(0, 8)).join(' → ')}</span>
              <span className="lc-mute">{chainSummary(chain, shown)}</span>
              {followed && chain.sessions.includes(followed) && <span className="lc-tag">testkaart</span>}
              <span className="lc-chev" aria-hidden="true">{open ? '▾' : '▸'}</span>
            </button>
            {open && <div className="lc-sess-b"><Rows rows={rowsOf(chain)} chains={all} vctOf={vctOf} /></div>}
          </div>
        )
      })}
      {unplaced.length > 0 && (() => {
        const open = isOpen('unplaced', false)
        const count = (kind: string) => unplaced.filter((e) => e.kind === kind).length
        const parts = [count('presented') && `${count('presented')} getoond`, count('declined') && `${count('declined')} geweigerd`,
          count('rejected') && `${count('rejected')} afgewezen`].filter(Boolean)
        return (
          <div className={open ? 'lc-sess open' : 'lc-sess'}>
            <button className="lc-sess-h" aria-expanded={open} onClick={() => toggle('unplaced')}>
              <span>Presentaties zonder uitgifte in de tijdlijn</span>
              <span className="lc-mute">{parts.join(' · ')}</span>
              <span className="lc-chev" aria-hidden="true">{open ? '▾' : '▸'}</span>
            </button>
            {open && <div className="lc-sess-b"><Rows rows={unplaced.map((e) => ({ at: e.at, rp: e }))} chains={all} vctOf={vctOf} /></div>}
          </div>
        )
      })()}
    </div>
  )
}
