import { useCallback, useEffect, useRef, useState } from 'react'
import { changeLifecycleSetting, loadLifecycleEvents, loadLifecycleSettings, loadRPCatalog, loadRPEvents, serverNow } from '../api/devClient'
import {
  byTime, clockNote, copyOrigin, describe, describeRP, draftMethods, durationText, hasLifetimeSettings, kindLabel, nextRPEvents, originChain,
  policyBody, policyDraftOf, pollOrder, reuseFields, sessionChains, wholeNumber, REUSE_EXTRAS,
  type ConfigurationSettings, type LeftUnit, type LifecycleEvent, type LifecycleSettings, type PolicyDraft, type ProviderSettings,
  type ReuseBase, type ReuseExtra, type RPCatalog, type RPEvent,
} from '../lib/lifecycle'
import { LifetimeTable, TestClockBar } from './LifetimeSettings'
import TestRelyingPartyForm from './TestRelyingPartyForm'
import ScenarioCards from './ScenarioCards'

// The inputs as the revocation block styles them.
const inputStyle = {
  color: 'var(--fg)', background: 'var(--bg-alt)', border: '1px solid var(--border)', borderRadius: 4,
  padding: '4px 8px', fontFamily: 'monospace', width: 64,
}

const POLL_MS = 3000

// A colour per key fingerprint, so a copy is recognisable across events.
function fingerprintColour(fp: string): string {
  let h = 0
  for (const c of fp) h = (h * 31 + c.charCodeAt(0)) % 360
  return `hsl(${h} 55% 45%)`
}

function kindColour(kind: string): string {
  switch (kind) {
    case 'credential_issued': return 'var(--ok, #2a7)'
    case 'credential_refused': case 'token_refused': case 'rejected': return 'var(--danger, #d33)'
    case 'credential_deferred': case 'declined': return 'var(--warn, #c80)'
    case 'presented': return 'var(--accent, #36c)'
    default: return 'var(--mute)'
  }
}

const RP_KIND_LABELS: Record<string, string> = { presented: 'getoond', declined: 'geweigerd', rejected: 'afgewezen' }

function FingerprintChip({ fp }: { fp: string }) {
  return (
    <span className="mono" title="vingerafdruk van de sleutel van dit exemplaar"
      style={{ fontSize: 10, padding: '1px 6px', borderRadius: 10, color: '#fff', background: fingerprintColour(fp) }}>
      {fp}
    </span>
  )
}

const EXTRA_LABELS: Record<ReuseExtra, string> = {
  '': 'geen',
  'rotating-batch': 'rotating-batch (C)',
  'per-relying-party': 'per-relying-party (D)',
  'rotating-batch,per-relying-party': 'C, dan D',
  'per-relying-party,rotating-batch': 'D, dan C',
}

// A number field of the reuse policy with a short label; the accessible
// name also names the attestation type.
function PolicyNumber({ label, id, value, onChange, children }: {
  label: string; id: string; value: string; onChange: (v: string) => void; children?: React.ReactNode
}) {
  return (
    <span style={{ display: 'flex', flexDirection: 'column', fontSize: 11, color: 'var(--mute)' }}>
      {label}
      <span style={{ display: 'flex', gap: 4 }}>
        <input aria-label={`${label} ${id}`} style={inputStyle} inputMode="numeric" value={value} onChange={(e) => onChange(e.target.value)} />
        {children}
      </span>
    </span>
  )
}

// The batch settings of the own credential issuer per source and per
// attestation type, and a timeline of what wallets did with them. Hidden
// when the backend has no lifecycle routes.
export default function CredentialLifecyclePanel() {
  const [settings, setSettings] = useState<LifecycleSettings>({ enabled: false })
  const [events, setEvents] = useState<LifecycleEvent[] | { error: string }>([])
  // When the issuer's timeline was last read, by the server's clock; null
  // before the first answer and after a failed poll. The scenario cards
  // judge deadlines by it: what the timeline shows is known up to then.
  const [eventsAt, setEventsAt] = useState<Date | null>(null)
  const [batchDrafts, setBatchDrafts] = useState<Record<string, string>>({})
  const [policyDrafts, setPolicyDrafts] = useState<Record<string, PolicyDraft>>({})
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState('')
  const [live, setLive] = useState(true)
  const [rpCatalog, setRPCatalog] = useState<RPCatalog>({ enabled: false })
  const [rpEvents, setRPEvents] = useState<RPEvent[]>([])
  const [rpError, setRPError] = useState('')
  // The presentations known so far, for a poll that fails.
  const rpEventsRef = useRef<RPEvent[]>([])
  // Polls can overlap: only the answer of the latest is shown.
  const polls = useRef(pollOrder())

  const reloadSettings = useCallback(async () => {
    const loaded = await loadLifecycleSettings()
    setSettings(loaded)
    if (loaded.enabled) {
      setBatchDrafts(Object.fromEntries(loaded.providers.map((p) => [p.name, String(p.batch_size)])))
      setPolicyDrafts(Object.fromEntries(loaded.configurations.map((c) => [c.id, policyDraftOf(c)])))
    }
    return loaded.enabled
  }, [])

  const reloadEvents = useCallback(async () => {
    const poll = polls.current.start()
    const [[issuerAnswer, issuerAt], rpAnswer] = await Promise.all([
      loadLifecycleEvents().then((answer) => [answer, serverNow()] as const), loadRPEvents()])
    if (!polls.current.apply(poll)) return
    setEvents(issuerAnswer)
    setEventsAt(Array.isArray(issuerAnswer) ? issuerAt : null)
    const next = nextRPEvents(rpEventsRef.current, rpAnswer)
    rpEventsRef.current = next.events
    setRPEvents(next.events)
    setRPError(next.error)
  }, [])

  useEffect(() => {
    void reloadSettings().then(() => reloadEvents())
    void loadRPCatalog().then(setRPCatalog)
  }, [reloadSettings, reloadEvents])

  // The issuer's settings and timeline need CREDENTIAL_ISSUER_INTERNAL_URL;
  // the presentation form and its list only TEST_RP_INTERNAL_URL.
  const issuerOn = settings.enabled
  const rpOn = rpCatalog.enabled

  useEffect(() => {
    if (!(issuerOn || rpOn) || !live) return
    const timer = window.setInterval(() => void reloadEvents(), POLL_MS)
    return () => window.clearInterval(timer)
  }, [issuerOn, rpOn, live, reloadEvents])

  if (!issuerOn && !rpOn) return null

  const apply = async (key: string, label: string, change: () => Promise<string>) => {
    setBusy(key)
    const error = await change()
    setMessage(error || `${label}: opgeslagen. Geldt vanaf het volgende verzoek van een wallet.`)
    setBusy('')
    await reloadSettings()
  }

  const saveProvider = (p: ProviderSettings) => {
    const n = wholeNumber(batchDrafts[p.name] ?? '', 0)
    if (n === null) {
      setMessage(`${p.name}: vul een geheel getal in.`)
      return
    }
    void apply(`p:${p.name}`, p.name, () => changeLifecycleSetting({ provider: p.name }, { batch_size: n }))
  }

  const savePolicy = (c: ConfigurationSettings) => {
    const d = policyDrafts[c.id] ?? policyDraftOf(c)
    // No policy: the configuration has none, so this is the reset.
    if (d.base === 'none') {
      void apply(`c:${c.id}`, c.name || c.id, () => changeLifecycleSetting({ configuration: c.id }, null))
      return
    }
    const policy = policyBody(d)
    if (policy === null) {
      setMessage(`${c.name || c.id}: vul gehele getallen in.`)
      return
    }
    void apply(`c:${c.id}`, c.name || c.id, () => changeLifecycleSetting({ configuration: c.id }, { reuse_policy: policy }))
  }

  const setDraft = (id: string, patch: Partial<PolicyDraft>, c: ConfigurationSettings) =>
    setPolicyDrafts({ ...policyDrafts, [id]: { ...(policyDrafts[id] ?? policyDraftOf(c)), ...patch } })

  const chains = Array.isArray(events) ? sessionChains(events) : []
  // The VCT of each issuer configuration, from the test relying party's
  // catalog: a presentation is matched to an issuance by type, not by the
  // configuration chosen in the form.
  const vctOf = (configuration: string) =>
    rpCatalog.enabled ? rpCatalog.credentials.find((c) => c.id === configuration)?.vct : undefined

  return (
    <div className="panel">
      <div className="panel-h">
        <span className="t">
          Credential lifecycle{issuerOn ? (hasLifetimeSettings(settings.configurations) ? ' · batch size, geldigheid, refresh' : ' · batch size') : ' · presentaties'}
          {settings.enabled && (settings.clock?.offset_seconds ?? 0) > 0 && (
            <span style={{ color: 'var(--warn, #c80)', marginLeft: 8 }}>· testklok +{durationText(settings.clock!.offset_seconds)}</span>
          )}
        </span>
        <button className="mini" onClick={() => void reloadSettings().then(() => reloadEvents())} style={{ marginLeft: 'auto' }}>vernieuwen</button>
      </div>
      <div className="panel-b" style={{ display: 'flex', flexDirection: 'column', gap: 14 }}>
        {settings.enabled && (<>
        {settings.clock && <TestClockBar offset={settings.clock.offset_seconds} onChanged={reloadSettings} />}
        <div className="hint" style={{ fontSize: 12, color: 'var(--mute)' }}>
          Hoeveel exemplaren de eigen credential issuer per uitgifte geeft. Per bron publiceert de issuer
          <span className="mono"> batch_credential_issuance</span>; een attestatietype kan een eigen hergebruikbeleid krijgen
          (<span className="mono">credential_reuse_policy</span>, ETSI TS 119 472-3), dat een EUDI-wallet boven de batch size van
          de bron stelt. Het beleid heeft één basismethode die elke wallet kent: <span className="mono">once_only</span> (A) of
          {' '}<span className="mono">limited_time</span> (B, één exemplaar per verzoek). Daarvóór kunnen <span className="mono">rotating-batch</span> (C)
          en <span className="mono">per-relying-party</span> (D) staan; die zijn voor wallets optioneel, en een wallet volgt de eerste
          methode die hij kent. Het beleid staat niet op het nl-profiel. Demo-hulpmiddel:
          de issuer houdt wijzigingen in het geheugen; na een herstart gelden weer de geconfigureerde waarden.
        </div>
        {message && <div aria-live="polite" style={{ fontSize: 12 }}>{message}</div>}
        {settings.error && <div style={{ color: 'var(--danger, #d33)', fontSize: 12 }}>{settings.error}</div>}

        <table>
          <thead>
            <tr><th>Bron</th><th>Batch size</th><th>Waarde uit</th><th /></tr>
          </thead>
          <tbody>
            {settings.providers.map((p) => (
              <tr key={p.name}>
                <td className="mono">{p.name}</td>
                <td>
                  <input aria-label={`batch size ${p.name}`} style={inputStyle} inputMode="numeric"
                    value={batchDrafts[p.name] ?? ''} onChange={(e) => setBatchDrafts({ ...batchDrafts, [p.name]: e.target.value })} />
                </td>
                <td>{p.overridden ? 'ingesteld' : 'configuratie'}</td>
                <td style={{ display: 'flex', gap: 6 }}>
                  <button className="btn mini" disabled={busy !== ''} onClick={() => saveProvider(p)}>
                    {busy === `p:${p.name}` ? 'bezig…' : 'Opslaan'}
                  </button>
                  <button className="btn mini" disabled={busy !== '' || !p.overridden}
                    onClick={() => void apply(`p:${p.name}`, p.name, () => changeLifecycleSetting({ provider: p.name }, null))}>
                    Terug naar configuratie
                  </button>
                </td>
              </tr>
            ))}
          </tbody>
        </table>

        <table>
          <thead>
            <tr><th>Attestatietype</th><th>Basismethode · voorkeur ervoor</th><th>Waarden</th><th>Max. per verzoek EUDI-wallet</th><th /></tr>
          </thead>
          <tbody>
            {settings.configurations.map((c) => {
              const d = policyDrafts[c.id] ?? policyDraftOf(c)
              const need = reuseFields(draftMethods(d))
              const set = (patch: Partial<PolicyDraft>) => setDraft(c.id, patch, c)
              return (
                <tr key={c.id}>
                  <td>
                    <div>{c.name || c.id}</div>
                    <div className="mono" style={{ fontSize: 11, color: 'var(--mute)' }}>{c.id}</div>
                  </td>
                  <td>
                    <span style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                      <select aria-label={`basismethode ${c.id}`} value={d.base} style={{ ...inputStyle, width: 140 }}
                        onChange={(e) => set({ base: e.target.value as ReuseBase })}>
                        <option value="none">geen beleid</option>
                        <option value="once_only">once_only (A)</option>
                        <option value="limited_time">limited_time (B)</option>
                      </select>
                      <select aria-label={`voorkeur ${c.id}`} value={d.extra} disabled={d.base === 'none'} style={{ ...inputStyle, width: 210 }}
                        onChange={(e) => set({ extra: e.target.value as ReuseExtra })}>
                        {REUSE_EXTRAS.map((x) => <option key={x} value={x}>{EXTRA_LABELS[x]}</option>)}
                      </select>
                    </span>
                  </td>
                  <td>
                    {d.base === 'none' ? (
                      <span style={{ color: 'var(--mute)', fontSize: 12 }}>onbeperkt hergebruik · batch size van de bron</span>
                    ) : (
                      <span style={{ display: 'flex', gap: 10, alignItems: 'flex-end', flexWrap: 'wrap' }}>
                        {need.batch && <PolicyNumber label="batch size" id={c.id} value={d.batch} onChange={(v) => set({ batch: v })} />}
                        {need.unused && <PolicyNumber label="trigger ongebruikt" id={c.id} value={d.trigger} onChange={(v) => set({ trigger: v })} />}
                        {need.left && (
                          <PolicyNumber label="trigger resterende looptijd" id={c.id} value={d.left} onChange={(v) => set({ left: v })}>
                            <select aria-label={`eenheid resterende looptijd ${c.id}`} value={d.unit} style={{ ...inputStyle, width: 104 }}
                              onChange={(e) => set({ unit: e.target.value as LeftUnit })}>
                              <option value="seconden">seconden</option>
                              <option value="minuten">minuten</option>
                              <option value="uren">uren</option>
                              <option value="dagen">dagen</option>
                            </select>
                          </PolicyNumber>
                        )}
                      </span>
                    )}
                  </td>
                  <td className="mono">{c.batch_size}{c.reuse_policy ? ' (beleid)' : ' (bron)'}</td>
                  <td>
                    <button className="btn mini" disabled={busy !== ''} onClick={() => savePolicy(c)}>
                      {busy === `c:${c.id}` ? 'bezig…' : 'Opslaan'}
                    </button>
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>

        {hasLifetimeSettings(settings.configurations) && <LifetimeTable configurations={settings.configurations} onChanged={reloadSettings} />}
        {hasLifetimeSettings(settings.configurations) && (
          <ScenarioCards configurations={settings.configurations} providers={settings.providers}
            parties={rpCatalog.enabled ? rpCatalog.parties.length : 0} clockOffset={settings.clock?.offset_seconds ?? null}
            events={Array.isArray(events) ? events : []} timelineAt={eventsAt}
            presentations={rpEvents} vctOf={vctOf} onChanged={reloadSettings} />
        )}
        </>)}

        {rpCatalog.enabled && <TestRelyingPartyForm catalog={rpCatalog} events={rpEvents} />}

        {issuerOn && (<>
        <div style={{ display: 'flex', alignItems: 'center', gap: 10 }}>
          <strong style={{ fontSize: 13 }}>Tijdlijn per wallet-sessie</strong>
          <span style={{ fontSize: 12, color: 'var(--mute)' }}>laatste 50 minuten · geen attribuutwaarden</span>
          <label style={{ marginLeft: 'auto', fontSize: 12, display: 'flex', gap: 4, alignItems: 'center' }}>
            <input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> live
          </label>
        </div>
        {!Array.isArray(events) ? (
          <div style={{ color: 'var(--danger, #d33)', fontSize: 12 }}>{events.error}</div>
        ) : chains.length === 0 ? (
          <div className="empty" style={{ padding: 12 }}>Nog geen wallet-sessies. Maak een aanbod via de test-PID of de EU-wallet-QR en haal het op met een wallet.</div>
        ) : (
          chains.map((chain) => (
            <div key={chain.sessions[0]} style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 8 }}>
              <div style={{ fontSize: 12, marginBottom: 6, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
                <span className="mono">{chain.provider}/{chain.profile}</span>
                <span style={{ color: 'var(--mute)' }}>
                  sessie {chain.sessions.join(' → ')}{chain.sessions.length > 1 ? ' (refresh)' : ''}
                </span>
              </div>
              <table>
                <tbody>
                  {timelineRows(chain).map((row, i) => row.issuer ? (
                    <tr key={`${row.issuer.at}-${i}`}>
                      <td className="mono" style={{ whiteSpace: 'nowrap', width: 1 }}>{new Date(row.issuer.at).toLocaleTimeString('nl-NL')}</td>
                      <td style={{ whiteSpace: 'nowrap', width: 1, color: kindColour(row.issuer.kind), fontWeight: 600 }}>{kindLabel(row.issuer.kind)}</td>
                      <td style={{ fontSize: 12 }}>
                        {describe(row.issuer)}
                        {clockNote(row.issuer) && (
                          <span style={{ marginLeft: 6, color: 'var(--warn, #c80)' }}>· {clockNote(row.issuer)}</span>
                        )}
                        {(row.issuer.key_fingerprints ?? []).length > 0 && (
                          <div style={{ display: 'flex', gap: 4, flexWrap: 'wrap', marginTop: 4 }}>
                            {row.issuer.key_fingerprints!.map((fp) => <FingerprintChip key={fp} fp={fp} />)}
                          </div>
                        )}
                      </td>
                    </tr>
                  ) : (
                    <tr key={`${row.rp!.at}-rp-${i}`}>
                      <td className="mono" style={{ whiteSpace: 'nowrap', width: 1 }}>{new Date(row.rp!.at).toLocaleTimeString('nl-NL')}</td>
                      <td style={{ whiteSpace: 'nowrap', width: 1, color: kindColour(row.rp!.kind), fontWeight: 600 }}>{RP_KIND_LABELS[row.rp!.kind] ?? row.rp!.kind}</td>
                      <td style={{ fontSize: 12 }}>
                        {describeRP(row.rp!, copyOrigin(chains, row.rp!, vctOf))}
                        {row.rp!.key_fingerprint && <div style={{ marginTop: 4 }}><FingerprintChip fp={row.rp!.key_fingerprint} /></div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          ))
        )}
        </>)}

        {rpCatalog.enabled && (
          <>
            <strong style={{ fontSize: 13 }}>Presentaties aan de testpartijen</strong>
            {rpError && (
              <div style={{ color: 'var(--danger, #d33)', fontSize: 12 }}>
                Presentaties niet bijgewerkt: {rpError} Wat hieronder staat, is de laatst bekende stand.
              </div>
            )}
            {rpEvents.length === 0 ? (
              <div className="empty" style={{ padding: 12 }}>Nog geen presentaties. Vraag er een met het formulier hierboven.</div>
            ) : (
              <table>
                <tbody>
                  {[...rpEvents].reverse().map((e, i) => (
                    <tr key={`${e.at}-${i}`}>
                      <td className="mono" style={{ whiteSpace: 'nowrap', width: 1 }}>{new Date(e.at).toLocaleTimeString('nl-NL')}</td>
                      <td style={{ whiteSpace: 'nowrap', width: 1, color: kindColour(e.kind), fontWeight: 600 }}>{RP_KIND_LABELS[e.kind] ?? e.kind}</td>
                      <td style={{ fontSize: 12 }}>
                        {describeRP(e, copyOrigin(chains, e, vctOf))}
                        {e.key_fingerprint && <div style={{ marginTop: 4 }}><FingerprintChip fp={e.key_fingerprint} /></div>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </>
        )}
      </div>
    </div>
  )

  // The events of a chain with the presentations of its copies, by time.
  function timelineRows(chain: ReturnType<typeof sessionChains>[number]): { issuer?: LifecycleEvent; rp?: RPEvent }[] {
    const rows: { at: string; issuer?: LifecycleEvent; rp?: RPEvent }[] = chain.events.map((e) => ({ at: e.at, issuer: e }))
    for (const e of rpEvents) {
      if (e.kind === 'presented' && originChain(copyOrigin(chains, e, vctOf)) === chain) rows.push({ at: e.at, rp: e })
    }
    return rows.sort((a, b) => byTime(a.at, b.at))
  }
}
