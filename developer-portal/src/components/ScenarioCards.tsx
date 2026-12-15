import { useEffect, useState } from 'react'
import { changeLifecycleSetting, changeLifetimeSetting, changeTestClock } from '../api/devClient'
import { durationText, type ConfigurationSettings, type LifecycleEvent, type ProviderSettings, type RPEvent } from '../lib/lifecycle'
import {
  card, cardBlockers, cardChanges, cardSteps, CARDS, evaluateCard, policyText, RESTORE_STEPS, rollbackSteps,
  type CardId, type CardRun, type CheckState, type SettingStep,
} from '../lib/scenarioCards'

const STORAGE_KEY = 'gbo.scenarioCard'

const STATE_MARK: Record<CheckState['state'], { mark: string; colour: string; label: string }> = {
  open: { mark: '○', colour: 'var(--mute)', label: 'open' },
  passed: { mark: '✓', colour: 'var(--ok, #2a7)', label: 'geslaagd' },
  failed: { mark: '✗', colour: 'var(--danger, #d33)', label: 'mislukt' },
}

const selectStyle = {
  color: 'var(--fg)', background: 'var(--bg-alt)', border: '1px solid var(--border)', borderRadius: 4,
  padding: '4px 8px', fontFamily: 'monospace',
}

function savedRun(): CardRun | null {
  try {
    const raw = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? 'null') as CardRun | null
    return raw && CARDS.some((c) => c.id === raw.card) && typeof raw.configuration === 'string' && typeof raw.start === 'string' ? raw : null
  } catch {
    return null
  }
}

/** Sends the setting steps in order; '' when the issuer took all, else why not. */
async function send(configuration: string, steps: SettingStep[]): Promise<string> {
  for (const s of steps) {
    const error = s.setting === 'policy'
      ? await changeLifecycleSetting({ configuration }, s.value === null ? null : { reuse_policy: s.value })
      : await changeLifetimeSetting(configuration, s.setting, s.value)
    if (error) return error
  }
  return ''
}

// The scenario cards: a card sets the settings of one attestation type,
// lists the steps to take with a wallet and checks the timeline against
// what it expects. The run is kept in the browser, so a reload keeps it.
export default function ScenarioCards({ configurations, providers, parties, clockOffset, events, presentations, vctOf, onChanged }: {
  configurations: ConfigurationSettings[]
  providers: ProviderSettings[]
  /** How many test relying parties there are; 0 without the test relying party. */
  parties: number
  /** null when the issuer has no test clock. */
  clockOffset: number | null
  events: LifecycleEvent[]
  presentations: RPEvent[]
  vctOf: (configuration: string) => string | undefined
  onChanged: () => Promise<unknown>
}) {
  const [chosen, setChosen] = useState<CardId>('A')
  const [configuration, setConfiguration] = useState(
    () => configurations.find((c) => c.id.includes('pid'))?.id ?? configurations[0]?.id ?? '')
  const [confirming, setConfirming] = useState(false)
  const [run, setRun] = useState<CardRun | null>(savedRun)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  // Ticks each 5 seconds: card B fails once the first copy has expired.
  const [now, setNow] = useState(() => new Date())
  useEffect(() => {
    const timer = window.setInterval(() => setNow(new Date()), 5000)
    return () => window.clearInterval(timer)
  }, [])

  const keep = (r: CardRun | null) => {
    setRun(r)
    if (r) window.localStorage.setItem(STORAGE_KEY, JSON.stringify(r))
    else window.localStorage.removeItem(STORAGE_KEY)
  }

  const current = configurations.find((c) => c.id === configuration)
  const shownCard = card(run?.card ?? chosen)

  const start = async () => {
    if (!current || blockers.length) return
    setBusy(true)
    const error = await send(current.id, cardSteps(shownCard))
    // A refusal halfway: put the type back as it was, not as configured.
    const undo = error ? await send(current.id, rollbackSteps(current)) : ''
    setBusy(false)
    setConfirming(false)
    await onChanged()
    if (error) {
      setMessage(`Kaart ${shownCard.id} niet gestart: ${error}. ` +
        (undo ? `Terugzetten lukte niet (${undo}): controleer de instellingen van ${current.id} hierboven.` : 'De vorige instellingen staan er weer.'))
      return
    }
    setMessage('')
    keep({ card: shownCard.id, configuration: current.id, start: new Date().toISOString() })
  }

  const restore = async () => {
    if (!run) return
    setBusy(true)
    const error = await send(run.configuration, RESTORE_STEPS) || (clockOffset ? await changeTestClock(null) : '')
    setBusy(false)
    await onChanged()
    setMessage(error ? `Herstel niet gelukt: ${error}` : `${run.configuration}: instellingen terug naar de configuratie${clockOffset ? ', testklok naar de echte tijd' : ''}.`)
    if (!error) keep(null)
  }

  const moveClock = async (seconds: number) => {
    setBusy(true)
    const error = await changeTestClock((clockOffset ?? 0) + seconds)
    setBusy(false)
    await onChanged()
    setMessage(error ? `Testklok niet verzet: ${error}` : '')
  }

  const result = run ? evaluateCard({ run, issuer: events, presentations, vct: vctOf(run.configuration), now }) : null
  const changes = current ? cardChanges(shownCard, current) : []
  const blockers = current && !run
    ? cardBlockers(shownCard, current, providers.find((p) => p.name === current.provider)?.batch_size,
      { parties, knowsType: vctOf(current.id) !== undefined })
    : []

  return (
    <section aria-label="Scenariokaarten" style={{ border: '1px solid var(--border)', borderRadius: 6, padding: 10, fontSize: 12 }}>
      <div style={{ display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', marginBottom: 8 }}>
        <strong>Scenariokaart</strong>
        <select aria-label="kaart" style={selectStyle} value={shownCard.id} disabled={!!run || busy}
          onChange={(e) => { setChosen(e.target.value as CardId); setConfirming(false) }}>
          {CARDS.map((c) => <option key={c.id} value={c.id}>{c.id} · {c.title}</option>)}
        </select>
        <select aria-label="attestatietype van de kaart" style={selectStyle} value={run?.configuration ?? configuration} disabled={!!run || busy}
          onChange={(e) => { setConfiguration(e.target.value); setConfirming(false) }}>
          {configurations.map((c) => <option key={c.id} value={c.id}>{c.name || c.id}</option>)}
        </select>
        <span style={{ marginLeft: 'auto', display: 'flex', gap: 6 }}>
          {!run && !confirming && <button className="btn mini" disabled={busy || !current || blockers.length > 0} onClick={() => setConfirming(true)}>Start</button>}
          {run && <button className="btn mini" disabled={busy} onClick={() => void restore()}>Herstel</button>}
        </span>
      </div>

      <div style={{ color: 'var(--mute)', marginBottom: 6 }}>
        {policyText(shownCard.settings.policy)}
        {shownCard.settings.validity?.kind === 'minutes' && ` · geldig ${shownCard.settings.validity.minutes} minuten`}
        {' · refresh aan'}
      </div>

      {blockers.length > 0 && (
        <div role="status" style={{ color: 'var(--warn, #c80)', marginBottom: 6 }}>
          {blockers.map((b) => <div key={b}>{b}</div>)}
        </div>
      )}

      {confirming && !run && blockers.length === 0 && (
        <div role="alertdialog" aria-label="kaart starten" style={{ border: '1px solid var(--warn, #c80)', borderRadius: 4, padding: 8, marginBottom: 8 }}>
          {changes.length ? (
            <>
              <div>Kaart {shownCard.id} wijzigt {current?.name || configuration}, voor alle wallets op deze issuer:</div>
              <ul style={{ margin: '4px 0 6px 16px', padding: 0 }}>{changes.map((c) => <li key={c}>{c}</li>)}</ul>
            </>
          ) : <div>{current?.name || configuration} heeft de instellingen van kaart {shownCard.id} al.</div>}
          <span style={{ display: 'flex', gap: 6 }}>
            <button className="btn mini" disabled={busy} onClick={() => void start()}>Bevestig en start</button>
            <button className="btn mini" disabled={busy} onClick={() => setConfirming(false)}>Annuleer</button>
          </span>
        </div>
      )}

      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: 12 }}>
        <div>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Stappen</div>
          <ol style={{ margin: 0, paddingLeft: 18 }}>
            {shownCard.steps.map((s, i) => <li key={`${shownCard.id}-${i}`}>{s}</li>)}
          </ol>
          {run && shownCard.clockStep && (
            clockOffset === null
              ? <div style={{ color: 'var(--warn, #c80)', marginTop: 6 }}>Deze issuer heeft geen testklok: wacht de 10 minuten in echte tijd.</div>
              : <button className="btn mini" style={{ marginTop: 6 }} disabled={busy} onClick={() => void moveClock(shownCard.clockStep!)}>
                  Testklok {durationText(shownCard.clockStep)} vooruit
                </button>
          )}
        </div>
        <div>
          <div style={{ fontWeight: 600, marginBottom: 4 }}>Verwacht op de tijdlijn</div>
          <ul style={{ margin: 0, paddingLeft: 0, listStyle: 'none' }}>
            {shownCard.checks.map((label, i) => {
              const check = result?.checks[i]
              const look = STATE_MARK[check?.state ?? 'open']
              return (
                <li key={label} style={{ display: 'flex', gap: 6, marginBottom: 2 }}>
                  <span aria-label={run ? look.label : 'nog niet gestart'} style={{ color: look.colour, width: 12 }}>{run ? look.mark : '·'}</span>
                  <span>
                    {label}
                    {check?.note && <span style={{ color: check.state === 'failed' ? look.colour : 'var(--mute)' }}> — {check.note}</span>}
                  </span>
                </li>
              )
            })}
          </ul>
          {run && <div style={{ color: 'var(--mute)', marginTop: 6 }}>
            Gestart {new Date(run.start).toLocaleTimeString('nl-NL')} op {run.configuration}. Telt: de wallet van de eerste uitgifte daarna, zijn refreshes en de exemplaren die hij toonde.
            {result?.method && <> De wallet koos <span className="mono">{result.method}</span>.</>}
          </div>}
        </div>
      </div>
      {message && <div aria-live="polite" style={{ marginTop: 6 }}>{message}</div>}
    </section>
  )
}
