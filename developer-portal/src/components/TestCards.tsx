import { useEffect, useState } from 'react'
import { changeLifecycleSetting, changeLifetimeSetting, changeTestClock, loadLifecycleSettings, serverNow } from '../api/devClient'
import { durationText, type ConfigurationSettings, type LifecycleEvent, type ProviderSettings, type RPEvent, type RPParty } from '../lib/lifecycle'
import {
  card, cardBlockers, cardChanges, cardProgress, cardSteps, CARDS, evaluateCard, nextLast, policyText, RESTORE_STEPS, rollbackSteps,
  type CardId, type CardRun, type CardStep, type CheckState, type SettingStep,
} from '../lib/testCards'
import { OfferQr, PresentQr } from './WalletQr'

const STORAGE_KEY = 'gbo.testCard'

const STATE_MARK: Record<CheckState['state'], { mark: string; label: string }> = {
  open: { mark: '○', label: 'open' },
  passed: { mark: '✓', label: 'geslaagd' },
  failed: { mark: '✗', label: 'mislukt' },
}

function savedRun(): CardRun | null {
  try {
    const raw = JSON.parse(window.localStorage.getItem(STORAGE_KEY) ?? 'null') as CardRun | null
    if (!raw || !CARDS.some((c) => c.id === raw.card) || typeof raw.configuration !== 'string' || typeof raw.start !== 'string') return null
    return {
      card: raw.card, configuration: raw.configuration, start: raw.start,
      starting: raw.starting === true || undefined,
      restoring: typeof raw.restoring === 'string' ? raw.restoring : undefined,
      root: typeof raw.root === 'string' ? raw.root : undefined,
      skip: Array.isArray(raw.skip) ? raw.skip.filter((x) => typeof x === 'string') : undefined,
      last: raw.last && Array.isArray(raw.last.checks) && typeof raw.last.method === 'string' ? raw.last : undefined,
    }
  } catch {
    return null
  }
}

/** How long Herstel waits for another tab that is setting or resetting the
    card's settings, or for one that was reloaded halfway. */
const SETTING_WAIT_MS = 20_000

const time = (at: string) => new Date(at).toLocaleTimeString('nl-NL')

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

// The test cards: a card sets the settings of one attestation type,
// lists the steps to take with a wallet and checks the timeline against
// what it expects. The type is the one the block shows; a run on another
// type is shown with the way there. The run is kept in the browser, so a
// reload keeps it.
export default function TestCards({ configuration, configurations, providers, parties, claims, clockOffset, events, timelineAt,
  presentations, vctOf, onChanged, onPickType, onRun }: {
  /** The attestation type the block shows. */
  configuration: string
  configurations: ConfigurationSettings[]
  providers: ProviderSettings[]
  /** The test relying parties; none without the test relying party. */
  parties: RPParty[]
  /** The claims a step asks a party for. */
  claims: string[][]
  /** null when the issuer has no test clock. */
  clockOffset: number | null
  events: LifecycleEvent[]
  /** When events was read, by the server's clock: the card judges by that
      moment. null before the first answer and after a failed poll. */
  timelineAt: Date | null
  presentations: RPEvent[]
  vctOf: (configuration: string) => string | undefined
  onChanged: () => Promise<unknown>
  onPickType: (configuration: string) => void
  /** The run kept in the browser, whenever it changes. */
  onRun: (run: CardRun | null) => void
}) {
  const [chosen, setChosen] = useState<CardId>('A')
  // The step whose QR code is open.
  const [openStep, setOpenStep] = useState<number | null>(null)
  const [confirming, setConfirming] = useState(false)
  const [run, setRun] = useState<CardRun | null>(savedRun)
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)
  // The card judges by the moment the timeline was read, not by the clock:
  // a deadline passes only in a timeline read after it.
  const timeline = timelineAt !== null
  const now = timelineAt ?? serverNow()

  const keep = (r: CardRun | null) => {
    setRun(r)
    if (r) window.localStorage.setItem(STORAGE_KEY, JSON.stringify(r))
    else window.localStorage.removeItem(STORAGE_KEY)
  }

  useEffect(() => { onRun(run) }, [run, onRun])
  // A new run, or none: no step's QR code stays open.
  useEffect(() => { setOpenStep(null) }, [run?.start])

  // Another tab of the portal starts, follows or ends a run: follow it.
  useEffect(() => {
    const follow = (e: StorageEvent) => { if (e.key === STORAGE_KEY) setRun(savedRun()) }
    window.addEventListener('storage', follow)
    return () => window.removeEventListener('storage', follow)
  }, [])

  const current = configurations.find((c) => c.id === configuration)
  const shownCard = card(run?.card ?? chosen)

  // Every action keeps the buttons busy until the settings are read back,
  // so a second click never works from the values before the first.
  const act = async (work: () => Promise<void>) => {
    setBusy(true)
    try {
      await work()
    } finally {
      await onChanged()
      setBusy(false)
    }
  }

  // Start reads the settings again before it shows what it changes, and
  // again before it changes them: another tab may have changed them since.
  const openConfirm = () => void act(async () => { setConfirming(true) })

  const start = () => void act(async () => {
    if (savedRun()) {
      setRun(savedRun())
      setMessage('In een ander tabblad loopt al een kaart.')
      setConfirming(false)
      return
    }
    const fresh = await loadLifecycleSettings()
    const type = fresh.enabled ? fresh.configurations.find((c) => c.id === configuration) : undefined
    if (!fresh.enabled || !type) {
      setMessage('De instellingen van de issuer konden niet gelezen worden; kaart niet gestart.')
      setConfirming(false)
      return
    }
    if (savedRun()) {
      setRun(savedRun())
      setMessage('In een ander tabblad is net een kaart gestart.')
      setConfirming(false)
      return
    }
    const blocked = cardBlockers(shownCard, type, fresh.providers.find((p) => p.name === type.provider)?.batch_size,
      { parties: parties.length, knowsType: vctOf(type.id) !== undefined })
    if (blocked.length) {
      setMessage(blocked.join(' '))
      setConfirming(false)
      return
    }
    // What was confirmed is what the dialog showed: when another tab has
    // changed the type since, the dialog shows the new changes (the settings
    // are read again below) and asks again.
    if (JSON.stringify(cardChanges(shownCard, type)) !== JSON.stringify(changes)) {
      setMessage(`De instellingen van ${type.id} zijn intussen gewijzigd: bekijk de wijzigingen en bevestig opnieuw.`)
      return
    }
    // The run is kept before the settings change: after a reload halfway,
    // Herstel can still reset what was set.
    const begun: CardRun = { card: shownCard.id, configuration: type.id, start: serverNow().toISOString(), starting: true }
    keep(begun)
    const error = await send(type.id, cardSteps(shownCard))
    // A refusal halfway: put the type back as it was just now, not as configured.
    const undo = error ? await send(type.id, rollbackSteps(type)) : ''
    setConfirming(false)
    if (error) {
      setMessage(`Kaart ${shownCard.id} niet gestart: ${error}. ` +
        (undo ? `Terugzetten lukte niet (${undo}): Herstel zet ${type.id} terug naar de configuratie.` : 'De vorige instellingen staan er weer.'))
      keep(undo ? begun : null)
      return
    }
    setMessage('')
    // Events count from when the card's settings are in place.
    keep({ card: shownCard.id, configuration: type.id, start: serverNow().toISOString() })
  })

  // Herstel resets the type, and for a card that moves the clock the clock,
  // by the clock the issuer reports now.
  // The run is marked as being restored first: a clock step still under
  // way in another tab then puts the clock back itself, and no tab starts a
  // card on the type until the run is over.
  const restore = () => void act(async () => {
    if (!run) return
    const restoring: CardRun = { ...run, starting: undefined, restoring: serverNow().toISOString() }
    keep(restoring)
    // A card that moves the clock always puts it back: resetting is harmless.
    const resetClock = !!card(run.card).clockStep
    const error = await send(run.configuration, RESTORE_STEPS) || (resetClock ? await changeTestClock(null) : '')
    setMessage(error ? `Herstel niet gelukt: ${error}. Probeer Herstel opnieuw.` : `${run.configuration}: instellingen terug naar de configuratie${resetClock ? ', testklok naar de echte tijd' : ''}.`)
    // Done: the run ends. Failed: it is no longer being restored, so Herstel
    // can be tried again at once, here and in other tabs.
    if (savedRun()?.start === run.start) keep(error ? { ...restoring, restoring: undefined } : null)
  })

  const moveClock = (seconds: number) => void act(async () => {
    const fresh = await loadLifecycleSettings()
    if (!fresh.enabled || !fresh.clock) {
      setMessage('De testklok van de issuer kon niet gelezen worden; niet verzet.')
      return
    }
    const ours = () => { const stored = savedRun(); return !!run && stored?.start === run.start && !stored.restoring }
    if (!ours()) return
    const error = await changeTestClock(fresh.clock.offset_seconds + seconds)
    // Herstel in another tab may have begun meanwhile, and reset the clock
    // before this step arrived: then put it back.
    if (!error && !ours()) {
      const reset = await changeTestClock(null)
      setMessage(reset
        ? `De kaart wordt hersteld, maar de testklok terugzetten lukte niet (${reset}): de klok staat vooruit.`
        : 'De kaart wordt hersteld; testklok teruggezet.')
      return
    }
    // The step after the clock step counts only later presentations.
    const stored = savedRun()
    if (!error && stored && run && stored.start === run.start && !stored.restoring && !stored.clockMovedAt) keep({ ...stored, clockMovedAt: serverNow().toISOString() })
    setMessage(error ? `Testklok niet verzet: ${error}` : '')
  })

  // Another tab may still be setting the card's settings: Herstel waits
  // for it (and after a reload halfway, a little while).
  const settingSince = run?.starting || run?.restoring ? Date.parse(run.restoring ?? run.start) : null
  const settingElsewhere = settingSince !== null && !busy && serverNow().getTime() - settingSince < SETTING_WAIT_MS
  // Render again when the wait is over: without polling nothing else would.
  const [, setWaited] = useState(0)
  useEffect(() => {
    if (settingSince === null) return
    const left = settingSince + SETTING_WAIT_MS - serverNow().getTime()
    if (left <= 0) return
    const timer = window.setTimeout(() => setWaited((n) => n + 1), left + 100)
    return () => window.clearTimeout(timer)
  }, [settingSince])
  // A run still setting its settings, or resetting them, is not judged.
  const judged = run && !run.starting && !run.restoring ? run : null
  const result = judged ? evaluateCard({ run: judged, issuer: events, presentations, vct: vctOf(judged.configuration), now, timeline }) : null
  // Keep the run's wallet and its last result, so the run stays with that
  // wallet and shows its result after the timeline has dropped it. Only for
  // the run this tab shows, and only while it is still the stored run.
  const rootSeen = result && timeline && !result.lost ? result.root?.session : undefined
  const lastSeen = result && timeline && !result.lost && result.root ? JSON.stringify({ checks: result.checks, method: result.method }) : ''
  // Writes only what adds to the stored run (a wallet, a verdict), on the
  // stored run itself, so tabs never undo each other's changes or keep
  // overwriting each other.
  useEffect(() => {
    if (!judged || !lastSeen) return
    const stored = savedRun()
    if (!stored || stored.start !== judged.start || stored.starting || stored.restoring || JSON.stringify(stored.skip ?? []) !== JSON.stringify(judged.skip ?? [])) return
    const root = stored.root ?? rootSeen
    if (root !== rootSeen) return
    const last = nextLast(stored.last, JSON.parse(lastSeen) as NonNullable<CardRun['last']>)
    if (root !== stored.root || last) keep({ ...stored, root, last: last ?? stored.last })
  }, [judged, rootSeen, lastSeen])

  // Follow the next wallet that gets the type instead of this one.
  const followAnother = () => {
    if (!run || !result?.root) return
    keep({ card: run.card, configuration: run.configuration, start: run.start, skip: [...(run.skip ?? []), result.root.session], clockMovedAt: run.clockMovedAt })
  }
  const changes = current ? cardChanges(shownCard, current) : []
  const blockers = current && !run
    ? cardBlockers(shownCard, current, providers.find((p) => p.name === current.provider)?.batch_size,
      { parties: parties.length, knowsType: vctOf(current.id) !== undefined })
    : []

  // How far the steps are, while the run's events are in the timeline.
  const progress = judged && timeline && !result?.lost
    ? cardProgress({ run: judged, issuer: events, presentations, vct: vctOf(judged.configuration) }, clockOffset)
    : null
  const here = configurations.find((c) => c.id === configuration)
  const partyName = (id: string) => parties.find((p) => p.id === id)?.name ?? `testpartij ${id.toUpperCase()}`
  const typeName = (id: string) => configurations.find((c) => c.id === id)?.name || id

  if (run && run.configuration !== configuration) {
    return (
      <div className="lc-card">
        <div className="lc-elsewhere">
          <span>Testkaart {run.card} loopt op {typeName(run.configuration)}.</span>
          <button className="mini" onClick={() => onPickType(run.configuration)}>Naar {typeName(run.configuration)}</button>
          <button className="mini danger" disabled={busy || settingElsewhere} onClick={restore}>Herstel</button>
        </div>
        {message && <div aria-live="polite" className="lc-note">{message}</div>}
      </div>
    )
  }

  // A step's button: only while the run is under way, not while its
  // settings are set or reset.
  const live = !!run && !run.starting && !run.restoring
  const action = (step: CardStep, i: number) => {
    if (!live) return null
    if (step.do === 'clock') {
      return clockOffset === null
        ? <span className="lc-note">geen testklok: wacht 10 minuten</span>
        : <button className="mini" disabled={busy} onClick={() => moveClock(shownCard.clockStep!)}>Klok {durationText(shownCard.clockStep!)} vooruit</button>
    }
    if (step.do === 'wait') return null
    if ((step.do === 'a' || step.do === 'b') && !parties.some((p) => p.id === step.do)) return null
    const label = step.do === 'fetch' ? 'Aanbod-QR' : `QR voor ${step.do.toUpperCase()}`
    return (
      <button className={`mini${progress && !progress[i]?.done && progress.findIndex((p) => !p.done) === i ? ' pri' : ''}`}
        aria-expanded={openStep === i} onClick={() => setOpenStep(openStep === i ? null : i)}>{label}</button>
    )
  }

  return (
    <div className="lc-card">
      <div className="lc-row">
        <select aria-label="testkaart" className="lc-sel lc-grow" value={shownCard.id} disabled={!!run || busy}
          onChange={(e) => { setChosen(e.target.value as CardId); setConfirming(false) }}>
          {CARDS.map((c) => <option key={c.id} value={c.id}>{c.id} · {c.title}</option>)}
        </select>
        {!run && !confirming && <button className="mini pri" disabled={busy || !current || blockers.length > 0} onClick={openConfirm}>Start</button>}
        {run && <button className="mini danger" disabled={busy || settingElsewhere} onClick={restore}>Herstel</button>}
      </div>
      <div className="lc-note">
        Zet {here?.name || configuration} op: {policyText(shownCard.settings.policy)}
        {shownCard.settings.validity?.kind === 'minutes' && ` · geldig ${shownCard.settings.validity.minutes} minuten`}
        {' · refresh aan'}
      </div>

      {blockers.length > 0 && (
        <div role="status" className="lc-warn">{blockers.map((b) => <div key={b}>{b}</div>)}</div>
      )}

      {confirming && !run && blockers.length === 0 && (
        <div role="alertdialog" aria-label="kaart starten" className="lc-confirm">
          {changes.length ? (
            <>
              <div>Kaart {shownCard.id} wijzigt {current?.name || configuration}, voor alle wallets op deze issuer:</div>
              <ul>{changes.map((c) => <li key={c}>{c}</li>)}</ul>
            </>
          ) : <div>{current?.name || configuration} heeft de instellingen van kaart {shownCard.id} al.</div>}
          <span className="lc-row">
            <button className="mini pri" disabled={busy} onClick={start}>Bevestig en start</button>
            <button className="mini" disabled={busy} onClick={() => setConfirming(false)}>Annuleer</button>
          </span>
        </div>
      )}

      <ol className="lc-steps">
        {shownCard.steps.map((step, i) => {
          const p = progress?.[i]
          return (
            <li key={`${shownCard.id}-${i}`} className={p?.done ? 'done' : undefined}>
              <div className="lc-step">
                <span className="lc-no" aria-label={p?.done ? `stap ${i + 1} gedaan` : `stap ${i + 1}`}>{p?.done ? '✓' : i + 1}</span>
                <span>{step.text}{p?.at && <span className="lc-when">{time(p.at)}</span>}</span>
                {action(step, i)}
              </div>
              {live && openStep === i && (
                <div className="lc-step-qr">
                  {step.do === 'fetch' && <OfferQr provider={here?.provider ?? ''} label={here?.name || configuration} />}
                  {(step.do === 'a' || step.do === 'b') && (
                    <PresentQr autoStart party={step.do} partyName={partyName(step.do)} credential={configuration} claims={claims}
                      events={presentations} label="Nieuwe QR" />
                  )}
                </div>
              )}
            </li>
          )
        })}
      </ol>

      <div className="lc-sub">Uitkomst</div>
      <ul className="lc-checks">
        {shownCard.checks.map((label, i) => {
          const check = result?.checks[i]
          const look = STATE_MARK[check?.state ?? 'open']
          return (
            <li key={label}>
              <span aria-label={run ? look.label : 'nog niet gestart'} className={`lc-ck ${run ? check?.state ?? 'open' : 'idle'}`}>{run ? look.mark : '·'}</span>
              <span>
                {label}
                {check?.note && <span className={check.state === 'failed' ? 'lc-fail' : 'lc-mute'}> · {check.note}</span>}
              </span>
            </li>
          )
        })}
      </ul>
      {result?.method && <div className="lc-note">De wallet koos <span className="mono">{result.method}</span>.</div>}

      {run && (
        <div className="lc-follow">
          {run.restoring
            ? <span>Herstel zet {typeName(run.configuration)} terug naar de configuratie. Blijft dit staan, dan is het herstel onderbroken: druk opnieuw op Herstel.</span>
            : run.starting
            ? <span>De kaart werd gestart, maar de instellingen zijn misschien niet allemaal gezet. Herstel zet {typeName(run.configuration)} terug naar de configuratie.</span>
            : result?.root
            ? <>
                <span>Volgt de uitgifte van {time(result.root.at)}: {result.root.credentials ?? 0} ex., sessie <span className="mono">{result.root.session.slice(0, 8)}</span></span>
                {!result.lost && <button className="ghost" disabled={busy} onClick={followAnother}>Andere wallet volgen</button>}
              </>
            : <span>Gestart {time(run.start)}. Telt: de wallet van de eerste uitgifte daarna, zijn refreshes en de exemplaren die hij toonde.
                {(run.skip?.length ?? 0) > 0 && ' Wacht op een uitgifte aan een andere wallet.'}</span>}
        </div>
      )}
      {result?.lost && <div className="lc-note">De eerste uitgifte staat niet meer in de tijdlijn (die bewaart 50 minuten en ten hoogste 1000 gebeurtenissen): dit is de laatste stand.</div>}
      {run && !run.starting && !run.restoring && !timeline && <div className="lc-note">De tijdlijn is (nog) niet gelezen: dit is de laatste stand.</div>}
      {message && <div aria-live="polite" className="lc-note">{message}</div>}
    </div>
  )
}
