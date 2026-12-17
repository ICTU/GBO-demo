import { useCallback, useEffect, useRef, useState } from 'react'
import { checkWalletsNow, loadLifecycleEvents, loadLifecycleSettings, loadRPCatalog, loadRPEvents, serverNow } from '../api/devClient'
import { roundText } from '../lib/walletStatus'
import {
  credentialType, hasLifetimeSettings, nextRPEvents, pollOrder, type LifecycleEvent, type LifecycleSettings, type RPCatalog, type RPEvent,
} from '../lib/lifecycle'
import { rootIssuance, type CardRun } from '../lib/testCards'
import IssuerSettings from './IssuerSettings'
import LifecycleTimeline from './LifecycleTimeline'
import { TestClockBar, TestClockChip } from './TestClock'
import TestCards from './TestCards'
import TestRelyingPartyForm from './TestRelyingPartyForm'
import { TEST_PID_PROVIDER } from './WalletQr'

const POLL_MS = 3000

type Mode = 'card' | 'self'

// The credential lifecycle of the own credential issuer, per attestation
// type: (1) how the issuer issues the type, (2) a test card or testing by
// hand, (3) what happened, per wallet session. The type is chosen in the
// header, next to the test clock. Hidden when the backend has neither the
// issuer's lifecycle routes nor the test relying party.
export default function CredentialLifecyclePanel() {
  const [settings, setSettings] = useState<LifecycleSettings>({ enabled: false })
  const [events, setEvents] = useState<LifecycleEvent[] | { error: string } | null>(null)
  // When the issuer's timeline was last read, by the server's clock; null
  // before the first answer and after a failed poll. The test cards judge
  // deadlines by it: what the timeline shows is known up to then.
  const [eventsAt, setEventsAt] = useState<Date | null>(null)
  const [live, setLive] = useState(true)
  const [rpCatalog, setRPCatalog] = useState<RPCatalog>({ enabled: false })
  const [rpEvents, setRPEvents] = useState<RPEvent[]>([])
  const [rpError, setRPError] = useState('')
  const [chosenType, setChosenType] = useState('')
  const [mode, setMode] = useState<Mode>('card')
  const [clockOpen, setClockOpen] = useState(false)
  const [run, setRun] = useState<CardRun | null>(null)
  // The last "nu controleren": what the round did, or why it failed.
  const [round, setRound] = useState<{ text: string; error: boolean } | null>(null)
  // A change of the wallet provider status or a round runs: one at a time,
  // so a round cannot revoke copies whose mark is being lifted.
  const [walletBusy, setWalletBusy] = useState(false)
  // The presentations known so far, for a poll that fails.
  const rpEventsRef = useRef<RPEvent[]>([])
  // Polls can overlap: only the answer of the latest is shown.
  const polls = useRef(pollOrder())

  const reloadSettings = useCallback(async () => {
    const loaded = await loadLifecycleSettings()
    setSettings(loaded)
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
  const checkNow = async () => {
    setWalletBusy(true)
    const answer = await checkWalletsNow()
    setRound('error' in answer ? { text: answer.error, error: true } : { text: roundText(answer), error: false })
    setWalletBusy(false)
    if (!('error' in answer)) void reloadEvents()
  }
  const rpOn = rpCatalog.enabled

  useEffect(() => {
    if (!(issuerOn || rpOn) || !live) return
    const timer = window.setInterval(() => void reloadEvents(), POLL_MS)
    return () => window.clearInterval(timer)
  }, [issuerOn, rpOn, live, reloadEvents])

  const onRun = useCallback((r: CardRun | null) => setRun(r), [])
  // A run that starts, here or in another tab, shows its card.
  useEffect(() => { if (run) setMode('card') }, [run?.start])

  if (!issuerOn && !rpOn) return null

  // The types: the issuer's, else those of the test relying party.
  const types = issuerOn
    ? settings.configurations.map((c) => ({ id: c.id, name: c.name || c.id, provider: c.provider }))
    : rpCatalog.enabled ? rpCatalog.credentials.map((c) => ({ id: c.id, name: c.name, provider: null })) : []
  const fallback = types.find((t) => t.provider === TEST_PID_PROVIDER)?.id ?? types[0]?.id ?? ''
  const typeId = types.some((t) => t.id === chosenType) ? chosenType : run?.configuration ?? fallback
  const type = types.find((t) => t.id === typeId)
  const configuration = issuerOn ? settings.configurations.find((c) => c.id === typeId) : undefined
  const lifetime = issuerOn && hasLifetimeSettings(settings.configurations)
  // The type of each issuer configuration (the VCT, or an mdoc's doctype),
  // from the test relying party's catalog: a presentation is matched to an
  // issuance by type, not by the configuration chosen in the form.
  const vctOf = (id: string) => {
    const c = rpCatalog.enabled ? rpCatalog.credentials.find((c) => c.id === id) : undefined
    return c ? credentialType(c) : undefined
  }
  const clockOffset = issuerOn && settings.clock ? settings.clock.offset_seconds : null
  const cred = rpCatalog.enabled ? rpCatalog.credentials.find((c) => c.id === typeId) : undefined
  const runHere = run && run.configuration === typeId && !run.restoring ? run : null
  const followed = run && Array.isArray(events) ? (run.root ?? rootIssuance(run, events)?.session) : undefined
  const cards = lifetime && !!configuration

  return (
    <div className="panel lc">
      <div className="panel-h lc-h">
        <span className="t">Credential lifecycle</span>
        <span className="lc-type">
          <label htmlFor="lc-type">voor</label>
          <select id="lc-type" value={typeId} onChange={(e) => setChosenType(e.target.value)}>
            {types.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name}{t.provider ? ` · ${t.provider}` : ''}{run?.configuration === t.id ? ' · testkaart loopt' : ''}
              </option>
            ))}
          </select>
        </span>
        <span className="lc-h-r">
          {clockOffset !== null && <TestClockChip offset={clockOffset} open={clockOpen} onToggle={() => setClockOpen(!clockOpen)} />}
          <label className="lc-live"><input type="checkbox" checked={live} onChange={(e) => setLive(e.target.checked)} /> live</label>
          <button className="mini" onClick={() => void reloadSettings().then(() => reloadEvents())}>vernieuwen</button>
        </span>
      </div>
      {clockOpen && clockOffset !== null && <TestClockBar offset={clockOffset} onChanged={reloadSettings} />}
      {settings.enabled && settings.error && <div className="lc-err lc-pad">{settings.error}</div>}

      {configuration && (
        <section className="lc-sec" aria-labelledby="lc-s1">
          <div className="lc-sec-h">
            <span className="lc-n">1</span>
            <h3 id="lc-s1">Zo geeft de issuer dit type uit</h3>
            <span className="lc-mute">geldt vanaf de volgende uitgifte · de issuer vergeet wijzigingen bij een herstart</span>
          </div>
          <IssuerSettings configuration={configuration} provider={settings.enabled ? settings.providers.find((p) => p.name === configuration.provider) : undefined}
            lifetime={lifetime} lockedBy={runHere ? runHere.card : null} onChanged={reloadSettings} />
        </section>
      )}

      <div className="lc-two">
        <section className="lc-sec" aria-labelledby="lc-s2">
          <div className="lc-sec-h">
            <span className="lc-n">{configuration ? 2 : 1}</span>
            <h3 id="lc-s2">Testen</h3>
            {cards && (
              <div className="seg lc-sec-a" role="group" aria-label="hoe testen">
                <button className={mode === 'card' ? 'seg-btn on' : 'seg-btn'} aria-pressed={mode === 'card'} onClick={() => setMode('card')}>Testkaart</button>
                <button className={mode === 'self' ? 'seg-btn on' : 'seg-btn'} aria-pressed={mode === 'self'} onClick={() => setMode('self')}>Zelf testen</button>
              </div>
            )}
          </div>
          {cards && settings.enabled && (
            <div hidden={mode !== 'card'}>
              <TestCards configuration={typeId} configurations={settings.configurations} providers={settings.providers}
                parties={rpCatalog.enabled ? rpCatalog.parties : []} claims={cred?.claims.slice(0, 1) ?? []} format={cred?.format}
                clockOffset={clockOffset} events={Array.isArray(events) ? events : []} timelineAt={eventsAt}
                presentations={rpEvents} vctOf={vctOf} onChanged={reloadSettings} onPickType={setChosenType} onRun={onRun} />
            </div>
          )}
          {(!cards || mode === 'self') && (
            <TestRelyingPartyForm catalog={rpCatalog.enabled ? rpCatalog : null} events={rpEvents} configuration={typeId}
              provider={type?.provider ?? null} label={type?.name ?? typeId} />
          )}
        </section>

        <section className="lc-sec" aria-labelledby="lc-s3">
          <div className="lc-sec-h">
            <span className="lc-n">{configuration ? 3 : 2}</span>
            <h3 id="lc-s3">Wat er gebeurde</h3>
            <span className="lc-mute">laatste 50 minuten · geen attribuutwaarden</span>
            {issuerOn && (
              <span className="lc-sec-a lc-row">
                {round && <span className={round.error ? 'lc-fail' : 'lc-mute'}>{round.text}</span>}
                <button className="mini" disabled={walletBusy} onClick={() => void checkNow()}
                  title="De issuer controleert elk PID-exemplaar nu bij de wallet provider, niet pas na 24 uur">Nu controleren</button>
              </span>
            )}
          </div>
          <LifecycleTimeline events={issuerOn ? events : []} presentations={rpEvents} presentationsError={rpError}
            configuration={typeId || null} vctOf={vctOf} followed={followed} walletStatus={issuerOn}
            walletBusy={walletBusy} onWalletBusy={setWalletBusy} />
        </section>
      </div>
    </div>
  )
}
