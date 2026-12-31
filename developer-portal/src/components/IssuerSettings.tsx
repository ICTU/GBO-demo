import { useEffect, useState } from 'react'
import { changeLifecycleSetting, changeLifetimeSetting } from '../api/devClient'
import {
  DURATION_UNITS, draftMethods, lifetimeDraftOf, policyDraftOf, REUSE_EXTRAS, refreshText, reuseFields, validityText,
  type ConfigurationSettings, type DurationUnit, type LeftUnit, type ProviderSettings, type ReuseBase, type ReuseExtra, type ValidityKind,
} from '../lib/lifecycle'
import { policyLines, saveSteps, stepText, type SaveStep, type SettingsDraft } from '../lib/lifecycleView'
import { RESTORE_STEPS } from '../lib/testCards'

const EXTRA_LABELS: Record<ReuseExtra, string> = {
  '': 'geen',
  'rotating-batch': 'rotating-batch',
  'per-relying-party': 'per-relying-party',
  'rotating-batch,per-relying-party': 'rotating-batch, dan per-relying-party',
  'per-relying-party,rotating-batch': 'per-relying-party, dan rotating-batch',
}

function draftOf(c: ConfigurationSettings, p: ProviderSettings | undefined): SettingsDraft {
  return { batch: String(p?.batch_size ?? ''), policy: policyDraftOf(c), lifetime: lifetimeDraftOf(c) }
}

/** Sends one change; '' when the issuer took it. */
async function send(configuration: string, provider: string, s: SaveStep): Promise<string> {
  switch (s.setting) {
    case 'batch': return changeLifecycleSetting({ provider }, { batch_size: s.value })
    case 'policy': return changeLifecycleSetting({ configuration }, s.value === null ? null : { reuse_policy: s.value })
    case 'validity': return changeLifetimeSetting(configuration, 'validity', s.value)
    case 'refresh': return changeLifetimeSetting(configuration, 'refresh', s.value)
  }
}

function Source({ set, by }: { set: boolean; by?: string }) {
  return <span className={`lc-src${set ? ' set' : ''}`}>{set ? by ?? 'ingesteld' : 'configuratie'}</span>
}

// How the issuer issues one attestation type: the batch size of its source,
// its reuse policy, validity and refresh, as four tiles. Wijzig turns them
// into one form with one save. Locked while a test card runs on the type:
// the card set them, and Herstel puts them back.
export default function IssuerSettings({ configuration, provider, lifetime, lockedBy, onChanged }: {
  configuration: ConfigurationSettings
  provider: ProviderSettings | undefined
  /** The issuer sends validity and refresh; an older one does not. */
  lifetime: boolean
  /** The test card that set the settings, while it runs on this type. */
  lockedBy: string | null
  onChanged: () => Promise<unknown>
}) {
  const [editing, setEditing] = useState(false)
  const [draft, setDraft] = useState<SettingsDraft>(() => draftOf(configuration, provider))
  const [busy, setBusy] = useState(false)
  const [message, setMessage] = useState<{ text: string; error: boolean } | null>(null)
  const c = configuration

  // Another type: start from its values, not in the form.
  useEffect(() => {
    setEditing(false)
    setMessage(null)
  }, [c.id])
  // A card starting on the type closes the form.
  useEffect(() => { if (lockedBy) setEditing(false) }, [lockedBy])

  const open = () => {
    setDraft(draftOf(c, provider))
    setMessage(null)
    setEditing(true)
  }

  // Sends the steps one by one and says which went in: on a refusal the
  // rest is not sent, and the form stays open with what was typed.
  const run = async (steps: SaveStep[], close: boolean) => {
    setBusy(true)
    const done: string[] = []
    let error = ''
    for (const s of steps) {
      error = await send(c.id, c.provider, s)
      if (error) break
      done.push(stepText(s))
    }
    await onChanged()
    setBusy(false)
    if (error) {
      setMessage({ error: true, text: `${error}${done.length ? ` Wel opgeslagen: ${done.join(', ')}.` : ' Niets opgeslagen.'}` })
      return
    }
    setMessage({ error: false, text: steps.length ? 'Opgeslagen. Geldt vanaf de volgende uitgifte of refresh.' : 'Niets gewijzigd.' })
    if (close) setEditing(false)
  }

  const save = () => {
    const plan = saveSteps(c, provider, draft)
    if ('error' in plan) {
      setMessage({ error: true, text: plan.error })
      return
    }
    void run(plan.steps, true)
  }

  // The type's own settings back to its configuration; the source's batch
  // size is shared, so it has its own button in the form.
  const resetType = () => void run(RESTORE_STEPS.filter((s) =>
    (s.setting === 'policy' && c.overridden) || (s.setting === 'validity' && c.validity_overridden) ||
    (s.setting === 'refresh' && c.refresh_overridden)), false)
  const resetBatch = () => {
    void (async () => {
      setBusy(true)
      const error = await changeLifecycleSetting({ provider: c.provider }, null)
      await onChanged()
      setBusy(false)
      setMessage(error ? { error: true, text: error } : { error: false, text: `Batch size van ${c.provider} terug naar de configuratie.` })
    })()
  }

  const setPolicy = (patch: Partial<SettingsDraft['policy']>) => setDraft({ ...draft, policy: { ...draft.policy, ...patch } })
  const setLife = (patch: Partial<SettingsDraft['lifetime']>) => setDraft({ ...draft, lifetime: { ...draft.lifetime, ...patch } })
  const need = reuseFields(draftMethods(draft.policy))
  const policy = policyLines(c.reuse_policy)
  const anySet = c.overridden || c.validity_overridden || c.refresh_overridden
  const by = lockedBy ? `kaart ${lockedBy}` : undefined

  return (
    <div className={editing ? 'lc-settings editing' : 'lc-settings'}>
      <div className="lc-tiles">
        <div className="lc-tile">
          <div className="lc-tile-k">Exemplaren per verzoek <Source set={c.overridden || !!provider?.overridden} by={c.overridden ? by : undefined} /></div>
          {!editing ? (<>
            <div className="lc-tile-v mono">{c.batch_size}</div>
            <div className="lc-tile-s">
              {c.reuse_policy?.batch_size !== undefined ? 'uit het hergebruikbeleid' : 'batch size van de bron'}
              {provider && <>; de bron <span className="mono">{provider.name}</span> staat op {provider.batch_size}</>}
            </div>
          </>) : (
            <div className="lc-f">
              <label htmlFor="lc-f-batch">Batch size van de bron {c.provider}</label>
              <input id="lc-f-batch" inputMode="numeric" value={draft.batch} onChange={(e) => setDraft({ ...draft, batch: e.target.value })} />
              <div className="lc-hint">Geldt voor elk type van deze bron. Een hergebruikbeleid met batch size zet het per type lager.</div>
              {provider?.overridden && <button className="ghost" disabled={busy} onClick={resetBatch}>Bron terug naar configuratie</button>}
            </div>
          )}
        </div>

        <div className="lc-tile">
          <div className="lc-tile-k">Hergebruik <Source set={c.overridden} by={by} /></div>
          {!editing ? (<>
            <div className="lc-tile-v">{policy.value}</div>
            <div className="lc-tile-s">{policy.detail}</div>
          </>) : (
            <div className="lc-f">
              <label htmlFor="lc-f-base">Basismethode, die elke wallet kent</label>
              <select id="lc-f-base" value={draft.policy.base} onChange={(e) => setPolicy({ base: e.target.value as ReuseBase })}>
                <option value="none">geen beleid</option>
                <option value="once_only">once_only</option>
                <option value="limited_time">limited_time</option>
              </select>
              {draft.policy.base !== 'none' && (<>
                <label htmlFor="lc-f-extra">Voorkeur ervoor, optioneel voor wallets</label>
                <select id="lc-f-extra" value={draft.policy.extra} onChange={(e) => setPolicy({ extra: e.target.value as ReuseExtra })}>
                  {REUSE_EXTRAS.map((x) => <option key={x} value={x}>{EXTRA_LABELS[x]}</option>)}
                </select>
                {need.batch && (<>
                  <label htmlFor="lc-f-pbatch">Batch size</label>
                  <input id="lc-f-pbatch" inputMode="numeric" value={draft.policy.batch} onChange={(e) => setPolicy({ batch: e.target.value })} />
                </>)}
                {need.unused && (<>
                  <label htmlFor="lc-f-unused">Nieuw exemplaar bij … ongebruikt</label>
                  <input id="lc-f-unused" inputMode="numeric" value={draft.policy.trigger} onChange={(e) => setPolicy({ trigger: e.target.value })} />
                </>)}
                {need.left && (<>
                  <label htmlFor="lc-f-left">Nieuw exemplaar bij … looptijd over</label>
                  <span className="lc-f-r">
                    <input id="lc-f-left" inputMode="numeric" value={draft.policy.left} onChange={(e) => setPolicy({ left: e.target.value })} />
                    <select aria-label="eenheid looptijd over" value={draft.policy.unit} onChange={(e) => setPolicy({ unit: e.target.value as LeftUnit })}>
                      <option value="seconden">seconden</option><option value="minuten">minuten</option>
                      <option value="uren">uren</option><option value="dagen">dagen</option>
                    </select>
                  </span>
                </>)}
              </>)}
              <div className="lc-hint">ETSI TS 119 472-3. Een wallet volgt de eerste methode die hij kent; het beleid staat niet op het nl-profiel.</div>
            </div>
          )}
        </div>

        {lifetime && (
          <div className="lc-tile">
            <div className="lc-tile-k">Geldigheid <Source set={c.validity_overridden} by={by} /></div>
            {!editing ? (<>
              <div className="lc-tile-v">{validityText(c.validity).split(' · ')[0]}</div>
              <div className="lc-tile-s">{validityText(c.validity).split(' · ').slice(1).join(' · ')}</div>
            </>) : (
              <div className="lc-f">
                <label htmlFor="lc-f-valid">Geldigheid</label>
                <span className="lc-f-r">
                  <select id="lc-f-valid" value={draft.lifetime.kind} onChange={(e) => setLife({ kind: e.target.value as ValidityKind })}>
                    <option value="days">dagen</option><option value="short">24 uur</option><option value="minutes">minuten</option>
                  </select>
                  {draft.lifetime.kind !== 'short' && (
                    <input aria-label="geldigheid aantal" inputMode="numeric" value={draft.lifetime.amount} onChange={(e) => setLife({ amount: e.target.value })} />
                  )}
                </span>
                <div className="lc-hint">Alleen dagen krijgen een statusreferentie (ARF VCR_01b). Minuten zijn om verlopen te testen.</div>
              </div>
            )}
          </div>
        )}

        {lifetime && (
          <div className="lc-tile">
            <div className="lc-tile-k">Refresh <Source set={c.refresh_overridden} by={by} /></div>
            {!editing ? (<>
              <div className="lc-tile-v">{refreshText(c.refresh)}</div>
              <div className="lc-tile-s">levensduur van het refresh-token</div>
            </>) : (
              <div className="lc-f">
                <label htmlFor="lc-f-refresh">Refresh</label>
                <span className="lc-f-r">
                  <select id="lc-f-refresh" value={draft.lifetime.refresh ? 'on' : 'off'} onChange={(e) => setLife({ refresh: e.target.value === 'on' })}>
                    <option value="on">aan</option><option value="off">uit</option>
                  </select>
                  {draft.lifetime.refresh && (<>
                    <input aria-label="levensduur refresh" inputMode="numeric" value={draft.lifetime.lifetime} onChange={(e) => setLife({ lifetime: e.target.value })} />
                    <select aria-label="eenheid refresh" value={draft.lifetime.unit} onChange={(e) => setLife({ unit: e.target.value as DurationUnit })}>
                      {Object.keys(DURATION_UNITS).map((u) => <option key={u} value={u}>{u}</option>)}
                    </select>
                  </>)}
                </span>
                <div className="lc-hint">Een sessie met meer types krijgt de strengste refresh. Hoogstens 30 dagen; een uitgegeven token houdt zijn levensduur.</div>
              </div>
            )}
          </div>
        )}
      </div>

      {lockedBy ? (
        <div className="lc-lock">Ingesteld door testkaart {lockedBy}. Herstel de kaart om zelf te wijzigen.</div>
      ) : editing ? (
        <div className="lc-editbar">
          <span>Opslaan stuurt alleen wat je wijzigde, één voor één; weigert de issuer iets, dan zie je hier wat wel is opgeslagen.</span>
          <span className="lc-row">
            <button className="mini" disabled={busy} onClick={() => setEditing(false)}>Annuleren</button>
            <button className="mini pri" disabled={busy} onClick={save}>{busy ? 'bezig…' : 'Opslaan'}</button>
          </span>
        </div>
      ) : (
        <div className="lc-row lc-actions">
          <button className="mini" onClick={open}>Wijzig</button>
          {anySet && <button className="ghost" disabled={busy} onClick={resetType}>Terug naar configuratie</button>}
        </div>
      )}
      {message && <div aria-live="polite" className={message.error ? 'lc-err' : 'lc-note'}>{message.text}</div>}
    </div>
  )
}
