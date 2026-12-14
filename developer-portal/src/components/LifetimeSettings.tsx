import { useEffect, useRef, useState } from 'react'
import { changeLifetimeSetting, changeTestClock } from '../api/devClient'
import {
  DURATION_UNITS, durationText, lifetimeDraftOf, mergeLifetimeDrafts, refreshBody, refreshText, validityBody, validityText, wholeNumber,
  type ConfigurationSettings, type DurationUnit, type LifetimeDraft, type ValidityKind,
} from '../lib/lifecycle'

const inputStyle = {
  color: 'var(--fg)', background: 'var(--bg-alt)', border: '1px solid var(--border)', borderRadius: 4,
  padding: '4px 8px', fontFamily: 'monospace', width: 64,
}

// The test clock of the issuer's timers. When it is ahead it says so in a
// bar that stays visible, with the way back.
export function TestClockBar({ offset, onChanged }: { offset: number; onChanged: () => Promise<unknown> }) {
  const [amount, setAmount] = useState('1')
  const [unit, setUnit] = useState<DurationUnit>('uren')
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState(false)

  const change = async (to: number | null) => {
    setBusy(true)
    const error = await changeTestClock(to)
    setMessage(error)
    setBusy(false)
    await onChanged()
  }
  const ahead = () => {
    const n = wholeNumber(amount, 1)
    if (n === null) {
      setMessage('Vul een geheel getal van 1 of meer in.')
      return
    }
    void change(offset + n * DURATION_UNITS[unit])
  }

  return (
    <div role={offset ? 'alert' : undefined} style={{
      display: 'flex', gap: 8, alignItems: 'center', flexWrap: 'wrap', fontSize: 12, padding: 8, borderRadius: 6,
      border: `1px solid ${offset ? 'var(--warn, #c80)' : 'var(--border)'}`,
      background: offset ? 'color-mix(in srgb, var(--warn, #c80) 12%, transparent)' : undefined,
    }}>
      <strong>Testklok</strong>
      {offset ? (
        <span>
          <strong>+{durationText(offset)}</strong> vooruit. Access-tokens, refresh-tokens en sessies verlopen volgens deze
          klok, voor alle wallets op deze issuer. De geldigheid van attesten en de controles van de wallet volgen de echte tijd.
        </span>
      ) : (
        <span style={{ color: 'var(--mute)' }}>echte tijd. Zet de klok vooruit om het verlopen van tokens en sessies te testen.</span>
      )}
      <span style={{ display: 'flex', gap: 6, alignItems: 'center', marginLeft: 'auto' }}>
        <input aria-label="klok vooruit" style={inputStyle} inputMode="numeric" value={amount} onChange={(e) => setAmount(e.target.value)} />
        <select aria-label="eenheid klok" value={unit} style={{ ...inputStyle, width: 90 }} onChange={(e) => setUnit(e.target.value as DurationUnit)}>
          {Object.keys(DURATION_UNITS).map((u) => <option key={u} value={u}>{u}</option>)}
        </select>
        <button className="btn mini" disabled={busy} onClick={ahead}>Vooruit</button>
        <button className="btn mini" disabled={busy || !offset} onClick={() => void change(null)}>Reset naar echte tijd</button>
      </span>
      {message && <div aria-live="polite" style={{ flexBasis: '100%', color: 'var(--danger, #d33)' }}>{message}</div>}
    </div>
  )
}

type Setting = 'validity' | 'refresh'
const SETTING_LABELS: Record<Setting, string> = { validity: 'geldigheid', refresh: 'refresh' }

// Validity and refresh per attestation type.
export function LifetimeTable({ configurations, onChanged }: {
  configurations: ConfigurationSettings[]
  onChanged: () => Promise<unknown>
}) {
  const [drafts, setDrafts] = useState<Record<string, LifetimeDraft>>({})
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState('')
  // The issuer's values behind the drafts, and the setting just saved or
  // reset: a reload replaces only that one and the drafts left unchanged.
  const server = useRef<Record<string, LifetimeDraft>>({})
  const replaced = useRef<{ id: string; setting: Setting } | null>(null)

  useEffect(() => {
    setDrafts((current) => {
      const next = mergeLifetimeDrafts(current, server.current, configurations, replaced.current)
      server.current = next.server
      replaced.current = null
      return next.drafts
    })
  }, [configurations])

  const draft = (c: ConfigurationSettings) => drafts[c.id] ?? lifetimeDraftOf(c)
  const set = (c: ConfigurationSettings, patch: Partial<LifetimeDraft>) =>
    setDrafts({ ...drafts, [c.id]: { ...draft(c), ...patch } })

  // One setting per request, so a refusal never leaves the other half
  // changed.
  const run = async (c: ConfigurationSettings, setting: Setting, value: Parameters<typeof changeLifetimeSetting>[2]) => {
    const key = `${c.id}:${setting}`
    setBusy(key)
    const error = await changeLifetimeSetting(c.id, setting, value)
    const done = value === null ? 'terug naar configuratie' : 'opgeslagen. Geldt vanaf de volgende uitgifte of refresh.'
    setMessage(error ? `${c.name || c.id}: ${error}` : `${c.name || c.id}: ${SETTING_LABELS[setting]} ${done}`)
    setBusy('')
    if (!error) replaced.current = { id: c.id, setting }
    await onChanged()
  }

  const saveValidity = (c: ConfigurationSettings) => {
    const d = draft(c)
    const validity = validityBody(d.kind, d.amount)
    if (!validity) {
      setMessage(`${c.name || c.id}: vul een geheel getal in voor de geldigheid.`)
      return
    }
    void run(c, 'validity', validity)
  }

  const saveRefresh = (c: ConfigurationSettings) => {
    const d = draft(c)
    const refresh = refreshBody(d.refresh, d.lifetime, d.unit)
    if (!refresh) {
      setMessage(`${c.name || c.id}: vul een geheel getal in voor de levensduur van refresh.`)
      return
    }
    void run(c, 'refresh', refresh)
  }

  const buttons = (c: ConfigurationSettings, setting: Setting, overridden: boolean, save: () => void) => (<>
    <button className="btn mini" disabled={busy !== ''} onClick={save}>{busy === `${c.id}:${setting}` ? 'bezig…' : 'Opslaan'}</button>
    <button className="btn mini" disabled={busy !== '' || !overridden}
      onClick={() => void run(c, setting, null)}>Terug naar configuratie</button>
  </>)

  return (
    <>
      <div className="hint" style={{ fontSize: 12, color: 'var(--mute)' }}>
        Geldigheid en refresh per attestatietype. Een attest van dagen krijgt een statusreferentie; 24 uur of minuten niet
        (ARF VCR_01b). Minuten zijn een demo-instelling om verlopen te testen. Een sessie met meer types krijgt de strengste
        refresh: alleen een refresh-token als elk type refresh heeft, met de kortste levensduur. Een wijziging geldt vanaf de
        volgende uitgifte of refresh; een uitgegeven refresh-token houdt zijn levensduur.
      </div>
      {message && <div aria-live="polite" style={{ fontSize: 12 }}>{message}</div>}
      <table>
        <thead>
          <tr><th>Attestatietype</th><th>Geldigheid</th><th>Refresh</th><th>Nu</th></tr>
        </thead>
        <tbody>
          {configurations.map((c) => {
            const d = draft(c)
            return (
              <tr key={c.id}>
                <td>
                  <div>{c.name || c.id}</div>
                  <div className="mono" style={{ fontSize: 11, color: 'var(--mute)' }}>{c.id}</div>
                </td>
                <td>
                  <span style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <select aria-label={`geldigheid ${c.id}`} value={d.kind} style={{ ...inputStyle, width: 100 }}
                      onChange={(e) => set(c, { kind: e.target.value as ValidityKind })}>
                      <option value="days">dagen</option>
                      <option value="short">24 uur</option>
                      <option value="minutes">minuten</option>
                    </select>
                    {d.kind !== 'short' && (
                      <input aria-label={`geldigheid aantal ${c.id}`} style={inputStyle} inputMode="numeric"
                        value={d.amount} onChange={(e) => set(c, { amount: e.target.value })} />
                    )}
                    {buttons(c, 'validity', c.validity_overridden, () => saveValidity(c))}
                  </span>
                </td>
                <td>
                  <span style={{ display: 'flex', gap: 6, alignItems: 'center' }}>
                    <label style={{ display: 'flex', gap: 4, alignItems: 'center', fontSize: 12 }}>
                      <input type="checkbox" aria-label={`refresh ${c.id}`} checked={d.refresh}
                        onChange={(e) => set(c, { refresh: e.target.checked })} /> aan
                    </label>
                    {d.refresh && (<>
                      <input aria-label={`refresh levensduur ${c.id}`} style={inputStyle} inputMode="numeric"
                        value={d.lifetime} onChange={(e) => set(c, { lifetime: e.target.value })} />
                      <select aria-label={`refresh eenheid ${c.id}`} value={d.unit} style={{ ...inputStyle, width: 90 }}
                        onChange={(e) => set(c, { unit: e.target.value as DurationUnit })}>
                        {Object.keys(DURATION_UNITS).map((u) => <option key={u} value={u}>{u}</option>)}
                      </select>
                    </>)}
                    {buttons(c, 'refresh', c.refresh_overridden, () => saveRefresh(c))}
                  </span>
                </td>
                <td style={{ fontSize: 12 }}>
                  <div>{validityText(c.validity)} <span style={{ color: 'var(--mute)' }}>({c.validity_overridden ? 'ingesteld' : 'configuratie'})</span></div>
                  <div>refresh {refreshText(c.refresh)} <span style={{ color: 'var(--mute)' }}>({c.refresh_overridden ? 'ingesteld' : 'configuratie'})</span></div>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </>
  )
}
