import { useEffect, useState } from 'react'
import { changeLifetimeSetting, changeTestClock } from '../api/devClient'
import {
  DURATION_UNITS, durationText, refreshBody, refreshText, validityBody, validityText, wholeNumber,
  type ConfigurationSettings, type DurationUnit, type ValidityKind,
} from '../lib/lifecycle'

const inputStyle = {
  color: 'var(--fg)', background: 'var(--bg-alt)', border: '1px solid var(--border)', borderRadius: 4,
  padding: '4px 8px', fontFamily: 'monospace', width: 64,
}

type Draft = { kind: ValidityKind; amount: string; refresh: boolean; lifetime: string; unit: DurationUnit }

// The largest unit that holds a lifetime in whole numbers.
function lifetimeDraft(seconds: number): { lifetime: string; unit: DurationUnit } {
  for (const unit of ['dagen', 'uren', 'minuten'] as DurationUnit[]) {
    if (seconds > 0 && seconds % DURATION_UNITS[unit] === 0) return { lifetime: String(seconds / DURATION_UNITS[unit]), unit }
  }
  return { lifetime: '', unit: 'uren' }
}

function draftOf(c: ConfigurationSettings): Draft {
  const v = c.validity
  return {
    kind: v.kind,
    amount: v.kind === 'days' ? String(v.days ?? '') : v.kind === 'minutes' ? String(v.minutes ?? '') : '',
    refresh: c.refresh.enabled,
    ...lifetimeDraft(c.refresh.lifetime_seconds ?? 0),
  }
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

// Validity and refresh per attestation type.
export function LifetimeTable({ configurations, onChanged }: {
  configurations: ConfigurationSettings[]
  onChanged: () => Promise<unknown>
}) {
  const [drafts, setDrafts] = useState<Record<string, Draft>>({})
  const [message, setMessage] = useState('')
  const [busy, setBusy] = useState('')

  useEffect(() => {
    setDrafts(Object.fromEntries(configurations.map((c) => [c.id, draftOf(c)])))
  }, [configurations])

  const set = (c: ConfigurationSettings, patch: Partial<Draft>) =>
    setDrafts({ ...drafts, [c.id]: { ...(drafts[c.id] ?? draftOf(c)), ...patch } })

  const run = async (c: ConfigurationSettings, key: string, changes: (() => Promise<string>)[]) => {
    setBusy(key)
    let error = ''
    for (const change of changes) {
      error = await change()
      if (error) break
    }
    setMessage(error ? `${c.name || c.id}: ${error}` : `${c.name || c.id}: opgeslagen. Geldt vanaf de volgende uitgifte of refresh.`)
    setBusy('')
    await onChanged()
  }

  // Validity and refresh are saved one at a time, so a refusal of one never
  // leaves the other half changed.
  const saveValidity = (c: ConfigurationSettings) => {
    const d = drafts[c.id] ?? draftOf(c)
    const validity = validityBody(d.kind, d.amount)
    if (!validity) {
      setMessage(`${c.name || c.id}: vul een geheel getal in voor de geldigheid.`)
      return
    }
    void run(c, `${c.id}:validity`, [() => changeLifetimeSetting(c.id, 'validity', validity)])
  }

  const saveRefresh = (c: ConfigurationSettings) => {
    const d = drafts[c.id] ?? draftOf(c)
    const refresh = refreshBody(d.refresh, d.lifetime, d.unit)
    if (!refresh) {
      setMessage(`${c.name || c.id}: vul een geheel getal in voor de levensduur van refresh.`)
      return
    }
    void run(c, `${c.id}:refresh`, [() => changeLifetimeSetting(c.id, 'refresh', refresh)])
  }

  const reset = (c: ConfigurationSettings) =>
    void run(c, `${c.id}:reset`, [() => changeLifetimeSetting(c.id, 'validity', null), () => changeLifetimeSetting(c.id, 'refresh', null)])

  const saveButton = (key: string, onClick: () => void) => (
    <button className="btn mini" disabled={busy !== ''} onClick={onClick}>{busy === key ? 'bezig…' : 'Opslaan'}</button>
  )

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
          <tr><th>Attestatietype</th><th>Geldigheid</th><th>Refresh</th><th>Nu</th><th /></tr>
        </thead>
        <tbody>
          {configurations.map((c) => {
            const d = drafts[c.id] ?? draftOf(c)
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
                    {saveButton(`${c.id}:validity`, () => saveValidity(c))}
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
                    {saveButton(`${c.id}:refresh`, () => saveRefresh(c))}
                  </span>
                </td>
                <td style={{ fontSize: 12 }}>
                  <div>{validityText(c.validity)} <span style={{ color: 'var(--mute)' }}>({c.validity_overridden ? 'ingesteld' : 'configuratie'})</span></div>
                  <div>refresh {refreshText(c.refresh)} <span style={{ color: 'var(--mute)' }}>({c.refresh_overridden ? 'ingesteld' : 'configuratie'})</span></div>
                </td>
                <td>
                  <button className="btn mini" disabled={busy !== '' || !(c.validity_overridden || c.refresh_overridden)} onClick={() => reset(c)}>
                    {busy === `${c.id}:reset` ? 'bezig…' : 'Terug naar configuratie'}
                  </button>
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </>
  )
}
