import { useState } from 'react'
import { changeTestClock } from '../api/devClient'
import { DURATION_UNITS, durationText, wholeNumber, type DurationUnit } from '../lib/lifecycle'

// The test clock of the issuer's timers, as a chip in the block's header.
// Ahead, it says so in warning colours; it opens a bar with the controls.
export function TestClockChip({ offset, open, onToggle }: { offset: number; open: boolean; onToggle: () => void }) {
  return (
    <button className={offset ? 'lc-clock moved' : 'lc-clock'} aria-expanded={open} aria-controls="lc-clockbar" onClick={onToggle}>
      Testklok: <b>{offset ? `+${durationText(offset)}` : 'echte tijd'}</b>
    </button>
  )
}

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
    <div id="lc-clockbar" className="lc-clockbar">
      <span>
        Access-tokens, refresh-tokens en sessies verlopen volgens deze klok, voor alle wallets op deze issuer.
        De geldigheid van attesten en de controles van de wallet volgen de echte tijd.
      </span>
      <span className="lc-row">
        <input aria-label="klok vooruit" className="lc-num" inputMode="numeric" value={amount} onChange={(e) => setAmount(e.target.value)} />
        <select aria-label="eenheid klok" className="lc-sel" value={unit} onChange={(e) => setUnit(e.target.value as DurationUnit)}>
          {Object.keys(DURATION_UNITS).map((u) => <option key={u} value={u}>{u}</option>)}
        </select>
        <button className="mini" disabled={busy} onClick={ahead}>Vooruit</button>
        <button className="mini" disabled={busy || !offset} onClick={() => void change(null)}>Echte tijd</button>
      </span>
      {message && <div aria-live="polite" className="lc-err">{message}</div>}
    </div>
  )
}
