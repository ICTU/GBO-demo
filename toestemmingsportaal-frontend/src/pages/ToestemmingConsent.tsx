import { useMemo, useState } from 'react'
import MijnOverheidLayout from '../components/MijnOverheidLayout'
import ScopeToggle from '../components/consent/ScopeToggle'
import PartialConsentWarning from '../components/consent/PartialConsentWarning'
import { requestedScopeGroups } from '../data/scopeGroups'
import { canGrant, chosenScopes, type ConsentRequest } from '../consentStart/startFlow'

function formatValidUntil(iso?: string): string {
  if (!iso) return '3 maanden na toestemming'
  const d = new Date(iso)
  if (isNaN(d.getTime())) return iso
  return d.toLocaleDateString('nl-NL', { year: 'numeric', month: 'long', day: 'numeric' })
}

// How the asking party got access, shown under its name (NL GOV OAuth profile
// §3.1.4: the consent page tells the user how the client is registered). Every
// client of the demo is registered statically: an administrator admits it
// before it can ask for data, and there is no self-registration. The citizen
// does not need the registration terms, only that the party was checked
// beforehand, so this is a fixed plain-language line, not a backend field.
const CLIENT_ADMISSION_NOTE = 'Vooraf gecontroleerde organisatie'

type Props = {
  request: ConsentRequest
  deciding: boolean
  onGrant: (scopes: string[]) => void
  onDeny: () => void
}

// The consent screen of a resolved request. Name, purpose and data sets come
// from the backend, which takes name and purpose from the provider's
// registration. The citizen grants or refuses; there is no way back without
// a decision, because the portal does not know the return URL. Consent must
// be informed: "Geef toestemming" stays disabled until the citizen confirms
// having seen who asks, the purpose, the data and the validity, and onGrant
// is only reachable after that confirmation.
export default function ToestemmingConsent({ request, deciding, onGrant, onDeny }: Props) {
  const scopeGroups = useMemo(() => requestedScopeGroups(request.scopes).groups, [request])
  const [picked, setPicked] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(scopeGroups.map((s) => [s.code, true])),
  )
  const [informationConfirmed, setInformationConfirmed] = useState(false)
  const chosen = chosenScopes(request.scopes, picked)
  const partial = chosen.length > 0 && chosen.length < scopeGroups.length
  const grantable = canGrant(chosen, informationConfirmed, deciding)

  return (
    <MijnOverheidLayout
      activeNav="toestemmingen"
      breadcrumb={[{ label: 'Home' }, { label: 'Toestemming geven' }]}
    >
      <div className="content-card">
        <h1 className="page-title">
          Welke gegevens mag <span className="accent">{request.client_name}</span> opvragen?
        </h1>

        <div className="summary-grid">
          <div>
            <div className="summary-label">Wie vraagt</div>
            <div className="summary-value">{request.client_name}</div>
            <div className="summary-note">{CLIENT_ADMISSION_NOTE}</div>
          </div>
          <div>
            <div className="summary-label">Doel</div>
            <div className="summary-value">{request.purpose}</div>
          </div>
          <div>
            <div className="summary-label">Geldig tot</div>
            <div className="summary-value">{formatValidUntil(request.valid_until)}</div>
          </div>
        </div>

        <p className="guidance">
          Kies welke gegevens u wilt delen. U kunt uw toestemming later intrekken onder{' '}
          <strong>Toestemmingen</strong>.
        </p>

        <div className="scope-list">
          {scopeGroups.map((s) => (
            <ScopeToggle
              key={s.code}
              scope={s}
              checked={!!picked[s.code]}
              onChange={(v) => setPicked((p) => ({ ...p, [s.code]: v }))}
            />
          ))}
        </div>

        {partial && (
          <div style={{ marginTop: 16 }}>
            <PartialConsentWarning clientName={request.client_name} />
          </div>
        )}

        <label className="confirm-card">
          <input
            type="checkbox"
            className="gov-check"
            checked={informationConfirmed}
            onChange={(e) => setInformationConfirmed(e.target.checked)}
            disabled={deciding}
          />
          <span>
            Ik heb gelezen wie mijn gegevens opvraagt, met welk doel, welke gegevens dat zijn en tot wanneer
            de toestemming geldt.
          </span>
        </label>

        <div className="actions">
          <button
            className="btn btn-primary"
            onClick={() => grantable && onGrant(chosen)}
            disabled={!grantable}
            aria-describedby={informationConfirmed ? undefined : 'confirm-hint'}
          >
            {deciding ? 'Bezig…' : 'Geef toestemming'}
          </button>
          <button className="btn btn-secondary" onClick={onDeny} disabled={deciding}>
            Weiger
          </button>
          <span className="counter">
            {chosen.length} van {scopeGroups.length} onderdelen geselecteerd
          </span>
        </div>
        {!informationConfirmed && (
          <p id="confirm-hint" className="confirm-hint">
            Bevestig eerst dat u de informatie hebt gelezen. Daarna kunt u toestemming geven.
          </p>
        )}
      </div>
    </MijnOverheidLayout>
  )
}
