import { useEffect, useState } from 'react'
import { ConsentUsage, ConsentUse, UseActivity, getConsentUses } from '../../api/portalClient'
import { formatHistorieDate } from '../../data/onderwerpMap'
import { groupByOrganisation, grondslagSoortLabel, reasonNotice } from '../../data/usageReason'

// purpose is the consent's own purpose, the one the citizen agreed to: why
// the service provider asked. The register reads nothing of the service
// provider for it.
type Props = { token: string; consentId: string; purpose: string }

// When the consent was used: one line per delivery a source registered under
// it, newest first. "Not used" and "cannot be fetched now" stay apart: when
// the uses cannot be fetched the citizen gets a notice, never an empty list
// (decision D2, after FR-4 of the TransparantieApp report).
export default function UsageSection({ token, consentId, purpose }: Props) {
  const [usage, setUsage] = useState<ConsentUsage | null>(null)
  const [error, setError] = useState<string | null>(null)

  useEffect(() => {
    let cancelled = false
    setUsage(null)
    setError(null)
    getConsentUses(token, consentId)
      .then((u) => !cancelled && setUsage(u))
      .catch((err: Error) => !cancelled && setError(err.message))
    return () => {
      cancelled = true
    }
  }, [token, consentId])

  if (error) {
    return (
      <div className="partial-warning usage-notice" role="status">
        <span className="icon" aria-hidden>!</span>
        <span>Het gebruik van deze toestemming kan nu niet worden opgehaald. Probeer het later opnieuw.</span>
      </div>
    )
  }
  if (!usage) return <div className="consent-empty">Laden…</div>

  const indexUnavailable = usage.notices.some((n) => n.kind === 'index_unavailable')
  const sourceNotices = usage.notices.filter((n) => n.kind === 'source_unavailable' && n.source)
  // A source that returned only part of its records: the list below is
  // what it returned, and there is more.
  const incompleteNotices = usage.notices.filter((n) => n.kind === 'source_incomplete' && n.source)

  if (indexUnavailable) {
    return (
      <div className="partial-warning usage-notice" role="status">
        <span className="icon" aria-hidden>!</span>
        <span>
          Op dit moment kunnen we niet ophalen wanneer deze toestemming is gebruikt. Dat betekent niet
          dat ze niet is gebruikt. Probeer het later opnieuw.
        </span>
      </div>
    )
  }

  return (
    <>
      {sourceNotices.map((n) => (
        <div key={n.source} className="partial-warning usage-notice" role="status">
          <span className="icon" aria-hidden>!</span>
          <span>
            Het gebruik bij {n.source} kan nu niet worden opgehaald.
            {usage.uses.length > 0 && ' Er kan daar meer gebruik zijn dan hieronder staat.'} Probeer het
            later opnieuw.
          </span>
        </div>
      ))}
      {incompleteNotices.map((n) => (
        <div key={`incomplete-${n.source}`} className="partial-warning usage-notice" role="status">
          <span className="icon" aria-hidden>!</span>
          <span>
            Bij {n.source} is niet al het gebruik opgehaald: er is daar meer gebruik dan hieronder staat.
          </span>
        </div>
      ))}
      {usage.uses.length === 0 && sourceNotices.length === 0 && (
        <div className="consent-empty">Deze toestemming is nog niet gebruikt.</div>
      )}
      {usage.uses.length > 0 && (
        <ol className="usage-list">
          {usage.uses.map((u, i) => (
            <UsageItem key={`${u.used_at}-${i}`} use={u} purpose={purpose} />
          ))}
        </ol>
      )}
    </>
  )
}

// One use: when, who, for what, and on request why. Why has two parts from
// two places: the service provider's, which is the purpose the citizen
// consented to, and the source's, the activity its delivery record names.
// A use whose source reason cannot be fetched stays in the list with a
// notice (D2).
function UsageItem({ use, purpose }: { use: ConsentUse; purpose: string }) {
  const [open, setOpen] = useState(false)
  const notice = reasonNotice(use)
  const groups = groupByOrganisation(use.activities ?? [])
  return (
    <li className="usage-item">
      <div className="usage-date">{formatHistorieDate(use.used_at)}</div>
      <div className="usage-body">
        <div>
          <span className="usage-afnemer">{use.service_provider}</span> heeft gegevens ontvangen van{' '}
          <span className="usage-source">{use.source}</span>
        </div>
        {purpose && <div className="usage-purpose">Voor: {purpose}</div>}
        {notice && <div className="usage-reason-notice">{notice}</div>}
        {(purpose || groups.length > 0) && (
          <button
            type="button"
            className="btn-link-inline usage-why-toggle"
            onClick={() => setOpen(!open)}
            aria-expanded={open}
          >
            <Chevron open={open} />
            Waarom zijn uw gegevens gedeeld?
          </button>
        )}
        {open && (
          <div className="usage-why">
            {purpose && (
              <section className="usage-org">
                <h4 className="usage-org-name">
                  {use.service_provider}
                  <span className="usage-org-role">dienstverlener</span>
                </h4>
                <dl className="usage-activity-fields usage-consent-purpose">
                  <dt>Waarvoor u toestemming gaf</dt>
                  <dd>{purpose}</dd>
                </dl>
              </section>
            )}
            {groups.map((group) => (
              <section key={group.organisation} className="usage-org">
                <h4 className="usage-org-name">
                  {group.organisation}
                  <span className="usage-org-role">bron</span>
                </h4>
                <ul className="usage-activities">
                  {group.activities.map((activity) => (
                    <ActivityDetails key={activity.uri} activity={activity} />
                  ))}
                </ul>
              </section>
            ))}
          </div>
        )}
      </div>
    </li>
  )
}

// What the citizen needs to know about the source's activity: its name, doel,
// grondslag, Verantwoordelijke and whom and which data it concerns. The
// recipients are left out, as the line above already names who received the
// data, and so are the version and URI, an identifier rather than a link. The
// developer portal shows every field.
function ActivityDetails({ activity }: { activity: UseActivity }) {
  const described = Boolean(activity.name)
  return (
    <li className="usage-activity">
      <div className="usage-activity-name">
        {described ? activity.name : 'Beschrijving van deze verwerking niet beschikbaar'}
      </div>
      {described && (
        <dl className="usage-activity-fields">
          <Field label="Doel" value={activity.doel} />
          <GrondslagField soort={activity.grondslag_soort} toelichting={activity.grondslag} />
          <Field label="Verantwoordelijke" value={activity.verantwoordelijke} />
          <ListField label="Over wie" values={activity.categorieen_betrokkenen} />
          <ListField label="Welke gegevens" values={activity.categorieen_persoonsgegevens} />
        </dl>
      )}
    </li>
  )
}

// The lawful basis: the AVG ground first, the law it rests on below it.
function GrondslagField({ soort, toelichting }: { soort: string; toelichting: string }) {
  const label = grondslagSoortLabel(soort)
  if (!label && !toelichting) return null
  return (
    <>
      <dt>Grondslag</dt>
      <dd>
        {label && <div className="usage-grondslag-soort">{label}</div>}
        {toelichting && <div className="usage-grondslag-toelichting">{toelichting}</div>}
      </dd>
    </>
  )
}

function Field({ label, value }: { label: string; value: string }) {
  if (!value) return null
  return (
    <>
      <dt>{label}</dt>
      <dd>{value}</dd>
    </>
  )
}

function ListField({ label, values }: { label: string; values: string[] }) {
  if (!values || values.length === 0) return null
  return (
    <>
      <dt>{label}</dt>
      <dd>{values.length === 1 ? values[0] : <ul>{values.map((v) => <li key={v}>{v}</li>)}</ul>}</dd>
    </>
  )
}

const Chevron = ({ open }: { open: boolean }) => (
  <svg
    width="12"
    height="12"
    viewBox="0 0 24 24"
    fill="none"
    stroke="currentColor"
    strokeWidth="2.5"
    className={`faq-chevron${open ? ' open' : ''}`}
    aria-hidden
  >
    <path d="M9 6l6 6-6 6" />
  </svg>
)
