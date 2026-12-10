import type { StartFailure, StartFailureDetails } from '../lib/consentFlow'

// StartFailed is what the citizen sees when a consent request did not start.
// "Probeer het later opnieuw" is only there when trying again can help: a
// request the consent portal refused is refused again.
export function StartFailed({ what, failure }: { what: string; failure: StartFailure }) {
  return (
    <>
      <p className="hb-status-denied hb-start-failed" role="alert">
        {what} via MijnOverheid kan nu niet worden gestart.
        {failure.retry && ' Probeer het later opnieuw.'}
      </p>
      {failure.details && <DemoRefusalDetails details={failure.details} />}
    </>
  )
}

// DemoRefusalDetails shows the refusal as the backend passed it on, closed
// until someone opens it. Demo shortcut: it is here so the reason is visible
// without the browser's developer tools, and it looks unlike the rest of the
// page to say so. A real provider chooses its own message for the citizen and
// keeps the reason in its own log. The values are the consent portal's own,
// untranslated, and are rendered as text.
function DemoRefusalDetails({ details }: { details: StartFailureDetails }) {
  const rows = [
    ['HTTP-status', String(details.status)],
    ['error', details.error],
    ['reason', details.reason],
    ['error_description', details.description],
  ].filter(([, value]) => value)
  return (
    <details className="hb-demo-details">
      <summary>
        <span className="hb-demo-tag">Alleen voor de demo</span>
        Technische details
      </summary>
      <p>
        Dit is het antwoord van het toestemmingsportaal op het verzoek van de dienstverlener. Een
        echte dienstverlener toont dit niet aan de burger: hij kiest zelf zijn melding en legt de
        reden vast in zijn eigen log.
      </p>
      <dl>
        {rows.map(([name, value]) => (
          <div key={name}>
            <dt>{name}</dt>
            <dd>{value}</dd>
          </div>
        ))}
      </dl>
    </details>
  )
}
