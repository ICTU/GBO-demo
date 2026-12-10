import { useEffect, useState } from 'react'
import { startConsent, startFailure, type StartFailure } from '../lib/consentFlow'
import { hypotheekConsentRequest } from '../lib/consentRequest'
import { ChecklistItem, CompletedDossierItems, DossierUser, HeaderBar } from '../components/dossier'
import { StartFailed } from '../components/startFailed'

export default function Start() {
  const [busy, setBusy] = useState(false)
  const [failure, setFailure] = useState<StartFailure | null>(null)

  // Back from the portal with the browser's back button, the page may come
  // from the back-forward cache, still busy.
  useEffect(() => {
    const reset = (e: PageTransitionEvent) => { if (e.persisted) setBusy(false) }
    window.addEventListener('pageshow', reset)
    return () => window.removeEventListener('pageshow', reset)
  }, [])

  const onLogin = async () => {
    setBusy(true)
    setFailure(null)
    try {
      window.location.assign(await startConsent(hypotheekConsentRequest()))
    } catch (err) {
      setFailure(startFailure(err))
      setBusy(false)
    }
  }

  return (
    <div className="hb-shell">
      <HeaderBar right={<DossierUser />} />

      <main className="hb-main">
        <div className="hb-eyebrow">Mijn dossier · Hypotheekaanvraag</div>
        <h1 className="hb-title">Uw dossier is bijna compleet</h1>
        <p className="hb-subtitle">
          Er ontbreekt nog één onderdeel. Vul uw inkomensgegevens aan om uw aanvraag af te ronden.
        </p>

        <ul className="hb-checklist" role="list">
          <CompletedDossierItems />
          <ChecklistItem
            state="todo"
            title="Inkomensgegevens"
            meta="Inkomstenbelasting 2024 en 2025"
            status="Nog aanvullen"
          />
        </ul>

        <section className="hb-cta">
          <h2>Inkomensgegevens aanvullen</h2>
          <p>
            Wij hebben uw inkomen over 2024 en 2025 nodig. U kunt dit veilig laten ophalen bij de
            Belastingdienst via MijnOverheid — u hoeft geen papieren op te sturen. Log in met DigiD om
            te beginnen.
          </p>
          <button className="hb-digid-btn" onClick={onLogin} disabled={busy}>
            <img src="/Logo_of_DigiD.png" alt="" width={36} height={36} />
            <span className="label">{busy ? 'Bezig…' : 'Inloggen met DigiD'}</span>
          </button>
          {failure && <StartFailed what="Het ophalen" failure={failure} />}
        </section>

      </main>
    </div>
  )
}
