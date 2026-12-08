import { useEffect, useMemo, useState } from 'react'
import type { HistoryRun, IssuancePayload, UsePayload } from '../types'
import { consentTokenFor, proofExpiredMessage, proofExpiry } from '../util/consentTokens'
import { consumerFor, DEFAULT_VBO_ID, isLvgScope } from '../util/consumer'

type Props = {
  payload: UsePayload
  setPayload: (p: UsePayload) => void
  history: HistoryRun[]
}

type IssuedConsent = { consent_id: string; label: string }

const DEFAULT_FIELDS = [
  'belastingjaar', 'verzamelinkomen', 'box1Inkomen',
  'status', 'indieningsdatum',
]

// The backend generates the GraphQL-query itself based on `belastingjaren`
// + `fields` (buildQuery in dienstverlener-backend/consumer/kind.go): Bedrag-fields
// are wrapped in an `... on AangifteIH` fragment, and the year filter
// travels inside the query so the PDP can enforce per-year consent. The
// query always contains `$bsn: BSN!` — the backend puts the placeholder for
// the consent's subject in `variables.bsn`, which is what travels to
// HV-Outway. After the PDP's allow, the sidecar at the source puts the BSN in
// its place, read from the consent token.
function previewQuery(fields: string[], jaren: number[]): string {
  const bedrag = fields.filter((f) => ['verzamelinkomen', 'box1Inkomen', 'box2Inkomen', 'box3Inkomen'].includes(f))
  const plain = fields.filter((f) => !bedrag.includes(f))
  const selection =
    plain.join('\n      ') +
    (bedrag.length
      ? `\n      ... on AangifteIH {\n        ${bedrag.map((f) => `${f} { waarde valuta }`).join('\n        ')}\n      }`
      : '')
  return `query($bsn: BSN!) {\n  ingeschrevenPersoon(bsn: $bsn) {\n    heeftBelastingjaarAangifte(belastingjaren: ${JSON.stringify(jaren)}) {\n      ${selection}\n    }\n  }\n}`
}

// The Installatie Register's question to LVG (buildOwnershipQuery in
// dienstverlener-backend/consumer/kind.go): the placeholder in $bsn, the
// VBO-id as asked. LVG answers with that VBO-id or null.
const LVG_QUERY = `query($bsn: BSN!, $vboId: String!) {\n  vbo(bsn: $bsn, vboId: $vboId) {\n    vboId\n  }\n}`

export default function UseForm({ payload, setPayload, history }: Props) {
  const issuedConsents = useMemo<IssuedConsent[]>(() => {
    const seen = new Set<string>()
    const out: IssuedConsent[] = []
    for (const h of history) {
      if (h.tab !== 'issuance' || h.outcome !== 'allow' || !h.consent_id) continue
      if (seen.has(h.consent_id)) continue
      seen.add(h.consent_id)
      const p = h.payload as IssuancePayload
      const bsn = p.citizen_bsn || '???'
      const scopes = (p.scopes ?? []).join('+') || '(geen scopes)'
      const time = new Date(h.ts).toLocaleTimeString('nl-NL', { hour: '2-digit', minute: '2-digit' })
      out.push({ consent_id: h.consent_id, label: `${bsn} · ${scopes} · ${time}` })
    }
    return out
  }, [history])

  // Selecting an issued consent prefills scope_id + belastingjaren from
  // that consent's scopes (bd:ib:<year>), so the query matches what the
  // citizen actually consented to.
  const onConsentSelect = (consentId: string) => {
    const run = history.find((h) => h.tab === 'issuance' && h.consent_id === consentId)
    const scopes = run ? ((run.payload as IssuancePayload).scopes ?? []) : []
    const years = scopes
      .map((s) => /^bd:ib:(\d{4})$/.exec(s)?.[1])
      .filter((y): y is string => !!y)
      .map(Number)
      .sort((a, b) => a - b)
    const lvg = scopes.find(isLvgScope)
    setPayload({
      ...payload,
      consent_id: consentId,
      consent_token: consentTokenFor(consentId),
      scope_id: lvg ?? scopes[0] ?? payload.scope_id,
      belastingjaren: years.length > 0 ? years : payload.belastingjaren,
      vbo_id: lvg ? payload.vbo_id || DEFAULT_VBO_ID : payload.vbo_id,
    })
  }

  // Render again when the token in the form expires, so the message shows
  // without another change to the form.
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const expiry = payload.consent_token ? proofExpiry(payload.consent_token) : null
    const wait = expiry === null ? null : expiry - Date.now()
    if (wait === null || wait <= 0) return
    const timer = setTimeout(() => setNow(Date.now()), wait + 1000)
    return () => clearTimeout(timer)
  }, [payload.consent_token])
  const expiredMessage = proofExpiredMessage(payload.consent_id, payload.consent_token ?? '', Math.max(now, Date.now()))

  const jaren = payload.belastingjaren ?? [2025]
  const fields = payload.fields ?? DEFAULT_FIELDS
  const lvg = isLvgScope(payload.scope_id)
  const preview = lvg ? LVG_QUERY : previewQuery(fields, jaren)

  return (
    <>
      <div className="field">
        <label htmlFor="cid">Consent-ID <span className="opt">(uit eerder issuance-scenario)</span></label>
        <div className="row2">
          <select
            id="cid"
            className="sel"
            value={payload.consent_id}
            onChange={(e) => onConsentSelect(e.target.value)}
          >
            <option value="">— kies uit eerdere issuance —</option>
            {issuedConsents.map(({ consent_id, label }) => (
              <option key={consent_id} value={consent_id}>{label}</option>
            ))}
          </select>
          <input
            className="inp mono"
            placeholder="of plak hier"
            value={payload.consent_id}
            onChange={(e) => setPayload({ ...payload, consent_id: e.target.value })}
          />
        </div>
      </div>

      <div className="field">
        <label htmlFor="ctok">Gesigneerde consent-context</label>
        <textarea
          id="ctok"
          className="inp mono"
          rows={3}
          placeholder="eyJ..."
          value={payload.consent_token ?? ''}
          onChange={(e) => setPayload({ ...payload, consent_token: e.target.value.trim() })}
        />
        {expiredMessage && <div className="hint" role="alert" style={{ fontSize: 12, color: 'var(--deny-br)', marginTop: 6 }}>{expiredMessage}</div>}
      </div>

      <div className="field">
        <label htmlFor="scope">Scope-ID <span className="opt">(voor deze aanvraag; de PDP toetst de query aan de scopes in het consent)</span></label>
        <input
          id="scope"
          className="inp mono"
          value={payload.scope_id ?? ''}
          onChange={(e) => setPayload({ ...payload, scope_id: e.target.value })}
          placeholder="bd:ib:2025"
        />
      </div>

      <div className="field">
        <label>Afnemer <span className="opt">(volgt uit de scope)</span></label>
        <div className="inp mono">{consumerFor(payload.scope_id).name}</div>
      </div>

      {lvg ? (
        <div className="field">
          <label htmlFor="vbo">VBO-id <span className="opt">(LVG antwoordt met dit VBO-id als de burger eigenaar is, anders null)</span></label>
          <input
            id="vbo"
            className="inp mono"
            value={payload.vbo_id ?? ''}
            onChange={(e) => setPayload({ ...payload, vbo_id: e.target.value.trim() })}
            placeholder={DEFAULT_VBO_ID}
          />
        </div>
      ) : (
      <div className="field">
        <label htmlFor="jaren">Belastingjaren <span className="opt">(comma-separated; PDP checkt elk jaar tegen consent-scopes)</span></label>
        <input
          id="jaren"
          className="inp mono"
          value={jaren.join(', ')}
          onChange={(e) => {
            const parsed = e.target.value
              .split(',')
              .map((s) => parseInt(s.trim(), 10))
              .filter((n) => !Number.isNaN(n))
            setPayload({ ...payload, belastingjaren: parsed })
          }}
        />
      </div>
      )}

      <div className="field">
        <label>
          GraphQL-query <span className="opt">(auto-generated; `variables.bsn` is de plaatshouder `consent:identity`, de bron zet er het BSN uit het consent-token voor in de plaats)</span>
        </label>
        <div className="ed-wrap">
          <div className="ed-bar">
            <span style={{ display: 'inline-flex', gap: 5 }}>
              <span style={{ width: 9, height: 9, borderRadius: '50%', background: '#ff5f57', display: 'inline-block' }} />
              <span style={{ width: 9, height: 9, borderRadius: '50%', background: '#febc2e', display: 'inline-block' }} />
              <span style={{ width: 9, height: 9, borderRadius: '50%', background: '#28c840', display: 'inline-block' }} />
            </span>
            <span>query.graphql (preview)</span>
          </div>
          <pre className="ed-ta" style={{ margin: 0, whiteSpace: 'pre-wrap' }}>{preview}</pre>
        </div>
      </div>
    </>
  )
}
