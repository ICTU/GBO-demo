/* The credential lifecycle block: the batch, validity and refresh settings
   of the credential issuer, per source (provider) and per attestation
   type (credential configuration), its test clock, and a timeline of what
   the wallets did with them. The
   portal only passes the settings on; the issuer decides what is valid.
   The backend has no lifecycle routes unless the deployment turns them on;
   then the block is not shown. */

/** A reuse policy of ARF Annex II (ETSI TS 119 472-3 clause 4.2.4.2): the
    methods in order of preference, the base method last, and the fields
    they need; the lifetime-left trigger in seconds. */
export type ReusePolicy = {
  methods: string[]
  batch_size?: number
  reissue_trigger_unused?: number
  reissue_trigger_lifetime_left?: number
}

export type ProviderSettings = { name: string; batch_size: number; overridden: boolean }

export type ValidityKind = 'days' | 'short' | 'minutes'

/** How long a credential is valid: days with a status reference, 24 hours
    or minutes (demo) without one. */
export type Validity = { kind: ValidityKind; days?: number; minutes?: number }

export type Refresh = { enabled: boolean; lifetime_seconds?: number }

export type ConfigurationSettings = {
  id: string
  provider: string
  name: string
  reuse_policy: ReusePolicy | null
  /** The batch size an EUDI wallet is held to: the policy's or the provider's. */
  batch_size: number
  overridden: boolean
  validity: Validity
  validity_overridden: boolean
  refresh: Refresh
  refresh_overridden: boolean
}

/** The test clock of the issuer's timers: how far it is ahead. */
export type ClockSettings = { offset_seconds: number }

export type LifecycleSettings =
  | { enabled: false }
  /** clock is null for an issuer without a test clock. */
  | { enabled: true; providers: ProviderSettings[]; configurations: ConfigurationSettings[]; clock: ClockSettings | null; error: string }

export type LifecycleEvent = {
  at: string
  kind: string
  provider: string
  profile: string
  session: string
  previous_session?: string
  flow?: string
  configurations?: string[]
  grant_type?: string
  wallet_provider?: string
  configuration?: string
  /** The configuration's format: dc+sd-jwt or mso_mdoc. */
  format?: string
  proof_type?: string
  keys_offered?: number
  batch_size?: number
  batch_size_from?: string
  credentials?: number
  key_fingerprints?: string[]
  /** credential_issued: the nbf and exp of the copies, RFC 3339. */
  not_before?: string
  expires_at?: string
  /** token_issued: when the access token expires by the issuer's test clock. */
  token_expires_at?: string
  error?: string
  error_description?: string
  notification?: string
  /** How far the test clock was ahead of the real time in at. */
  clock_offset_seconds?: number
  /** token_issued: the wallet provider's status of the Wallet Instance,
      valid or missing (no client_status in the WIA); absent when the
      issuer does not check it. */
  wia_status?: string
  /** token_issued, token_refused: the WIA's status entry. */
  wia_status_ref?: StatusRef
  /** credential_issued: the status of the key storage, as wia_status. */
  ka_status?: string
  ka_status_refs?: StatusRef[]
  /** credential_issued: what shortened a PID: the wia or ka entry, or
      the document_signer certificate of an mdoc. */
  expires_capped_by?: string
  /** credential_revoked: wallet_instance_revoked or key_storage_revoked. */
  reason?: string
}

/** An entry of a wallet provider's status list. */
export type StatusRef = { uri: string; idx: number }

/** A wallet session and the sessions its refreshes started, newest event last. */
export type SessionChain = {
  /** The labels of the sessions in this chain, first one first. */
  sessions: string[]
  provider: string
  profile: string
  events: LifecycleEvent[]
  last: string
}

const MESSAGES: Record<string, string> = {
  invalid_setting: 'De issuer weigert deze instelling.',
  invalid_request: 'Het verzoek is onvolledig.',
  unknown_provider: 'De issuer kent deze bron niet.',
  unknown_configuration: 'De issuer kent dit attestatietype niet.',
  issuer_unavailable: 'De credential issuer is niet bereikbaar. Draait het profiel eudi?',
  events_unavailable: 'De issuer kon de tijdlijn niet lezen.',
  no_status_reference: 'De tijdlijn toont voor deze sessie geen statusvermelding van de wallet provider.',
  check_failed: 'De controle bij de wallet provider mislukte.',
}

/** The message for a refusal: the issuer's own reason when it gives one. */
export function lifecycleMessage(status: number | null, body: unknown): string {
  if (status === null) return 'De portal-backend is niet bereikbaar.'
  const answer = (body ?? {}) as { error?: unknown; error_description?: unknown }
  const code = typeof answer.error === 'string' ? answer.error : `HTTP ${status}`
  const base = MESSAGES[code] ?? `Mislukt (${code}).`
  if (typeof answer.error_description !== 'string' || !answer.error_description) return base
  return `${base.replace(/\.$/, '')}: ${answer.error_description}`
}

/** The settings answer; status null is a request that got no answer. */
export function lifecycleSettingsFrom(status: number | null, body: unknown): LifecycleSettings {
  if (status === 404) return { enabled: false }
  const answer = (body ?? {}) as { providers?: unknown; configurations?: unknown; clock?: { offset_seconds?: unknown } }
  if (status === 200 && Array.isArray(answer.providers) && Array.isArray(answer.configurations)) {
    const offset = answer.clock?.offset_seconds
    return {
      enabled: true, error: '',
      providers: answer.providers as ProviderSettings[],
      configurations: (answer.configurations as ConfigurationSettings[]).map((c) => ({ ...c, reuse_policy: reusePolicyFrom(c.reuse_policy) })),
      clock: typeof offset === 'number' ? { offset_seconds: offset } : null,
    }
  }
  return { enabled: true, providers: [], configurations: [], clock: null, error: lifecycleMessage(status, body) }
}

/** A reuse policy as the issuer sends it. An issuer from before the other
    reuse methods sends {method, batch_size, reissue_trigger_unused}; that is
    read as a list of one method, so a portal ahead of its issuer still
    shows the policy. A shape it does not know reads as no policy. */
export function reusePolicyFrom(raw: unknown): ReusePolicy | null {
  if (!raw || typeof raw !== 'object') return null
  const p = raw as ReusePolicy & { method?: unknown }
  if (Array.isArray(p.methods) && p.methods.every((m) => typeof m === 'string')) return p
  if (typeof p.method === 'string') {
    const { method, ...rest } = p
    return { ...rest, methods: [method] }
  }
  return null
}

export function lifecycleEventsFrom(status: number | null, body: unknown): LifecycleEvent[] | { error: string } {
  const events = (body as { events?: unknown } | undefined)?.events
  if (status === 200 && Array.isArray(events)) return events as LifecycleEvent[]
  return { error: lifecycleMessage(status, body) }
}

function plural(n: number, one: string, more: string): string {
  return `${n} ${n === 1 ? one : more}`
}

/** A number of seconds as days, hours and minutes; under a minute as seconds. */
export function durationText(seconds: number): string {
  if (seconds > 0 && seconds < 60) return plural(seconds, 'seconde', 'seconden')
  const days = Math.floor(seconds / 86400)
  const hours = Math.floor((seconds % 86400) / 3600)
  const minutes = Math.floor((seconds % 3600) / 60)
  const parts = [days && plural(days, 'dag', 'dagen'), hours && `${hours} uur`, minutes && plural(minutes, 'minuut', 'minuten')]
    .filter(Boolean)
  return parts.length ? parts.join(' ') : '0 minuten'
}

export function validityText(v: Validity): string {
  switch (v.kind) {
    case 'short': return '24 uur · zonder status'
    case 'minutes': return `${plural(v.minutes ?? 0, 'minuut', 'minuten')} · zonder status (demo)`
    default: return `${plural(v.days ?? 0, 'dag', 'dagen')} · met status`
  }
}

export function refreshText(r: Refresh): string {
  return r.enabled ? `aan · ${durationText(r.lifetime_seconds ?? 0)}` : 'uit'
}

/** The validity the form asks for; null when the number is not whole. The
    issuer decides the bounds. */
export function validityBody(kind: ValidityKind, amount: string): Validity | null {
  if (kind === 'short') return { kind }
  const n = wholeNumber(amount, 0)
  if (n === null) return null
  return kind === 'days' ? { kind, days: n } : { kind, minutes: n }
}

export const DURATION_UNITS = { minuten: 60, uren: 3600, dagen: 86400 } as const
export type DurationUnit = keyof typeof DURATION_UNITS

/** The refresh the form asks for; null when on without a whole number. */
export function refreshBody(enabled: boolean, amount: string, unit: DurationUnit): Refresh | null {
  if (!enabled) return { enabled }
  const n = wholeNumber(amount, 0)
  return n === null ? null : { enabled, lifetime_seconds: n * DURATION_UNITS[unit] }
}

/** The base method of a reuse policy, which every wallet supports, or none. */
export type ReuseBase = 'none' | 'once_only' | 'limited_time'
/** The optional methods before the base method, in order of preference. */
export const REUSE_EXTRAS = ['', 'rotating-batch', 'per-relying-party', 'rotating-batch,per-relying-party', 'per-relying-party,rotating-batch'] as const
export type ReuseExtra = (typeof REUSE_EXTRAS)[number]

/** The units of the trigger on lifetime left, which the issuer takes in
    whole seconds. */
export const LEFT_UNITS = { seconden: 1, ...DURATION_UNITS } as const
export type LeftUnit = keyof typeof LEFT_UNITS

// The largest unit that holds a lifetime left in whole numbers, so a saved
// value comes back exactly.
function leftFields(seconds: number): { left: string; unit: LeftUnit } {
  for (const unit of ['dagen', 'uren', 'minuten', 'seconden'] as LeftUnit[]) {
    if (seconds > 0 && seconds % LEFT_UNITS[unit] === 0) return { left: String(seconds / LEFT_UNITS[unit]), unit }
  }
  return { left: '1', unit: 'uren' }
}

/** The form fields of a type's reuse policy. */
export type PolicyDraft = { base: ReuseBase; extra: ReuseExtra; batch: string; trigger: string; left: string; unit: LeftUnit }

/** Which fields the methods need: batch size for once_only, rotating-batch
    and per-relying-party; the trigger on unused credentials for once_only
    and per-relying-party; the trigger on lifetime left for limited_time,
    rotating-batch and per-relying-party. */
export function reuseFields(methods: string[]): { batch: boolean; unused: boolean; left: boolean } {
  const has = (m: string) => methods.includes(m)
  const perRP = has('per-relying-party')
  return {
    batch: has('once_only') || has('rotating-batch') || perRP,
    unused: has('once_only') || perRP,
    left: has('limited_time') || has('rotating-batch') || perRP,
  }
}

/** The methods of a draft: the optional ones first, the base method last. */
export function draftMethods(d: PolicyDraft): string[] {
  if (d.base === 'none') return []
  return [...(d.extra ? d.extra.split(',') : []), d.base]
}

/** The form fields for the reuse policy the issuer has in force. */
export function policyDraftOf(c: ConfigurationSettings): PolicyDraft {
  const p = c.reuse_policy
  if (!p) return { base: 'none', extra: '', batch: '3', trigger: '1', left: '1', unit: 'uren' }
  const base = (p.methods[p.methods.length - 1] ?? 'none') as ReuseBase
  const extra = p.methods.slice(0, -1).join(',')
  return {
    base,
    extra: (REUSE_EXTRAS as readonly string[]).includes(extra) ? (extra as ReuseExtra) : '',
    batch: p.batch_size === undefined ? '3' : String(p.batch_size),
    trigger: p.reissue_trigger_unused === undefined ? '1' : String(p.reissue_trigger_unused),
    ...leftFields(p.reissue_trigger_lifetime_left ?? 0),
  }
}

/** The reuse policy the form asks for, with only the fields its methods
    need; null for no policy or when a needed number is not whole. The
    issuer decides the rest. */
export function policyBody(d: PolicyDraft): ReusePolicy | null {
  const methods = draftMethods(d)
  if (methods.length === 0) return null
  const need = reuseFields(methods)
  const out: ReusePolicy = { methods }
  if (need.batch) {
    const n = wholeNumber(d.batch, 0)
    if (n === null) return null
    out.batch_size = n
  }
  if (need.unused) {
    const n = wholeNumber(d.trigger, 0)
    if (n === null) return null
    out.reissue_trigger_unused = n
  }
  if (need.left) {
    const n = wholeNumber(d.left, 0)
    if (n === null) return null
    out.reissue_trigger_lifetime_left = n * LEFT_UNITS[d.unit]
  }
  return out
}

/** Whether the issuer sends validity and refresh for every attestation
    type; an older issuer does not, and then the portal does not show them. */
export function hasLifetimeSettings(configurations: ConfigurationSettings[]): boolean {
  const c = configurations as Partial<ConfigurationSettings>[]
  return c.length > 0 && c.every((x) => typeof x.validity?.kind === 'string' && typeof x.refresh?.enabled === 'boolean')
}

/** The form fields of a type's validity and refresh. */
export type LifetimeDraft = { kind: ValidityKind; amount: string; refresh: boolean; lifetime: string; unit: DurationUnit }

// The largest unit that holds a lifetime in whole numbers.
function lifetimeFields(seconds: number): { lifetime: string; unit: DurationUnit } {
  for (const unit of ['dagen', 'uren', 'minuten'] as DurationUnit[]) {
    if (seconds > 0 && seconds % DURATION_UNITS[unit] === 0) return { lifetime: String(seconds / DURATION_UNITS[unit]), unit }
  }
  return { lifetime: '', unit: 'uren' }
}

/** The form fields for the validity and refresh the issuer has in force. */
export function lifetimeDraftOf(c: ConfigurationSettings): LifetimeDraft {
  const v = c.validity
  return {
    kind: v.kind,
    amount: v.kind === 'days' ? String(v.days ?? '') : v.kind === 'minutes' ? String(v.minutes ?? '') : '',
    refresh: c.refresh.enabled,
    ...lifetimeFields(c.refresh.lifetime_seconds ?? 0),
  }
}

/** The note on an event that happened while the test clock was ahead. */
export function clockNote(e: LifecycleEvent): string {
  return e.clock_offset_seconds ? `testklok +${durationText(e.clock_offset_seconds)}` : ''
}

/** Parses a whole number of at least min from a form field. */
export function wholeNumber(value: string, min: number): number | null {
  const n = Number(value)
  return value.trim() !== '' && Number.isInteger(n) && n >= min ? n : null
}

/** Orders two RFC 3339 times as instants, to the nanosecond: as text,
    10:00:00.1Z sorts before 10:00:00Z, and Date.parse keeps only
    milliseconds. Array.prototype.sort is stable, so equal times keep the
    order the source gave. */
export function byTime(a: string, b: string): number {
  const [sa, fa] = instant(a)
  const [sb, fb] = instant(b)
  if (sa !== sb) return sa - sb
  return fa < fb ? -1 : fa > fb ? 1 : 0
}

/** A time as whole seconds (in milliseconds) and nine digits of fraction. */
function instant(t: string): [number, string] {
  const m = /^(.*T\d\d:\d\d:\d\d)(?:\.(\d+))?(Z|[+-]\d\d:\d\d)$/i.exec(t)
  if (!m) return [Date.parse(t), '000000000']
  return [Date.parse(m[1] + m[3]), (m[2] ?? '').padEnd(9, '0').slice(0, 9)]
}

/** Groups events by wallet session; a refresh joins the chain of the
    session it continues. Chains with the latest event first. */
export function sessionChains(events: LifecycleEvent[]): SessionChain[] {
  const chainOf = new Map<string, SessionChain>()
  const chains: SessionChain[] = []
  for (const e of [...events].sort((a, b) => byTime(a.at, b.at))) {
    let chain = chainOf.get(e.session)
    if (!chain && e.previous_session) chain = chainOf.get(e.previous_session)
    if (!chain) {
      chain = { sessions: [], provider: e.provider, profile: e.profile, events: [], last: e.at }
      chains.push(chain)
    }
    if (!chain.sessions.includes(e.session)) {
      chain.sessions.push(e.session)
      chainOf.set(e.session, chain)
    }
    chain.events.push(e)
    chain.last = e.at
  }
  return chains.sort((a, b) => byTime(b.last, a.last))
}

const KIND_LABELS: Record<string, string> = {
  session_started: 'sessie gestart',
  token_issued: 'token',
  token_refused: 'token geweigerd',
  credential_issued: 'uitgegeven',
  credential_deferred: 'uitgesteld',
  credential_refused: 'geweigerd',
  notification_received: 'notificatie',
  credential_revoked: 'ingetrokken',
  wallet_status_unavailable: 'status onbekend',
}

export function kindLabel(kind: string): string {
  return KIND_LABELS[kind] ?? kind
}

const GRANTS: Record<string, string> = {
  'urn:ietf:params:oauth:grant-type:pre-authorized_code': 'pre-authorized code',
  authorization_code: 'authorization code (login)',
  refresh_token: 'refresh token',
}

const PROOFS: Record<string, string> = {
  attestation: 'attestation proof (key attestation)',
  jwt: 'jwt proof',
  'jwt+key_attestation': 'jwt proof met key attestation',
}

const STATUS_TEXT: Record<string, string> = { valid: 'geldig', missing: 'niet te controleren', revoked: 'ingetrokken' }

/** The wallet provider's status of the WIA or the key storage, as checked. */
function walletStatusText(what: 'WIA' | 'KA', status: string | undefined): string {
  return status ? `${what}-status ${STATUS_TEXT[status] ?? status}` : ''
}

const CAPPED_BY: Record<string, string> = { wia: 'WIA-status', ka: 'KA-status', document_signer: 'Document Signer-certificaat' }

const FORMATS: Record<string, string> = { 'dc+sd-jwt': 'SD-JWT VC', mso_mdoc: 'mdoc' }

/** The name of a credential format; '' when it is unknown. */
export function formatText(format: string | undefined): string {
  return format ? FORMATS[format] ?? format : ''
}

/** The configuration of an event, with its format when the issuer named it. */
function configurationText(e: LifecycleEvent): string {
  const format = formatText(e.format)
  return format ? `${e.configuration} (${format})` : e.configuration ?? ''
}

const REVOKED_FOR: Record<string, string> = {
  wallet_instance_revoked: 'Wallet Instance ingetrokken door de wallet provider',
  key_storage_revoked: 'sleutelopslag ingetrokken door de wallet provider',
  reissued: 'vervangen door een nieuwe uitgifte',
  no_data: 'de bron heeft geen gegevens meer',
}

function copies(n: number | undefined): string {
  return plural(n ?? 0, 'exemplaar', 'exemplaren')
}

/** A wallet status that could not be checked: shown as a warning. */
export function walletStatusWarning(e: LifecycleEvent): string {
  if (e.wia_status === 'missing') return walletStatusText('WIA', e.wia_status)
  if (e.ka_status === 'missing') return walletStatusText('KA', e.ka_status)
  return ''
}

function batchText(e: LifecycleEvent): string {
  if (!e.batch_size) return ''
  return `batch size ${e.batch_size} (${e.batch_size_from === 'reuse_policy' ? 'beleid van het type' : 'bron'})`
}

/** What an event says, in one line. */
export function describe(e: LifecycleEvent): string {
  switch (e.kind) {
    case 'session_started':
      return `${e.flow === 'authorization_code' ? 'Login' : 'Aanbod'} voor ${(e.configurations ?? []).join(', ')}`
    case 'token_issued':
      return [GRANTS[e.grant_type ?? ''] ?? e.grant_type, e.wallet_provider && `wallet provider ${e.wallet_provider}`,
        e.wia_status === 'valid' && walletStatusText('WIA', e.wia_status)]
        .filter(Boolean).join(' · ')
    case 'credential_issued':
      return [`${e.credentials ?? 0} ${e.credentials === 1 ? 'exemplaar' : 'exemplaren'} van ${configurationText(e)}`,
        `${e.keys_offered ?? 0} sleutels aangeboden`, batchText(e), PROOFS[e.proof_type ?? ''] ?? e.proof_type,
        e.ka_status === 'valid' && walletStatusText('KA', e.ka_status),
        e.expires_capped_by && `geldigheid afgekapt vóór einde ${CAPPED_BY[e.expires_capped_by] ?? e.expires_capped_by}`]
        .filter(Boolean).join(' · ')
    case 'credential_revoked':
      return `${copies(e.credentials)} van ${configurationText(e)} ingetrokken: ${REVOKED_FOR[e.reason ?? ''] ?? e.reason}`
    case 'wallet_status_unavailable':
      return [`statuslijst niet te lezen, ${copies(e.credentials)} van ${configurationText(e)}`, 'volgende ronde opnieuw',
        e.error_description].filter(Boolean).join(' · ')
    case 'token_refused':
      return [GRANTS[e.grant_type ?? ''] ?? e.grant_type, `${e.error}${e.error_description ? `: ${e.error_description}` : ''}`,
        e.wia_status === 'revoked' && walletStatusText('WIA', e.wia_status)]
        .filter(Boolean).join(' · ')
    case 'credential_deferred':
      // At the deferred request the issuer also waits for a wallet
      // provider status list it cannot read.
      return [`${configurationText(e)}: ${e.error === 'temporarily_unavailable' ? 'wallet-status niet te lezen' : 'de bron antwoordde nog niet'}`,
        `${e.keys_offered ?? 0} sleutels aangeboden`]
        .join(' · ')
    case 'credential_refused':
      // Events from before the issuer named the format name no
      // configuration here.
      return [e.format && configurationText(e), `${e.error}${e.error_description ? `: ${e.error_description}` : ''}`,
        e.keys_offered ? `${e.keys_offered} sleutels aangeboden` : '', batchText(e),
        e.ka_status === 'revoked' && walletStatusText('KA', e.ka_status)]
        .filter(Boolean).join(' · ')
    case 'notification_received':
      // Events from before the issuer named the configuration have none.
      return [e.configuration && configurationText(e), e.notification].filter(Boolean).join(': ')
    default:
      return ''
  }
}

/* ── Test relying party ──────────────────────────────────────────────────
   Two fictional relying parties ask a wallet for an attestation of the own
   issuer. Each presentation names the copy by the fingerprint of its
   holder key, so the block can put it next to the issuance it came from. */

export type RPParty = { id: string; name: string; client_id: string }

/** An attestation type of the test relying parties: an SD-JWT VC named by
    its vct, or an mdoc (format mso_mdoc) by its doctype, whose claims are
    [namespace, element] paths. claim_names holds the Dutch names of claims
    by claimLabel; a claim, or an older configuration, may have none. */
export type RPCredential = {
  id: string; name: string; format?: string; vct?: string; doctype?: string; claims: string[][]; claim_names?: Record<string, string>
}

export type RPCatalog =
  | { enabled: false }
  | { enabled: true; parties: RPParty[]; credentials: RPCredential[]; error: string }

export type RPEvent = {
  at: string
  kind: 'presented' | 'declined' | 'rejected' | string
  session: string
  relying_party: string
  relying_party_name: string
  configuration: string
  format?: string
  vct?: string
  doctype?: string
  claims: string[]
  key_fingerprint?: string
  status?: string
  error?: string
  error_description?: string
}

export type RPRequest = { link: string; expires_at: string; session: string } | { error: string }

/** Where an open request stands: a request is answered once, and expires. */
export type RequestState = { state: 'open' } | { state: 'answered'; event: RPEvent } | { state: 'expired' }

/** Where a presented copy came from: which issuance, which copy; or how
    many issuances it could have come from, when more than one. */
export type CopyOrigin = { chain: SessionChain; copy: number; of: number } | { ambiguous: number }

const RP_MESSAGES: Record<string, string> = {
  unknown_relying_party: 'De testpartij bestaat niet (meer).',
  unknown_credential: 'De testpartij is niet geregistreerd voor dit attestatietype. Draai aspire/scripts/provision.sh test-relying-parties opnieuw.',
  invalid_claims: 'Kies een of meer claims, elk één keer.',
}

const MDOC = 'mso_mdoc'

/** The attestation type a relying party verifies, of a credential in its
    catalog or of a presentation: the VCT of an SD-JWT VC, the doctype of an
    mdoc, marked as one so the two never meet. Undefined when not named. */
export function credentialType(c: Pick<RPCredential, 'format' | 'vct' | 'doctype'>): string | undefined {
  if (c.format === MDOC) return c.doctype ? `${MDOC}:${c.doctype}` : undefined
  return c.vct || undefined
}

export function rpCatalogFrom(status: number | null, body: unknown): RPCatalog {
  if (status === 404) return { enabled: false }
  const answer = (body ?? {}) as { relying_parties?: unknown; credentials?: unknown }
  if (status === 200 && Array.isArray(answer.relying_parties) && Array.isArray(answer.credentials)) {
    return { enabled: true, error: '', parties: answer.relying_parties as RPParty[], credentials: answer.credentials as RPCredential[] }
  }
  return { enabled: true, parties: [], credentials: [], error: lifecycleMessage(status, body) }
}

export function rpRequestFrom(status: number | null, body: unknown): RPRequest {
  const answer = (body ?? {}) as { link?: unknown; expires_at?: unknown; error?: unknown }
  const session = (body as { session?: unknown } | undefined)?.session
  if (status === 201 && typeof answer.link === 'string' && typeof answer.expires_at === 'string' && typeof session === 'string') {
    return { link: answer.link, expires_at: answer.expires_at, session }
  }
  if (typeof answer.error === 'string' && RP_MESSAGES[answer.error]) return { error: RP_MESSAGES[answer.error] }
  return { error: lifecycleMessage(status, body) }
}

export function rpEventsFrom(status: number | null, body: unknown): RPEvent[] | { error: string } {
  const events = (body as { events?: unknown } | undefined)?.events
  if (status === 200 && Array.isArray(events)) return events as RPEvent[]
  return { error: lifecycleMessage(status, body) }
}

/** The issuance a presented copy came from: one of the same attestation
    type (credentialType: the VCT, or an mdoc's doctype), issued before the
    presentation, with the copy's key fingerprint. The relying party
    verifies the type, not the configuration: two configurations of one
    type (two tax years) both answer a request for either. vctOf gives the
    type of an issuer configuration; without one, the configurations must
    be equal. A wallet may use a key again in a
    later issuance, so more than one candidate is ambiguous, not a guess. */
export function copyOrigin(
  chains: SessionChain[],
  presented: Pick<RPEvent, 'key_fingerprint' | 'configuration' | 'format' | 'vct' | 'doctype' | 'at'>,
  vctOf: (configuration: string) => string | undefined = () => undefined,
): CopyOrigin | null {
  const fp = presented.key_fingerprint
  if (!fp) return null
  const sameType = (configuration: string | undefined) => {
    const type = configuration ? vctOf(configuration) : undefined
    return type !== undefined ? type === credentialType(presented) : configuration === presented.configuration
  }
  const found: { chain: SessionChain; copy: number; of: number }[] = []
  for (const chain of chains) {
    for (const e of chain.events) {
      const i = (e.key_fingerprints ?? []).indexOf(fp)
      if (e.kind === 'credential_issued' && i >= 0 && sameType(e.configuration) && byTime(e.at, presented.at) <= 0) {
        found.push({ chain, copy: i + 1, of: e.key_fingerprints!.length })
      }
    }
  }
  if (found.length > 1) return { ambiguous: found.length }
  return found[0] ?? null
}

/** The chain a presentation belongs under, if it has exactly one origin. */
export function originChain(origin: CopyOrigin | null): SessionChain | null {
  return origin && 'chain' in origin ? origin.chain : null
}

const STATUS_LABELS: Record<string, string> = {
  valid: 'geldig', revoked: 'ingetrokken', expired: 'verlopen', short_lived: 'geldig · zonder status (kortlevend)',
}

const OUTCOMES: Record<string, string> = {
  presented: 'de wallet toonde een exemplaar', declined: 'de wallet weigerde', rejected: 'de testpartij wees de presentatie af',
}

/** The answer to a presentation request, for the request's own block: a
    presented copy with the status the test relying party read, which
    records a revoked or expired copy instead of rejecting it. */
export function answerText(e: RPEvent): string {
  const outcome = OUTCOMES[e.kind] ?? e.kind
  const status = e.kind === 'presented' && e.status ? STATUS_LABELS[e.status] ?? e.status : ''
  return status ? `${outcome} · ${status}` : outcome
}

/** What a presentation event says, in one line. */
export function describeRP(e: RPEvent, origin: CopyOrigin | null): string {
  const format = formatText(e.format)
  const what = `${e.configuration} (${format ? `${format}: ` : ''}${e.claims.join(', ')})`
  switch (e.kind) {
    case 'presented':
      return [`getoond aan ${e.relying_party_name}: ${what}`,
        !origin ? 'uitgifte niet in de tijdlijn'
          : 'ambiguous' in origin ? `exemplaar in ${origin.ambiguous} uitgiftes, niet eenduidig`
            : `exemplaar ${origin.copy} van ${origin.of}`,
        STATUS_LABELS[e.status ?? ''] ?? e.status].filter(Boolean).join(' · ')
    case 'declined':
      return `geweigerd door de wallet voor ${e.relying_party_name}: ${what}${e.error ? ` (${e.error})` : ''}`
    case 'rejected':
      return `afgewezen door ${e.relying_party_name}: ${e.error_description ?? e.error ?? ''}`
    default:
      return ''
  }
}

/** Whether a request was answered (its event is in the timeline) or has
    expired; the form then takes its link away. */
export function requestState(req: { session: string; expires_at: string }, events: RPEvent[], now: Date): RequestState {
  const event = events.find((e) => e.session === req.session)
  if (event) return { state: 'answered', event }
  if (now.getTime() >= new Date(req.expires_at).getTime()) return { state: 'expired' }
  return { state: 'open' }
}

/** The presentations after a poll: a failed poll keeps those known so
    far, so an answered request does not show its QR code again, and says
    why it failed. */
export function nextRPEvents(known: RPEvent[], answer: RPEvent[] | { error: string }): { events: RPEvent[]; error: string } {
  return Array.isArray(answer) ? { events: answer, error: '' } : { events: known, error: answer.error }
}

/**
 * Orders the answers of polls that overlap: start numbers a poll, apply
 * tells whether its answer may be shown, which it may not once the answer of
 * a later poll was shown.
 */
export function pollOrder(): { start: () => number; apply: (poll: number) => boolean } {
  let started = 0
  let applied = 0
  return {
    start: () => ++started,
    apply: (poll) => {
      if (poll <= applied) return false
      applied = poll
      return true
    },
  }
}

/** A claim path as a key in the form. */
export function claimLabel(path: string[]): string {
  return path.join('.')
}

/** A claim path as the form shows it: of an mdoc the element identifier,
    without its namespace. */
export function claimText(path: string[], format?: string): string {
  return format === MDOC ? path[path.length - 1] : path.join('.')
}

/** The Dutch name of a claim, empty when the issuer gives none. */
export function claimName(cred: Pick<RPCredential, 'claim_names'>, path: string[]): string {
  // A claim may be called what every object has, such as constructor: that
  // is no name.
  const name: unknown = cred.claim_names?.[claimLabel(path)]
  return typeof name === 'string' ? name : ''
}

/** How far a server's clock is ahead of the local one, from its Date header
    (whole seconds, so the skew is known to within a second); the previous
    skew when the header is missing or unreadable. */
export function skewFrom(dateHeader: string | null, localMs: number, previous: number): number {
  const server = dateHeader ? Date.parse(dateHeader) : NaN
  if (Number.isNaN(server)) return previous
  const skew = server - localMs
  // Within a second the header cannot tell: keep 0 rather than jitter.
  return Math.abs(skew) < 1000 ? 0 : skew
}
