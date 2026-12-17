/* Test cards of the credential lifecycle: a card sets the reuse policy,
   validity and refresh of one attestation type, lists the steps to take
   with a wallet, and checks what the timeline shows against what the card
   expects. The issuer events say how many copies were issued and which
   session a refresh continues; the test relying party names the presented
   copy by its key fingerprint, so reuse shows. The checks are pure
   functions of those events; the card component only applies settings and
   polls. */

import {
  byTime, credentialType, durationText, refreshText, validityText,
  type ConfigurationSettings, type LifecycleEvent, type Refresh, type ReusePolicy, type RPEvent, type Validity,
} from './lifecycle.ts'

export type CardId = 'A' | 'B' | 'C' | 'D' | 'R'

/** What a card sets on the attestation type; validity null keeps (resets
    to) the configured validity. */
export type CardSettings = { policy: ReusePolicy; validity: Validity | null; refresh: Refresh }

/** What a step asks: fetch the credential, show it to test relying party
    a or b, move the test clock, or wait. */
export type StepAction = 'fetch' | 'a' | 'b' | 'clock' | 'wait'

export type CardStep = { text: string; do: StepAction }

export type TestCard = {
  id: CardId
  title: string
  settings: CardSettings
  /** The steps, in the order the checks expect them. */
  steps: CardStep[]
  /** The card offers to move the test clock ahead by this many seconds. */
  clockStep?: number
  checks: string[]
}

/** How long the refresh token of a card lives: long enough for every card. */
const REFRESH: Refresh = { enabled: true, lifetime_seconds: 86400 }

/** The lifetime-left trigger of B, C and D: 25 minutes. */
export const LEFT_SECONDS = 1500

/** The validity of card B, in minutes. */
export const B_VALIDITY_MINUTES = 30

/** How far card R moves the test clock: past the 10 minutes of an access token. */
export const R_CLOCK_SECONDS = 660

const FETCH: CardStep = { text: 'Haal het credential op met de wallet.', do: 'fetch' }
const SHOW_A: CardStep = { text: 'Toon het aan testpartij A.', do: 'a' }
const SHOW_B: CardStep = { text: 'Toon het aan testpartij B.', do: 'b' }

const ONCE_ONLY_3: ReusePolicy = { methods: ['once_only'], batch_size: 3, reissue_trigger_unused: 1 }

export const CARDS: TestCard[] = [
  {
    id: 'A', title: 'once_only · batch 3 · trigger 1',
    settings: { policy: ONCE_ONLY_3, validity: null, refresh: REFRESH },
    steps: [FETCH, SHOW_A, SHOW_B, SHOW_A],
    checks: ['Uitgifte van 3 exemplaren', 'Elke presentatie toont een ander exemplaar', 'Na de 2e presentatie een nieuwe uitgifte van 3'],
  },
  {
    id: 'B', title: `limited_time · ${B_VALIDITY_MINUTES} minuten geldig · trigger 25 minuten`,
    settings: {
      policy: { methods: ['limited_time'], reissue_trigger_lifetime_left: LEFT_SECONDS },
      validity: { kind: 'minutes', minutes: B_VALIDITY_MINUTES }, refresh: REFRESH,
    },
    steps: [FETCH, { text: 'Wacht ongeveer 5 minuten (echte tijd: de testklok verschuift de geldigheid niet).', do: 'wait' }],
    checks: ['Uitgifte van 1 exemplaar', 'Vóór het verlopen een nieuwe uitgifte van 1'],
  },
  {
    id: 'C', title: 'rotating-batch, dan once_only · batch 3',
    settings: {
      policy: { methods: ['rotating-batch', 'once_only'], batch_size: 3, reissue_trigger_unused: 1, reissue_trigger_lifetime_left: LEFT_SECONDS },
      validity: null, refresh: REFRESH,
    },
    steps: [FETCH, SHOW_A, SHOW_B, SHOW_A, SHOW_B],
    checks: ['Uitgifte van 3 exemplaren', 'De wallet volgt rotating-batch (hergebruik) of valt terug op once_only (nieuwe batch)'],
  },
  {
    id: 'D', title: 'per-relying-party, dan limited_time · batch 3',
    settings: {
      policy: { methods: ['per-relying-party', 'limited_time'], batch_size: 3, reissue_trigger_unused: 1, reissue_trigger_lifetime_left: LEFT_SECONDS },
      validity: null, refresh: REFRESH,
    },
    steps: [FETCH, SHOW_A, { text: 'Toon het nog eens aan testpartij A.', do: 'a' }, SHOW_B],
    checks: ['Een uitgifte', 'De wallet volgt per-relying-party (vast exemplaar per partij) of valt terug op limited_time (één exemplaar)'],
  },
  {
    id: 'R', title: 'once_only · batch 3 · access token verlopen',
    settings: { policy: ONCE_ONLY_3, validity: null, refresh: REFRESH },
    steps: [FETCH, SHOW_A, { text: 'Zet de testklok 11 minuten vooruit: het access token (10 minuten) verloopt.', do: 'clock' }, SHOW_B],
    clockStep: R_CLOCK_SECONDS,
    checks: ['Uitgifte van 3 exemplaren', 'Na de 2e presentatie een token via refresh token dat de sessie voortzet',
      'Daarna een nieuwe uitgifte van 3'],
  },
]

export function card(id: CardId): TestCard {
  return CARDS.find((c) => c.id === id)!
}

export function policyText(p: ReusePolicy | null): string {
  if (!p) return 'geen beleid'
  return [p.methods.join(' → '), p.batch_size !== undefined && `batch ${p.batch_size}`,
    p.reissue_trigger_unused !== undefined && `trigger ongebruikt ${p.reissue_trigger_unused}`,
    p.reissue_trigger_lifetime_left !== undefined && `trigger looptijd ${durationText(p.reissue_trigger_lifetime_left)}`]
    .filter(Boolean).join(' · ')
}

/** What starting the card changes on the attestation type, one line each;
    empty when it already has the card's settings. */
export function cardChanges(c: TestCard, current: ConfigurationSettings): string[] {
  const out: string[] = []
  const policyNow = policyText(current.reuse_policy)
  const policyNew = policyText(c.settings.policy)
  if (policyNow !== policyNew) out.push(`beleid: ${policyNow} → ${policyNew}`)
  if (c.settings.validity === null) {
    if (current.validity_overridden) out.push(`geldigheid: ${validityText(current.validity)} → zoals geconfigureerd`)
  } else if (validityText(current.validity) !== validityText(c.settings.validity)) {
    out.push(`geldigheid: ${validityText(current.validity)} → ${validityText(c.settings.validity)}`)
  }
  if (refreshText(current.refresh) !== refreshText(c.settings.refresh)) {
    out.push(`refresh: ${refreshText(current.refresh)} → ${refreshText(c.settings.refresh)}`)
  }
  return out
}

/** One setting change of the issuer's demo API, in the order applyCard
    sends them: the policy first off, so the validity can change, then the
    validity and refresh, then the card's policy. */
export type SettingStep =
  | { setting: 'policy'; value: ReusePolicy | null }
  | { setting: 'validity'; value: Validity | null }
  | { setting: 'refresh'; value: Refresh | null }

export function cardSteps(c: TestCard): SettingStep[] {
  return [
    { setting: 'policy', value: null },
    { setting: 'validity', value: c.settings.validity },
    { setting: 'refresh', value: c.settings.refresh },
    { setting: 'policy', value: c.settings.policy },
  ]
}

/** The steps of "herstel": every setting of the type back to its configuration. */
export const RESTORE_STEPS: SettingStep[] = [
  { setting: 'policy', value: null }, { setting: 'validity', value: null }, { setting: 'refresh', value: null },
]

/* ── Checks ──────────────────────────────────────────────────────────── */

export type CheckState = { state: 'open' | 'passed' | 'failed'; note: string }

export type CardRun = {
  card: CardId
  configuration: string
  /** When the card was started, RFC 3339 by the issuer's clock: only later
      events count. */
  start: string
  /** The settings are still being set: a reload in between leaves the run,
      so Herstel can undo what was set. */
  starting?: boolean
  /** Since when Herstel is resetting the settings, RFC 3339: the run is not
      over until it has, so no other card starts on the type meanwhile. */
  restoring?: string
  /** The session of the run's first issuance, once seen: the run stays with
      that wallet, also when the timeline drops it. */
  root?: string
  /** Sessions of wallets the user chose not to follow. */
  skip?: string[]
  /** The last result while the run's first issuance was in the timeline. */
  last?: { checks: CheckState[]; method: string }
  /** When the card's clock step moved the test clock, RFC 3339 by the
      server's clock: the step after it counts only later presentations. */
  clockMovedAt?: string
}

/** Where the running card is kept: in the browser's storage, so other tabs
    and a reload see it, or, while the browser blocks that storage, in this
    tab only. */
export function runStore(storage: () => Pick<Storage, 'getItem' | 'setItem' | 'removeItem'>, key: string) {
  let tab: CardRun | null = null
  let blocked = false
  return {
    read(): CardRun | null {
      if (blocked) return tab
      try {
        return runFrom(storage().getItem(key))
      } catch {
        return tab
      }
    },
    write(r: CardRun | null) {
      tab = r
      try {
        if (r) storage().setItem(key, JSON.stringify(r))
        else storage().removeItem(key)
        blocked = false
      } catch {
        blocked = true
      }
    },
  }
}

/** A run as stored in the browser, read back: fields of the wrong type
    are dropped, and a run that is not one gives null. */
export function runFrom(text: string | null): CardRun | null {
  try {
    const raw = JSON.parse(text ?? 'null') as CardRun | null
    if (!raw || !CARDS.some((c) => c.id === raw.card) || typeof raw.configuration !== 'string' || typeof raw.start !== 'string') return null
    return {
      card: raw.card, configuration: raw.configuration, start: raw.start,
      starting: raw.starting === true || undefined,
      restoring: typeof raw.restoring === 'string' ? raw.restoring : undefined,
      root: typeof raw.root === 'string' ? raw.root : undefined,
      skip: Array.isArray(raw.skip) ? raw.skip.filter((x) => typeof x === 'string') : undefined,
      last: raw.last && Array.isArray(raw.last.checks) && typeof raw.last.method === 'string' ? raw.last : undefined,
      clockMovedAt: typeof raw.clockMovedAt === 'string' ? raw.clockMovedAt : undefined,
    }
  } catch {
    return null
  }
}

export type CardInput = {
  run: CardRun
  issuer: LifecycleEvent[]
  presentations: RPEvent[]
  /** The type of the run's configuration (credentialType: the VCT, or an
      mdoc's doctype), to match presentations; without it the relying
      party's configuration must equal the run's. */
  vct?: string
  /** Now by the issuer's clock. */
  now: Date
  /** The timeline was read: false before the first answer and after a
      failed poll, when issuer holds nothing to judge by. */
  timeline: boolean
}

const open = (note = ''): CheckState => ({ state: 'open', note })
const passed = (note = ''): CheckState => ({ state: 'passed', note })
const failed = (note: string): CheckState => ({ state: 'failed', note })

const copies = (n: number) => `${n} ${n === 1 ? 'exemplaar' : 'exemplaren'}`

/** The sessions of one wallet: root, the sessions it continues (a refresh
    names the session it came from) and every session a refresh started
    from any of those. The issuer keeps the refresh token across refreshes,
    so two refreshes can continue the same earlier session. */
export function lineage(root: string, events: LifecycleEvent[]): Set<string> {
  const sessions = new Set([root])
  for (let grew = true; grew;) {
    grew = false
    for (const e of events) {
      if (!e.previous_session) continue
      if (sessions.has(e.session) && !sessions.has(e.previous_session)) { sessions.add(e.previous_session); grew = true }
      if (sessions.has(e.previous_session) && !sessions.has(e.session)) { sessions.add(e.session); grew = true }
    }
  }
  return sessions
}

/** The first issuance of the run's type after its start, of a wallet the
    user did not set aside. */
function setAside(run: CardRun, sorted: LifecycleEvent[]): Set<string> {
  const skipped = new Set<string>()
  for (const s of run.skip ?? []) for (const x of lineage(s, sorted)) skipped.add(x)
  return skipped
}

export function rootIssuance(run: CardRun, events: LifecycleEvent[]): LifecycleEvent | undefined {
  const sorted = [...events].sort((a, b) => byTime(a.at, b.at))
  const skipped = setAside(run, sorted)
  return sorted.find((e) => e.kind === 'credential_issued' && e.configuration === run.configuration &&
    byTime(e.at, run.start) >= 0 && (run.root ? e.session === run.root : !skipped.has(e.session)))
}

/** The issuer events of the run after its start: those of the lineage of
    its first issuance. Before that issuance the wallet is unknown: events
    of the type's sessions stand in (pending), so a refusal can be shown,
    but they cannot fail the card. */
export function runEvents(run: CardRun, events: LifecycleEvent[]): { events: LifecycleEvent[]; pending: boolean } {
  const sorted = [...events].sort((a, b) => byTime(a.at, b.at))
  const after = sorted.filter((e) => byTime(e.at, run.start) >= 0)
  const root = run.root ?? rootIssuance(run, events)?.session
  if (root) {
    const sessions = lineage(root, sorted)
    return { events: after.filter((e) => sessions.has(e.session)), pending: false }
  }
  const skipped = setAside(run, sorted)
  const sessions = new Set(after.filter((e) => !skipped.has(e.session) &&
    (e.configuration === run.configuration || e.configurations?.includes(run.configuration))).map((e) => e.session))
  return { events: after.filter((e) => sessions.has(e.session)), pending: true }
}

const ofType = (run: CardRun, vct: string | undefined) => (e: RPEvent) =>
  byTime(e.at, run.start) >= 0 && (vct ? credentialType(e) === vct : e.configuration === run.configuration)

/** The presentations of the run: copies the run's wallet was issued before,
    shown after the start to a test relying party, of the run's type. */
export function runPresentations(input: Pick<CardInput, 'run' | 'presentations' | 'vct'>, events: LifecycleEvent[]): RPEvent[] {
  const { run, presentations, vct } = input
  // Copies of the run's type only: one offer can hold types with one VCT.
  const issued = events.filter((e) => e.kind === 'credential_issued' && e.configuration === run.configuration)
  const ours = (e: RPEvent) => !!e.key_fingerprint &&
    issued.some((i) => (i.key_fingerprints ?? []).includes(e.key_fingerprint!) && byTime(i.at, e.at) <= 0)
  return presentations.filter((e) => e.kind === 'presented' && ofType(run, vct)(e) && ours(e)).sort((a, b) => byTime(a.at, b.at))
}

/** How far the steps of a run are: per step whether it is done, and when
    by the timeline. Fetching is done at the run's first issuance; showing
    to a party when, in time order after the steps before it, the run's
    wallet showed a copy of the type to that party (a presentation to the
    other party is not a step taken); moving the clock when the clock is at
    least the card's step ahead, after which a presentation counts only
    when it came after the card's clock step moved the clock (moved by the
    clock bar, the card does not know when, and the presentation after the
    previous step counts); waiting when the wallet got a second issuance of
    the type. A step is only done after the steps before it. */
export type StepProgress = { done: boolean; at?: string }

export function cardProgress(input: Pick<CardInput, 'run' | 'issuer' | 'presentations' | 'vct'>, clockOffset: number | null): StepProgress[] {
  const c = card(input.run.card)
  const root = rootIssuance(input.run, input.issuer)
  const out: StepProgress[] = c.steps.map(() => ({ done: false }))
  if (!root) return out
  const { events } = runEvents(input.run, input.issuer)
  const issued = events.filter((e) => e.kind === 'credential_issued' && e.configuration === input.run.configuration)
  const shown = runPresentations(input, events)
  let next = 0
  for (let i = 0; i < c.steps.length; i++) {
    const step = c.steps[i]
    if (step.do === 'fetch') {
      out[i] = { done: true, at: root.at }
    } else if (step.do === 'clock') {
      if ((clockOffset ?? 0) < (c.clockStep ?? 0)) break
      const moved = input.run.clockMovedAt
      out[i] = moved ? { done: true, at: moved } : { done: true }
      if (moved) while (next < shown.length && byTime(shown[next].at, moved) < 0) next++
    } else if (step.do === 'wait') {
      if (issued.length < 2) break
      out[i] = { done: true, at: issued[1].at }
    } else {
      while (next < shown.length && shown[next].relying_party !== step.do) next++
      if (next >= shown.length) break
      out[i] = { done: true, at: shown[next].at }
      next++
    }
  }
  return out
}

function refusalNote(e: LifecycleEvent): string {
  const reason = `${e.error ?? ''}${e.error_description ? `: ${e.error_description}` : ''}`
  return e.kind === 'token_refused' ? `token geweigerd: ${reason}` : `credential geweigerd: ${reason}`
}

export type CardResult = {
  checks: CheckState[]
  method: string
  /** The first issuance the run follows, to keep and to show. */
  root?: LifecycleEvent
  /** The first issuance has left the timeline: checks shows the last result. */
  lost: boolean
}

/** Evaluates a card. A refusal by the issuer to the run's wallet, for the
    run's type, that the wallet did not get past (no issuance of the type
    after it in its lineage, a few polls later) fails the first check that
    is still open; a wallet that retries with a new nonce, or refreshes
    after a refusal, did get past it. A refused access token (invalid_token)
    is only noted, as the wallet renews it when it chooses. A refusal before the run's first
    issuance, which may be another wallet's, is only noted, as is a
    rejected presentation of the type: the test relying party cannot say
    whose copy it was. A check that passed or failed keeps its verdict. */
export function evaluateCard(input: CardInput): CardResult {
  const { run } = input
  const blank = () => ({ checks: CHECKS[run.card]({ events: [], issued: [], shown: [], now: input.now, start: run.start }).checks, method: '' })
  const root = rootIssuance(run, input.issuer)
  if (!input.timeline) return { ...(run.last ?? blank()), root, lost: false }
  if (run.root && !root) return { ...(run.last ?? blank()), root, lost: true }
  const { events, pending } = runEvents(run, input.issuer)
  const shown = runPresentations(input, events)
  const issued = events.filter((e) => e.kind === 'credential_issued' && e.configuration === run.configuration)
  const result = CHECKS[run.card]({ events, issued, shown, now: input.now, start: run.start })
  // A refused access token is resolved once the wallet refreshed after it,
  // also before the new issuance.
  const refreshedAfter = (e: LifecycleEvent) =>
    events.some((t) => t.kind === 'token_issued' && t.grant_type === 'refresh_token' && byTime(t.at, e.at) >= 0)
  const unresolved = events.filter((e) => ((e.kind === 'credential_refused' && (!e.configuration || e.configuration === run.configuration)) ||
    e.kind === 'token_refused') && !issued.some((i) => byTime(i.at, e.at) >= 0) && !(e.error === 'invalid_token' && refreshedAfter(e)))
  // A refused access token only waits for a refresh: any other refusal the
  // wallet did not get past goes first, so it is not hidden behind it.
  const refusal = unresolved.find((e) => e.error !== 'invalid_token') ?? unresolved[0]
  const note = (i: number, text: string) => {
    result.checks[i] = open(result.checks[i].note ? `${result.checks[i].note}; ${text}` : text)
  }
  if (refusal) {
    const i = result.checks.findIndex((c) => c.state === 'open')
    if (i >= 0) {
      if (pending) note(i, `een wallet kreeg: ${refusalNote(refusal)}`)
      // An expired access token is the wallet's to renew with its refresh
      // token, on its own schedule: noted, the check waits for it.
      else if (refusal.error === 'invalid_token') note(i, `${refusalNote(refusal)}; wacht op een refresh`)
      else if (input.now.getTime() < ms(refusal.at) + POLL_GRACE_MS) note(i, refusalNote(refusal))
      else result.checks[i] = failed(refusalNote(refusal))
    }
  }
  const rejected = input.presentations.filter((e) => e.kind === 'rejected' && ofType(run, input.vct)(e)).pop()
  if (rejected) {
    const i = result.checks.findIndex((c) => c.state === 'open')
    if (i >= 0) note(i, `een presentatie van dit type werd afgewezen: ${rejected.error_description ?? rejected.error ?? ''}`)
  }
  // A verdict, once given, stays: later events do not undo it.
  const last = run.last
  if (last && last.checks.length === result.checks.length) {
    result.checks = result.checks.map((c, i) => last.checks[i].state === 'open' ? c : last.checks[i])
    result.method = last.method || result.method
  }
  return { ...result, root, lost: false }
}

/** The result to store for a run: the stored verdicts, with the verdicts
    this result adds, and its notes on what is still open. undefined when it
    adds no verdict and the stored result exists: tabs then do not keep
    overwriting each other's notes. */
export function nextLast(stored: CardRun['last'], mine: { checks: CheckState[]; method: string }): CardRun['last'] | undefined {
  if (!stored || stored.checks.length !== mine.checks.length) return { checks: mine.checks, method: mine.method }
  const checks = mine.checks.map((c, i) => stored.checks[i].state === 'open' ? c : stored.checks[i])
  const method = stored.method || mine.method
  const adds = checks.some((c, i) => c.state !== stored.checks[i].state) || method !== stored.method
  return adds ? { checks, method } : undefined
}

/** now: when the issuer's timeline was read. start: when the run started. */
type Facts = { events: LifecycleEvent[]; issued: LifecycleEvent[]; shown: RPEvent[]; now: Date; start: string }
type Result = { checks: CheckState[]; method: string }

/** The first issuance holds want copies. */
function firstIssuance(issued: LifecycleEvent[], want: number): CheckState {
  const first = issued[0]
  if (!first) return open()
  return first.credentials === want ? passed(copies(want)) : failed(`${copies(first.credentials ?? 0)}, verwacht ${want}`)
}

/** An issuance of want copies after at, other than the first. */
function issuanceAfter(issued: LifecycleEvent[], at: string | undefined, want: number): CheckState {
  if (!at) return open()
  const next = issued.slice(1).find((e) => byTime(e.at, at) >= 0)
  if (!next) return open()
  return next.credentials === want ? passed(copies(want)) : failed(`${copies(next.credentials ?? 0)}, verwacht ${want}`)
}

/** How long after a deadline the card waits for the timeline to show what
    happened before it: a few polls. */
const POLL_GRACE_MS = 15_000

/** A new issuance before at. Only once at is known: the presentations and
    the issuer's timeline are read apart, so a batch can show before the
    presentation that came first. */
function earlyBatch(issued: LifecycleEvent[], at: string | undefined): boolean {
  return !!at && issued.slice(1).some((e) => byTime(e.at, at) < 0)
}

function repeated(shown: RPEvent[]): boolean {
  const fps = shown.map((e) => e.key_fingerprint).filter(Boolean)
  return new Set(fps).size < fps.length
}

const ms = (t: string) => new Date(t).getTime()

/** Whether a copy has the validity card B sets: from its nbf to its exp,
    both fixed at the offer. An offer made before the start keeps the
    validity of then. */
function cardValidity(copy: LifecycleEvent): boolean {
  return ms(copy.expires_at!) - ms(copy.not_before!) === B_VALIDITY_MINUTES * 60_000
}

/** Whether the access token of token was expired at the real time at, by
    the issuer's test clock or by the real time, whichever came first. */
export function tokenExpired(token: LifecycleEvent, at: string, offsetAt: number): boolean {
  if (!token.token_expires_at) return false
  const clockExpiry = ms(token.token_expires_at)
  const lifetime = clockExpiry - (ms(token.at) + (token.clock_offset_seconds ?? 0) * 1000)
  return ms(at) + offsetAt * 1000 >= clockExpiry || ms(at) >= ms(token.at) + lifetime
}

const CHECKS: Record<CardId, (f: Facts) => Result> = {
  A: ({ issued, shown }) => {
    const first3 = shown.slice(0, 3)
    const sameParty = first3.findIndex((e, i) => i > 0 && e.relying_party === first3[i - 1].relying_party)
    return {
      method: '',
      checks: [
        firstIssuance(issued, 3),
        repeated(first3) ? failed('een exemplaar werd opnieuw getoond')
          : sameParty > 0 ? failed(`presentatie ${sameParty + 1} ging naar dezelfde partij als de vorige`)
            : shown.length >= 3 ? passed('3 verschillende exemplaren, wisselende partijen') : open(`${shown.length} van 3 presentaties`),
        earlyBatch(issued, shown[1]?.at) ? failed('een nieuwe batch kwam al vóór de 2e presentatie') : issuanceAfter(issued, shown[1]?.at, 3),
      ],
    }
  },

  B: ({ issued, now }) => {
    const first = issued[0]
    let second: CheckState = open()
    if (first && (!first.expires_at || !first.not_before)) {
      second = open('de issuer gaf geen nbf en exp mee')
    } else if (first && !cardValidity(first)) {
      // The validity is fixed at the offer: one made before Start keeps the old one.
      second = failed(`het exemplaar heeft niet de ${B_VALIDITY_MINUTES} minuten geldigheid van de kaart: maak het aanbod na Start`)
    } else if (first) {
      const exp = ms(first.expires_at!)
      const next = issued[1]
      if (next && ms(next.at) < exp) {
        second = next.credentials === 1 ? passed(`${durationText(Math.round((exp - ms(next.at)) / 1000))} vóór het verlopen`)
          : failed(`${copies(next.credentials ?? 0)}, verwacht 1`)
      } else if (next || now.getTime() >= exp + POLL_GRACE_MS) {
        // Not on the second of exp: a reissue just before it may not have
        // been read yet.
        second = failed('geen nieuwe uitgifte vóór het verlopen')
      }
    }
    return { method: '', checks: [firstIssuance(issued, 1), second] }
  },

  C: ({ issued, shown, now }) => {
    let method = ''
    let second: CheckState = open(`${Math.min(shown.length, 4)} van 4 presentaties`)
    if (shown.length >= 4 && now.getTime() < ms(shown[3].at) + POLL_GRACE_MS) {
      // Whether a new batch came up to the 4th presentation shows only in a
      // timeline read after it: the presentations are read apart.
      second = open('4 van 4 presentaties; wacht op de tijdlijn van de issuer')
    } else if (shown.length >= 4) {
      const firstFour = shown.slice(0, 4)
      // Any new batch up to the 4th presentation, also one before the 2nd.
      const reissued = issued.slice(1).some((e) => byTime(e.at, shown[3].at) <= 0)
      if (repeated(firstFour) && !reissued) {
        method = 'rotating-batch'
        second = passed('rotating-batch: een exemplaar hergebruikt, geen nieuwe batch')
      } else if (!repeated(firstFour) && reissued) {
        method = 'once_only'
        second = passed('terugval op once_only: elk exemplaar één keer, nieuwe batch')
      } else {
        second = failed(repeated(firstFour) ? 'een exemplaar hergebruikt én een nieuwe batch' : 'vier verschillende exemplaren zonder nieuwe batch')
      }
    }
    return { method, checks: [firstIssuance(issued, 3), second] }
  },

  D: ({ issued, shown }) => {
    const first = issued[0]
    const byParty = new Map<string, string[]>()
    for (const e of shown) byParty.set(e.relying_party, [...(byParty.get(e.relying_party) ?? []), e.key_fingerprint ?? ''])
    const twice = [...byParty.entries()].find(([, fps]) => fps.length >= 2)
    const once = twice && [...byParty.entries()].find(([party]) => party !== twice[0])
    let method = ''
    let second: CheckState = open(`${Math.min(shown.length, 3)} van 3 presentaties`)
    if (twice && once) {
      const [a1, a2] = twice[1]
      const b1 = once[1][0]
      if (a1 === a2 && b1 !== a1) {
        method = 'per-relying-party'
        second = passed('per-relying-party: elke partij een eigen, vast exemplaar')
      } else if (a1 === a2 && b1 === a1 && first?.credentials === 1) {
        method = 'limited_time'
        second = passed('terugval op limited_time: één exemplaar voor beide partijen')
      } else {
        second = failed(a1 !== a2 ? 'dezelfde partij zag twee verschillende exemplaren' : 'beide partijen zagen hetzelfde exemplaar van een batch')
      }
    }
    return { method, checks: [first ? passed(copies(first.credentials ?? 0)) : open(), second] }
  },

  R: ({ events, issued, shown }) => {
    const p2 = shown[1]?.at
    const refresh = p2 ? events.find((e) => e.kind === 'token_issued' && e.grant_type === 'refresh_token' && e.previous_session &&
      byTime(e.at, p2) >= 0) : undefined
    let second: CheckState = open()
    if (refresh) {
      // The token the wallet used until the refresh: the latest one before it.
      const used = events.filter((e) => e.kind === 'token_issued' && byTime(e.at, refresh.at) < 0).pop()
      second = !used ? failed('geen eerder token in deze sessieketen')
        : !used.token_expires_at ? open('de issuer gaf geen verlooptijd van het token mee')
          : tokenExpired(used, refresh.at, refresh.clock_offset_seconds ?? 0) ? passed('access token verlopen, sessie voortgezet')
            : failed('refresh terwijl het access token nog geldig was: zet de testklok vooruit')
    }
    return {
      method: '',
      checks: [firstIssuance(issued, 3), second, issuanceAfter(issued, second.state === 'passed' ? refresh?.at : undefined, 3)],
    }
  },
}

/* ── Starting safely ─────────────────────────────────────────────────── */

/** Why a card cannot start on a type: a source batch below the card's
    batch size, which the issuer would refuse halfway, or no test relying
    parties for a card that presents. Empty when it can. */
export function cardBlockers(c: TestCard, current: ConfigurationSettings, providerBatch: number | undefined,
  rp: { parties: number; knowsType: boolean }): string[] {
  const out: string[] = []
  const batch = c.settings.policy.batch_size
  if (batch !== undefined && providerBatch !== undefined && providerBatch < batch) {
    out.push(`De bron ${current.provider} heeft batch size ${providerBatch}; kaart ${c.id} vraagt ${batch}. Zet de bron eerst op ${batch} of meer.`)
  }
  if (c.steps.some((s) => s.do === 'a' || s.do === 'b')) {
    if (rp.parties < 2) out.push(`Kaart ${c.id} heeft twee testpartijen nodig; de testpartij is niet geconfigureerd of heeft er minder.`)
    else if (!rp.knowsType) out.push(`De testpartijen zijn niet geregistreerd voor ${current.name || current.id}.`)
  }
  return out
}

/** The steps that put a type back as it was before a card started: its
    own overrides, not the configuration, so a failed start leaves nothing
    behind. */
export function rollbackSteps(before: ConfigurationSettings): SettingStep[] {
  return [
    { setting: 'policy', value: null },
    { setting: 'validity', value: before.validity_overridden ? before.validity : null },
    { setting: 'refresh', value: before.refresh_overridden ? before.refresh : null },
    ...(before.reuse_policy && before.overridden ? [{ setting: 'policy' as const, value: before.reuse_policy }] : []),
  ]
}
