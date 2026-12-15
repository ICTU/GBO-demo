/* Scenario cards of the credential lifecycle: a card sets the reuse policy,
   validity and refresh of one attestation type, lists the steps to take
   with a wallet, and checks what the timeline shows against what the card
   expects. The issuer events say how many copies were issued and which
   session a refresh continues; the test relying party names the presented
   copy by its key fingerprint, so reuse shows. The checks are pure
   functions of those events; the card component only applies settings and
   polls. */

import {
  byTime, durationText, refreshText, validityText,
  type ConfigurationSettings, type LifecycleEvent, type Refresh, type ReusePolicy, type RPEvent, type Validity,
} from './lifecycle.ts'

export type CardId = 'A' | 'B' | 'C' | 'D' | 'R'

/** What a card sets on the attestation type; validity null keeps (resets
    to) the configured validity. */
export type CardSettings = { policy: ReusePolicy; validity: Validity | null; refresh: Refresh }

export type ScenarioCard = {
  id: CardId
  title: string
  settings: CardSettings
  /** The steps, in the order the checks expect them. */
  steps: string[]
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

const ONCE_ONLY_3: ReusePolicy = { methods: ['once_only'], batch_size: 3, reissue_trigger_unused: 1 }

export const CARDS: ScenarioCard[] = [
  {
    id: 'A', title: 'once_only · batch 3 · trigger 1',
    settings: { policy: ONCE_ONLY_3, validity: null, refresh: REFRESH },
    steps: ['Haal het credential op met de wallet.', 'Toon het aan testpartij A.', 'Toon het aan testpartij B.', 'Toon het aan testpartij A.'],
    checks: ['Uitgifte van 3 exemplaren', 'Elke presentatie toont een ander exemplaar', 'Na de 2e presentatie een nieuwe uitgifte van 3'],
  },
  {
    id: 'B', title: `limited_time · ${B_VALIDITY_MINUTES} minuten geldig · trigger 25 minuten`,
    settings: {
      policy: { methods: ['limited_time'], reissue_trigger_lifetime_left: LEFT_SECONDS },
      validity: { kind: 'minutes', minutes: B_VALIDITY_MINUTES }, refresh: REFRESH,
    },
    steps: ['Haal het credential op met de wallet.', 'Wacht ongeveer 5 minuten (echte tijd: de testklok verschuift de geldigheid niet).'],
    checks: ['Uitgifte van 1 exemplaar', 'Vóór het verlopen een nieuwe uitgifte van 1'],
  },
  {
    id: 'C', title: 'rotating-batch, dan once_only · batch 3',
    settings: {
      policy: { methods: ['rotating-batch', 'once_only'], batch_size: 3, reissue_trigger_unused: 1, reissue_trigger_lifetime_left: LEFT_SECONDS },
      validity: null, refresh: REFRESH,
    },
    steps: ['Haal het credential op met de wallet.', 'Toon het aan testpartij A.', 'Toon het aan testpartij B.', 'Toon het aan testpartij A.',
      'Toon het aan testpartij B.'],
    checks: ['Uitgifte van 3 exemplaren', 'De wallet volgt rotating-batch (hergebruik) of valt terug op once_only (nieuwe batch)'],
  },
  {
    id: 'D', title: 'per-relying-party, dan limited_time · batch 3',
    settings: {
      policy: { methods: ['per-relying-party', 'limited_time'], batch_size: 3, reissue_trigger_unused: 1, reissue_trigger_lifetime_left: LEFT_SECONDS },
      validity: null, refresh: REFRESH,
    },
    steps: ['Haal het credential op met de wallet.', 'Toon het aan testpartij A.', 'Toon het nog eens aan testpartij A.', 'Toon het aan testpartij B.'],
    checks: ['Een uitgifte', 'De wallet volgt per-relying-party (vast exemplaar per partij) of valt terug op limited_time (één exemplaar)'],
  },
  {
    id: 'R', title: 'once_only · batch 3 · access token verlopen',
    settings: { policy: ONCE_ONLY_3, validity: null, refresh: REFRESH },
    steps: ['Haal het credential op met de wallet.', 'Toon het aan testpartij A.',
      'Zet de testklok 11 minuten vooruit: het access token (10 minuten) verloopt.', 'Toon het aan testpartij B.'],
    clockStep: R_CLOCK_SECONDS,
    checks: ['Uitgifte van 3 exemplaren', 'Na de 2e presentatie een token via refresh token dat de sessie voortzet',
      'Daarna een nieuwe uitgifte van 3'],
  },
]

export function card(id: CardId): ScenarioCard {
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
export function cardChanges(c: ScenarioCard, current: ConfigurationSettings): string[] {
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

export function cardSteps(c: ScenarioCard): SettingStep[] {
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
  /** When the card was started, RFC 3339: only later events count. */
  start: string
}

export type CardInput = {
  run: CardRun
  issuer: LifecycleEvent[]
  presentations: RPEvent[]
  /** The VCT of the run's configuration, to match presentations; without
      it the relying party's configuration must equal the run's. */
  vct?: string
  now: Date
}

const open = (note = ''): CheckState => ({ state: 'open', note })
const passed = (note = ''): CheckState => ({ state: 'passed', note })
const failed = (note: string): CheckState => ({ state: 'failed', note })

const copies = (n: number) => `${n} ${n === 1 ? 'exemplaar' : 'exemplaren'}`

/** The issuer events of the run: those after its start in the sessions of
    its configuration and the sessions their refreshes started. */
export function runEvents(run: CardRun, events: LifecycleEvent[]): LifecycleEvent[] {
  const after = [...events].filter((e) => byTime(e.at, run.start) >= 0).sort((a, b) => byTime(a.at, b.at))
  const sessions = new Set<string>()
  for (const e of after) {
    if (e.configuration === run.configuration || e.configurations?.includes(run.configuration)) sessions.add(e.session)
  }
  for (const e of after) {
    if (e.previous_session && sessions.has(e.previous_session)) sessions.add(e.session)
  }
  return after.filter((e) => sessions.has(e.session))
}

/** The presentations of the run: answers of the test relying party after
    its start for the run's attestation type. */
export function runPresentations(input: Pick<CardInput, 'run' | 'presentations' | 'vct'>): RPEvent[] {
  const { run, presentations, vct } = input
  return presentations
    .filter((e) => byTime(e.at, run.start) >= 0 && (vct ? e.vct === vct : e.configuration === run.configuration))
    .sort((a, b) => byTime(a.at, b.at))
}

function refusalNote(e: LifecycleEvent | RPEvent): string {
  const reason = `${e.error ?? ''}${e.error_description ? `: ${e.error_description}` : ''}`
  switch (e.kind) {
    case 'credential_refused': return `credential geweigerd: ${reason}`
    case 'token_refused': return `token geweigerd: ${reason}`
    default: return `presentatie afgewezen: ${reason}`
  }
}

/** Evaluates a card. A refusal by the issuer, or a presentation the test
    relying party rejected, fails the first check that is still open. */
export function evaluateCard(input: CardInput): { checks: CheckState[]; method: string } {
  const events = runEvents(input.run, input.issuer)
  const all = runPresentations(input)
  const shown = all.filter((e) => e.kind === 'presented')
  const issued = events.filter((e) => e.kind === 'credential_issued' && e.configuration === input.run.configuration)
  const result = CHECKS[input.run.card]({ events, issued, shown, now: input.now })
  const refusal = [...events.filter((e) => e.kind === 'credential_refused' || e.kind === 'token_refused'),
    ...all.filter((e) => e.kind === 'rejected')].sort((a, b) => byTime(a.at, b.at))[0]
  if (refusal) {
    const i = result.checks.findIndex((c) => c.state === 'open')
    if (i >= 0) result.checks[i] = failed(refusalNote(refusal))
  }
  return result
}

type Facts = { events: LifecycleEvent[]; issued: LifecycleEvent[]; shown: RPEvent[]; now: Date }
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

function repeated(shown: RPEvent[]): boolean {
  const fps = shown.map((e) => e.key_fingerprint).filter(Boolean)
  return new Set(fps).size < fps.length
}

const CHECKS: Record<CardId, (f: Facts) => Result> = {
  A: ({ issued, shown }) => ({
    method: '',
    checks: [
      firstIssuance(issued, 3),
      repeated(shown) ? failed('een exemplaar werd opnieuw getoond')
        : shown.length >= 3 ? passed('3 verschillende exemplaren') : open(`${shown.length} van 3 presentaties`),
      issuanceAfter(issued, shown[1]?.at, 3),
    ],
  }),

  B: ({ issued, now }) => {
    const first = issued[0]
    let second: CheckState = open()
    if (first) {
      const exp = new Date(first.at).getTime() + B_VALIDITY_MINUTES * 60_000
      const next = issued[1]
      if (next && new Date(next.at).getTime() < exp) {
        second = next.credentials === 1 ? passed(`na ${durationText(Math.round((new Date(next.at).getTime() - new Date(first.at).getTime()) / 1000))}`)
          : failed(`${copies(next.credentials ?? 0)}, verwacht 1`)
      } else if (next || now.getTime() >= exp) {
        second = failed('geen nieuwe uitgifte vóór het verlopen')
      }
    }
    return { method: '', checks: [firstIssuance(issued, 1), second] }
  },

  C: ({ issued, shown }) => {
    let method = ''
    let second: CheckState = open(`${Math.min(shown.length, 4)} van 4 presentaties`)
    if (shown.length >= 4) {
      const firstFour = shown.slice(0, 4)
      const reissued = issued.slice(1).some((e) => byTime(e.at, shown[1].at) >= 0 && byTime(e.at, shown[3].at) <= 0)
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
    const token = p2 ? events.find((e) => e.kind === 'token_issued' && e.grant_type === 'refresh_token' && e.previous_session &&
      byTime(e.at, p2) >= 0) : undefined
    return {
      method: '',
      checks: [firstIssuance(issued, 3), token ? passed('sessie voortgezet') : open(), issuanceAfter(issued, token?.at, 3)],
    }
  },
}
