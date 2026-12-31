/* The credential lifecycle block per attestation type: which sessions of
   the timeline are about the chosen type, a one-line summary per session,
   the presentations no issuance in the timeline explains, and the order in
   which one save sends the settings of a type to the issuer. */

import {
  byTime, copyOrigin, credentialType, durationText, originChain, policyBody, refreshBody, refreshText, validityBody, validityText, wholeNumber,
  type ConfigurationSettings, type LifetimeDraft, type PolicyDraft, type ProviderSettings, type Refresh, type ReusePolicy,
  type RPEvent, type SessionChain, type Validity,
} from './lifecycle.ts'

/** The attestation types a session chain is about: those its offer named
    and those it was issued or refused. */
export function chainTypes(chain: SessionChain): Set<string> {
  const out = new Set<string>()
  for (const e of chain.events) {
    for (const c of e.configurations ?? []) out.add(c)
    if (e.configuration) out.add(e.configuration)
  }
  return out
}

/** The chains about a type; all chains without one. */
export function chainsOfType(chains: SessionChain[], configuration: string | null): SessionChain[] {
  return configuration ? chains.filter((c) => chainTypes(c).has(configuration)) : chains
}

/** The presentations shown under a chain: those whose copy it issued, and
    only it. */
export function chainPresentations(chain: SessionChain, chains: SessionChain[], presentations: RPEvent[],
  vctOf: (configuration: string) => string | undefined): RPEvent[] {
  return presentations.filter((e) => e.kind === 'presented' && originChain(copyOrigin(chains, e, vctOf)) === chain)
}

/** The presentations of a type (all types without one) that no chain in
    the timeline explains: declined, rejected, or a copy whose issuance is
    not (or not unambiguously) in the timeline. Latest first. */
export function unplacedPresentations(chains: SessionChain[], presentations: RPEvent[],
  vctOf: (configuration: string) => string | undefined, configuration: string | null): RPEvent[] {
  const type = configuration ? vctOf(configuration) : undefined
  const ofType = (e: RPEvent) => !configuration || (type !== undefined ? credentialType(e) === type : e.configuration === configuration)
  return presentations
    .filter((e) => ofType(e) && (e.kind !== 'presented' || !originChain(copyOrigin(chains, e, vctOf))))
    .sort((a, b) => byTime(b.at, a.at))
}

const time = (at: string) => new Date(at).toLocaleTimeString('nl-NL', { hour: '2-digit', minute: '2-digit' })

/** A session chain in one line: when it began, whether it continues an
    earlier session, how many copies it got and how often they were shown. */
export function chainSummary(chain: SessionChain, shown: number): string {
  const first = chain.events[0]
  const copies = chain.events.filter((e) => e.kind === 'credential_issued').reduce((n, e) => n + (e.credentials ?? 0), 0)
  const refused = chain.events.filter((e) => e.kind === 'credential_refused' || e.kind === 'token_refused').length
  const revoked = chain.events.filter((e) => e.kind === 'credential_revoked').reduce((n, e) => n + (e.credentials ?? 0), 0)
  const refresh = first?.previous_session ? `refresh van ${first.previous_session.slice(0, 8)}` : ''
  // The daily check revokes copies, or cannot read their status, and a wallet
  // sends a notification, after their issuance has left the timeline: their
  // number is not known here.
  const later = ['credential_revoked', 'wallet_status_unavailable', 'notification_received']
  const issued = copies === 0 && chain.events.some((e) => later.includes(e.kind)) ? 'uitgifte niet meer in de tijdlijn' : `${copies} ${copies === 1 ? 'exemplaar' : 'exemplaren'}`
  return [first && time(first.at), refresh, chain.sessions.length > 1 && `${chain.sessions.length} sessies`,
    issued, shown > 0 && `${shown} keer getoond`,
    refused > 0 && `${refused} geweigerd`, revoked > 0 && `${revoked} ingetrokken`].filter(Boolean).join(' · ')
}

/* ── Settings of one type ─────────────────────────────────────────────── */

/** The form of one attestation type: the batch size of its source, its
    reuse policy, validity and refresh. */
export type SettingsDraft = { batch: string; policy: PolicyDraft; lifetime: LifetimeDraft }

/** One change the form sends, in order; null puts a setting of the type
    back to its configuration. The batch size belongs to the source, so it
    changes it for every type of that source. */
export type SaveStep =
  | { setting: 'batch'; value: number }
  | { setting: 'policy'; value: ReusePolicy | null }
  | { setting: 'validity'; value: Validity | null }
  | { setting: 'refresh'; value: Refresh | null }

function samePolicy(a: ReusePolicy | null, b: ReusePolicy | null): boolean {
  if (!a || !b) return a === b
  return a.methods.join() === b.methods.join() && a.batch_size === b.batch_size &&
    a.reissue_trigger_unused === b.reissue_trigger_unused && a.reissue_trigger_lifetime_left === b.reissue_trigger_lifetime_left
}

/** The changes one save sends, or why the form cannot be saved. Unchanged
    settings are not sent. The issuer refuses a policy whose trigger on
    lifetime left is not shorter than the validity, so a new validity goes
    in with the policy off: the policy is switched off first and set again
    last. */
export function saveSteps(current: ConfigurationSettings, provider: ProviderSettings | undefined, draft: SettingsDraft):
  { steps: SaveStep[] } | { error: string } {
  const batch = wholeNumber(draft.batch, 0)
  if (provider && batch === null) return { error: 'Vul een geheel getal in voor de batch size.' }
  const policy = draft.policy.base === 'none' ? null : policyBody(draft.policy)
  if (draft.policy.base !== 'none' && policy === null) return { error: 'Vul gehele getallen in voor het hergebruikbeleid.' }
  const validity = validityBody(draft.lifetime.kind, draft.lifetime.amount)
  if (!validity) return { error: 'Vul een geheel getal in voor de geldigheid.' }
  const refresh = refreshBody(draft.lifetime.refresh, draft.lifetime.lifetime, draft.lifetime.unit)
  if (!refresh) return { error: 'Vul een geheel getal in voor de levensduur van refresh.' }

  const steps: SaveStep[] = []
  if (provider && batch !== null && batch !== provider.batch_size) steps.push({ setting: 'batch', value: batch })
  const validityChanged = validityText(validity) !== validityText(current.validity)
  const policyChanged = !samePolicy(policy, current.reuse_policy)
  const offFirst = validityChanged && current.reuse_policy !== null
  if (offFirst) steps.push({ setting: 'policy', value: null })
  if (validityChanged) steps.push({ setting: 'validity', value: validity })
  if (refreshText(refresh) !== refreshText(current.refresh)) steps.push({ setting: 'refresh', value: refresh })
  if (policyChanged || (offFirst && policy !== null)) steps.push({ setting: 'policy', value: policy })
  return { steps }
}

/** A sent change in words, for the message after a save. */
export function stepText(s: SaveStep): string {
  switch (s.setting) {
    case 'batch': return `batch size van de bron ${s.value}`
    case 'policy': return s.value ? `beleid ${s.value.methods.join(' → ')}` : 'beleid uit'
    case 'validity': return s.value ? `geldigheid ${validityText(s.value)}` : 'geldigheid uit de configuratie'
    case 'refresh': return s.value ? `refresh ${refreshText(s.value)}` : 'refresh uit de configuratie'
  }
}

/** The reuse policy in the words of a tile: its methods, and when a wallet
    gets new copies. */
export function policyLines(p: ReusePolicy | null): { value: string; detail: string } {
  if (!p) return { value: 'geen beleid', detail: 'onbeperkt hergebruik' }
  const when = [p.reissue_trigger_lifetime_left !== undefined && `${durationText(p.reissue_trigger_lifetime_left)} over`,
    p.reissue_trigger_unused !== undefined && `${p.reissue_trigger_unused} ongebruikt`].filter(Boolean)
  return { value: p.methods.join(' → '), detail: when.length ? `nieuw exemplaar bij ${when.join(' of ')}` : '' }
}
