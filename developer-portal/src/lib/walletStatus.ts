/* The wallet provider's status of the Wallet Instance (WIA) and the key
   storage (key attestation) behind the copies of a wallet session. The
   issuer cannot revoke either at a wallet provider it does not run, so its
   demo API marks the entries of a session as revoked: the check at
   issuance and the round treat a marked entry as revoked. "Nu controleren"
   has the issuer check every PID copy at once. */

import { lifecycleMessage, type SessionChain, type StatusRef } from './lifecycle.ts'

export type Attestation = 'wia' | 'ka'

/** An entry the issuer treats as revoked for the demo: of which
    attestation it was marked for, and through which sessions. */
export type WalletOverride = StatusRef & { attestation: Attestation; sessions?: string[] }

/** What a round of checks did. */
export type WalletRound = { checked: number; revoked: number; failed: number }

/** The overrides answer, or why it could not be read. */
export function walletOverridesFrom(status: number | null, body: unknown): WalletOverride[] | { error: string } {
  const overrides = (body as { overrides?: unknown } | undefined)?.overrides
  if (status === 200 && Array.isArray(overrides)) return overrides as WalletOverride[]
  return { error: lifecycleMessage(status, body) }
}

/** The answer of a round, or why it failed. */
export function walletRoundFrom(status: number | null, body: unknown): WalletRound | { error: string } {
  const r = (body ?? {}) as Partial<WalletRound>
  if (status === 200 && typeof r.checked === 'number' && typeof r.revoked === 'number' && typeof r.failed === 'number') {
    return { checked: r.checked, revoked: r.revoked, failed: r.failed }
  }
  return { error: lifecycleMessage(status, body) }
}

/** A round in one line. */
export function roundText(r: WalletRound): string {
  return [`${r.checked} gecontroleerd`, `${r.revoked} ingetrokken`, r.failed > 0 && `${r.failed} niet te lezen`]
    .filter(Boolean).join(' · ')
}

const same = (a: StatusRef, b: StatusRef) => a.uri === b.uri && a.idx === b.idx

/** The status entries the timeline shows for a chain, per attestation,
    and the sessions of the chain that have them. */
export function chainRefs(chain: SessionChain): Record<Attestation, { refs: StatusRef[]; sessions: string[] }> {
  const out: Record<Attestation, { refs: StatusRef[]; sessions: string[] }> = { wia: { refs: [], sessions: [] }, ka: { refs: [], sessions: [] } }
  const add = (a: Attestation, session: string, ref: StatusRef) => {
    if (!out[a].refs.some((r) => same(r, ref))) out[a].refs.push(ref)
    if (!out[a].sessions.includes(session)) out[a].sessions.push(session)
  }
  for (const e of chain.events) {
    if (e.wia_status_ref) add('wia', e.session, e.wia_status_ref)
    for (const r of e.ka_status_refs ?? []) add('ka', e.session, r)
  }
  return out
}

/** How many of the entries the timeline shows for the chain's attestation
    the issuer treats as revoked for the demo: none, some or all. The
    issuer applies a mark to the entry, whichever attestation it was marked
    for, so only the entry counts. */
export type Marked = 'none' | 'some' | 'all'

export function chainMarked(chain: SessionChain, overrides: WalletOverride[], a: Attestation): Marked {
  const refs = chainRefs(chain)[a].refs
  // The entries of the chain are those the timeline shows and those marked
  // through its sessions: the token or issuance events of an older entry
  // (an earlier key attestation, say) may have left the timeline while its
  // mark stays.
  const older = sessionMarks(chain, overrides, a).filter((o) => !refs.some((r) => same(r, o)))
  const marked = refs.filter((r) => overrides.some((o) => same(o, r))).length + older.length
  if (marked === 0) return 'none'
  return marked === refs.length + older.length ? 'all' : 'some'
}

/** The marks of attestation made through a session of the chain. */
function sessionMarks(chain: SessionChain, overrides: WalletOverride[], a: Attestation): WalletOverride[] {
  return overrides.filter((o) => o.attestation === a && (o.sessions ?? []).some((s) => chain.sessions.includes(s)))
}

/** The sessions of a chain to send a mark or a lift for: those whose
    entries the timeline shows, and those a mark was made through. */
export function chainSessions(chain: SessionChain, overrides: WalletOverride[], a: Attestation): string[] {
  const out = [...chainRefs(chain)[a].sessions]
  for (const o of sessionMarks(chain, overrides, a)) {
    for (const s of o.sessions ?? []) if (chain.sessions.includes(s) && !out.includes(s)) out.push(s)
  }
  return out
}

/** Marks that no session in the timeline explains: their sessions, and the
    entries, have left it. They are lifted through the sessions they were
    made through, per attestation; a mark that sessions share is lifted by
    the first, and the issuer takes the others as done. */
export function orphanMarks(chains: SessionChain[], overrides: WalletOverride[], timelineRead: boolean): { count: number; lifts: { attestation: Attestation; sessions: string[] }[] } {
  // A timeline that could not be read explains nothing: every mark would
  // look like an orphan, also those of sessions still running.
  if (!timelineRead) return { count: 0, lifts: [] }
  const known = (o: WalletOverride) => chains.some((c) =>
    (o.sessions ?? []).some((s) => c.sessions.includes(s)) || (['wia', 'ka'] as const).some((a) => chainRefs(c)[a].refs.some((r) => same(r, o))))
  const orphans = overrides.filter((o) => !known(o) && (o.sessions ?? []).length > 0)
  const lifts = (['wia', 'ka'] as const).map((attestation) => ({
    attestation,
    sessions: [...new Set(orphans.filter((o) => o.attestation === attestation).flatMap((o) => o.sessions ?? []))],
  })).filter((l) => l.sessions.length > 0)
  return { count: orphans.length, lifts }
}

type Send = (body: { session: string; attestation: Attestation; revoked: boolean }) => Promise<{ status: number | null; body: unknown }>

/** What marking the sessions of a chain did: '' when the issuer took it
    for each, else its reason for the first it refused; and the marks of
    the last answer it gave, null when it gave none. */
export type OverrideResult = { error: string; overrides: WalletOverride[] | null }

/** Marks the entries of attestation in every session of a chain as
    revoked, or lifts the marks, one session after the other. */
export async function overrideSessions(send: Send, sessions: string[], attestation: Attestation, revoked: boolean): Promise<OverrideResult> {
  let overrides: WalletOverride[] | null = null
  for (const session of sessions) {
    const answer = await send({ session, attestation, revoked })
    if (answer.status !== 200) return { error: lifecycleMessage(answer.status, answer.body), overrides }
    const read = walletOverridesFrom(answer.status, answer.body)
    if (Array.isArray(read)) overrides = read
  }
  return { error: '', overrides }
}
