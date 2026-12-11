// What the operators and the capture switch should be, replayed from the append-only audit of the
// management procedures, compared with what the tables hold now. The audit is only read: it is
// never rewritten to fit the current rows.
//
// Continuity: every "before" equals the "after" that preceded it for the same operator (or the same
// switch). A procedure called after a manual change records the changed value as "before", so the
// change stays visible. An operator's first event has "before" null, and no later one may.
//
// The one removal without an audit entry is the cascade from deleting the Auth account
// (operators.user_id references auth.users ON DELETE CASCADE): an expected operator without a row
// is accepted only while auth.users no longer has that user. "No longer has" requires that the reader
// sees every row of auth.users; commands.ts stops otherwise.

export interface AuditEvent {
  action: string
  target_user: string | null
  details: unknown
}

export interface OperatorRow {
  user_id: string
  enabled: boolean
  capabilities: string[]
}

export interface Expected {
  bootstrapped: boolean
  broken: boolean
  operators: Map<string, string>
  capture: boolean
}

const record = (value: unknown): Record<string, unknown> | null =>
  value !== null && typeof value === 'object' && !Array.isArray(value) ? (value as Record<string, unknown>) : null

// Order of capabilities carries no meaning; repetition does, so it is not removed.
const operatorState = (enabled: unknown, capabilities: unknown): string | null =>
  typeof enabled === 'boolean' && Array.isArray(capabilities) && capabilities.every((c) => typeof c === 'string')
    ? JSON.stringify([enabled, [...(capabilities as string[])].sort()])
    : null

// Events in the order of their id.
export function expectedSettings(events: AuditEvent[]): Expected {
  const expected: Expected = { bootstrapped: false, broken: false, operators: new Map(), capture: false }
  const broken = () => {
    expected.broken = true
  }
  for (const event of events) {
    if (event.action === 'set_runtime_credential') continue
    const details = record(event.details)
    const after = record(details?.after)
    const before = details?.before === null ? null : record(details?.before)
    if (!details || !after || details.before === undefined) {
      broken()
      continue
    }
    if (event.action === 'bootstrap') {
      const state = operatorState(after.enabled, after.capabilities)
      if (expected.bootstrapped || before !== null || after.capture_enabled !== false || !event.target_user || !state) broken()
      else expected.operators.set(event.target_user, state)
      expected.bootstrapped = true
    } else if (!expected.bootstrapped) {
      broken()
    } else if (event.action === 'set_operator') {
      const state = operatorState(after.enabled, after.capabilities)
      const previous = event.target_user ? expected.operators.get(event.target_user) : undefined
      const claimed = before ? operatorState(before.enabled, before.capabilities) : undefined
      if (!event.target_user || !state || (details.before !== null && !claimed) || claimed !== previous) broken()
      if (event.target_user && state) expected.operators.set(event.target_user, state)
    } else if (event.action === 'set_capture') {
      if (typeof after.capture_enabled !== 'boolean' || before?.capture_enabled !== expected.capture) broken()
      expected.capture = after.capture_enabled === true
    } else {
      broken()
    }
  }
  return expected
}

export interface OperatorDrift {
  unaudited: number
  changed: number
  // Expected operators without a row. Those whose Auth account is gone are the cascade, not drift.
  missing: string[]
}

export function operatorDrift(expected: Expected, rows: OperatorRow[]): OperatorDrift {
  const drift: OperatorDrift = { unaudited: 0, changed: 0, missing: [] }
  const present = new Set<string>()
  for (const row of rows) {
    present.add(row.user_id)
    const state = expected.operators.get(row.user_id)
    if (state === undefined) drift.unaudited++
    else if (state !== operatorState(row.enabled, row.capabilities)) drift.changed++
  }
  drift.missing = [...expected.operators.keys()].filter((id) => !present.has(id))
  return drift
}
