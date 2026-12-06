import { useCallback, useEffect, useRef, useState } from 'react'

export type OperationNotice = { id: number; kind: 'success' | 'info' | 'error'; topic: string; message: string }

const PASSING_MS = 8000
const PASSING_LIMIT = 4

// Results of operations the user started. A success or an observed fact leaves on its own and only those are limited
// in number. A failure or unconfirmed result is never dropped to make room: it stays until it is closed or the same
// operation (topic) is started again. Every notification gets a new id so a repeat is announced again.
export function useOperationNotices() {
  const [notices, setNotices] = useState<OperationNotice[]>([])
  const sequence = useRef(0)
  const timers = useRef(new Set<ReturnType<typeof setTimeout>>())
  const dismiss = useCallback((id: number) => setNotices((list) => list.filter((n) => n.id !== id)), [])
  // Also clears the topics below it, for example 'stale-list' clears 'stale-list:revoke:<id>'.
  const clear = useCallback((topic: string) => setNotices((list) => list.filter((n) => n.topic !== topic && !n.topic.startsWith(topic + ':'))), [])
  const notify = useCallback((kind: OperationNotice['kind'], topic: string, message: string) => {
    const id = ++sequence.current
    setNotices((list) => {
      const next = [...list.filter((n) => n.topic !== topic), { id, kind, topic, message }]
      const passing = next.filter((n) => n.kind !== 'error')
      const surplus = new Set(passing.slice(0, Math.max(passing.length - PASSING_LIMIT, 0)))
      return next.filter((n) => !surplus.has(n))
    })
    if (kind !== 'error') {
      const timer = setTimeout(() => { timers.current.delete(timer); dismiss(id) }, PASSING_MS)
      timers.current.add(timer)
    }
  }, [dismiss])
  useEffect(() => {
    const pending = timers.current
    return () => pending.forEach(clearTimeout)
  }, [])
  return { notices, notify, clear, dismiss }
}
