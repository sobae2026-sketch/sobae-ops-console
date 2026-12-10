import { useEffect, useRef } from 'react'
import type { OperationNotice } from '../hooks/useOperationNotices'

// 'page' floats at the lower right wherever the screen is scrolled, and adds room at the end of the page so that
// anything under a notice can be scrolled clear of it. 'dialog' takes its own space above a modal dialog, so it
// never covers the dialog's fields or buttons.
const placements = {
  page: 'pointer-events-none fixed bottom-3 right-3 z-40 flex max-h-[45vh] w-[min(24rem,calc(100vw-1.5rem))] flex-col',
  dialog: 'order-first flex max-h-[35vh] w-full max-w-md shrink-0 flex-col',
}
const looks = {
  success: { prefix: '完了:', card: 'border-green-300 bg-green-50 text-green-900' },
  info: { prefix: 'お知らせ:', card: 'border-blue-300 bg-blue-50 text-blue-900' },
  error: { prefix: '失敗・要確認:', card: 'border-red-300 bg-red-50 text-red-900' },
}

export function OperationNotices({ notices, placement, onDismiss }: {
  notices: OperationNotice[]
  placement: keyof typeof placements
  onDismiss: (id: number) => void
}) {
  // Failures are all kept, newest first, in a list that scrolls by itself. A new notice of either kind is brought into view.
  const passing = notices.filter((n) => n.kind !== 'error')
  const passingList = useRef<HTMLDivElement>(null)
  const latest = passing[passing.length - 1]?.id
  useEffect(() => { if (passingList.current) passingList.current.scrollTop = passingList.current.scrollHeight }, [latest])
  const errors = notices.filter((n) => n.kind === 'error').reverse()
  const errorList = useRef<HTMLDivElement>(null)
  const newest = errors[0]?.id
  useEffect(() => { if (errorList.current) errorList.current.scrollTop = 0 }, [newest])
  const card = (n: OperationNotice) => (
    <div
      key={n.id}
      data-notice={n.kind}
      role={n.kind === 'error' ? 'alert' : undefined}
      className={`mb-2 flex items-start gap-3 rounded-lg border p-3 text-sm shadow-lg ${looks[n.kind].card}`}
    >
      <p className="m-0 flex-1 break-words"><strong className="mr-1">{looks[n.kind].prefix}</strong>{n.message}</p>
      <button type="button" aria-label="通知を閉じる" className="rounded px-2 text-base leading-5 hover:bg-black/10" onClick={() => onDismiss(n.id)}>×</button>
    </div>
  )
  return (<>
    {placement === 'page' && notices.length > 0 && <div aria-hidden="true" data-notices-room className="h-[50vh]" />}
    <div data-notices={placement} className={placements[placement]}>
      <div ref={passingList} role="status" aria-live="polite" aria-atomic="false" className="pointer-events-auto min-h-0 overflow-y-auto">{passing.map(card)}</div>
      {errors.length > 0 && <div className="flex min-h-[min(8rem,20vh)] flex-col">
        {errors.length > 1 && <p data-notice-error-count className="pointer-events-auto m-0 mb-1 shrink-0 rounded border border-red-300 bg-white px-3 py-1 text-xs font-medium text-red-900 shadow">未確認の失敗・要確認が{errors.length}件あります（新しい順。この下の一覧はスクロールできます）。</p>}
        <div ref={errorList} data-notice-error-list className="pointer-events-auto min-h-0 overflow-y-auto">{errors.map(card)}</div>
      </div>}
    </div>
  </>)
}
