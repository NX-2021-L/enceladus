import type { PointerEvent, ReactNode } from 'react'
import { Sheet } from '@io-kit/shell/react'

/** Dragged further than this, the sheet closes; less, and it settles back. */
const CLOSE_DRAG_PX = 80

/** The grab bar on top of a sheet: drag it down to close. The kit's sheet has no drag of its own. */
function SheetHandle({ onClose }: { onClose: () => void }) {
  const drag = (event: PointerEvent<HTMLDivElement>) => {
    const handle = event.currentTarget
    const panel = handle.closest<HTMLElement>('.io-sheet__panel')
    if (!panel) return
    const from = event.clientY
    let moved = 0
    const move = (next: globalThis.PointerEvent) => {
      moved = Math.max(0, next.clientY - from)
      panel.style.translate = `0 ${moved}px`
    }
    const end = (next: globalThis.PointerEvent) => {
      handle.removeEventListener('pointermove', move)
      handle.removeEventListener('pointerup', end)
      handle.removeEventListener('pointercancel', end)
      if (next.type === 'pointerup' && moved > CLOSE_DRAG_PX) onClose()
      else panel.style.translate = ''
    }
    handle.setPointerCapture?.(event.pointerId)
    handle.addEventListener('pointermove', move)
    handle.addEventListener('pointerup', end)
    handle.addEventListener('pointercancel', end)
  }
  return <div className="ev2-psheet__handle" aria-hidden="true" onPointerDown={drag} />
}

/**
 * ENC-TSK-U41: the phone's glass sheet, the kit Sheet with a grab bar, a scrolling body and a footer that stays.
 * It mounts inside the shell frame, which shrinks to the space above the keyboard, so its buttons stay in sight.
 */
export function PhoneSheet({
  title,
  className,
  footer,
  onClose,
  children,
}: {
  title: string
  className?: string
  footer: ReactNode
  onClose: () => void
  children: ReactNode
}) {
  const frame = document.querySelector<HTMLElement>('.ev2-shell')
  return (
    <Sheet
      open
      side="bottom"
      title={title}
      onClose={onClose}
      className={`ev2-psheet${className ? ` ${className}` : ''}`}
      {...(frame ? { container: frame } : {})}
    >
      <SheetHandle onClose={onClose} />
      <div className="ev2-psheet__scroll">{children}</div>
      <div className="ev2-psheet__footer">{footer}</div>
    </Sheet>
  )
}
