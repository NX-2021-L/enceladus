import { Fragment } from 'react'

/** A path that wraps only after "/" or ":", never inside a word or at a hyphen (ENC-TSK-U84-0A; styles in componentRegistry.css). */
export function BreakablePath({ path }: { path: string }) {
  return (
    <span className="ev2-queue__path">
      {(path.match(/[^/:]*[/:]|[^/:]+/g) ?? []).map((part, i) => <Fragment key={i}><span>{part}</span><wbr /></Fragment>)}
    </span>
  )
}
