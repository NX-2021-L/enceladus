import { Clock } from 'lucide-react'
import { TextWithIds } from '../components/TextWithIds'

/** Board E3: the last searches, directly above the search bubble, with the page behind them dimmed. */
export function RecentSearches({ texts, onChoose, onDismiss }: {
  texts: readonly string[]
  onChoose: (text: string) => void
  onDismiss: () => void
}) {
  if (texts.length === 0) return null
  return (
    <>
      <div className="ev2-dock__scrim" aria-hidden="true" onClick={onDismiss} />
      <section className="ev2-dock__panel ev2-dock__panel--recent ev2-glass" aria-label="Recent searches">
        <h2 className="ev2-dock__heading">Recent searches</h2>
        {texts.map((text) => (
          <button key={text} type="button" className="ev2-dock__recent" onClick={() => onChoose(text)}>
            <Clock aria-hidden="true" />
            <span className="ev2-dock__recenttext"><TextWithIds text={text} nested className="ev2-dock__recentid" /></span>
          </button>
        ))}
      </section>
    </>
  )
}
