const pad = (n: number) => String(n).padStart(2, '0')
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec']
const dayOf = (d: Date) => new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime()

/** "Today, 9:14", "Tomorrow, 9:00", "Dec 23, 9:14" in the phone's own time zone; '' for no date. */
export function phoneTime(iso: string | null | undefined, now: number = Date.now()): string {
  const d = iso ? new Date(iso) : null
  if (!d || Number.isNaN(d.getTime())) return ''
  const time = `${d.getHours()}:${pad(d.getMinutes())}`
  const today = new Date(now)
  const days = Math.round((dayOf(d) - dayOf(today)) / 86_400_000)
  if (days === 0) return `Today, ${time}`
  if (days === 1) return `Tomorrow, ${time}`
  if (days === -1) return `Yesterday, ${time}`
  const year = d.getFullYear() === today.getFullYear() ? '' : ` ${d.getFullYear()}`
  return `${MONTHS[d.getMonth()]} ${d.getDate()}${year}, ${time}`
}

/** The same without the word for today, for a list of entries: "9:14". */
export const entryTime = (iso: string | null | undefined, now?: number): string => phoneTime(iso, now).replace(/^Today, /, '')

/** How long ago, short: "8m", "2h", "5d"; '' for no date. */
export function shortAge(iso: string | null | undefined, now: number = Date.now()): string {
  const t = iso ? Date.parse(iso) : NaN
  if (Number.isNaN(t)) return ''
  const m = Math.max(0, Math.floor((now - t) / 60_000))
  return m < 60 ? `${m}m` : m < 1440 ? `${Math.floor(m / 60)}h` : `${Math.floor(m / 1440)}d`
}
