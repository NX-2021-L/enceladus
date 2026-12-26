import { readFileSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'
import { describe, expect, it } from 'vitest'

/**
 * ENC-TSK-M26 — regression coverage for two mobile defects confirmed by a
 * live human UAT probe at 526px CSS width against gamma (ENC-ISS-515,
 * ENC-ISS-516), both regressions against closed tasks ENC-TSK-M15/M16:
 *
 *  A. The mobile nav drawer never actually opened. `.ev2-al__nav` had no
 *     explicit `display` in the open state, so the "Menu" toggle flipped
 *     `.ev2-al__nav--collapsed` on/off with no visible effect. AppShell
 *     already computed an explicit open-state wrapper class
 *     (`.ev2-shell--nav-open`) that no CSS rule ever consumed.
 *  B. Card grids (design-system-2 <Cards>, which renders its column count
 *     as an INLINE style) stayed multi-column at mobile widths on routes
 *     that never shipped the `!important` mobile override feed/governance/
 *     docs already had (Projects had no CSS file at all), and unconditional
 *     768px min-widths on the feed/docs search inputs forced horizontal
 *     overflow independent of any grid.
 *
 * jsdom does not run a real CSS cascade/layout engine, so a rendered-DOM
 * assertion can't observe actual `display`/`grid-template-columns` computed
 * values here. Instead this test reads the real shipped stylesheets and
 * asserts the specific selectors/declarations the fix depends on are
 * present and correctly scoped -- cheap, deterministic, and it fails loudly
 * if either defect's CSS is ever reverted or a new route ships a `<Cards>`
 * grid without the mobile override.
 */

const uiV2Src = dirname(fileURLToPath(import.meta.url)) // .../src/shell
const srcRoot = resolve(uiV2Src, '..')

function readSrc(relPath: string): string {
  return readFileSync(resolve(srcRoot, relPath), 'utf8')
}

/** Strip /* ... *\/ CSS comments so assertions can't be fooled by prose that
 *  happens to mention old selectors (e.g. this file's own regression notes). */
function stripCssComments(css: string): string {
  return css.replace(/\/\*[\s\S]*?\*\//g, '')
}

/** Extract the body of an `@media (...) { ... }` block (or any `{`-opened
 * rule) by counting braces from the header match, rather than relying on a
 * regex guess at what text follows the closing brace. Robust to whatever
 * rules get added/reordered around the block (see ENC-ISS-51x: an earlier
 * version of this test depended on `.ev2-shell__nav-scrim` being the very
 * next selector after the media block, which broke the moment that rule's
 * position was fixed as part of the Band-B drawer-dismiss repair). */
function extractBlock(css: string, headerPattern: RegExp): string {
  const match = css.match(headerPattern)
  if (!match || match.index === undefined) return ''
  const start = match.index + match[0].length
  let depth = 1
  let i = start
  while (i < css.length && depth > 0) {
    if (css[i] === '{') depth++
    else if (css[i] === '}') depth--
    i++
  }
  return css.slice(start, i - 1)
}

describe('mobile nav drawer (ENC-ISS-515 / defect A)', () => {
  const shellCss = stripCssComments(readSrc('shell/shell.css'))
  const mobileBlock = extractBlock(shellCss, /@media \(max-width: 48rem\) \{/)

  it('has a mobile breakpoint block for the shell nav', () => {
    expect(mobileBlock.length).toBeGreaterThan(0)
  })

  it('hides .ev2-al__nav by default at mobile width, independent of the --collapsed class', () => {
    // Must NOT depend on the fragile double-negative :not(.ev2-al__nav--collapsed)
    // selector that shipped in the regressed version.
    expect(mobileBlock).not.toMatch(/\.ev2-al__nav:not\(/)
    expect(mobileBlock).toMatch(/\.ev2-shell\s+\.ev2-al__nav\s*\{[^}]*display:\s*none/)
  })

  it('shows the nav as an explicit full-screen drawer only when .ev2-shell--nav-open is present', () => {
    expect(mobileBlock).toMatch(/\.ev2-shell--nav-open\s+\.ev2-al__nav\s*\{/)
    const openRuleMatch = mobileBlock.match(/\.ev2-shell--nav-open\s+\.ev2-al__nav\s*\{([^}]*)\}/)
    const openRule = openRuleMatch?.[1] ?? ''
    expect(openRule).toMatch(/display:\s*flex/)
    expect(openRule).toMatch(/position:\s*fixed/)
  })

  it('AppShell wires the open state to both the drawer class and the scrim', () => {
    const appShell = readSrc('shell/AppShell.tsx')
    expect(appShell).toMatch(/ev2-shell--nav-open/)
    expect(appShell).toMatch(/ev2-shell__nav-scrim/)
    expect(appShell).toMatch(/toggleSidebar/)
  })
})

/**
 * Band-B polish (ENC-ISS-51x, io live-probe 2026-07-08 @ ~500px): the drawer
 * opened (ENC-TSK-M26 above), but dismiss was dead. `.ev2-shell__nav-scrim`
 * existed in the DOM with a real onClick handler, yet rendered at 0x0 --
 * untappable -- because an unconditional `.ev2-shell__nav-scrim{display:
 * none}` rule shipped *after* the mobile-scoped override in shell.css. Equal
 * specificity + later source position means that rule always won the
 * cascade, at any viewport. Escape wasn't wired at all. Fixed by moving the
 * default-hidden rule before the media query, and adding a document-level
 * Escape listener scoped to the open state.
 */
describe('drawer dismiss (ENC-ISS-51x / Band-B defect 1: scrim tap + Escape)', () => {
  const shellCss = stripCssComments(readSrc('shell/shell.css'))
  const mobileBlock = extractBlock(shellCss, /@media \(max-width: 48rem\) \{/)
  const appShell = readSrc('shell/AppShell.tsx')

  it('the mobile override gives the scrim real fixed-position geometry, not display:none', () => {
    const scrimRuleMatch = mobileBlock.match(/\.ev2-shell__nav-scrim\s*\{([^}]*)\}/)
    expect(scrimRuleMatch, 'expected a .ev2-shell__nav-scrim rule inside the mobile block').not.toBeNull()
    const scrimRule = scrimRuleMatch?.[1] ?? ''
    expect(scrimRule).toMatch(/display:\s*block/)
    expect(scrimRule).toMatch(/position:\s*fixed/)
    expect(scrimRule).toMatch(/inset:/)
  })

  it('the default-hidden scrim rule sits BEFORE the mobile media query, not after', () => {
    // A same-specificity `.ev2-shell__nav-scrim` rule declared AFTER the
    // mobile block would win the cascade at every viewport and re-zero the
    // scrim (the exact regression this suite guards against). The only safe
    // place for the unconditional `display: none` default is before it.
    const mediaIdx = shellCss.indexOf('@media (max-width: 48rem)')
    expect(mediaIdx).toBeGreaterThan(-1)
    const before = shellCss.slice(0, mediaIdx)
    const after = shellCss.slice(mediaIdx + '@media (max-width: 48rem) {'.length + mobileBlock.length)

    expect(before).toMatch(/\.ev2-shell__nav-scrim\s*\{\s*display:\s*none;?\s*\}/)

    // Strip out any subsequent @media blocks (nested selectors reusing the
    // same class name inside a *different* scoped context are fine) before
    // checking for a stray bare redeclaration.
    let rest = after
    let mediaMatch: RegExpMatchArray | null
    while ((mediaMatch = rest.match(/@media[^{]*\{/))) {
      const idx = mediaMatch.index ?? 0
      const blockBody = extractBlock(rest, /@media[^{]*\{/)
      rest = rest.slice(0, idx) + rest.slice(idx + mediaMatch[0].length + blockBody.length + 1)
    }
    expect(rest).not.toMatch(/\.ev2-shell__nav-scrim/)
  })

  it('the scrim button keeps a real click-to-close handler', () => {
    const scrimBlockMatch = appShell.match(/className="ev2-shell__nav-scrim"[\s\S]{0,200}/)
    expect(scrimBlockMatch).not.toBeNull()
    expect(scrimBlockMatch?.[0] ?? '').toMatch(/onClick=\{[^}]*setSidebarOpen\(false\)[^}]*\}/)
  })

  it('Escape closes the drawer via a document-level keydown listener scoped to the open state', () => {
    expect(appShell).toMatch(/addEventListener\(\s*['"]keydown['"]/)
    const effectMatch = appShell.match(/useEffect\(\(\) => \{[\s\S]*?Escape[\s\S]*?\}, \[[^\]]*\]\)/)
    expect(effectMatch, 'expected a useEffect wiring an Escape keydown handler').not.toBeNull()
    const effectBody = effectMatch?.[0] ?? ''
    expect(effectBody).toMatch(/navigationOpen/)
    expect(effectBody).toMatch(/setSidebarOpen\(false\)/)
    expect(effectBody).toMatch(/removeEventListener\(\s*['"]keydown['"]/)
  })
})

/**
 * Band-B polish (ENC-ISS-51x, defect 3): `.ev2-tabs__bar` (shared
 * design-system-2 Tabs, used by Home's "Recent activity" section among
 * other routes) already declared `overflow-x: auto`, but neither it nor its
 * `.ev2-tabs` wrapper capped their own width -- the human probe measured the
 * bar at 519px against a 452px viewport. Made explicit and contained with
 * `max-width: 100%` on both, so the horizontal scroll stays local to the tab
 * strip instead of bleeding the page.
 */
describe('tabs bar overflow containment (ENC-ISS-51x / Band-B defect 3)', () => {
  const tabsSrc = readSrc('../../design-system-2/v2/components/Tabs/Tabs.jsx')

  it('caps both the tabs wrapper and the scrollable bar to their container width', () => {
    const wrapperRuleMatch = tabsSrc.match(/\.ev2-tabs\{([^}]*)\}/)
    const barRuleMatch = tabsSrc.match(/\.ev2-tabs__bar\{([^}]*)\}/)
    expect(wrapperRuleMatch?.[1] ?? '').toMatch(/max-width:\s*100%/)
    expect(barRuleMatch?.[1] ?? '').toMatch(/max-width:\s*100%/)
    expect(barRuleMatch?.[1] ?? '').toMatch(/overflow-x:\s*auto/)
  })
})

describe('card grid mobile collapse (ENC-ISS-516 / defect B)', () => {
  const gridOverridePattern = /@media \(max-width: 48rem\)[\s\S]*?\.ev2-cards__grid\s*\{[^}]*grid-template-columns:\s*minmax\(0,\s*1fr\)\s*!important/

  // ENC-TSK-M35: Feed dropped Cloudscape `<Cards>` entirely (dense single
  // column RecordCard variant="feed" rows now, per Feed.dc.html/
  // Enceladus-v4-Feed-Review.md §3-4), so routes/feed.css no longer renders
  // an `.ev2-cards__grid` element at all -- the defect-B regression this
  // suite guards against is structurally impossible there now. Mobile-first
  // single-column is covered instead by the `.ev2-rc-grid` assertion below.
  it.each([
    ['routes/home.css', '.home-route'],
    ['routes/projects.css', '.projects-route'],
    ['routes/governance.css', '.governance-route'],
    ['routes/docs.css', '.docs-route'],
  ])('%s scopes a single-column mobile override to %s .ev2-cards__grid', (path, routeClass) => {
    const css = readSrc(path)
    expect(css).toMatch(gridOverridePattern)
    expect(css).toContain(`${routeClass} .ev2-cards__grid`)
  })

  it('RecordCard grid is mobile-first single column using minmax(0, 1fr), not a bare 1fr', () => {
    const css = readSrc('components/recordCard.css')
    const baseGridMatch = css.match(/\.ev2-rc-grid\s*\{([^}]*)\}/)
    expect(baseGridMatch?.[1] ?? '').toMatch(/grid-template-columns:\s*minmax\(0,\s*1fr\)/)
    // The 2-col variant must stay opt-in behind the desktop breakpoint.
    const twoColSectionMatch = css.match(/@media \(min-width: 48\.0625rem\) \{[\s\S]*?\.ev2-rc-grid--2col[\s\S]*?\}\n\}/)
    expect(twoColSectionMatch).not.toBeNull()
  })

  it('feed/docs search inputs no longer force a 768px min-width at mobile widths', () => {
    for (const [path, cls] of [
      ['routes/feed.css', '.feed-route__search'],
      ['routes/docs.css', '.docs-route__search'],
    ] as const) {
      // Comments stripped -- ENC-TSK-M38's own doc comments below mention
      // "min-width:0" in prose, which would otherwise false-positive here.
      const css = stripCssComments(readSrc(path))
      const baseRuleMatch = css.match(new RegExp(`(?<!@media[^{]*\\{[^}]*)${cls.replace('.', '\\.')}\\s*\\{([^}]*)\\}`))
      expect(baseRuleMatch, `expected a base (non-media) rule for ${cls} in ${path}`).not.toBeNull()
      // ENC-TSK-M38 added an explicit `min-width: 0` shrink floor to this same
      // base rule (see the "search input + toolbar overflow floor" suite
      // below) -- that's the fix, not a regression of the original bug. What
      // must never come back is a NON-ZERO unconditional min-width forcing a
      // wide box at every viewport.
      const base = baseRuleMatch?.[1] ?? ''
      const nonZeroMinWidth = /min-width:\s*(?!(?:0(?:px|rem|em)?|var\(--space-0\))\s*;)\S/
      expect(base).not.toMatch(nonZeroMinWidth)

      const desktopGated = new RegExp(
        `@media \\(min-width: 48\\.0625rem\\) \\{[\\s\\S]*?${cls.replace('.', '\\.')}\\s*\\{[^}]*min-width`,
      )
      expect(css).toMatch(desktopGated)
    }
  })
})

/**
 * ENC-TSK-M23 (FND-03, cutover-blocking) -- Record Details mobile hub.
 * Same static-CSS-assertion approach as the suites above: jsdom has no real
 * cascade, so this reads the shipped recordDetailHub.css and RecordDetailHub
 * component source directly.
 */
describe('record detail hub sticky action bar (ENC-TSK-M23)', () => {
  const hubCss = stripCssComments(readSrc('components/recordDetailHub.css'))
  const hubSrc = readSrc('components/RecordDetailHub.tsx')

  it('ships a mobile-base sticky bottom action bar pinned to the viewport', () => {
    const stickyMatch = hubCss.match(/\.ev2-rdh__actionbar--sticky\s*\{([^}]*)\}/)
    expect(stickyMatch, 'expected a .ev2-rdh__actionbar--sticky rule').not.toBeNull()
    const stickyRule = stickyMatch?.[1] ?? ''
    expect(stickyRule).toMatch(/position:\s*fixed/)
    expect(stickyRule).toMatch(/bottom:\s*0/)
  })

  it('folds the action bar inline and hides the fixed bar at the desktop breakpoint', () => {
    const desktopBlock = extractBlock(hubCss, /@media \(min-width: 60rem\) \{/)
    expect(desktopBlock.length).toBeGreaterThan(0)
    expect(desktopBlock).toMatch(/\.ev2-rdh__actionbar--inline\s*\{[^}]*display:\s*flex/)
    expect(desktopBlock).toMatch(/\.ev2-rdh__actionbar--sticky\s*\{[^}]*display:\s*none/)
  })

  it('renders the sticky bar as a real toolbar with a Copy ID action', () => {
    expect(hubSrc).toMatch(/ev2-rdh__actionbar--sticky/)
    expect(hubSrc).toMatch(/role="toolbar"/)
    expect(hubSrc).toMatch(/Copy ID/)
  })

  it('keeps the hub and its vitals grid capped to their container width (no horizontal scroll)', () => {
    const rootMatch = hubCss.match(/\.ev2-rdh\s*\{([^}]*)\}/)
    expect(rootMatch?.[1] ?? '').toMatch(/max-width:\s*100%/)
    const vitalsMatch = hubCss.match(/\.ev2-rdh__vitals\s*\{([^}]*)\}/)
    expect(vitalsMatch?.[1] ?? '').toMatch(/grid-template-columns:\s*minmax\(0,\s*1fr\)/)
    const bodyMatch = hubCss.match(/\.ev2-rdh__body\s*\{([^}]*)\}/)
    expect(bodyMatch?.[1] ?? '').toMatch(/max-width:\s*100%/)
  })

  it('reserves bottom padding on mobile so the fixed bar never occludes content', () => {
    const rootMatch = hubCss.match(/\.ev2-rdh\s*\{([^}]*)\}/)
    expect(rootMatch?.[1] ?? '').toMatch(/padding-bottom:/)
  })
})

/**
 * ENC-TSK-M33 (v3 action parity, HARD cutover gate) -- the state-aware
 * primary action bar built into RecordDetailHub. Same static-source-read
 * approach as the M23 suite above (jsdom has no real cascade/layout, so this
 * can't click-and-observe): asserts the wiring for Check In / advance /
 * revert / Note actually exists and stays contained to the action bar's own
 * width (no new horizontal-scroll source).
 */
describe('record detail hub state-aware action bar (ENC-TSK-M33)', () => {
  const hubCss = stripCssComments(readSrc('components/recordDetailHub.css'))
  const hubSrc = readSrc('components/RecordDetailHub.tsx')

  it('computes the primary action(s) from the record transition arc + checkout state, not a static control', () => {
    expect(hubSrc).toMatch(/computePrimaryActions/)
    expect(hubSrc).toMatch(/useRecordMutation/)
  })

  it('renders a Check In control for checked-out records', () => {
    expect(hubSrc).toMatch(/Check In/)
    expect(hubSrc).toMatch(/ev2-rdh__action--checkin/)
  })

  it('renders the Note button, appending a worklog entry through the governed mutation hook', () => {
    expect(hubSrc).toMatch(/✏ Note/)
    expect(hubSrc).toMatch(/action:\s*'worklog'/)
  })

  it('disables (rather than fakes) a transition it cannot compute, with an explanatory reason', () => {
    expect(hubSrc).toMatch(/disabledReason/)
    expect(hubSrc).toMatch(/title=\{pa\.disabledReason\}/)
  })

  it('forward writes use the ENC-ISS-092 user_initiated evidence shape; backward writes use revert_reason', () => {
    expect(hubSrc).toMatch(/user_initiated:\s*true/)
    expect(hubSrc).toMatch(/revert_reason:\s*transitionNote/)
  })

  it('every new action button reuses the existing .ev2-rdh__action sizing/width rules (no bespoke width source)', () => {
    // Check In / disabled / transition / Note buttons all render className
    // "ev2-rdh__action ..." (never a bare custom class), so they inherit the
    // same flex/min-width contract already covered by the M23 suite above
    // instead of introducing a new overflow source.
    const actionButtonClassUses = hubSrc.match(/className="ev2-rdh__action[^"]*"/g) ?? []
    expect(actionButtonClassUses.length).toBeGreaterThanOrEqual(4)
  })

  it('the note/transition modal textarea is width-bound, not a fixed px width that could force scroll', () => {
    const textareaMatch = hubCss.match(/\.ev2-rdh__note-textarea\s*\{([^}]*)\}/)
    expect(textareaMatch, 'expected a .ev2-rdh__note-textarea rule').not.toBeNull()
    expect(textareaMatch?.[1] ?? '').toMatch(/width:\s*100%/)
    expect(textareaMatch?.[1] ?? '').toMatch(/box-sizing:\s*border-box/)
  })
})

/**
 * ENC-TSK-M38 -- the "Search records or saved name…" input (FeedRoute) and
 * its Docs-route twin sat inside a `flex: 1` toolbar item with no explicit
 * `min-width`. `.ev2-al__content` (AppLayout.jsx) already floors its own
 * cross-axis auto-minimum with `min-width: 0`, but that guarantee stops at
 * the first descendant that doesn't repeat it -- a flex item's automatic
 * minimum size defaults to its content's min-content width, not 0, unless
 * the item (or a shrink-blocking ancestor) says so explicitly. The nested
 * Autosuggest -> Input -> <input> chain sets `min-width: 0` only on the
 * innermost field, which is fragile: any future sibling (an icon, an
 * inline suggestion chip) breaks the guarantee again. This suite pins the
 * floor at every level of the chain -- the route root, the toolbar, and the
 * search box itself -- for both routes, plus a root-level sweep across the
 * remaining flex-column route surfaces (ENC-TSK-M38 AC-2: route sweep).
 */
describe('search input + toolbar overflow floor (ENC-TSK-M38)', () => {
  it.each([
    ['routes/feed.css', '.feed-route', '.feed-route__toolbar', '.feed-route__search'],
    ['routes/docs.css', '.docs-route', '.docs-route__toolbar', '.docs-route__search'],
  ] as const)('%s floors the route root, toolbar, and search box to min-width: 0', (path, rootCls, toolbarCls, searchCls) => {
    const css = stripCssComments(readSrc(path))
    for (const cls of [rootCls, toolbarCls, searchCls]) {
      const escaped = cls.replace('.', '\\.')
      const ruleMatch = css.match(new RegExp(`${escaped}\\s*\\{([^}]*)\\}`))
      expect(ruleMatch, `expected a base rule for ${cls} in ${path}`).not.toBeNull()
      expect(ruleMatch?.[1] ?? '').toMatch(/min-width:\s*(var\(--space-0\)|0)/)
    }
  })

  it('the search box base rule keeps its min-width:0 floor BEFORE the desktop min-width opt-in', () => {
    // Regression guard: a later, higher-specificity or later-source-order
    // rule re-introducing an unconditional min-width would silently undo
    // the floor above at exactly the narrow widths this task targets.
    for (const [path, cls] of [
      ['routes/feed.css', '.feed-route__search'],
      ['routes/docs.css', '.docs-route__search'],
    ] as const) {
      const css = stripCssComments(readSrc(path))
      const floorIdx = css.search(new RegExp(`${cls.replace('.', '\\.')}\\s*\\{[^}]*min-width:\\s*(var\\(--space-0\\)|0)`))
      const desktopGateIdx = css.indexOf('@media (min-width: 48.0625rem)')
      expect(floorIdx).toBeGreaterThan(-1)
      expect(desktopGateIdx).toBeGreaterThan(-1)
      expect(floorIdx).toBeLessThan(desktopGateIdx)
    }
  })

  it.each([
    ['routes/coordination.css', '.coordination-route'],
    ['routes/governance.css', '.governance-route'],
    ['routes/skillLibrary.css', '.ev2-skill-library'],
  ] as const)('route sweep: %s floors %s to min-width: 0', (path, rootCls) => {
    const css = stripCssComments(readSrc(path))
    const ruleMatch = css.match(new RegExp(`${rootCls.replace('.', '\\.')}\\s*\\{([^}]*)\\}`))
    expect(ruleMatch, `expected a base rule for ${rootCls} in ${path}`).not.toBeNull()
    expect(ruleMatch?.[1] ?? '').toMatch(/min-width:\s*(var\(--space-0\)|0)/)
  })
})

/**
 * ENC-TSK-M75 (io UAT screenshot 2026-07-12, mobile record detail page) --
 * three chrome/layout defects. Same static-source-assertion approach: jsdom
 * has no cascade/layout, so these read the shipped stylesheets + component
 * source and fail loudly if any fix is reverted.
 */
describe('PWA UI polish (ENC-TSK-M75)', () => {
  const shellCss = stripCssComments(readSrc('shell/shell.css'))
  const appShell = readSrc('shell/AppShell.tsx')
  const hubCss = stripCssComments(readSrc('components/recordDetailHub.css'))
  const topNav = readSrc('../../design-system-2/v2/components/TopNavigation/TopNavigation.jsx')

  it('ENC-TSK-U97: on phones the page is as tall as its content, so its last rows clear the bubble', () => {
    const phones = [...shellCss.matchAll(/@media\s*\(max-width:\s*48rem\)\s*\{/g)].map((m) => extractBlock(shellCss.slice(m.index), /@media\s*\(max-width:\s*48rem\)\s*\{/)).join('\n')
    expect(phones).toMatch(/\.ev2-shell__content-wrap\s*\{\s*flex:\s*1 0 auto;/)
    expect(phones).toMatch(/\.ev2-al__content\s*\{[^}]*padding-bottom:\s*var\(--ev2-bubble-clear\)/)
  })

  it('ENC-TSK-U98: a long action gives up side room on phones narrower than 375px', () => {
    const narrow = extractBlock(stripCssComments(readSrc('shell/bubble.css')), /@media\s*\(max-width:\s*23\.4rem\)\s*\{/)
    expect(narrow).toMatch(/\.ev2-bubble__pill--long\s*\{\s*padding-inline:\s*var\(--space-2\)/)
  })

  it('AC-1: the mobile bottom nav bar (Home/Projects/Feed/Docs) is fully removed', () => {
    // No component, no MOBILE_NAV array, no render in AppShell...
    expect(appShell).not.toMatch(/MobileBottomNav/)
    expect(appShell).not.toMatch(/MOBILE_NAV/)
    // ...and its stylesheet rules are gone too (the drawer is the sole nav).
    expect(shellCss).not.toMatch(/\.ev2-shell__bottom-nav\s*\{/)
    expect(shellCss).not.toMatch(/\.ev2-shell__bottom-link/)
    // The drawer + Menu toggle remain the single nav surface.
    expect(appShell).toMatch(/SideNavigation/)
    expect(appShell).toMatch(/toggleSidebar/)
  })

  it('AC-2: the sticky action bar has an OPAQUE enc surface background (not the undefined --bg-elevated, no transparency)', () => {
    const stickyMatch = hubCss.match(/\.ev2-rdh__actionbar--sticky\s*\{([^}]*)\}/)
    expect(stickyMatch, 'expected a .ev2-rdh__actionbar--sticky rule').not.toBeNull()
    const rule = stickyMatch?.[1] ?? ''
    // background must be an opaque surface: an --enc-* primitive or, since ENC-TSK-S63-0B,
    // an opaque surface role (canvas, surface, surface-raised alias opaque primitives)...
    expect(rule).toMatch(/background:\s*var\(--(enc-[a-z-]+|canvas|surface|surface-raised)\)/)
    // ...never the undefined --bg-elevated token (renders transparent) or a
    // literal transparent fill.
    expect(rule).not.toMatch(/background:[^;]*--bg-elevated/)
    expect(rule).not.toMatch(/background:\s*transparent/)
    // still pinned + stacked above content, with content padding reserved.
    expect(rule).toMatch(/position:\s*fixed/)
    expect(rule).toMatch(/z-index:\s*(\d+|var\(--z-[a-z]+\))/)
    expect(hubCss.match(/\.ev2-rdh\s*\{([^}]*)\}/)?.[1] ?? '').toMatch(/padding-bottom:/)
  })

  it('AC-3: TopNavigation condenses at <=430px so Search/Feed cannot overflow the right margin', () => {
    // A narrow-viewport media query (30rem = 480px, covering 375 & 430)...
    const mobileBlock = extractBlock(topNav, /@media\s*\(max-width:\s*30rem\)\s*\{/)
    expect(mobileBlock.length, 'expected a <=30rem media block in TopNavigation').toBeGreaterThan(0)
    // ...that drops the version pill and collapses the wordmark to its icon,
    // freeing horizontal room for the Menu/Search/Feed utilities.
    expect(mobileBlock).toMatch(/\.ev2-tn__version\{[^}]*display:\s*none/)
    expect(mobileBlock).toMatch(/\.ev2-tn__title\{[^}]*display:\s*none/)
  })
})

describe('mobile nav drawer scroll lock (ENC-ISS-918)', () => {
  const shellCss = stripCssComments(readSrc('shell/shell.css'))
  /** Every max-width:48rem block, not just the first: the drawer's open-state
   *  scroll rule lives in a second one, placed after the base .ev2-shell__nav
   *  rule so that rule stays the first match for layoutContract's ruleBody(). */
  const mobileBlock = (() => {
    let rest = shellCss
    const blocks: string[] = []
    for (;;) {
      const block = extractBlock(rest, /@media \(max-width: 48rem\) \{/)
      if (!block) break
      blocks.push(block)
      const at = rest.indexOf(block)
      rest = rest.slice(at + block.length)
    }
    return blocks.join('\n')
  })()

  /**
   * io, from gamma on a phone: "when i scroll on the page the page scrolls
   * behind the menu frozen".
   *
   * Measured on the live gamma build: `.ev2-shell__nav` already had
   * overscroll-behavior:contain, but with the menu list shorter than the
   * drawer it was not a scroll container (scrollHeight === clientHeight), so
   * containment never applied and the gesture chained out to the page
   * scroller. Forcing it to be a scroll container fixes it: with the rule
   * injected live, a real wheel left `.ev2-al__content` scrollTop at 250, and
   * with the list made tall the drawer itself still scrolled 0 -> 500.
   */
  it('makes the drawer a scroll container so its containment actually applies', () => {
    expect(mobileBlock).toMatch(
      /\.ev2-shell--nav-open\s+\.ev2-shell__nav\s*\{[^}]*overflow-y:\s*scroll/,
    )
    expect(mobileBlock).toMatch(
      /\.ev2-shell--nav-open\s+\.ev2-shell__nav\s*\{[^}]*overscroll-behavior:\s*contain/,
    )
  })

  it('makes the scrim refuse the gesture outright', () => {
    // The scrim is rendered only while the drawer is open, so the declarations
    // live on the existing scrim rule rather than a competing --nav-open one
    // (a second rule would shadow the geometry assertion above, which matches
    // the FIRST .ev2-shell__nav-scrim rule in the block).
    const scrimRule = mobileBlock.match(/\.ev2-shell__nav-scrim\s*\{([^}]*)\}/)?.[1] ?? ''
    expect(scrimRule).toMatch(/touch-action:\s*none/)
    expect(scrimRule).toMatch(/overscroll-behavior:\s*contain/)
  })

  /**
   * The regression this fix must never become: locking `.ev2-al__content` is
   * the obvious move, and it breaks the sticky search controls below 960px
   * (searchControls.contract.test.ts). Pin it here too so the reason survives
   * next to the fix.
   */
  /**
   * ENC-TSK-T16 W7-F2 narrowed this. It used to forbid locking .ev2-al__content at all, because below 960px
   * .io-search__controls is position:sticky against it and overflow there breaks the sticky edge. That reasoning is
   * about the DEFAULT state and does not survive contact with the open drawer: ISS-918 stopped the gesture CHAINING
   * out of the drawer but left .ev2-al__content a live scroller, so the page behind the menu still moved -- which is
   * what io reported again from prod, on a build that already carried the ISS-918 fix.
   *
   * So the contract is now about WHEN, not whether. Unqualified, the lock is still forbidden. Scoped to --nav-open
   * it is required, and it is safe on both counts: the sticky edge is under a full-screen drawer and a scrim, and a
   * toggled overflow preserves scrollTop (measured on the live gamma build: 200 before, during and after).
   */
  it('locks .ev2-al__content only while the drawer is open', () => {
    expect(mobileBlock).toMatch(
      /\.ev2-shell--nav-open\s+\.ev2-al__content\s*\{[^}]*overflow:\s*hidden/,
    )
    // The unqualified form would break the sticky edge on every route, at every moment. Every rule that locks the
    // content scroller must name the open drawer in its selector.
    const locks = [...mobileBlock.matchAll(/([^{}]+)\{([^}]*overflow:\s*hidden[^}]*)\}/g)]
      .filter(([, selector]) => /\.ev2-al__content\s*$/.test(selector as string))
      .map(([, selector]) => (selector as string).trim())
    expect(locks.length).toBeGreaterThan(0)
    for (const selector of locks) expect(selector).toContain('--nav-open')
  })

  /**
   * ENC-TSK-T19, correcting W7-F2's first attempt. The bar is raised above the drawer so a drawer whose top meets
   * the bar cannot bury the Menu button that closes it.
   *
   * It must NOT be taken out of flow to do that. `position: fixed` here was the regression io caught on gamma: the
   * page behind slid up by the bar's full height (content top 111 -> 0 at a 59px inset) and showed through between
   * the bar and the drawer. Anything out-of-flow -- fixed or absolute -- reintroduces that jump, so the test names
   * them rather than just asserting the current value.
   */
  it('raises the app bar above the drawer without taking it out of flow', () => {
    const rule = /\.ev2-shell--nav-open\s+\.ev2-shell__bar\s*\{([^}]*)\}/.exec(mobileBlock)
    expect(rule).not.toBeNull()
    const body = rule![1] as string
    expect(body).not.toMatch(/position:\s*(fixed|absolute)/)
    const z = /z-index:\s*(\d+)/.exec(body)
    expect(z).not.toBeNull()
    // Above the drawer (4) and the scrim (3), or the bar would be the thing that gets covered.
    expect(Number(z![1])).toBeGreaterThan(4)
    // A z-index only applies to a positioned box, so the rule must still position it -- just in flow.
    expect(body).toMatch(/position:\s*relative/)
  })

  /**
   * touch-action:none on the drawer itself would stop the drawer's OWN list
   * from scrolling when it is taller than the viewport, which the live check
   * confirmed must keep working.
   */
  it('does not disable touch on the drawer, which must still scroll its own list', () => {
    expect(mobileBlock).not.toMatch(
      /\.ev2-shell--nav-open\s+\.ev2-al__nav\s*\{[^}]*touch-action:\s*none/,
    )
  })
})
