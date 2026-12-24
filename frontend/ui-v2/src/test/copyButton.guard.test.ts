/**
 * ENC-TSK-U54 / ENC-FTR-151: a record id never appears without a copy button, at any width.
 *
 * Three rules, read from the source because no single render reaches every page:
 *  1. a value whose name says it is a record id is drawn through RecordLink, RecordId, TextWithIds, or beside a CopyIdButton;
 *  2. no style sheet hides the button;
 *  3. inside a link or a button the copy control is the nested form, never a button in a button.
 * A place left out stands in LEFT_OUT with its reason, and an entry that no longer matches anything fails too.
 */
import { readFileSync, readdirSync } from 'node:fs'
import { join, relative, resolve } from 'node:path'
import ts from 'typescript'
import { describe, expect, it } from 'vitest'

const SRC = resolve(process.cwd(), 'src')
const files = (ext: RegExp) =>
  readdirSync(SRC, { recursive: true, withFileTypes: true })
    .filter((f) => f.isFile() && ext.test(f.name) && !/\.test\./.test(f.name))
    .map((f) => join(f.parentPath, f.name))

/** "file: expression" -> how many times it is drawn without its own button, and why. */
const LEFT_OUT: Record<string, [times: number, why: string]> = {
  'components/ChipRow.tsx: sessionId': [1, 'the tooltip of a chip'],
  'plans/PlanTip.tsx: task.id': [1, 'a tooltip that takes no taps; the row it belongs to has the button'],
  'plans/PlanTip.tsx: wave.parentId': [1, 'a tooltip that takes no taps; the row it belongs to has the button'],
  'plans/PlansPage.tsx: v.id': [1, 'the accessible name of a loading placeholder, not text on the page'],
  'primitives/SessionPrimitive.tsx: record.agent_type_id': [1, 'the title of the card; the Agent Type field has the button'],
  'primitives/SessionPrimitive.tsx: record.session_id': [1, 'the title of the card; its head has the button'],
  'routes/ComponentActions.tsx: c.component_id': [2, 'the title of a dialog over the page that has the button'],
  'routes/CoordinationRoute.tsx: row.session_id': [1, 'the title of a card; its head has the button'],
  'routes/CoordinationRoute.tsx: row.request_id': [1, 'the title of a card; its Request ID line has the button'],
  'routes/GovernanceRoute.tsx: doc.document_id': [1, 'stands in for a missing title; the Document line has the button'],
  'routes/RecipeDetailRoute.tsx: recipeId': [2, 'the title of the start form, and a missing recipe name; the Record line has the button'],
  'routes/RecipesRoute.tsx: r.recipe_id': [1, 'stands in for a missing recipe name in a link'],
  'routes/SkillLibraryRoute.tsx: item.document_id': [1, 'stands in for a missing title in a link'],
  'shell/HeaderSearch.tsx: nav.id': [1, 'a suggestion; renderRecordId below draws its id with the button'],
  'shell/HeaderSearch.tsx: escalationId': [1, 'a suggestion; renderRecordId below draws its id with the button'],
  'shell/HeaderSearch.tsx: row.id': [1, 'a suggestion; renderRecordId below draws its id with the button'],
  'shell/PhoneBubble.tsx: item.recordId': [1, 'a suggestion; BubbleMenu draws its id with the button'],
}

const KIND = '(?:record|item|document|component|session|escalation|task|issue|plan|feature|recipe|run|agent_type|request|lesson|proposal)'
const ID_NAME = new RegExp(
  `^(?:id|by|(?:\\w+_)?${KIND}_id|requestedBy|decider|(?:\\w+_)?${KIND.replace('agent_type', 'agentType')}Id|parentId|created_by|checked_out_by)$`,
  'i',
)
const DRAWS_BUTTON = /^(?:RecordLink|RecordId|TextWithIds|CopyIdButton)$/
const INTERACTIVE = /^(?:a|button|summary|label|Link|RecordLink|Button)$/
const TEXT_PROPS = /^(?:value|content|cell|header|label|title|description|text)$/

type Found = { key: string; where: string }

/** The names a JSX expression can print: `a ?? b`, `c ? a : b`, `${a}`, `(row) => a`. */
function printed(e: ts.Expression | undefined): (ts.Identifier | ts.PropertyAccessExpression)[] {
  if (!e) return []
  if (ts.isParenthesizedExpression(e) || ts.isNonNullExpression(e) || ts.isAsExpression(e)) return printed(e.expression)
  if (ts.isBinaryExpression(e)) {
    return [...(e.operatorToken.kind === ts.SyntaxKind.AmpersandAmpersandToken ? [] : printed(e.left)), ...printed(e.right)]
  }
  if (ts.isConditionalExpression(e)) return [...printed(e.whenTrue), ...printed(e.whenFalse)]
  if (ts.isTemplateExpression(e)) return e.templateSpans.flatMap((s) => printed(s.expression))
  if (ts.isArrowFunction(e)) return ts.isBlock(e.body) ? [] : printed(e.body)
  return ts.isIdentifier(e) || ts.isPropertyAccessExpression(e) ? [e] : []
}

const tagOf = (n: ts.Node) =>
  ts.isJsxElement(n) ? n.openingElement.tagName.getText() : ts.isJsxSelfClosingElement(n) ? n.tagName.getText() : ''

function scan(name: string, source: string): { bare: Found[]; nesting: string[] } {
  const sf = ts.createSourceFile(name, source, ts.ScriptTarget.Latest, true, ts.ScriptKind.TSX)
  const bare: Found[] = []
  const nesting: string[] = []
  const line = (n: ts.Node) => `${name}:${sf.getLineAndCharacterOfPosition(n.getStart()).line + 1}`

  const hasButton = (value: ts.Node) => {
    for (let n: ts.Node = value; n.parent; n = n.parent) {
      if (DRAWS_BUTTON.test(tagOf(n))) return true
      // A link or button that draws the id itself, followed by the copy button of the same id.
      if (tagOf(n) && ts.isJsxElement(n.parent)) {
        const rest = n.parent.children.slice(n.parent.children.indexOf(n as ts.JsxChild) + 1)
        const next = rest.find((c) => tagOf(c))
        if (next && tagOf(next) === 'CopyIdButton' && next.getText().includes(value.getText())) return true
      }
    }
    return false
  }
  const check = (e: ts.Expression | undefined) => {
    for (const v of printed(e)) {
      const last = ts.isIdentifier(v) ? v.text : v.name.text
      if (ID_NAME.test(last) && !hasButton(v)) bare.push({ key: `${name}: ${v.getText().replaceAll('?.', '.')}`, where: line(v) })
    }
  }
  const visit = (n: ts.Node) => {
    if (ts.isJsxExpression(n) && (ts.isJsxElement(n.parent) || ts.isJsxFragment(n.parent))) check(n.expression)
    else if (ts.isPropertyAssignment(n) && TEXT_PROPS.test(n.name.getText())) check(n.initializer)
    else if (ts.isJsxAttribute(n) && TEXT_PROPS.test(n.name.getText()) && /^[A-Z]/.test(n.parent.parent.tagName.getText())) {
      if (n.initializer && ts.isJsxExpression(n.initializer)) check(n.initializer.expression)
    }
    if (/^(?:RecordId|CopyIdButton|TextWithIds|RecordLink)$/.test(tagOf(n))) {
      const own = (ts.isJsxElement(n) ? n.openingElement : (n as ts.JsxSelfClosingElement)).attributes.getText()
      for (let p = n.parent; p; p = p.parent) {
        if (INTERACTIVE.test(tagOf(p)) && !/\b(?:nested|noCopy)\b/.test(own)) nesting.push(`${line(n)} <${tagOf(n)}> in <${tagOf(p)}>`)
      }
    }
    ts.forEachChild(n, visit)
  }
  visit(sf)
  return { bare, nesting }
}

/** Rules that take the button away. A wrapper may go only as a whole: then the id goes with it. */
function hidingRules(css: string): string[] {
  const gone = /(?:display\s*:\s*none|visibility\s*:\s*(?:hidden|collapse)|content-visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\s*(?:;|!|$)|pointer-events\s*:\s*none|(?:^|[;\s])(?:max-)?(?:width|height)\s*:\s*0\w*\s*(?:;|!|$))/
  return [...css.replace(/\/\*[\s\S]*?\*\//g, '').matchAll(/([^{}]+)\{([^{}]*)\}/g)]
    .filter(([, selector, body]) => /\.ev2-copy(?![\w-])(?!::)|\[data-copy-id/.test(selector) && gone.test(body))
    .map(([, selector]) => selector.trim())
}

/** The components that draw the text themselves. */
const DRAWERS = new Set(['components/RecordId.tsx', 'components/RecordLink.tsx'])

describe('copy button guard', () => {
  const pages = files(/\.tsx$/)
    .map((f) => relative(SRC, f))
    .filter((f) => !DRAWERS.has(f))
    .map((f) => scan(f, readFileSync(join(SRC, f), 'utf8')))
  const bare = pages.flatMap((p) => p.bare)

  it('draws no record id without a copy button', () => {
    const times = (key: string) => bare.filter((b) => b.key === key).length
    expect(bare.filter((b) => times(b.key) !== LEFT_OUT[b.key]?.[0]).map((b) => `${b.where} ${b.key}`)).toEqual([])
    // An entry that no longer matches anything goes.
    expect(Object.keys(LEFT_OUT).filter((key) => times(key) === 0)).toEqual([])
  })

  it('puts no button inside a link or a button', () => {
    expect(pages.flatMap((p) => p.nesting)).toEqual([])
  })

  it('hides the button in no style sheet, at any width', () => {
    expect(files(/\.css$/).flatMap((f) => hidingRules(readFileSync(f, 'utf8')).map((s) => `${relative(SRC, f)}: ${s}`))).toEqual([])
  })

  it('goes red on what it guards against', () => {
    const tsx = (body: string) => scan('x.tsx', `const x = (row) => ${body}`)
    expect(tsx('<span className="mono">{row.item_id}</span>').bare).toHaveLength(1)
    expect(tsx('<Box>{`${row.recordId} is gone`}</Box>').bare).toHaveLength(1)
    expect(tsx('<KeyValuePairs items={[{ label: "By", value: row.requestedBy }]} />').bare).toHaveLength(1)
    expect(tsx('<span><Link to="/x">{row.id}</Link><CopyIdButton id={row.id} /></span>').bare).toHaveLength(0)
    expect(tsx('<span><Link to="/x">{row.id}</Link><CopyIdButton id={row.other} /></span>').bare).toHaveLength(1)
    expect(tsx('<button><RecordId id={row.id} /></button>').nesting).toHaveLength(1)
    expect(tsx('<button><RecordId id={row.id} nested /></button>').nesting).toHaveLength(0)
    expect(hidingRules('@media (max-width: 48rem) { .ev2-rc--feed .ev2-copy { display: none; } }')).toHaveLength(1)
    expect(hidingRules('.a .ev2-copy, .b { opacity: 0 }')).toHaveLength(1)
    expect(hidingRules('.ev2-copy { width: 32px; min-width: 32px; }')).toHaveLength(0)
  })
})
