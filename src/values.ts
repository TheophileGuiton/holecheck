import type { File, Node } from '@babel/types'
import { visit } from './ast.ts'

/** Following names or nesting deeper than this counts as "can't tell". */
const MAX_DEPTH = 40

const isFunction = (n: Node) => /Function|Method/.test(n.type) && 'params' in n

const assignments = new WeakMap<Node, Map<string, Node[]>>()

/** Every value assigned with `=` or `+=` inside a scope, by variable name. */
function assignedIn(scope: Node): Map<string, Node[]> {
  let found = assignments.get(scope)
  if (!found) {
    found = new Map()
    visit(scope, (n) => {
      if (n.type !== 'AssignmentExpression' || n.left.type !== 'Identifier') return
      found!.set(n.left.name, [...(found!.get(n.left.name) ?? []), n.right])
    })
    assignments.set(scope, found)
  }
  return found
}

function bindsName(pattern: Node, name: string): boolean {
  switch (pattern.type) {
    case 'Identifier': return pattern.name === name
    case 'ObjectPattern': return pattern.properties.some((p) => bindsName(p.type === 'ObjectProperty' ? p.value : p.argument, name))
    case 'ArrayPattern': return pattern.elements.some((e) => e !== null && bindsName(e, name))
    case 'AssignmentPattern': return bindsName(pattern.left, name)
    case 'RestElement': return bindsName(pattern.argument, name)
    default: return false
  }
}

/**
 * Every value a name can hold, searching outwards from where it is used.
 * Null when that can't be known, such as for function parameters and imports.
 */
export function valuesOf(name: string, ancestors: Node[]): Node[] | null {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const scope = ancestors[i]!
    if (isFunction(scope) && (scope as { params: Node[] }).params.some((p) => bindsName(p, name))) return null
    if (scope.type !== 'BlockStatement' && scope.type !== 'Program') continue
    for (const s of scope.body) {
      const d = s.type === 'ExportNamedDeclaration' ? s.declaration : s
      if (d?.type !== 'VariableDeclaration') continue
      for (const v of d.declarations) {
        if (!bindsName(v.id, name)) continue
        return [...(v.init ? [v.init] : []), ...(assignedIn(scope).get(name) ?? [])]
      }
    }
  }
  return null
}

/** True when the value is written out in the code, so nobody can influence it. */
export function isFixed(node: Node, ancestors: Node[], depth = 0): boolean {
  if (depth > MAX_DEPTH) return false
  const fixed = (n: Node) => isFixed(n, ancestors, depth + 1)
  switch (node.type) {
    case 'StringLiteral': case 'NumericLiteral': case 'BooleanLiteral': return true
    case 'TemplateLiteral': return node.expressions.every(fixed)
    case 'BinaryExpression': return fixed(node.left) && fixed(node.right)
    case 'ConditionalExpression': return fixed(node.consequent) && fixed(node.alternate)
    case 'Identifier': {
      const values = valuesOf(node.name, ancestors)
      return values !== null && values.length > 0 && values.every(fixed)
    }
    default: return false
  }
}

/** The written-out text of a string built in code, following names. */
export function textOf(node: Node, ancestors: Node[], depth = 0): string {
  if (depth > MAX_DEPTH) return ''
  const text = (n: Node) => textOf(n, ancestors, depth + 1)
  switch (node.type) {
    case 'StringLiteral': return node.value
    case 'TemplateLiteral': return [...node.quasis.map((q) => q.value.raw), ...node.expressions.map(text)].join(' ')
    case 'BinaryExpression': return `${text(node.left)} ${text(node.right)}`
    case 'ConditionalExpression': return `${text(node.consequent)} ${text(node.alternate)}`
    case 'Identifier': return (depth < 5 ? (valuesOf(node.name, ancestors) ?? []) : []).map(text).join(' ')
    default: return ''
  }
}

/** The code of a node with all text and comments blanked, since either may hold a secret. */
export function codeWithoutText(source: string, ast: File, node: Node): string {
  const start = node.start!
  const end = node.end!
  const blanks: [from: number, to: number, as: string][] = []
  visit(node, (n) => {
    if (n.type === 'StringLiteral' || n.type === 'DirectiveLiteral') blanks.push([n.start!, n.end!, '"..."'])
    if (n.type === 'TemplateElement' && n.value.raw.trim()) blanks.push([n.start!, n.end!, '...'])
    if (n.type === 'RegExpLiteral') blanks.push([n.start!, n.end!, '/.../'])
    if (n.type === 'JSXText' && n.value.trim()) blanks.push([n.start!, n.end!, '...'])
  })
  for (const c of ast.comments ?? []) if (c.start! >= start && c.end! <= end) blanks.push([c.start!, c.end!, ''])
  let out = ''
  let at = start
  for (const [from, to, as] of blanks.sort((a, b) => a[0] - b[0])) {
    if (from < at) continue
    out += source.slice(at, from) + as
    at = to
  }
  return (out + source.slice(at, end)).replace(/\s+/g, ' ').slice(0, 160)
}
