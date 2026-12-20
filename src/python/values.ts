import { argsOf, assignmentOf, calleeName, calleeOf, childrenOf, paramsOf, stringValue, type PyFile, type SyntaxNode } from './ast.ts'

/** `value: null` means the name can also hold something that can't be followed. */
type Binding = SyntaxNode | null
type Scope = Map<string, Binding[]>

const scopes = new WeakMap<PyFile, Map<string, Scope>>()
const isScope = (n: SyntaxNode) => /^(?:FunctionDefinition|LambdaExpression|Script)$/.test(n.name)

function scopeOf(py: PyFile, owner: SyntaxNode): Scope {
  let all = scopes.get(py)
  if (!all) scopes.set(py, (all = new Map()))
  const key = `${owner.name}${owner.from}`
  let scope = all.get(key)
  if (scope) return scope
  all.set(key, (scope = new Map()))
  const bind = (name: string, value: Binding) => {
    const known = scope!.get(name)
    if (known) known.push(value)
    else scope!.set(name, [value])
  }
  for (const p of paramsOf(py, owner)) bind(p.name, null)

  const bindAll = (nodes: SyntaxNode[], value: Binding) => {
    for (const n of nodes) {
      if (n.name === 'VariableName') bind(py.textOf(n), value)
      else if (/^(?:Tuple|Array|Parenthesized)Expression$/.test(n.name)) bindAll(childrenOf(n), null)
    }
  }
  const cursor = owner.cursor()
  cursor.iterate((ref) => {
    if (ref.from < owner.from || ref.to > owner.to) return false
    if (ref.from === owner.from && ref.name === owner.name) return undefined
    const n = ref.node
    if (isScope(n)) return false
    if (n.name === 'AssignStatement' || n.name === 'UpdateStatement') {
      const { targets, value } = assignmentOf(n)
      bindAll(targets, value)
    } else if (n.name === 'NamedExpression') {
      bindAll([n.firstChild!], n.lastChild)
    } else if (n.name === 'ForStatement') {
      const kids = childrenOf(n)
      const at = kids.findIndex((k) => k.name === 'in')
      const targets = kids.slice(1, at).filter((k) => k.name !== ',')
      bindAll(targets, targets.length === 1 ? (kids[at + 1] ?? null) : null)
    } else if (n.name === 'WithStatement') {
      const kids = childrenOf(n)
      kids.forEach((k, i) => { if (k.name === 'as' && kids[i + 1]) bindAll([kids[i + 1]!], kids[i - 1] ?? null) })
    } else if (n.name === 'CallExpression' && /^(?:append|extend|insert|add)$/.test(calleeName(py, n))) {
      const list = calleeOf(n).firstChild
      const value = argsOf(py, n).at(-1)?.value
      if (list?.name === 'VariableName' && value && scope!.has(py.textOf(list))) bind(py.textOf(list), value)
    }
    return undefined
  })
  return scope
}

/** Every value a name can hold where it is used, or null when it is not set in this file. */
export function valuesOf(py: PyFile, use: SyntaxNode): Binding[] | null {
  const name = py.textOf(use)
  for (let n = use.parent; n; n = n.parent) {
    // `join(f(x) for x in y)`: the loop sits directly among the arguments.
    if (/Comprehension|^ArgList$/.test(n.name)) {
      const kids = childrenOf(n)
      for (let i = 0; i < kids.length; i++) {
        if (kids[i]!.name !== 'for') continue
        const at = kids.findIndex((k, j) => j > i && k.name === 'in')
        const targets = kids.slice(i + 1, at).filter((k) => k.name !== ',')
        if (targets.some((t) => py.textOf(t) === name)) return [targets.length === 1 ? (kids[at + 1] ?? null) : null]
      }
    }
    if (!isScope(n)) continue
    const found = scopeOf(py, n).get(name)
    if (found) return found
  }
  return null
}

/** Results of these can't carry an attack. */
const HARMLESS_CALL = /^(?:int|float|bool|len|round|abs|uuid[14]|UUID|token_hex|token_urlsafe|Identifier|Literal|Placeholder)$/
/** These hand on the text they were given. */
const TEXT_METHOD = /^(?:strip|lstrip|rstrip|lower|upper|title|format|format_map|replace|encode|decode|split|join|get|pop|items|keys|values|removeprefix|removesuffix|read|read_text|read_bytes|joinpath|resolve|getvalue)$/
const TEXT_CALL = /^(?:str|repr|text|SQL|open|Path|PurePath|BytesIO|StringIO|list|tuple|set|dict|sorted|reversed|enumerate|zip|dedent|join|abspath|normpath|realpath|expanduser|unquote|unquote_plus|quote_plus|urljoin|Request|b64decode|f)$/

export interface Reach {
  /** The written-out text that ends up in the value. */
  text: string
  /** Parts whose value can't be known from the code. Empty when the whole value is fixed. */
  open: SyntaxNode[]
}

/**
 * Follows a value back through names, joins and simple calls. Each node and name is visited once,
 * which keeps it fast and is enough: a name that refers to itself adds nothing new.
 */
export function reach(py: PyFile, start: SyntaxNode, cleaned: RegExp = /^$/): Reach {
  const texts: string[] = []
  const open: SyntaxNode[] = []
  const seen = new Set<string>()
  const stack = [start]
  while (stack.length) {
    const n = stack.pop()!
    const id = `${n.name}${n.from}-${n.to}`
    if (seen.has(id)) continue
    seen.add(id)
    const next = (nodes: (SyntaxNode | null | undefined)[]) => {
      for (let i = nodes.length - 1; i >= 0; i--) if (nodes[i]) stack.push(nodes[i]!)
    }
    switch (n.name) {
      case 'Number': case 'Boolean': case 'None': case 'Ellipsis': break
      case 'String': texts.push(stringValue(py, n) ?? ''); break
      case 'FormatString': {
        let at = n.from
        const inner = childrenOf(n).filter((c) => c.name === 'FormatReplacement')
        for (const r of inner) { texts.push(py.text.slice(at, r.from)); at = r.to }
        texts.push(py.text.slice(at, n.to))
        next(inner.map((r) => childrenOf(r)[1]))
        break
      }
      case 'ContinuedString': case 'ParenthesizedExpression': case 'BinaryExpression':
      case 'TupleExpression': case 'ArrayExpression': case 'SetExpression': case 'DictionaryExpression':
        next(childrenOf(n).filter((c) => !isToken(c)))
        break
      case 'ConditionalExpression': {
        const kids = childrenOf(n)
        next([kids[0], kids.at(-1)])
        break
      }
      case 'AwaitExpression': case 'NamedExpression': case 'UnaryExpression': next([n.lastChild]); break
      case 'ArrayComprehensionExpression': case 'ComprehensionExpression': case 'SetComprehensionExpression':
        next([childrenOf(n).find((c) => !isToken(c))])
        break
      case 'VariableName': {
        const values = valuesOf(py, n)
        // Names are visited once per scope, not once per use.
        const key = `${py.textOf(n)}@${values?.[0]?.from ?? ''}`
        if (values && values[0] && seen.has(key)) break
        seen.add(key)
        if (!values || values.includes(null)) open.push(n)
        next((values ?? []).filter((v) => v !== null))
        break
      }
      case 'MemberExpression': {
        const object = n.firstChild!
        if (n.lastChild?.name === 'Subscript' && isLiteralTable(py, object)) { next([object]); break }
        open.push(n)
        next([object])
        break
      }
      case 'CallExpression': {
        const callee = calleeOf(n)
        const name = calleeName(py, n)
        const args = argsOf(py, n).map((a) => a.value)
        if (HARMLESS_CALL.test(name) || cleaned.test(name) || /^shlex\.(?:quote|join)$/.test(py.qualified(callee))) break
        if (callee.name === 'MemberExpression' && !TEXT_CALL.test(name)) {
          const object = callee.firstChild!
          if (name === 'get' && !isLiteralTable(py, object)) { 
            open.push(n)
            // `data.get("url", fallback)` can hand back the fallback; `db.get(Model, id)` is a lookup.
            next([object, args[0]?.name === 'String' ? args[1] : null])
            break
          }
          if (name === 'get') { next([object, args[1]]); break }
          if (TEXT_METHOD.test(name)) { next([object, ...args]); break }
          open.push(n)
          next([object])
          break
        }
        if (callee.name === 'MemberExpression' && name === 'join') {
          const module = py.qualified(callee) === 'os.path.join' || /(?:^|\.)path\.join$/.test(py.qualified(callee))
          next(module ? args : [callee.firstChild, ...args])
          break
        }
        if (TEXT_CALL.test(name)) { next(args); break }
        open.push(n)
        next(args)
        break
      }
      default: open.push(n)
    }
  }
  return { text: texts.join(' '), open }
}

const isToken = (n: SyntaxNode) => /^(?:[()[\]{},:]|\*+|Comment|ArithOp|BitOp|CompareOp|for|in|if|async)$/.test(n.name)

/** A dictionary or list whose contents are written out in the code, used as an allow-list. */
function isLiteralTable(py: PyFile, node: SyntaxNode): boolean {
  if (/^(?:Dictionary|Array|Tuple)Expression$/.test(node.name)) return true
  if (node.name !== 'VariableName') return false
  const values = valuesOf(py, node)
  return !!values?.length && values.every((v) => v !== null && /^(?:Dictionary|Array|Tuple)Expression$/.test(v.name))
}

export const isFixed = (py: PyFile, node: SyntaxNode, cleaned?: RegExp) => reach(py, node, cleaned).open.length === 0
