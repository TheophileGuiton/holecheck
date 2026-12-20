import { parser } from '@lezer/python'
import type { SyntaxNode, Tree } from '@lezer/common'
import type { SourceFile } from '../types.ts'

export type { SyntaxNode }
export interface Arg { name: string | null; value: SyntaxNode }

export const isPython = (path: string) => /\.pyw?$/.test(path)
export const isTest = (path: string) => /(?:^|\/)(?:tests?\/|test_[^/]*$|conftest\.py$)|_test\.py$/.test(path)

/** One parsed Python file, with the lookups every check needs. */
export class PyFile {
  readonly path: string
  readonly text: string
  readonly root: SyntaxNode
  readonly broken: boolean
  readonly calls: SyntaxNode[] = []
  readonly functions: SyntaxNode[] = []
  readonly classes: SyntaxNode[] = []
  readonly assigns: SyntaxNode[] = []
  readonly returns: SyntaxNode[] = []
  /** Local name -> full dotted name it was imported as. */
  readonly imports = new Map<string, string>()
  private readonly blanks: [from: number, to: number][] = []

  constructor(file: SourceFile) {
    this.path = file.path
    this.text = file.text
    const tree: Tree = parser.parse(file.text)
    this.root = tree.topNode
    let broken = false
    const kinds: Record<string, SyntaxNode[]> = {
      CallExpression: this.calls, FunctionDefinition: this.functions, ClassDefinition: this.classes,
      AssignStatement: this.assigns, ReturnStatement: this.returns,
    }
    tree.iterate({
      enter: (n) => {
        // The parser expects a value after every `yield`, but reads on correctly without one.
        if (n.type.isError && !(n.from === n.to && n.node.parent?.name === 'YieldStatement' && /^(?:yield|Comment)$/.test(n.node.prevSibling?.name ?? ''))) broken = true
        kinds[n.name]?.push(n.node)
        if (n.name === 'ImportStatement') this.readImport(this.textOf(n.node))
        if (n.name === 'Comment') this.blanks.push([n.from, n.to])
        if (/String$/.test(n.name) && n.node.parent?.name === 'ExpressionStatement') this.blanks.push([n.from, n.to])
      },
    })
    this.broken = broken
  }

  textOf(node: SyntaxNode): string { return this.text.slice(node.from, node.to) }

  /** Code without comments and docstrings, so that words in them don't count. */
  bare(node: SyntaxNode): string {
    let out = ''
    let at = node.from
    for (const [from, to] of this.blanks) {
      if (from < at || to > node.to) continue
      out += this.text.slice(at, from)
      at = to
    }
    return out + this.text.slice(at, node.to)
  }

  /** Code with all text blanked, since it may hold a secret. */
  shown(node: SyntaxNode): string {
    let out = ''
    let at = node.from
    const copyTo = (end: number) => { if (end > at) out += this.text.slice(at, end); at = Math.max(at, end) }
    node.cursor().iterate((n) => {
      if (n.from >= node.to || n.to <= node.from) return false
      if (n.name === 'Comment') { copyTo(n.from); at = Math.max(at, n.to) }
      if (n.name === 'String') { copyTo(n.from); out += '"..."'; at = Math.max(at, n.to) }
      if (n.name === 'FormatString') {
        copyTo(n.from)
        out += 'f"'
        at = n.from + /^\w*(?:"""|'''|["'])/.exec(this.text.slice(n.from, n.to))![0].length
        for (const r of childrenOf(n.node).filter((c) => c.name === 'FormatReplacement')) {
          if (r.from > at) out += '...'
          // Anything longer than a name could itself contain text.
          const inner = this.text.slice(r.from, r.to)
          out += /^\{[\w.]+\}$/.test(inner) ? inner : '{...}'
          at = r.to
        }
        if (n.to - at > 1) out += '...'
        out += '"'
        at = n.to
        return false
      }
      return undefined
    })
    copyTo(node.to)
    return out.replace(/\s+/g, ' ').slice(0, 160)
  }

  /** `sp.run` -> `subprocess.run`, following this file's imports. */
  qualified(node: SyntaxNode | null): string {
    if (!node || !/^(?:VariableName|MemberExpression)$/.test(node.name)) return ''
    const text = this.textOf(node).replace(/\s/g, '')
    if (!/^[\w.]+$/.test(text)) return ''
    const [head, ...rest] = text.split('.')
    return [this.imports.get(head!) ?? head, ...rest].join('.')
  }

  private readImport(statement: string) {
    const clean = statement.replace(/#.*|[()\\\n\r]/g, ' ')
    const from = /^from\s+([\w.]+)\s+import\s+(.*)$/.exec(clean)
    const names = (from?.[2] ?? /^import\s+(.*)$/.exec(clean)?.[1] ?? '').split(',')
    for (const item of names) {
      const m = /^\s*([\w.]+)(?:\s+as\s+(\w+))?\s*$/.exec(item)
      if (!m) continue
      if (from) this.imports.set(m[2] ?? m[1]!, `${from[1]}.${m[1]}`)
      else this.imports.set(m[2] ?? m[1]!.split('.')[0]!, m[2] ? m[1]! : m[1]!.split('.')[0]!)
    }
  }
}

const cache = new WeakMap<SourceFile, PyFile>()

export function parsePython(file: SourceFile): PyFile {
  let py = cache.get(file)
  if (!py) cache.set(file, (py = new PyFile(file)))
  return py
}

export function childrenOf(node: SyntaxNode): SyntaxNode[] {
  const out: SyntaxNode[] = []
  for (let c = node.firstChild; c; c = c.nextSibling) out.push(c)
  return out
}

export const calleeOf = (call: SyntaxNode) => call.firstChild!

/** The last part of a called name: `run` for both `run()` and `a.b.run()`. */
export function calleeName(py: PyFile, call: SyntaxNode): string {
  const callee = calleeOf(call)
  if (callee.name === 'VariableName') return py.textOf(callee)
  const last = callee.lastChild
  return callee.name === 'MemberExpression' && last?.name === 'PropertyName' ? py.textOf(last) : ''
}

/** Arguments of a call or base classes of a class. */
export function argsOf(py: PyFile, owner: SyntaxNode): Arg[] {
  const list = owner.getChild('ArgList')
  if (!list) return []
  const args: Arg[] = []
  let part: SyntaxNode[] = []
  const end = () => {
    const parts = part.filter((n) => !/^\*+$/.test(n.name))
    const named = parts.length >= 3 && parts[1]!.name === 'AssignOp'
    const value = named ? parts[2] : parts[0]
    if (value) args.push({ name: named ? py.textOf(parts[0]!) : null, value })
    part = []
  }
  for (const c of childrenOf(list)) {
    if (c.name === ',') end()
    else if (!/^[()]$/.test(c.name) && c.name !== 'Comment') part.push(c)
  }
  end()
  return args
}

/** A call's argument by position or by any of the given names. */
export function argOf(args: Arg[], position: number, ...names: string[]): SyntaxNode | undefined {
  return args.find((a) => a.name !== null && names.includes(a.name))?.value ?? args.filter((a) => a.name === null)[position]?.value
}

export interface Param { name: string; type: SyntaxNode | null; value: SyntaxNode | null }

export function paramsOf(py: PyFile, fn: SyntaxNode): Param[] {
  const list = fn.getChild('ParamList')
  const params: Param[] = []
  let current: Param | null = null
  for (const c of list ? childrenOf(list) : []) {
    if (c.name === ',') current = null
    else if (c.name === 'VariableName' && !current) params.push((current = { name: py.textOf(c), type: null, value: null }))
    else if (c.name === 'TypeDef' && current) current.type = c.lastChild
    else if (current && !/^(?:AssignOp|Comment|[()]|\*+|\/)$/.test(c.name)) current.value = c
  }
  return params
}

export function nameOf(py: PyFile, definition: SyntaxNode): string {
  const n = definition.getChild('VariableName')
  return n ? py.textOf(n) : ''
}

/** The decorators of a function or class, each as the call or name after `@`. */
export function decoratorsOf(py: PyFile, definition: SyntaxNode): { name: string; node: SyntaxNode; args: Arg[] }[] {
  const parent = definition.parent
  if (parent?.name !== 'DecoratedStatement') return []
  return parent.getChildren('Decorator').map((node) => ({
    name: py.textOf(node).replace(/\s/g, '').replace(/^@/, '').split('(')[0]!, node, args: argsOf(py, node),
  }))
}

/** The plain value of a string without any inserted parts. */
export function stringValue(py: PyFile, node: SyntaxNode | null | undefined): string | null {
  if (node?.name === 'ContinuedString') {
    const parts = childrenOf(node).map((c) => stringValue(py, c))
    return parts.includes(null) ? null : parts.join('')
  }
  if (node?.name !== 'String') return null
  const m = /^\w*("""|'''|"|')([\s\S]*)\1$/.exec(py.textOf(node))
  return m ? m[2]! : null
}

/** `target = value` pairs of an assignment; a tuple target has no single value. */
export function assignmentOf(statement: SyntaxNode): { targets: SyntaxNode[]; value: SyntaxNode | null } {
  const kids = childrenOf(statement)
  const ops = kids.flatMap((k, i) => (k.name === 'AssignOp' || k.name === 'UpdateOp' ? [i] : []))
  if (!ops.length) return { targets: [], value: null }
  const last = ops.at(-1)!
  const rest = kids.slice(last + 1).filter((k) => k.name !== 'Comment')
  return {
    targets: kids.slice(0, last).filter((k) => !/^(?:,|AssignOp|TypeDef|Comment)$/.test(k.name)),
    value: rest.length === 1 && !kids.slice(0, last).some((k) => k.name === ',') ? rest[0]! : null,
  }
}
