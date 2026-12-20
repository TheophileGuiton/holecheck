import type { Node } from '@babel/types'
import { isCode, parse, visit } from './ast.ts'
import { calleeName } from './routes.ts'
import type { Project, SourceFile } from './types.ts'
import { valuesOf } from './values.ts'

const MAX_DEPTH = 12
const REQUEST = /^(?:req|request|ctx|context|event|c)$/
const REQUEST_PART = /^(?:body|rawBody|query|params|headers|cookies|nextUrl|url|originalUrl|file|files|searchParams|formData|hostname)$/
/** Names frameworks use for what a visitor sent, when they arrive as a function's own parameters. */
const VISITOR_PARAM = /^(?:formData|searchParams)$/
const NEST_INPUT = /^(?:Body|Query|Param|Headers|UploadedFile|UploadedFiles|Cookies)$/
/** Calls that hand on the text they were given. */
const PASSES_ON = /^(?:String|trim|trimStart|trimEnd|toString|toLowerCase|toUpperCase|replace|replaceAll|split|slice|substring|substr|concat|join|resolve|normalize|parse|parseAsync|safeParse|decodeURIComponent|decodeURI|encodeURI|get|getAll|fromEntries|entries|values|json|text|formData|parseBody|valueOf|at|pop|shift|from|URL|validate|assign|atob)$/

type Fn = Node & { params: Node[]; body: Node }
interface Use { args: Node[]; ancestors: Node[] }

export const isFunction = (n: Node): n is Fn => /Function|Method/.test(n.type) && 'params' in n

/** Removes TypeScript-only and waiting wrappers: `(await x)!`, `x as T`. */
export function plain(node: Node): Node {
  let n = node
  while (/^(?:TS(?:As|Satisfies|NonNull)Expression|TSTypeAssertion|AwaitExpression|ParenthesizedExpression)$/.test(n.type)) {
    n = (n as { expression?: Node; argument?: Node }).expression ?? (n as { argument: Node }).argument
  }
  return n
}

/** The place a name takes in a parameter: `a` in `{ a: x }` gives `{ name: 'a' }`, a plain parameter gives `{}`. */
function placeIn(pattern: Node, name: string): { key?: string } | null {
  switch (pattern.type) {
    case 'Identifier': return pattern.name === name ? {} : null
    case 'AssignmentPattern': return placeIn(pattern.left, name)
    case 'RestElement': return placeIn(pattern.argument, name)
    case 'TSParameterProperty': return placeIn(pattern.parameter, name)
    case 'ObjectPattern':
      for (const p of pattern.properties) {
        if (p.type === 'RestElement') {
          if (placeIn(p, name)) return {}
        } else if (placeIn(p.value, name)) {
          return p.key.type === 'Identifier' ? { key: p.key.name } : {}
        }
      }
      return null
    default: return null
  }
}

/** `.replace(/[^a-z0-9_.-]/g, '')` leaves no slash to climb out of a folder with. */
function keepsNameOnly(call: Node): boolean {
  if (call.type !== 'CallExpression' || !/^replace(?:All)?$/.test(calleeName(call.callee))) return false
  const [pattern, put] = call.arguments
  return pattern?.type === 'RegExpLiteral' && pattern.flags.includes('g') && /^\[\^(?:a-z|A-Z|0-9|\\[wd.-]|[\w. ])+-?\]\+?$/.test(pattern.pattern)
    && put?.type === 'StringLiteral' && !/[\\/]/.test(put.value)
}

/** Follows values from what a visitor sends to where they are used, through helpers in any file. */
export class Flow {
  private readonly uses = new Map<string, Use[]>()
  private readonly known = new Map<Node, Map<string, boolean>>()

  constructor(project: Project) {
    for (const file of project.files) this.index(file)
  }

  private index(file: SourceFile): void {
    const ast = isCode(file.path) ? parse(file) : null
    if (!ast) return
    const isAction = ast.program.directives.some((d) => d.value.value === 'use server')
    visit(ast.program, (n, ancestors) => {
      if ((n.type !== 'CallExpression' && n.type !== 'NewExpression') || !n.arguments.length) return
      const name = calleeName(n.callee)
      // Very common names would join unrelated functions.
      if (!name || /^(?:get|set|push|map|then|log|json|send|on|use|find|create|update|delete|add|render|parse)$/.test(name)) return
      const list = this.uses.get(name) ?? []
      if (list.length < 40) list.push({ args: n.arguments, ancestors: [...ancestors] })
      this.uses.set(name, list)
    })
    if (isAction) {
      for (const s of ast.program.body) {
        const d = s.type === 'ExportNamedDeclaration' ? s.declaration : null
        if (d?.type === 'FunctionDeclaration') this.actions.add(d)
      }
    }
  }
  private readonly actions = new Set<Node>()

  /** True when a visitor decides some of this value. `cleaned` names calls that make it harmless. */
  fromVisitor(start: Node, ancestors: Node[], cleaned: RegExp = /^$/, depth = 0): boolean {
    if (depth > MAX_DEPTH) return false
    const node = plain(start)
    const follow = (n: Node | null | undefined) => !!n && this.fromVisitor(n, ancestors, cleaned, depth + 1)
    switch (node.type) {
      case 'Identifier': return this.nameFromVisitor(node.name, ancestors, cleaned, depth)
      case 'TemplateLiteral': return node.expressions.some(follow)
      case 'BinaryExpression': return node.operator === '+' && (follow(node.left) || follow(node.right))
      case 'LogicalExpression': return follow(node.left) || follow(node.right)
      case 'ConditionalExpression': return follow(node.consequent) || follow(node.alternate)
      case 'ObjectExpression': return node.properties.some((p) => follow(p.type === 'ObjectProperty' ? p.value : p.type === 'SpreadElement' ? p.argument : null))
      case 'ArrayExpression': return node.elements.some((e) => follow(e?.type === 'SpreadElement' ? e.argument : e))
      case 'MemberExpression': case 'OptionalMemberExpression': {
        const object = plain(node.object)
        const property = node.property.type === 'Identifier' ? node.property.name : ''
        const owner = object.type === 'Identifier' ? object.name : calleeName(object)
        if (REQUEST.test(owner) && REQUEST_PART.test(property)) return true
        if (property === 'length' || property === 'size') return false
        // `req.file.path`: the upload library picked that name itself.
        if (/^(?:path|destination|filename)$/.test(property) && object.type === 'MemberExpression' && object.property.type === 'Identifier' && object.property.name === 'file') return false
        // The logged-in user hangs off the request too, but a login check put it there.
        return follow(object)
      }
      case 'CallExpression': case 'OptionalCallExpression': case 'NewExpression': {
        const name = calleeName(node.callee.type === 'OptionalMemberExpression' ? { ...node.callee, type: 'MemberExpression' } as Node : node.callee)
        if (cleaned.test(name) || (cleaned.test('basename') && keepsNameOnly(node))) return false
        const object = /MemberExpression$/.test(node.callee.type) ? plain((node.callee as { object: Node }).object) : null
        if (/^(?:json|formData|text|parseBody|readBody)$/.test(name) && object?.type === 'Identifier' && REQUEST.test(object.name)) return true
        if (/^(?:readBody|getQuery|getRouterParam|readFormData|getCookie|getHeader)$/.test(name) && !object) return true
        if (/^(?:cookies|headers)$/.test(name) && !object) return true
        if (!PASSES_ON.test(name)) return false
        return follow(object) || node.arguments.some((a) => follow(a.type === 'SpreadElement' ? a.argument : a))
      }
      default: return false
    }
  }

  private nameFromVisitor(name: string, ancestors: Node[], cleaned: RegExp, depth: number): boolean {
    for (let i = ancestors.length - 1; i >= 0; i--) {
      const scope = ancestors[i]!
      if (scope.type === 'BlockStatement' || scope.type === 'Program') {
        // Only this scope: an outer variable of the same name is hidden by a parameter found later.
        const values = valuesOf(name, [scope])
        if (values) return values.some((v) => this.fromVisitor(v, ancestors.slice(0, i + 1), cleaned, depth + 1))
      }
      if (!isFunction(scope)) continue
      for (const [at, param] of scope.params.entries()) {
        const place = placeIn(param, name)
        if (place) return this.paramFromVisitor(scope, at, param, name, place.key, ancestors.slice(0, i), cleaned, depth)
      }
    }
    return false
  }

  private paramFromVisitor(fn: Fn, at: number, param: Node, name: string, key: string | undefined, outside: Node[], cleaned: RegExp, depth: number): boolean {
    const inner = param.type === 'TSParameterProperty' ? param.parameter : param
    const decorators = (inner as { decorators?: { expression: Node }[] | null }).decorators ?? []
    if (decorators.some((d) => d.expression.type === 'CallExpression' && NEST_INPUT.test(calleeName(d.expression.callee)))) return true
    if (VISITOR_PARAM.test(name) || this.actions.has(fn)) return true
    // `({ params })`, `{ query }`: a handler taking its request apart.
    if (key && REQUEST_PART.test(key) && at < 2) return true
    if (REQUEST.test(name)) return false

    const fnName = nameOfFunction(fn, outside.at(-1))
    if (!fnName) return false
    const id = `${name}|${cleaned.source}`
    const seen = this.known.get(fn) ?? new Map<string, boolean>()
    this.known.set(fn, seen)
    const answer = seen.get(id)
    if (answer !== undefined) return answer
    // Counts as "no" while being worked out, so functions that call each other end.
    seen.set(id, false)
    const found = (this.uses.get(fnName) ?? []).some((use) => {
      let arg = use.args[at]
      if (!arg) return false
      if (arg.type === 'SpreadElement') arg = arg.argument
      const value = plain(arg)
      if (key && value.type === 'ObjectExpression') {
        const own = value.properties.find((p) => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.key.name === key)
        return own?.type === 'ObjectProperty' && this.fromVisitor(own.value, use.ancestors, cleaned, depth + 1)
      }
      return this.fromVisitor(value, use.ancestors, cleaned, depth + 1)
    })
    // An answer cut short by the depth limit must not be remembered.
    if (!found && depth > MAX_DEPTH / 2) seen.delete(id)
    else seen.set(id, found)
    return found
  }
}

export function nameOfFunction(fn: Node, parent?: Node): string {
  if ('id' in fn && fn.id && (fn.id as Node).type === 'Identifier') return (fn.id as { name: string }).name
  if ('key' in fn && (fn.key as Node).type === 'Identifier') return (fn.key as { name: string }).name
  if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') return parent.id.name
  if ((parent?.type === 'ObjectProperty' || parent?.type === 'ClassProperty') && parent.key.type === 'Identifier') return parent.key.name
  return ''
}

const flows = new WeakMap<Project, Flow>()
export function flowOf(project: Project): Flow {
  let flow = flows.get(project)
  if (!flow) flows.set(project, (flow = new Flow(project)))
  return flow
}
