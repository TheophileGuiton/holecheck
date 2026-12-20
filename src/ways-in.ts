import type { File, Node } from '@babel/types'
import { isCode, parse, visit } from './ast.ts'
import { isFunction, nameOfFunction } from './flow.ts'
import { lineOf } from './finding.ts'
import { djangoViewOf, djangoViews, pythonFiles, routesOf } from './python/routes.ts'
import { calleeName, exportsOf, isAppRoute, isEdgeFunction, isPagesApi } from './routes.ts'
import type { Project, SourceFile } from './types.ts'

export interface WayIn { file: string; line: number; name: string }

const VERB = /^(?:get|post|put|patch|delete|del|all)$/
const NEST_VERB = /^(?:Get|Post|Put|Patch|Delete|All|MessagePattern|EventPattern|SubscribeMessage|Query|Mutation)$/
const NEXT_VERB = /^(?:GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)$/
const SERVER = /['"](?:express|fastify|hono|koa-router|@koa\/router|restify|polka)[/'"]|Fastify(?:Instance|Request)|\bRouter\(/
const REMIX = /['"]@remix-run\/|['"]react-router|['"]@react-router\//
const JS_TEST = /(?:^|\/)(?:__tests__|tests?|e2e)\/|\.(?:test|spec)\./

/** Every place the scanner recognises where the outside world reaches the code. A checklist, not a verdict. */
export function waysIn(project: Project): WayIn[] {
  const out: WayIn[] = []
  for (const file of project.files) {
    if (!isCode(file.path) || JS_TEST.test(file.path)) continue
    const ast = parse(file)
    if (!ast) continue
    const add = (node: Node, name: string) => out.push({ file: file.path, line: node.loc?.start.line ?? 1, name })
    fromExports(file, ast, add)
    if (SERVER.test(file.text)) fromCalls(ast, add)
    if (/@(?:Controller|Resolver|WebSocketGateway)\b/.test(file.text)) fromDecorators(ast, add)
  }
  const files = pythonFiles(project)
  for (const py of files) {
    for (const r of routesOf(py)) out.push({ file: py.path, line: lineOf(py.text, r.fn.from), name: `${r.methods.join('/')} ${r.path} (${r.name})` })
  }
  const views = djangoViews(files)
  for (const view of views) {
    const at = files.filter((py) => djangoViewOf(views, py, view.name) === view).flatMap((py) => {
      const m = new RegExp(`^(?:async\\s+)?(?:def|class)\\s+${view.name}\\b`, 'm').exec(py.text)
      return m ? [{ file: py.path, line: lineOf(py.text, m.index) }] : []
    })[0]
    if (at) out.push({ ...at, name: `${view.path || '/'} (${view.name})` })
  }
  const key = (w: WayIn) => `${w.file}\0${w.line}\0${w.name}`
  return [...new Map(out.map((w) => [key(w), w])).values()].sort((a, b) => (a.file < b.file ? -1 : a.file > b.file ? 1 : a.line - b.line))
}

type Add = (node: Node, name: string) => void

function fromExports(file: SourceFile, ast: File, add: Add): void {
  const actions = ast.program.directives.some((d) => d.value.value === 'use server')
  for (const { name, node } of exportsOf(ast)) {
    if (isAppRoute(file.path) && NEXT_VERB.test(name)) add(node, name)
    else if ((isPagesApi(file.path) || isEdgeFunction(file.path)) && name === 'default') add(node, 'handler')
    else if (actions && /Function|CallExpression/.test(node.type)) add(node, `server action ${name}`)
    else if (REMIX.test(file.text) && /^(?:loader|action)$/.test(name)) add(node, name)
  }
  if (actions || !file.text.includes('use server')) return
  visit(ast.program, (n) => {
    if (isFunction(n) && n.body.type === 'BlockStatement' && n.body.directives.some((d) => d.value.value === 'use server')) add(n, `server action ${nameOfFunction(n) || '(unnamed)'}`)
  })
}

function fromCalls(ast: File, add: Add): void {
  visit(ast.program, (n) => {
    if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression') return
    const verb = calleeName(n.callee)
    const first = n.arguments[0]
    const owner = n.callee.object
    if (owner.type === 'Identifier' && /^(?:axios|http|https|api|client|request|\$http)$/i.test(owner.name)) return
    if (VERB.test(verb) && first?.type === 'StringLiteral' && /^(?:\/|\*)/.test(first.value) && n.arguments.length > 1) add(n, `${verb.toUpperCase()} ${first.value}`)
    if (verb !== 'route' || first?.type !== 'ObjectExpression') return
    const text = (key: string) => {
      const p = first.properties.find((x) => x.type === 'ObjectProperty' && x.key.type === 'Identifier' && x.key.name === key)
      return p?.type === 'ObjectProperty' && p.value.type === 'StringLiteral' ? p.value.value : ''
    }
    if (text('url')) add(n, `${text('method') || 'ANY'} ${text('url')}`)
  })
}

function fromDecorators(ast: File, add: Add): void {
  const decorators = (n: Node) => ((n as { decorators?: { expression: Node }[] | null }).decorators ?? []).map((d) => d.expression)
  const called = (n: Node) => (n.type === 'CallExpression' ? calleeName(n.callee) : '')
  const path = (n: Node | undefined) => (n?.type === 'CallExpression' && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : '')
  visit(ast.program, (cls) => {
    if (cls.type !== 'ClassDeclaration') return
    const owner = decorators(cls).find((d) => /^(?:Controller|Resolver|WebSocketGateway)$/.test(called(d)))
    if (!owner) return
    for (const m of cls.body.body) {
      const verb = decorators(m).find((d) => NEST_VERB.test(called(d)))
      if (verb) add(m, `${called(verb).toUpperCase()} ${`/${path(owner)}/${path(verb)}`.replace(/\/+/g, '/').replace(/(.)\/$/, '$1')} (${nameOfFunction(m) || 'method'})`)
    }
  })
}

