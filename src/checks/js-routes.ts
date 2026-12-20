import type { File, Node } from '@babel/types'
import { isCode, parse, visit } from '../ast.ts'
import { makeFinding } from '../finding.ts'
import { isFunction, nameOfFunction, plain } from '../flow.ts'
import { calleeName, topLevel } from '../routes.ts'
import type { CheckResult, Finding, Project, Severity, Skipped, SourceFile } from '../types.ts'
import { PUBLIC_PATH } from './access.ts'

const VERB = /^(?:get|post|put|patch|delete|del|all)$/
const NEST_VERB = /^(?:Get|Post|Put|Patch|Delete|All)$/
const SERVER = /(?:from\s+|require\()['"](?:express|fastify|hono|koa-router|@koa\/router|restify|polka)[/'"]|Fastify(?:Instance|Request)|express\.Router|\bRouter\(/
/** A step in front of a handler that checks who is asking. */
const GATE = /auth(?!or(?!iz))|require[A-Z_]\w*|logged|\bjwt|session|permission|\brole|admin|guard|protect|verify|api_?key|token|ensure[A-Z]|current_?user|signature/i
/** Code that only makes sense when a visitor can be turned away. */
const TURNS_AWAY = /\b(?:401|403)\b|\b(?:req|request|ctx|c|socket)\.(?:user|auth\w*|session|currentUser|account|principal)\b|\b(?:get|require|assert|ensure|verify|check)\w*(?:User|Session|Auth\w*|Admin|Token|Role|Permission)\(|Unauthorized|Forbidden|\bjwt\.verify/
/** A read is only worth a look when its address says it is about people or management. */
const PRIVATE_READ = /admin|user|account|customer|order|invoice|payment|export|report|internal|debug|audit|config|setting|backup|log(?!in)|patient|employee|message|document|profile/i

export async function checkJsRoutes(project: Project): Promise<CheckResult> {
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  const code = project.files.filter((f) => isCode(f.path) && !/(?:^|\/)(?:__tests__|tests?|e2e)\/|\.(?:test|spec)\./.test(f.path))
  const texts = code.map((f) => f.text).join('\n')
  const guarded = guardedFiles(code)
  const nestGuard = /APP_GUARD|useGlobalGuards/.test(texts)
  for (const file of code) {
    const ast = parse(file)
    if (!ast) continue
    try {
      if (SERVER.test(file.text) && !guarded.has(moduleName(file.path))) findings.push(...checkRoutes(file, ast))
      if (!nestGuard && file.text.includes('@Controller')) findings.push(...checkNest(file, ast))
    } catch {
      skipped.push({ what: file.path, reason: 'too complex to check for login' })
    }
  }
  return { findings, skipped, incomplete: skipped.length > 0 }
}

const moduleName = (path: string) => path.replace(/(?:\/index)?\.\w+$/, '').split('/').at(-1)!

/** Files whose router is put behind a login check elsewhere: `app.use('/orders', requireAuth, orders)`. */
function guardedFiles(files: SourceFile[]): Set<string> {
  const out = new Set<string>()
  for (const file of files) {
    const ast = /\.(?:use|register|route)\(/.test(file.text) ? parse(file) : null
    if (!ast) continue
    const sources = new Map<string, string>()
    visit(ast.program, (n) => {
      if (n.type === 'ImportDeclaration') for (const s of n.specifiers) sources.set(s.local.name, moduleName(`${n.source.value}.x`))
      if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier' && n.init?.type === 'CallExpression' && calleeName(n.init.callee) === 'require' && n.init.arguments[0]?.type === 'StringLiteral') {
        sources.set(n.id.name, moduleName(`${n.init.arguments[0].value}.x`))
      }
    })
    let gateAbove = false
    visit(ast.program, (n) => {
      if (n.type !== 'CallExpression' || !/^(?:use|register|route|addHook)$/.test(calleeName(n.callee))) return
      const names = n.arguments.flatMap((a) => (a.type === 'StringLiteral' || isFunction(a) ? [] : [file.text.slice(a.start!, a.end!)]))
      const isGate = names.some((name) => GATE.test(name) && !sources.get(name)?.match(/rout/i))
      // `app.use(requireAuth)` protects everything mounted after it.
      if (isGate && n.arguments.every((a) => a.type !== 'StringLiteral')) gateAbove = true
      if (!isGate && !gateAbove) return
      for (const name of names) if (sources.has(name)) out.add(sources.get(name)!)
    })
  }
  return out
}

function checkRoutes(file: SourceFile, ast: File): Finding[] {
  const out: Finding[] = []
  const local = topLevel(ast)
  const source = (n: Node) => file.text.slice(n.start!, n.end!)
  let gateFrom = Infinity
  visit(ast.program, (n) => {
    if (n.type !== 'CallExpression' || n.callee.type !== 'MemberExpression') return
    const name = calleeName(n.callee)
    const onlySteps = n.arguments.every((a) => a.type !== 'StringLiteral' || name === 'addHook')
    if (/^(?:use|addHook)$/.test(name) && onlySteps && n.arguments.some((a) => GATE.test(isFunction(a) ? '' : source(a)) || (isFunction(a) && TURNS_AWAY.test(source(a))))) {
      gateFrom = Math.min(gateFrom, n.start!)
    }
    const owner = plain(n.callee.object)
    const [path, ...steps] = n.arguments
    if (!VERB.test(name) || path?.type !== 'StringLiteral' || !/^(?:\/|\*)/.test(path.value) || !steps.length) return
    if (owner.type === 'Identifier' && /axios|http|api|client|fetch|request/i.test(owner.name) && !/router|app/i.test(owner.name)) return
    const handler = plain(steps.at(-1)!)
    if (!isFunction(handler) && !/^(?:Identifier|MemberExpression|CallExpression)$/.test(handler.type)) return
    if (n.start! > gateFrom || PUBLIC_PATH.test(path.value)) return
    if (steps.slice(0, -1).some((s) => GATE.test(source(s)))) return
    // A handler in another file can't be judged here. The agent reads those.
    const body = handler.type === 'Identifier' ? local.get(handler.name) : handler
    if (!body || (handler.type === 'CallExpression' && GATE.test(calleeName(handler.callee)))) return
    if (TURNS_AWAY.test(source(body)) || callsGate(body, local, source)) return
    const isRead = name === 'get'
    if (isRead && !PRIVATE_READ.test(path.value)) return
    out.push(finding(file, n, isRead ? 'medium' : 'high', `${name.toUpperCase()} ${path.value}`))
  })
  return out
}

/** A helper from the same file, called by the handler, turns visitors away. */
function callsGate(body: Node, local: Map<string, Node>, source: (n: Node) => string): boolean {
  let found = false
  visit(body, (n) => {
    if (found || n.type !== 'CallExpression' || n.callee.type !== 'Identifier') return
    const helper = local.get(n.callee.name)
    if (helper && TURNS_AWAY.test(source(helper))) found = true
  })
  return found
}

function checkNest(file: SourceFile, ast: File): Finding[] {
  const out: Finding[] = []
  const decorators = (n: Node) => ((n as { decorators?: { expression: Node }[] | null }).decorators ?? []).map((d) => d.expression)
  const called = (n: Node) => (n.type === 'CallExpression' ? calleeName(n.callee) : '')
  const path = (n: Node | undefined) => (n?.type === 'CallExpression' && n.arguments[0]?.type === 'StringLiteral' ? n.arguments[0].value : '')
  visit(ast.program, (cls) => {
    if (cls.type !== 'ClassDeclaration') return
    const controller = decorators(cls).find((d) => called(d) === 'Controller')
    if (!controller || decorators(cls).some((d) => /Guards?$|Auth/.test(called(d)))) return
    for (const m of cls.body.body) {
      const verb = decorators(m).find((d) => NEST_VERB.test(called(d)))
      if (!verb || !isFunction(m) || decorators(m).some((d) => /Guards?$|Auth|Roles?$|Public/.test(called(d)))) continue
      const address = `/${path(controller)}/${path(verb)}`.replace(/\/+/g, '/')
      if (PUBLIC_PATH.test(address) || TURNS_AWAY.test(file.text.slice(m.start!, m.end!))) continue
      const isRead = called(verb) === 'Get'
      if (isRead && !PRIVATE_READ.test(address)) continue
      out.push(finding(file, m, isRead ? 'medium' : 'high', `${called(verb).toUpperCase()} ${address} (${nameOfFunction(m)})`))
    }
  })
  return out
}

const finding = (file: SourceFile, node: Node, severity: Severity, subject: string) => makeFinding({
  rule: 'route-without-auth', category: 'access', severity, file: file.path, line: node.loc?.start.line ?? 1,
  subject, evidence: `${subject} has no visible login check`, needsReview: true,
})
