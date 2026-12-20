import type { Rule } from '../cwe.ts'
import type { File, Node } from '@babel/types'
import { posix } from 'node:path'
import { isCode, parse, visit } from '../ast.ts'
import { lineOf, makeFinding } from '../finding.ts'
import { calleeName, exportsOf, isAppRoute, isEdgeFunction, isPagesApi, topLevel } from '../routes.ts'
import type { CheckResult, Finding, Project, Severity, Skipped, SourceFile } from '../types.ts'

type Draft = Omit<Finding, 'id' | 'cwe' | 'category' | 'needsReview'> & { subject?: string }

export async function checkAccess(project: Project): Promise<CheckResult> {
  const skipped: Skipped[] = []
  const drafts = [...checkSql(project.files), ...checkHandlers(project.files, skipped)]
  return {
    findings: drafts.map((d) => makeFinding({ category: 'access', needsReview: true, ...d })),
    skipped, incomplete: skipped.length > 0,
  }
}

// ---- Supabase access rules ----

const NAME = String.raw`(?:"?(\w+)"?\s*\.\s*)?"?([\w-]+)"?`
const STATEMENTS = new RegExp([
  String.raw`create\s+(?:unlogged\s+)?table\s+(?:if\s+not\s+exists\s+)?${NAME}`,
  String.raw`alter\s+table\s+(?:if\s+exists\s+)?(?:only\s+)?${NAME}\s+(?:(enable|disable)\s+row\s+level\s+security|rename\s+to\s+"?([\w-]+)"?)`,
  String.raw`drop\s+table\s+(?:if\s+exists\s+)?([^;]*)`,
  String.raw`create\s+policy\s+("[^"]+"|\w+)\s+on\s+${NAME}([^;]*)`,
  String.raw`drop\s+policy\s+(?:if\s+exists\s+)?("[^"]+"|\w+)\s+on\s+${NAME}`,
].map((s) => `(?:${s})`).join('|'), 'gi')

const OPEN_RULE = /\b(?:using|check)\s*\(+\s*true\s*\)/i
const ANY_LOGIN_RULE = /\b(?:using|check)\s*\(+\s*(?:auth\.role\s*\(\s*\)\s*=\s*'authenticated'|auth\.uid\s*\(\s*\)\s+is\s+not\s+null)\s*\)+\s*(?:with\b|$)/i

/** Blanks comments, keeping every character position. Text in quotes may contain `--`, so it is stepped over. */
function stripSqlComments(sql: string): string {
  const out: string[] = []
  let at = 0
  const blank = (end: number) => {
    out.push(sql.slice(at, end).replace(/[^\n]/g, ' '))
    at = end
  }
  for (const m of sql.matchAll(/--|\/\*|'/g)) {
    if (m.index < at) continue
    out.push(sql.slice(at, m.index))
    at = m.index
    const close = m[0] === '--' ? sql.indexOf('\n', at) : sql.indexOf(m[0] === "'" ? "'" : '*/', at + m[0].length)
    const end = close === -1 ? sql.length : m[0] === '--' ? close : close + (m[0] === "'" ? 1 : 2)
    if (m[0] === "'") {
      out.push(sql.slice(at, end))
      at = end
    } else {
      blank(end)
    }
  }
  return out.join('') + sql.slice(at)
}

/** Replays all SQL in order, then reports the state it ends in. */
function checkSql(files: SourceFile[]): Draft[] {
  const usesSupabase = files.some((f) => /(?:^|\/)supabase\//.test(f.path) || (/(?:^|\/)package\.json$/.test(f.path) && f.text.includes('"@supabase/')))
  if (!usesSupabase) return []

  type Place = { file: string; line: number }
  const created = new Map<string, Place>()
  // Kept apart from `created`, because the file that turns rules on may sort before the one that makes the table.
  const rls = new Map<string, { on: boolean; at: Place }>()
  const policies = new Map<string, Draft>()
  const isPublic = (key: string) => key.split('|')[1] === 'public'
  const tableName = (key: string) => key.split('|')[2]!

  const sqlFiles = files.filter((f) => f.path.endsWith('.sql'))
    .sort((a, b) => a.path.localeCompare(b.path, 'en', { numeric: true }))
  for (const file of sqlFiles) {
    const base = /^(.*?)(?:^|\/)supabase\//.exec(file.path)?.[1] ?? ''
    const sql = stripSqlComments(file.text)
    const key = (schema: string | undefined, name: string) => `${base}|${(schema ?? 'public').toLowerCase()}|${name.toLowerCase()}`

    for (const m of sql.matchAll(STATEMENTS)) {
      const [, cSchema, cName, aSchema, aName, toggle, newName, dropped,
        pName, pSchema, pTable, pBody, xName, xSchema, xTable] = m
      const at = { file: file.path, line: lineOf(sql, m.index) }
      const policyKey = (name: string, schema: string | undefined, table: string) => `${key(schema, table)}|${name.replace(/"/g, '')}`

      if (cName) {
        if (!created.has(key(cSchema, cName))) created.set(key(cSchema, cName), at)
      } else if (aName && newName) {
        for (const map of [created, rls] as Map<string, unknown>[]) {
          const value = map.get(key(aSchema, aName))
          if (value) map.set(key(aSchema, newName), value)
          map.delete(key(aSchema, aName))
        }
      } else if (aName) {
        rls.set(key(aSchema, aName), { on: toggle!.toLowerCase() === 'enable', at })
      } else if (dropped !== undefined) {
        for (const item of dropped.split(',')) {
          const t = new RegExp(`^\\s*${NAME}`).exec(item)
          if (!t) continue
          created.delete(key(t[1], t[2]!))
          rls.delete(key(t[1], t[2]!))
        }
      } else if (pName) {
        const body = pBody!.trim()
        const anyLogin = ANY_LOGIN_RULE.test(body) || (OPEN_RULE.test(body) && /\bto\s+authenticated\b/i.test(body))
        if ((!anyLogin && !OPEN_RULE.test(body)) || /\bto\s+service_role\b/i.test(body)) continue
        const readOnly = /\bfor\s+select\b/i.test(body)
        policies.set(policyKey(pName, pSchema, pTable!), {
          rule: 'policy-always-true', severity: readOnly ? 'medium' : 'high', ...at,
          evidence: `policy ${pName} on "${pTable}" lets ${anyLogin ? 'every logged-in user' : 'everyone'} ${readOnly ? 'read' : 'change'} every row`,
        })
      } else if (xName) {
        policies.delete(policyKey(xName, xSchema, xTable!))
      }
    }
  }

  const open: Draft[] = []
  for (const [key, at] of created) {
    if (isPublic(key) && !rls.get(key)?.on) {
      open.push({ rule: 'table-without-rls', severity: 'critical', ...at, evidence: `table "${tableName(key)}" has no row-level security` })
    }
  }
  for (const [key, state] of rls) {
    if (isPublic(key) && !state.on && !created.has(key)) {
      open.push({ rule: 'table-without-rls', severity: 'critical', ...state.at, evidence: `row-level security is switched off for table "${tableName(key)}"` })
    }
  }
  return [...open, ...policies.values()]
}

// ---- Routes and server actions ----

const AUTH_NAME =
  /^(?:auth|currentUser|protect|isAuthenticated|withAuth|authenticate|authorize|require\w*|(?:get|verify|validate|check|ensure|assert)\w*(?:Auth|Session|User|Token|Jwt|Admin|Claims))$/i
const METHODS = new Set(['GET', 'HEAD', 'OPTIONS', 'POST', 'PUT', 'PATCH', 'DELETE'])
const READ_ONLY = new Set(['GET', 'HEAD', 'OPTIONS'])

/** Things people must be able to do before they are logged in. */
const PUBLIC_NAME = /^(?:log_?(?:in|out)|sign_?(?:in|up|out)|register|(?:request|complete|confirm|do)?_?(?:forgot|reset)?_?password_?reset|forgot_?password|reset_?password|request_?(?:password_?)?reset|complete_?(?:password_?)?reset|verify_?email|accept_?invit\w*|health\w*|csrf\w*)(?:_?(?:action|handler|user))?$/i
export const PUBLIC_PATH = /(?:^|\/)(?:log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|refresh(?:-token)?|csrf(?:-token)?|callback|health\w*|ping|status|ready|live|metrics|contact|newsletter|subscribe|(?:password-?|forgot-?|reset-?|request-?)+(?:password|reset|forgot)?(?:\/(?:request|confirm|complete))?|verify-email|(?:webhooks?|embed|widgets?|public)(?:\/.*)?)\/?$/i

const isMiddleware = (p: string) => /(?:^|\/)(?:middleware|proxy)\.[jt]s$/.test(p)

function checkHandlers(files: SourceFile[], skipped: Skipped[]): Draft[] {
  const suffix = files.some((f) => isMiddleware(f.path)) ? ' (middleware present)' : ''
  const out: Draft[] = []
  const byPath = new Map(files.filter((f) => isCode(f.path)).map((f) => [f.path.replace(/(?:\/index)?\.\w+$/, ''), f]))
  for (const file of files) {
    if (!isCode(file.path)) continue
    const ast = parse(file)
    if (!ast) continue
    try {
      out.push(...checkFile(file.path, ast, suffix, importsOf(file.path, ast, byPath)))
    } catch {
      skipped.push({ what: file.path, reason: 'too complex to check for login' })
    }
  }
  return out
}

type Imports = Map<string, () => { node: Node; ast: File } | null>

/** Functions this file takes from other files of the project, by the name used here. */
function importsOf(path: string, ast: File, byPath: Map<string, SourceFile>): Imports {
  const out: Imports = new Map()
  for (const s of ast.program.body) {
    if (s.type !== 'ImportDeclaration' || !/^(?:\.{1,2}|[@~])\//.test(s.source.value)) continue
    const wanted = s.source.value.replace(/\.[cm]?[jt]sx?$/, '').replace(/\/index$/, '')
    const target = () => {
      if (wanted.startsWith('.')) return byPath.get(posix.join(posix.dirname(path), wanted))
      // `@/` usually stands for the app's root or its `src` folder. Only the nearest one counts.
      for (let dir = posix.dirname(path); ; dir = posix.dirname(dir)) {
        const found = byPath.get(posix.join(dir, wanted.slice(2))) ?? byPath.get(posix.join(dir, 'src', wanted.slice(2)))
        if (found || dir === '.') return found
      }
    }
    for (const x of s.specifiers) {
      if (x.type === 'ImportNamespaceSpecifier') continue
      const name = x.type === 'ImportDefaultSpecifier' ? 'default' : x.imported.type === 'Identifier' ? x.imported.name : x.imported.value
      out.set(x.local.name, () => {
        const file = target()
        const other = file ? parse(file) : null
        const node = other && exportsOf(other).find((e) => e.name === name)?.node
        return node ? { node, ast: other } : null
      })
    }
  }
  return out
}

function checkFile(path: string, ast: File, suffix: string, imports: Imports): Draft[] {
  const open = (node: Node) => !callsAuth(node, ast, imports)
  const draft = (rule: Rule, severity: Severity, node: Node, subject: string): Draft => ({
    rule, severity, file: path, line: node.loc?.start.line ?? 1, subject,
    evidence: `${subject} has no visible login check${suffix}`,
  })
  const isWebhook = /webhook/i.test(path)

  if (isEdgeFunction(path)) {
    return !isWebhook && open(ast.program) ? [draft('route-without-auth', 'high', ast.program, 'edge function')] : []
  }
  if (isPagesApi(path)) {
    if (isWebhook || path.includes('[...nextauth]')) return []
    return exportsOf(ast).filter((e) => e.name === 'default' && open(e.node)).map((e) => draft('route-without-auth', 'high', e.node, 'handler'))
  }
  if (PUBLIC_PATH.test(path.replace(/(?:\/route)?\.\w+$/, '')) && (isAppRoute(path) || isPagesApi(path)) && !isWebhook) return []
  if (isAppRoute(path)) {
    if (path.includes('[...nextauth]')) return []
    // Webhooks arrive as POST and are covered by the unsigned-webhook rule.
    return exportsOf(ast)
      .filter((e) => METHODS.has(e.name) && !(isWebhook && e.name === 'POST') && open(e.node))
      .map((e) => draft('route-without-auth', READ_ONLY.has(e.name) ? 'medium' : 'high', e.node, e.name))
  }

  const actions: { name: string; node: Node }[] = []
  if (ast.program.directives.some((d) => d.value.value === 'use server')) {
    actions.push(...exportsOf(ast).filter((e) => isFunction(e.node) || e.node.type === 'CallExpression'))
  } else {
    visit(ast.program, (node, ancestors) => {
      if (!isFunction(node) || node.body.type !== 'BlockStatement') return
      if (!node.body.directives.some((d) => d.value.value === 'use server')) return
      actions.push({ name: functionName(node, ancestors.at(-1)), node })
    })
  }
  return actions.filter((a) => !PUBLIC_NAME.test(a.name) && open(a.node)).map((a) => draft('action-without-auth', 'high', a.node, `server action ${a.name}`))
}

type Fn = Extract<Node, { type: 'FunctionDeclaration' | 'FunctionExpression' | 'ArrowFunctionExpression' }>
const isFunction = (n: Node): n is Fn => /^(?:FunctionDeclaration|FunctionExpression|ArrowFunctionExpression)$/.test(n.type)

function functionName(node: Fn, parent?: Node): string {
  if ('id' in node && node.id) return node.id.name
  if (parent?.type === 'VariableDeclarator' && parent.id.type === 'Identifier') return parent.id.name
  return '(unnamed)'
}

/** True when the code calls something that looks like a login check, directly or through one helper. */
function callsAuth(node: Node, ast: File, imports?: Imports): boolean {
  const local = topLevel(ast)
  let found = false
  visit(node, (n) => {
    // Answering 401 or 403 means that somebody is being turned away.
    if (n.type === 'NumericLiteral' && (n.value === 401 || n.value === 403)) found = true
    if (found || n.type !== 'CallExpression') return
    const callee = n.callee
    const name = calleeName(callee)
    // Libraries such as next-safe-action put the login check in a shared client: `authActionClient.action(...)`.
    if (callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && /^(?:auth|protected|secure)\w*(?:action|client|procedure)/i.test(callee.object.name)) found = true
    const helper = callee.type === 'Identifier' ? local.get(callee.name) : undefined
    if (name !== 'require' && AUTH_NAME.test(name)) found = true
    else if (imports && helper && helper !== node) found = callsAuth(helper, ast)
    else if (imports && !helper && callee.type === 'Identifier') {
      const other = imports.get(callee.name)?.()
      if (other) found = callsAuth(other.node, other.ast)
    }
  })
  return found
}
