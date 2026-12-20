import type { Rule } from '../cwe.ts'
import type { CallExpression, File, JSXOpeningElement, Node } from '@babel/types'
import { isCode, parse, visit } from '../ast.ts'
import { makeFinding } from '../finding.ts'
import { calleeName, exportsOf, isAppRoute, isEdgeFunction, isPagesApi } from '../routes.ts'
import type { CheckResult, Finding, Project, Severity, Skipped, SourceFile } from '../types.ts'
import { codeWithoutText, isFixed, textOf, valuesOf } from '../values.ts'
import { isMarkedClient } from './secrets.ts'

const SQL_CALLS = /^(?:query|execute|exec|run|all|get|prepare|raw|unsafe|\$?(?:query|execute)RawUnsafe)$/
const USER_INPUT = /^(?:body|query|params|searchParams|nextUrl|json|formData|text)$/
const REQUEST = /^(?:req|request|ctx|context|event)$/
const SIGNATURE_CHECK = /^(?:constructEvent\w*|verify\w*|validate\w*(?:Signature|Request|Webhook)|createHmac|timingSafeEqual)$/
const SHELL_PROGRAM = /(?:^|[\\/])(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i

export async function checkInput(project: Project): Promise<CheckResult> {
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  for (const file of project.files) {
    if (!isCode(file.path)) continue
    const ast = parse(file)
    if (!ast) continue
    try {
      findings.push(...checkFile(file, ast))
    } catch {
      skipped.push({ what: file.path, reason: 'too complex to check for unsafe input' })
    }
  }
  return { findings, skipped, incomplete: skipped.length > 0 }
}

function checkFile(file: SourceFile, ast: File): Finding[] {
  const findings: Finding[] = []
  const add = (rule: Rule, severity: Severity, node: Node) => findings.push(makeFinding({
    rule, category: 'input', severity, file: file.path, line: node.loc?.start.line ?? 1,
    evidence: codeWithoutText(file.text, ast, node), needsReview: true,
  }))
  const shell = shellNames(ast)
  const client = isMarkedClient(file)

  visit(ast.program, (node, ancestors) => {
    if (node.type === 'NewExpression' && calleeName(node.callee) === 'Function') {
      if (!node.arguments.every((a) => isFixed(a, ancestors))) add('dynamic-code', 'critical', node)
    }
    if (node.type === 'JSXOpeningElement' && hasUnsafeHtml(node, ancestors)) add('raw-html', 'high', node)
    if (node.type !== 'CallExpression') return

    const first = node.arguments[0]
    if (!first) return
    const name = calleeName(node.callee)
    const bare = node.callee.type === 'Identifier'

    if (bare && name === 'eval' && !isFixed(first, ancestors)) add('dynamic-code', 'critical', node)
    if (SQL_CALLS.test(name) && isBuiltSql(first, ancestors)) add('sql-from-string', 'critical', node)
    if (shell.commandParts(node).some((part) => !isFixed(part, ancestors))) add('shell-with-variable', 'critical', node)
    if (!client && isHttpCall(node.callee) && isUserUrl(first, ancestors)) add('request-to-user-url', 'high', node)
    if (name === 'post' && receivesWebhook(node) && !checksSignature(ast)) {
      add('unsigned-webhook', 'high', node)
    }
  })

  if (/webhook/i.test(file.path) && !checksSignature(ast)) {
    if (isAppRoute(file.path) || isPagesApi(file.path)) {
      const receiver = exportsOf(ast).find((e) => e.name === (isAppRoute(file.path) ? 'POST' : 'default'))
      if (receiver && !LOGIN_CHECK.test(file.text.slice(receiver.node.start!, receiver.node.end!))) add('unsigned-webhook', 'high', receiver.node)
    } else if (isEdgeFunction(file.path)) {
      add('unsigned-webhook', 'high', ast.program)
    }
  }
  return findings
}

const LOGIN_CHECK = /\b\w*(?:auth(?!or\b)|require(?!\()|session|role|guard|jwt|currentUser|permission)\w*/i

/** `app.post('/webhooks/stripe', handler)`, but not a page where logged-in users manage their own webhooks. */
function receivesWebhook({ arguments: [path, ...rest] }: CallExpression): boolean {
  if (path?.type !== 'StringLiteral' || !/webhook/i.test(path.value) || !rest.length) return false
  if (!/Function|^Identifier$|^MemberExpression$/.test(rest.at(-1)!.type) || !path.value.startsWith('/')) return false
  let guarded = false
  for (const step of rest.slice(0, -1)) {
    visit(step, (n) => { if (n.type === 'Identifier' && LOGIN_CHECK.test(n.name)) guarded = true })
  }
  // `/webhooks/:id/retry` acts on a stored webhook.
  return !guarded && !/webhooks?\/:\w+\/\w+/i.test(path.value)
}

function isBuiltSql(node: Node, ancestors: Node[]): boolean {
  if (node.type === 'ObjectExpression') {
    return node.properties.some((p) => p.type === 'ObjectProperty' && p.key.type === 'Identifier'
      && /^(?:text|sql|query)$/.test(p.key.name) && isBuiltSql(p.value, ancestors))
  }
  const text = textOf(node, ancestors)
  const has = (word: RegExp) => word.test(text)
  const isSql = (has(/\bselect\b/i) && has(/\bfrom\b/i)) || has(/\binsert\s{1,20}into\b/i)
    || (has(/\bupdate\b/i) && has(/\bset\b/i)) || has(/\bdelete\s{1,20}from\b/i)
  return isSql && !isFixed(node, ancestors)
}

/** Finds which names in this file run a shell, through any style of child_process import. */
function shellNames(ast: File) {
  const functions = new Map<string, string>() // local name -> child_process function
  const modules = new Set<string>()
  const isModule = (v: string) => /^(?:node:)?child_process$/.test(v)

  visit(ast.program, (n) => {
    if (n.type === 'ImportDeclaration' && isModule(n.source.value)) {
      for (const s of n.specifiers) {
        if (s.type === 'ImportSpecifier' && s.imported.type === 'Identifier') functions.set(s.local.name, s.imported.name)
        else modules.add(s.local.name)
      }
    }
    if (n.type !== 'VariableDeclarator' || !n.init) return
    if (loadsModule(n.init)) {
      if (n.id.type === 'Identifier') modules.add(n.id.name)
      if (n.id.type === 'ObjectPattern') {
        for (const p of n.id.properties) {
          if (p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.value.type === 'Identifier') functions.set(p.value.name, p.key.name)
        }
      }
    }
    const arg = n.init.type === 'CallExpression' && calleeName(n.init.callee) === 'promisify' ? n.init.arguments[0] : undefined
    if (arg && n.id.type === 'Identifier') {
      const original = resolve(arg)
      if (original) functions.set(n.id.name, original)
    }
  })

  /** `require('child_process')` or `await import('child_process')`. */
  function loadsModule(node: Node): boolean {
    const call = node.type === 'AwaitExpression' ? node.argument : node
    if (call.type !== 'CallExpression' || (call.callee.type !== 'Import' && calleeName(call.callee) !== 'require')) return false
    const [arg] = call.arguments
    return arg?.type === 'StringLiteral' && isModule(arg.value)
  }
  function resolve(callee: Node): string | undefined {
    if (callee.type === 'Identifier') return functions.get(callee.name)
    if (callee.type !== 'MemberExpression') return undefined
    const { object } = callee
    return loadsModule(object) || (object.type === 'Identifier' && modules.has(object.name)) ? calleeName(callee) : undefined
  }
  const usesShellOption = (args: Node[]) => args.some((a) => a.type === 'ObjectExpression' && a.properties.some((p) =>
    p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.key.name === 'shell'
    && !(p.value.type === 'BooleanLiteral' && !p.value.value)))

  return {
    /** The parts of a call that a shell will interpret. Empty when no shell is involved. */
    commandParts({ callee, arguments: args }: CallExpression): Node[] {
      const fn = resolve(callee)
      const first = args[0]
      if (!fn || !first) return []
      if (fn === 'exec' || fn === 'execSync') return [first]
      const list = args.find((a) => a.type === 'ArrayExpression')
      const items = list?.type === 'ArrayExpression' ? list.elements.filter((e) => e !== null) : []
      if (usesShellOption(args)) return [first, ...items]
      return first.type === 'StringLiteral' && SHELL_PROGRAM.test(first.value) ? items : []
    },
  }
}

function hasUnsafeHtml(element: JSXOpeningElement, ancestors: Node[]): boolean {
  const attribute = (name: string) => element.attributes.find((a) => a.type === 'JSXAttribute' && a.name.name === name)
  const attr = attribute('dangerouslySetInnerHTML')
  if (attr?.type !== 'JSXAttribute' || attr.value?.type !== 'JSXExpressionContainer') return false
  const value = attr.value.expression
  if (value.type !== 'ObjectExpression') return true
  const html = value.properties.find((p) => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.key.name === '__html')
  if (html?.type !== 'ObjectProperty' || isFixed(html.value, ancestors)) return false

  const values = html.value.type === 'Identifier' ? (valuesOf(html.value.name, ancestors) ?? []) : [html.value]
  const madeBy = (pattern: RegExp) => values.length > 0
    && values.every((v) => v.type === 'CallExpression' && pattern.test(calleeName(v.callee)))
  if (madeBy(/sanitize|purify/i)) return false
  const type = attribute('type')
  const isData = type?.type === 'JSXAttribute' && type.value?.type === 'StringLiteral' && type.value.value === 'application/ld+json'
  return !(isData && madeBy(/^stringify$/))
}

function isHttpCall(callee: Node): boolean {
  if (callee.type === 'Identifier') return /^(?:fetch|axios|got)$/.test(callee.name)
  return callee.type === 'MemberExpression' && callee.object.type === 'Identifier' && /^(?:axios|got)$/.test(callee.object.name)
}

/** True when a visitor can choose which host the address points to. */
function isUserUrl(node: Node, ancestors: Node[], depth = 0): boolean {
  if (depth > 6) return false
  const follow = (n: Node) => isUserUrl(n, ancestors, depth + 1)
  if (node.type === 'TemplateLiteral') {
    const [start, next] = node.quasis.map((q) => q.value.raw)
    if (/^https?:\/\/[^/]+\//.test(start!)) return false
    // `${base}/path/...`: only the base decides the host.
    if (start === '' && next?.startsWith('/') && node.expressions[0]) return follow(node.expressions[0])
  }
  if (node.type === 'BinaryExpression') {
    if (node.left.type === 'StringLiteral' && /^https?:\/\/[^/]+\//.test(node.left.value)) return false
    return follow(node.left) || follow(node.right)
  }
  if (node.type === 'Identifier') {
    return node.name === 'searchParams' || (valuesOf(node.name, ancestors) ?? []).some(follow)
  }
  let found = false
  visit(node, (n, inner) => {
    if (found) return
    const parent = inner.at(-1)
    if (n.type === 'MemberExpression' && n.property.type === 'Identifier') {
      const object = calleeName(n.object)
      found = n.property.name === 'searchParams' || (REQUEST.test(object) && USER_INPUT.test(n.property.name))
    } else if (n !== node && n.type === 'Identifier') {
      const isLabel = (parent?.type === 'MemberExpression' && parent.property === n && !parent.computed)
        || (parent?.type === 'ObjectProperty' && parent.key === n && !parent.computed)
      found = !isLabel && follow(n)
    }
  })
  return found
}

function checksSignature(ast: File): boolean {
  let found = false
  visit(ast.program, (n) => {
    if (n.type === 'CallExpression' && SIGNATURE_CHECK.test(calleeName(n.callee))) found = true
  })
  return found
}
