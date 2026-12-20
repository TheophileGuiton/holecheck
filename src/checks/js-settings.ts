import type { File, Node } from '@babel/types'
import { isCode, parse, visit } from '../ast.ts'
import type { Rule } from '../cwe.ts'
import { makeFinding } from '../finding.ts'
import { flowOf, isFunction, nameOfFunction, plain, type Flow } from '../flow.ts'
import { calleeName } from '../routes.ts'
import type { CheckResult, Finding, Project, Severity, Skipped, SourceFile } from '../types.ts'
import { codeWithoutText, isFixed, textOf, valuesOf } from '../values.ts'

/** Cookies that only remember a preference, or that the page's own scripts must read. */
const HARMLESS_COOKIE = /theme|lang|locale|consent|sidebar|csrf|xsrf|dismiss|banner|tour|timezone|currency|flash|color|preference|(?:layout|workspace)_?state/i
const SECRET_WORD = /^(?:.*_)?(?:password|passwd|pwd|token|secret|authorization|api_?key|access_?key|private_?key|cookie|cookies|otp|pin|ssn|card_?number|cvv|credentials?)$/i
const snake = (name: string) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2')
const TOKEN_NAME = /token|secret|password|passwd|otp|nonce|session|salt|api_?key|credential|verification|invite|reset|access_?code|one_?time|pin_?code|^pin$|recovery|temp_?pass/i
const LOGIN_PATH = /(?:^|\/)(?:log-?in|sign-?in|authenticate|forgot-password|password-?reset|reset-password|request-reset|verify-otp|otp|2fa|mfa|totp)(?:\/(?:verify|request|challenge|confirm))?\/?$/i
const LOGIN_NAME = /^(?:log_?in|sign_?in|authenticate|request_?password_?reset|forgot_?password|reset_?password|verify_?(?:otp|mfa|totp|pin|2fa))(?:_?(?:action|handler|user|with\w+))?$/i
const LIMITED = /rate_?limit|limiter|throttl|slow_?down|captcha|turnstile|brute|lock_?out|locked_?until|(?:failed|login)_?(?:attempts|count)|too_?many|\b429\b|max_?attempts/i

const isTest = (p: string) => /(?:^|\/)(?:__tests__|tests?|spec|e2e|cypress)\/|\.(?:test|spec)\.[cm]?[jt]sx?$/.test(p)

export async function checkJsSettings(project: Project): Promise<CheckResult> {
  const flow = flowOf(project)
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  const code = project.files.filter((f) => isCode(f.path) && !isTest(f.path))
  // One limit for the whole app covers its login too.
  const appLimit = code.some((f) => /\.(?:use|register)\(\s*[^,()]*(?:limit|throttl)|APP_GUARD[\s\S]{0,80}Throttler|Throttler[\s\S]{0,80}APP_GUARD/i.test(f.text))
  for (const file of code) {
    const ast = parse(file)
    if (!ast) continue
    try {
      findings.push(...checkFile(file, ast, flow, appLimit))
    } catch {
      skipped.push({ what: file.path, reason: 'too complex to check for unsafe settings' })
    }
  }
  return { findings, skipped, incomplete: skipped.length > 0 }
}

type Option = { value: Node } | 'missing' | 'unknown'

/** Reads one option from an options object, following names and spreads. */
function option(raw: Node | undefined, key: string, ancestors: Node[], depth = 0): Option {
  if (!raw) return 'missing'
  const node = plain(raw)
  if (depth > 4) return 'unknown'
  if (node.type === 'Identifier') {
    const values = valuesOf(node.name, ancestors)
    return values?.length === 1 ? option(values[0], key, ancestors, depth + 1) : 'unknown'
  }
  if (node.type !== 'ObjectExpression') return 'unknown'
  let answer: Option = 'missing'
  for (const p of node.properties) {
    if (p.type === 'SpreadElement') {
      const inner = option(p.argument, key, ancestors, depth + 1)
      if (inner !== 'missing') answer = inner
    } else if (p.type === 'ObjectProperty' && ((p.key.type === 'Identifier' && p.key.name === key) || (p.key.type === 'StringLiteral' && p.key.value === key))) {
      answer = { value: plain(p.value) }
    }
  }
  return answer
}
const isOff = (o: Option) => o === 'missing' || (o !== 'unknown' && o.value.type === 'BooleanLiteral' && !o.value.value)
const isTrue = (o: Option) => typeof o === 'object' && o.value.type === 'BooleanLiteral' && o.value.value
const isFalse = (o: Option) => typeof o === 'object' && o.value.type === 'BooleanLiteral' && !o.value.value

function checkFile(file: SourceFile, ast: File, flow: Flow, appLimit: boolean): Finding[] {
  const out: Finding[] = []
  const add = (rule: Rule, severity: Severity, node: Node, evidence = codeWithoutText(file.text, ast, node)) => out.push(makeFinding({
    rule, category: 'settings', severity, file: file.path, line: node.loc?.start.line ?? 1, evidence, needsReview: true,
  }))
  const source = (n: Node) => file.text.slice(n.start!, n.end!)

  const cookie = (node: Node, name: string, options: Node | undefined, ancestors: Node[]) => {
    if (HARMLESS_COOKIE.test(name)) return
    const age = option(options, 'maxAge', ancestors)
    if (typeof age === 'object' && age.value.type === 'NumericLiteral' && age.value.value === 0) return
    if (isOff(option(options, 'secure', ancestors))) add('cookie-without-secure', 'medium', node)
    if (isOff(option(options, 'httpOnly', ancestors))) add('cookie-readable-by-scripts', 'medium', node)
  }
  /** What a value is being made for: the variable, property or function around it. */
  const purpose = (ancestors: Node[]): string => {
    for (let i = ancestors.length - 1; i >= 0; i--) {
      const a = ancestors[i]!
      if (a.type === 'VariableDeclarator' && a.id.type === 'Identifier') return a.id.name
      if (a.type === 'ObjectProperty' && a.key.type === 'Identifier') return a.key.name
      if (a.type === 'AssignmentExpression') return a.left.type === 'Identifier' ? a.left.name : a.left.type === 'MemberExpression' && a.left.property.type === 'Identifier' ? a.left.property.name : ''
      if (isFunction(a)) {
        const name = nameOfFunction(a, ancestors[i - 1])
        if (name) return name
      }
    }
    return ''
  }

  const leaks: { node: Node; whole: boolean }[] = []

  visit(ast.program, (n, ancestors) => {
    const fn = () => ancestors.findLast(isFunction)

    if (n.type === 'ObjectProperty' && n.key.type === 'Identifier' && n.value.type === 'BooleanLiteral') {
      if (n.key.name === 'rejectUnauthorized' && !n.value.value) add('encryption-check-off', 'high', n)
      if (n.key.name === 'ignoreExpiration' && n.value.value) add('token-never-expires', 'high', n)
    }
    if (n.type === 'AssignmentExpression' && /NODE_TLS_REJECT_UNAUTHORIZED/.test(source(n.left))) add('encryption-check-off', 'high', n)
    if (n.type === 'MemberExpression' && n.property.type === 'Identifier' && n.property.name === 'stack' && sentBack(n, ancestors)) add('error-details-shown', 'medium', n)
    if ((n.type === 'StringLiteral' || n.type === 'TemplateLiteral') && /^http:\/\//.test(textStart(n)) && sendsSecret(n, ancestors, file.text)) add('sent-without-encryption', 'high', n)

    if (isFunction(n) && !appLimit) {
      const name = nameOfFunction(n, ancestors.at(-1))
      const isRoute = /(?:^|\/)(?:app|pages)\/.*(?:route|api\/.*)\.[jt]sx?$/.test(file.path) && name === 'POST' && LOGIN_PATH.test(file.path.replace(/\/route\.\w+$|\.\w+$/, ''))
      const isAction = ast.program.directives.some((d) => d.value.value === 'use server') && LOGIN_NAME.test(snake(name))
      const isRemix = name === 'action' && LOGIN_PATH.test(file.path.replace(/\.\w+$/, '').replace(/[.]/g, '/').replace(/_/g, ''))
      const decorators = ((n as { decorators?: { expression: Node }[] | null }).decorators ?? [])
      const isNest = decorators.some((d) => d.expression.type === 'CallExpression' && calleeName(d.expression.callee) === 'Post' && LOGIN_PATH.test(`/${textOf(d.expression.arguments[0] ?? d.expression, [])}`))
      if ((isRoute || isAction || isRemix || isNest) && !LIMITED.test(snake(source(n)) + decorators.map((d) => source(d.expression)).join())) add('login-without-limit', 'medium', n, `${name} has no visible limit on attempts`)
    }
    if (n.type !== 'CallExpression') return

    const name = calleeName(n.callee)
    const object = n.callee.type === 'MemberExpression' ? plain(n.callee.object) : null
    const owner = object?.type === 'Identifier' ? object.name : object?.type === 'MemberExpression' && object.property.type === 'Identifier' ? object.property.name : object ? calleeName(object.type === 'CallExpression' ? object.callee : object) : ''
    const [first, second, third] = n.arguments
    if (!first) return

    // Cookies
    const isCookie = (name === 'cookie' && /^(?:res|response|reply|status)$/.test(owner)) || name === 'setCookie' || (name === 'set' && /^(?:cookies|cookieStore|cookieJar)$/.test(owner))
    if (isCookie && second) {
      // Hono passes the context first; Next also takes a single object.
      const shift = /^(?:c|ctx|event)$/.test(source(first)) ? 1 : 0
      const nameNode = n.arguments[shift]!
      const label = `${textOf(nameNode, ancestors)} ${source(nameNode)}`
      const isClearing = n.arguments[shift + 1]?.type === 'StringLiteral' && (n.arguments[shift + 1] as { value: string }).value === ''
      if (!isClearing) cookie(n, label, n.arguments[shift + 2], ancestors)
    } else if (isCookie && first.type === 'ObjectExpression') {
      cookie(n, textOf((option(first, 'name', ancestors) as { value?: Node }).value ?? first, ancestors), first, ancestors)
    }
    if (/^(?:setHeader|header|append|set)$/.test(name) && first.type === 'StringLiteral' && second) {
      const header = first.value.toLowerCase()
      const text = textOf(plain(second), ancestors)
      if (header === 'set-cookie' && text.includes('=') && !HARMLESS_COOKIE.test(text.split('=')[0]!) && !/max-age=0|expires=thu, 01 jan 1970/i.test(text)) {
        if (!/;\s*secure/i.test(text)) add('cookie-without-secure', 'medium', n)
        if (!/;\s*httponly/i.test(text)) add('cookie-readable-by-scripts', 'medium', n)
      }
      // Letting any site read a page only matters when the visitor's login goes with it.
      if (header === 'access-control-allow-origin' && flow.fromVisitor(second, ancestors) && !onAList(ancestors, source)) add('open-cors', /Allow-Credentials/i.test(file.text) ? 'high' : 'low', n)
      if (header === 'x-frame-options' && /allowall/i.test(text)) add('protective-header-off', 'medium', n)
      if (header === 'x-xss-protection' && text.trim() === '0') add('protective-header-off', 'low', n)
      if (header === 'content-security-policy' && /frame-ancestors\s+\*|default-src\s+\*|script-src[^;]*\*(?![.\w])/i.test(text)) add('protective-header-off', 'medium', n)
    }
    if (/^(?:session|expressSession|createCookieSessionStorage)$/.test(name) && first.type === 'ObjectExpression') {
      const inner = option(first, 'cookie', ancestors)
      if (inner !== 'unknown') {
        if (isOff(option(inner === 'missing' ? undefined : inner.value, 'secure', ancestors))) add('cookie-without-secure', 'medium', n)
        // express-session protects its cookie from scripts unless told otherwise.
        const readable = inner === 'missing' ? 'missing' : option(inner.value, 'httpOnly', ancestors)
        if (name === 'createCookieSessionStorage' ? isOff(readable) : isFalse(readable)) add('cookie-readable-by-scripts', 'medium', n)
      }
    }

    // Login tokens and passwords
    if (name === 'sign' && /^(?:jwt|jsonwebtoken|JWT)$/.test(owner) && second) {
      const payload = option(first, 'exp', ancestors)
      if (payload === 'missing' && option(third, 'expiresIn', ancestors) === 'missing') add('token-never-expires', 'medium', n)
    }
    if (name === 'sign' && /new\s+SignJWT\b/.test(source(n)) && !/setExpirationTime|\bexp\b/.test(source(n))) add('token-never-expires', 'medium', n)
    if (/^(?:hash|hashSync|genSalt|genSaltSync)$/.test(name) && /bcrypt/i.test(owner)) {
      const rounds = /^gen/.test(name) ? first : second
      if (rounds && ((rounds.type === 'NumericLiteral' && rounds.value < 10) || flow.fromVisitor(rounds, ancestors)
        || (rounds.type === 'LogicalExpression' && rounds.right.type === 'NumericLiteral' && rounds.right.value < 10))) add('weak-password-hash', 'medium', n)
    }
    if (name === 'createHash' && /^(?:md5|sha-?1|sha-?256|sha-?512|md4)$/i.test(textOf(first, ancestors).trim())) {
      const chain = ancestors.findLast((a) => a.type === 'VariableDeclarator' || a.type === 'ReturnStatement' || a.type === 'ExpressionStatement' || a.type === 'ObjectProperty') ?? n
      const around = `${purpose(ancestors)} ${fn() ? nameOfFunction(fn()!) : ''} ${codeWithoutText(file.text, ast, chain)}`
      if (/passw|passwd|credential|\bpwd\b|\bpin\b/i.test(snake(around)) && !/randomBytes|reset_?token/i.test(snake(around))) add('weak-password-hash', 'high', n)
    }
    if (name === 'random' && owner === 'Math') return
    if (!appLimit && object && /^(?:post|all|put)$/.test(name) && first.type === 'StringLiteral' && LOGIN_PATH.test(first.value) && n.arguments.length > 1 && /Function|^Identifier$|^CallExpression$|^MemberExpression$/.test(plain(n.arguments.at(-1)!).type) && !/^(?:api|axios|http|client|\$http)$/i.test(owner)) {
      const handlers = n.arguments.slice(1).map((a) => source(a) + (a.type === 'Identifier' ? (valuesOf(a.name, ancestors) ?? []).map(source).join() : '')).join()
      // Someone already logged in as admin isn't guessing passwords.
      const isAdminOnly = n.arguments.slice(1, -1).some((a) => /admin|requireRole/i.test(source(a)))
      if (!isAdminOnly && !LIMITED.test(snake(handlers))) add('login-without-limit', 'medium', n, `POST ${first.value} has no visible limit on attempts`)
    }

    // What leaks out
    if (object && /^(?:json|send|end|status|render|jsonp)$/.test(name) && /^(?:res|reply|response|status|code|NextResponse|Response|c|ctx)$/.test(owner) && !forVisitors(ancestors, source) && !(isRefusal(source(n)) && !n.arguments.some((x) => plain(x).type === 'Identifier' && isCaught((plain(x) as { name: string }).name, ancestors))) && n.arguments.some((a) => showsError(a, ancestors))) leaks.push({ node: n, whole: /\.stack\b/.test(source(n)) })
    if (object && (owner === 'console' || /log(?:ger)?$/i.test(owner)) && /^(?:log|info|warn|error|debug|trace)$/.test(name) && n.arguments.some((a) => hasSecretWord(a))) add('secret-in-log', 'high', n)

    // Other sites
    if (/^(?:cors|enableCors|fastifyCors)$/.test(name) || (name === 'register' && /cors/i.test(source(first)) && second)) {
      const options = name === 'register' ? second : first
      const origin = option(options, 'origin', ancestors)
      const anySite = isTrue(origin) || (typeof origin === 'object' && (/^\*$/.test(textOf(origin.value, ancestors).trim()) || /\(\s*null\s*,\s*true\s*\)/.test(source(origin.value)) && !/includes|test\(|===|has\(|startsWith|endsWith|match/.test(source(origin.value))))
      if (anySite && isTrue(option(options, 'credentials', ancestors))) add('open-cors', 'high', n)
    }
    if (name === 'helmet' && first.type === 'ObjectExpression') {
      if (['frameguard', 'xFrameOptions'].some((k) => isFalse(option(first, k, ancestors)))) add('protective-header-off', 'low', n)
    }
  })

  // Stack traces are listed one by one. Plain messages are one habit: the first place, and how many more.
  for (const l of leaks.filter((x) => x.whole)) add('error-details-shown', 'medium', l.node)
  const messages = leaks.filter((x) => !x.whole).map((x) => x.node)
  if (messages[0]) {
    const more = messages.length > 1 ? ` (and ${messages.length - 1} more places in this file)` : ''
    add('error-details-shown', 'low', messages[0], codeWithoutText(file.text, ast, messages[0]).slice(0, 110) + more)
  }

  visit(ast.program, (n, ancestors) => {
    if (n.type !== 'CallExpression' || calleeName(n.callee) !== 'random' || n.callee.type !== 'MemberExpression' || n.callee.object.type !== 'Identifier' || n.callee.object.name !== 'Math') return
    const outer = ancestors.findLast(isFunction)
    const names = `${purpose(ancestors)} ${outer ? nameOfFunction(outer, ancestors[ancestors.indexOf(outer) - 1]) : ''}`
    if (TOKEN_NAME.test(snake(names))) add('predictable-token', 'high', n, `${names.trim().split(' ')[0]} is made with Math.random()`)
  })
  return out
}

/** `if (ALLOWED.has(origin))` around the line. */
const onAList = (ancestors: Node[], source: (n: Node) => string) =>
  ancestors.some((a) => a.type === 'IfStatement' && /\.(?:has|includes|test|some|find|indexOf)\(|===|isAllowed|allowed\w*\(/i.test(source(a.test)))

/** A 4xx answer with a message tells visitors what they did wrong. A stack trace never does. */
const isRefusal = (text: string) => /status(?:\(|:\s*)4\d\d\b/.test(text) && !/\.stack\b/.test(text)

/** `if (err instanceof NotAllowed)`: the message was written by the app itself. */
function forVisitors(ancestors: Node[], source: (n: Node) => string): boolean {
  return ancestors.some((a) => a.type === 'IfStatement' && (/instanceof\s+(?!Error\b)\w+/.test(source(a.test)) || /\.(?:statusCode|status|isOperational|expose)\b/.test(source(a.test))))
}

const ERROR_NAME = /^(?:e|err|error|ex|exception|\w+Error|\w+Err)$/

/** An error itself, its message or its stack, as part of what is sent. */
function showsError(raw: Node, ancestors: Node[], depth = 0): boolean {
  const n = plain(raw)
  if (depth > 5) return false
  const again = (x: Node) => showsError(x, ancestors, depth + 1)
  switch (n.type) {
    case 'Identifier': {
      if (isCaught(n.name, ancestors)) return true
      const values = valuesOf(n.name, ancestors)
      return !!values && values.some((v) => plain(v).type !== 'Identifier' && again(v))
    }
    case 'MemberExpression': return n.property.type === 'Identifier' && /^(?:message|stack|sqlMessage|detail)$/.test(n.property.name) && n.object.type !== 'MemberExpression' && showsError(n.object, ancestors, depth + 1)
    case 'ObjectExpression': return n.properties.some((p) => p.type === 'ObjectProperty' ? again(p.value) : p.type === 'SpreadElement' && again(p.argument))
    case 'TemplateLiteral': return n.expressions.some(again)
    case 'BinaryExpression': return n.operator === '+' && (again(n.left) || again(n.right))
    case 'LogicalExpression': return again(n.left) || again(n.right)
    case 'ConditionalExpression': return again(n.consequent) || again(n.alternate)
    case 'CallExpression': return /^(?:String|toString|stringify|getErrorMessage|errorMessage)$/.test(calleeName(n.callee)) && (n.arguments.some(again) || (n.callee.type === 'MemberExpression' && again(n.callee.object)))
    default: return false
  }
}

/** The name belongs to a `catch`, or to the first parameter of a callback or error handler. */
function isCaught(name: string, ancestors: Node[]): boolean {
  if (!ERROR_NAME.test(name)) return false
  return ancestors.some((a) => (a.type === 'CatchClause' && a.param?.type === 'Identifier' && a.param.name === name)
    || (isFunction(a) && a.params[0]?.type === 'Identifier' && a.params[0].name === name))
}

/** The value is part of a returned or sent object, not of a log line. */
function sentBack(node: Node, ancestors: Node[]): boolean {
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const a = ancestors[i]!
    if (a.type === 'CallExpression' || a.type === 'NewExpression') {
      const name = calleeName(a.callee)
      if (/^(?:json|send|end|Response|render)$/.test(name)) return false // reported on the call itself
      if (!/^(?:String|split|slice|join)$/.test(name)) return false
    }
    if (a.type === 'ReturnStatement') return ancestors.slice(i).some((x) => x.type === 'ObjectExpression')
    if (a.type === 'AssignmentExpression') return a.right !== node || (a.left.type === 'MemberExpression' && /^(?:payload|body|response|result|details?|output)$/i.test(a.left.object.type === 'Identifier' ? a.left.object.name : ''))
    if (isFunction(a)) return a.type === 'ArrowFunctionExpression' && a.body.type === 'ObjectExpression'
  }
  return false
}

function hasSecretWord(raw: Node, depth = 0): boolean {
  const n = plain(raw)
  if (depth > 5) return false
  const again = (x: Node) => hasSecretWord(x, depth + 1)
  switch (n.type) {
    case 'Identifier': return SECRET_WORD.test(snake(n.name))
    case 'MemberExpression': {
      const key = n.property.type === 'Identifier' ? n.property.name : n.property.type === 'StringLiteral' ? n.property.value : ''
      const owner = n.object.type === 'Identifier' ? n.object.name : ''
      return SECRET_WORD.test(snake(key)) || (/^(?:req|request)$/.test(owner) && /^(?:body|headers)$/.test(key))
    }
    case 'TemplateLiteral': return n.expressions.some(again)
    case 'BinaryExpression': return again(n.left) || again(n.right)
    case 'LogicalExpression': return again(n.left) || again(n.right)
    case 'ObjectExpression': return n.properties.some((p) => p.type === 'ObjectProperty' && again(p.value))
    case 'CallExpression': return calleeName(n.callee) === 'stringify' && n.arguments.some(again)
    default: return false
  }
}

const textStart = (n: Node) => (n.type === 'StringLiteral' ? n.value : n.type === 'TemplateLiteral' ? (n.quasis[0]?.value.raw ?? '') : '')

/** A plain `http://` address that a key, password or login is sent to. */
function sendsSecret(n: Node, ancestors: Node[], text: string): boolean {
  const start = textStart(n)
  if (/^http:\/\/(?:localhost|127\.|0\.0\.0\.0|\[::1\]|www\.w3\.org|schemas?\.|xmlns|\$?\{?$)/.test(start) && start !== 'http://') return false
  const secret = /api_?key|access_?token|authorization|bearer|password|secret/i
  const call = ancestors.findLast((a) => a.type === 'CallExpression' && /^(?:fetch|axios|get|post|put|request|got)$/.test(calleeName(a.callee)))
  if (call) return secret.test(snake(text.slice(call.start!, call.end!)))
  const named = ancestors.findLast((a) => a.type === 'VariableDeclarator')
  if (named?.type !== 'VariableDeclarator' || named.id.type !== 'Identifier') return false
  // The address is kept in a constant: look at the calls that use it.
  const name = named.id.name
  return [...text.matchAll(new RegExp(`\\b${name.replace(/\$/g, '\\$')}\\b`, 'g'))].some((m) => {
    const around = text.slice(m.index, m.index + 500)
    return /\bfetch\(|axios|request\(/.test(text.slice(Math.max(0, m.index - 300), m.index + 300)) && secret.test(snake(around))
  })
}
