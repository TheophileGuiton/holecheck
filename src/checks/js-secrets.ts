import type { Node } from '@babel/types'
import { basename } from 'node:path/posix'
import { isCode, parse, visit } from '../ast.ts'
import type { Rule } from '../cwe.ts'
import { makeFinding, redact } from '../finding.ts'
import { plain } from '../flow.ts'
import { calleeName } from '../routes.ts'
import type { CheckResult, Finding, Project, Severity, SourceFile } from '../types.ts'
import { valuesOf } from '../values.ts'
import { findKeys } from './secrets.ts'

const words = (name: string) => name.replace(/([a-z0-9])([A-Z])/g, '$1_$2').toLowerCase()
/** Keys that sign or encrypt: even a placeholder is the key in use. */
const SIGNING = /(?:^|_)(?:jwt|session|cookie|signing|signature|encryption|crypto|hmac|auth|app|nextauth|csrf|access_token|refresh_token|download|link|state)_(?:\w+_)?(?:secret|key|secret_key)$|(?:^|_)(?:secret|secret_key|secret_or_key|signing_key|encryption_key|private_key|hmac_key|\w+_secret)$/
const SECRET = /(?:^|_)(?:password|passwd|pwd|pass|passphrase|api_key|apikey|access_key|\w{2,}_key|(?:access|auth|api|bot|service|bearer|partner|gateway)_token)$/
const NOT_SECRET = /(?:^|_)(?:public|publishable|primary|foreign|storage|cache|query|sort|row|item|group|react|local_storage|field|column|object|partition|idempotency|translation|i18n|session_storage|cookie_name|header|dedupe|event|map|min|max|lookup|unique|order|tab|nav|menu|route|site)_(?:\w+_)?key$/
/** Text that names or describes a secret instead of being one. */
const LABEL = /\s|^(?:$|[{<[(/.]|https?:|x-)|^(?:string|text|password|hidden|secret|token|required|bearer|api[_-]?key|true|false|null|undefined)$|:|\*{3,}/i
const CAMEL_NAME = /^[a-z]+(?:[A-Z][a-z]+)+$|^[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$/
const PLACEHOLDER = /^(?:your|example|placeholder|xxx|<)|example|placeholder/i

/** A password can be any word. Something merely called a key has to look like one. */
const isLongEnough = (key: string, value: string) => /pass|pwd/.test(key) ? value.length >= 3
  : /api|access|token|partner|gateway|service|bearer/.test(key) ? value.length >= 8 : value.length >= 16 && /\d/.test(value)

/** `welcomeBannerCookieKey = 'banner_status'` names a place to keep something. */
const namesAPlace = (key: string, value: string) => /_key$/.test(key) && !/sign|crypt|hmac|jwt|session/.test(key) && /^[a-z]+(?:[_.][a-z]+)+$/.test(value)
/** Shown on a settings page in place of a key. */
const EMPTY = /^(?:not (?:set|configured)|unset|missing|none|n\/a|undefined)$/i
const isSeed = (p: string) => /(?:^|\/)seeds?(?:\/|\.)|\bseed\w*\.[cm]?[jt]s$/i.test(p)

const isTest = (p: string) => /(?:^|\/)(?:__tests__|tests?|spec|e2e|cypress|mocks?|__mocks__)\/|\.(?:test|spec|stories)\.[cm]?[jt]sx?$/.test(p)

/** Passwords and signing keys written in JavaScript, recognised by the name they are given or the job they do. */
export async function checkJsSecrets(project: Project): Promise<CheckResult> {
  const findings = project.files
    .filter((f) => isCode(f.path) && !isTest(f.path) && !/\.d\.[cm]?ts$|\.config\.[cm]?[jt]s$/.test(basename(f.path)))
    .flatMap(checkFile)
  return { findings, skipped: [] }
}

function checkFile(file: SourceFile): Finding[] {
  const ast = parse(file)
  if (!ast) return []
  const out = new Map<string, Finding>()
  const add = (rule: Rule, severity: Severity, name: string, node: Node, value: string) => {
    const line = node.loc?.start.line ?? 1
    if (out.has(`${line}`)) return
    out.set(`${line}`, makeFinding({
      rule, category: 'secrets', severity, file: file.path, line,
      evidence: `${name} is written in the code (${redact(value)})`, needsReview: true,
    }))
  }

  /** `signs` is set when the place it is used, not its name, shows what the value does. */
  const check = (name: string, raw: Node | null | undefined, ancestors: Node[], signs = false, depth = 0): void => {
    if (!raw || depth > 4) return
    const node = plain(raw)
    const again = (n: Node) => check(name, n, ancestors, signs, depth + 1)
    if (node.type === 'LogicalExpression') return void (again(node.left), again(node.right))
    if (node.type === 'ConditionalExpression') return void (again(node.consequent), again(node.alternate))
    if (node.type === 'ArrayExpression' && signs) return node.elements.forEach((e) => e && again(e))
    if (node.type === 'Identifier' && signs) return (valuesOf(node.name, ancestors) ?? []).forEach(again)
    const value = node.type === 'StringLiteral' ? node.value
      : node.type === 'TemplateLiteral' && !node.expressions.length ? (node.quasis[0]?.value.raw ?? '') : null
    if (value === null || findKeys(value).length) return
    const key = words(name)
    if (signs || SIGNING.test(key)) {
      if (value && !/\s{2}|^[{<]/.test(value) && !EMPTY.test(value) && !(isSeed(file.path) && !signs) && !namesAPlace(key, value)) add('signing-key-in-code', 'high', name, node, value)
    } else if (SECRET.test(key) && !NOT_SECRET.test(key) && isLongEnough(key, value) && !LABEL.test(value) && !CAMEL_NAME.test(value) && !PLACEHOLDER.test(value)) {
      add('secret-in-code', 'high', name, node, value)
    }
  }

  visit(ast.program, (n, ancestors) => {
    if (n.type === 'VariableDeclarator' && n.id.type === 'Identifier') check(n.id.name, n.init, ancestors)
    if (n.type === 'ClassProperty' && n.key.type === 'Identifier') check(n.key.name, n.value, ancestors)
    // `useState({ password: 'x' })` only fills in a form.
    const fillsForm = ancestors.some((a) => a.type === 'CallExpression' && /^(?:useState|useForm|useRef|ref|reactive|signal|set[A-Z]\w*)$/.test(calleeName(a.callee)))
    if (n.type === 'ObjectProperty' && !fillsForm) check(n.key.type === 'Identifier' ? n.key.name : n.key.type === 'StringLiteral' ? n.key.value : '', n.value, ancestors)
    if (n.type === 'AssignmentExpression') {
      const left = n.left
      check(left.type === 'Identifier' ? left.name : left.type === 'MemberExpression' && left.property.type === 'Identifier' ? left.property.name : '', n.right, ancestors)
    }
    // `process.env.JWT_SECRET || 'fallback'`, wherever it is used.
    if (n.type === 'LogicalExpression' && n.operator !== '&&') {
      const env = plain(n.left)
      if (env.type === 'MemberExpression' && /process\.env|import\.meta\.env|Deno\.env/.test(file.text.slice(env.start!, env.end!)) && env.property.type === 'Identifier') check(env.property.name, n.right, ancestors)
    }
    if (n.type !== 'CallExpression') return
    const name = calleeName(n.callee)
    const [first, second] = n.arguments
    // `config.get('JWT_SECRET', 'fallback')`
    if (/^(?:get|env|getEnv|getOrThrow|optional)$/.test(name) && first?.type === 'StringLiteral' && second) check(first.value, second, ancestors)
    const object = n.callee.type === 'MemberExpression' && n.callee.object.type === 'Identifier' ? n.callee.object.name : ''
    if (/^(?:jwt|jsonwebtoken|JWT)$/.test(object) && /^(?:sign|verify)$/.test(name)) check('token key', second, ancestors, true)
    if (/^(?:createHmac|createCipheriv)$/.test(name)) check('signing key', second, ancestors, true)
    if (/^(?:scryptSync|pbkdf2Sync)$/.test(name) && first?.type !== 'Identifier') check('encryption key', first, ancestors, true)
    if (/^(?:session|cookieSession|expressSession|cookieParser)$/.test(name) && first) {
      if (name === 'cookieParser') check('cookie secret', first, ancestors, true)
      else if (first.type === 'ObjectExpression') {
        for (const p of first.properties) if (p.type === 'ObjectProperty' && p.key.type === 'Identifier' && /^(?:secret|keys)$/.test(p.key.name)) check('session secret', p.value, ancestors, true)
      }
    }
    // Accounts made with a password everyone can read.
    if (/^(?:hash|hashSync|hashPassword)$/.test(name) && first) check('password', first, ancestors)
  })
  return [...out.values()]
}
