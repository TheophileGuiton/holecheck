import type { Rule } from '../cwe.ts'
import { lineOf, makeFinding } from '../finding.ts'
import { argOf, argsOf, assignmentOf, calleeName, calleeOf, childrenOf, decoratorsOf, nameOf, paramsOf, stringValue, type PyFile, type SyntaxNode } from '../python/ast.ts'
import { djangoViewOf, djangoViews, pythonFiles, routesOf, type DjangoView } from '../python/routes.ts'
import { valuesOf } from '../python/values.ts'
import { enclosing, Visitors } from '../python/visitor.ts'
import type { Category, CheckResult, Finding, Project, Severity, Skipped } from '../types.ts'

const HARMLESS_COOKIE = /theme|lang|locale|consent|sidebar|csrf|xsrf|dismiss|banner|timezone|currency|flash|dark/i
const TOKEN_NAME = /token|secret|password|passwd|otp|nonce|session|salt|api_?key|credential|verif|invite|reset|access_?code|one_?time|pin_?code|^pin$|recovery|temp_?pass/i
const SECRET_WORD = /(?:^|[_.])(?:password|passwd|pwd|token|secret|authorization|api_?key|access_?key|private_?key|cookies|otp|ssn|card_?number|cvv|raw_?token|reset_?url|reset_?link)$/i
const LOGIN_NAME = /^(?:log_?in|sign_?in|authenticate|password_?reset|reset_?password|request_?password_?reset|password_?reset_?request|forgot_?password|reset_?request|request_?reset|verify_?(?:otp|mfa|totp|pin|2fa))(?:_?(?:view|user|post|route|endpoint|page|api))?$/i
const LOGIN_PATH = /(?:^|\/)(?:log-?in|sign-?in|token|authenticate|forgot-password|password-?reset|reset-password|otp|2fa|mfa|totp)(?:\/(?:verify|request|challenge))?\/?\$?$/i
const LIMITED = /rate_?limit|limiter|ratelimit|throttl|axes|captcha|lock_?out|locked_?until|(?:failed|login)_?(?:attempts|count)|too_?many|\b429\b|max_?attempts|brute/i
const SENDS = /^(?:jsonify|JsonResponse|JSONResponse|HTTPException|HttpResponse|HttpResponseBadRequest|HttpResponseServerError|HTMLResponse|PlainTextResponse|Response|make_response|render|render_template|render_template_string|abort)$/

export const checkPythonSettings = (project: Project) => run(project, 'settings', settingsIn)
export const checkMorePythonInput = (project: Project) => run(project, 'input', inputIn)

type Add = (rule: Rule, severity: Severity, node: SyntaxNode, evidence?: string) => void
interface World { views: DjangoView[]; limited: boolean }

function run(project: Project, category: Category, check: (py: PyFile, add: Add, world: World) => void): Promise<CheckResult> {
  const files = pythonFiles(project)
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  const world = {
    views: djangoViews(files),
    // Middleware that limits the whole app covers its login too.
    limited: files.some((f) => /SlowAPIMiddleware|["']axes["']|AxesMiddleware|default_limits\s*=|RateLimitMiddleware|DEFAULT_THROTTLE_CLASSES/.test(f.text)),
  }
  for (const py of files) {
    try {
      check(py, (rule, severity, node, evidence) => findings.push(makeFinding({
        rule, category, severity, file: py.path, line: lineOf(py.text, node.from), evidence: evidence ?? py.shown(node), needsReview: true,
      })), world)
    } catch {
      skipped.push({ what: py.path, reason: `too complex to check for ${category === 'input' ? 'unsafe input' : 'unsafe settings'}` })
    }
  }
  return Promise.resolve({ findings, skipped, incomplete: skipped.length > 0 })
}

// ---- Unsafe input ----

function inputIn(py: PyFile, add: Add): void {
  const visitor = new Visitors(py)
  const usesMongo = /\b(?:pymongo|motor|mongoengine|MongoClient)\b/.test(py.text)
  for (const call of py.calls) {
    const name = calleeName(py, call)
    const full = py.qualified(calleeOf(call))
    const args = argsOf(py, call)
    const first = argOf(args, 0, 'url', 'location', 'to')

    if (/^(?:redirect|RedirectResponse|HttpResponseRedirect|HttpResponsePermanentRedirect|HTTPFound|HTTPSeeOther)$/.test(name) && first && choosesSite(py, first, visitor) && !checkedFirst(py, call)) {
      add('open-redirect', 'medium', call)
    }
    if (usesMongo && /^(?:find|find_one|find_one_and_\w+|update_one|update_many|delete_one|delete_many|count_documents|aggregate)$/.test(name)) {
      const filter = argOf(args, 0, 'filter', 'pipeline')
      if (filter && openFilter(py, filter, visitor)) add('nosql-from-visitor', 'critical', call)
    }
    if (/^(?:XMLParser|XMLPullParser)$/.test(name) && args.some((a) => (a.name === 'resolve_entities' || a.name === 'load_dtd') && py.textOf(a.value) === 'True')) add('xml-external-entities', 'high', call)
    if (name === 'setFeature' && /external_ges|external-general/.test(py.textOf(call)) && /,\s*(?:True|1)\s*\)/.test(py.textOf(call))) add('xml-external-entities', 'high', call)
    if (/^(?:lxml\.etree|xml\.(?:dom|sax|etree)[\w.]*)\.(?:parse|parseString|fromstring|XML)$/.test(full) && first && args.length < 2 && visitor.sent(first)) add('xml-external-entities', full.startsWith('lxml') ? 'high' : 'medium', call)
    if (name === 'setattr' && args[1]) {
      // `for key, value in payload.items(): setattr(user, key, value)`
      const loop = loopAround(call)
      const source = loop ? py.textOf(loop).split(':')[0]! : ''
      const items = /\bin\s+([\w.()'"[\] ]+?)\.items\(/.exec(source)?.[1]
      const key = py.textOf(args[1].value)
      if (items && new RegExp(`\\b${key.replace(/\W/g, '')}\\b`).test(source) && wholeBody(py, loop!, items)) add('mass-assignment', 'high', call)
    }
    const spread = /^[A-Z]\w+$|^(?:update|create|insert|values|update_or_create)$/.test(name) && /\*\*\s*(?:request\.\w+|(?:await\s+)?request\.(?:get_)?json\(\)|(?:data|payload|body))\b/.exec(py.textOf(call))
    if (spread && (/request/.test(spread[0]) || wholeBody(py, call, spread[0].replace(/[*\s]/g, '')))) add('mass-assignment', 'high', call)
  }
}

function loopAround(n: SyntaxNode): SyntaxNode | null {
  for (let p = n.parent; p && p.name !== 'FunctionDefinition'; p = p.parent) if (p.name === 'ForStatement') return p
  return null
}

/** The name holds everything a visitor sent, with no list of allowed fields. */
function wholeBody(py: PyFile, near: SyntaxNode, name: string): boolean {
  if (/^(?:request\.(?:get_json\(.*\)|json|form|POST|data))$/.test(name.trim())) return true
  const fn = enclosing(near)
  if (!fn) return false
  const safe = name.trim().replace(/\W/g, '')
  const param = paramsOf(py, fn).find((p) => p.name === safe)
  if (param) return !!param.type && /^(?:dict|Dict\b|Any)/.test(py.textOf(param.type)) && routesOf(py).some((r) => r.fn.from === fn.from)
  return new RegExp(`\\b${safe}\\s*=\\s*(?:await\\s+)?(?:request\\.(?:get_json\\(|json\\b|form\\b|data\\b|POST\\b)|json\\.loads\\(\\s*request\\.)`).test(py.textOf(fn))
}

/** The start of the address, which decides the site, comes from a visitor. */
function choosesSite(py: PyFile, start: SyntaxNode, visitor: Visitors, depth = 0): boolean {
  if (depth > 6) return false
  if (start.name === 'VariableName') {
    const values = valuesOf(py, start)
    if (values?.some((v) => v && v.from !== start.from && choosesSite(py, v, visitor, depth + 1))) return true
    return !!values?.includes(null) && visitor.is(start)
  }
  if (start.name === 'FormatString') {
    const inner = childrenOf(start).find((c) => c.name === 'FormatReplacement')
    const lead = inner ? py.text.slice(start.from, inner.from).replace(/^\w*(?:"""|'''|["'])/, '') : 'x'
    return lead === '' && !!childrenOf(inner!)[1] && choosesSite(py, childrenOf(inner!)[1]!, visitor, depth + 1)
  }
  if (start.name === 'BinaryExpression') {
    const operator = childrenOf(start)[1]
    return choosesSite(py, start.firstChild!, visitor, depth + 1) || (!!operator && py.textOf(operator) === 'or' && choosesSite(py, start.lastChild!, visitor, depth + 1))
  }
  if (start.name === 'CallExpression' && /^(?:url_for|reverse|resolve_url|int|urljoin)$/.test(calleeName(py, start))) return false
  // `request.url` and `request.path` are pages of this site.
  if (/^request\.(?:url|path|full_path|base_url|get_full_path|build_absolute_uri)\b/.test(py.textOf(start))) return false
  return visitor.sent(start)
}

const checkedFirst = (py: PyFile, call: SyntaxNode) => {
  const fn = enclosing(call)
  return !!fn && /url_has_allowed_host|is_safe_url|safe_redirect|allowed_(?:host|redirect)|netloc|\.startswith\(\s*["']\/|is_safe/i.test(py.textOf(fn))
}

/** A filter where a visitor can send `{"$ne": null}` instead of text. */
function openFilter(py: PyFile, filter: SyntaxNode, visitor: Visitors): boolean {
  return visitor.sent(filter, /^(?:str|int|ObjectId|float|escape)$/)
}

// ---- Sessions, leaks and settings ----

function settingsIn(py: PyFile, add: Add, world: World): void {
  const visitor = new Visitors(py)
  const isFalse = (n: SyntaxNode | undefined) => !n || py.textOf(n) === 'False'

  for (const call of py.calls) {
    const name = calleeName(py, call)
    const full = py.qualified(calleeOf(call))
    const args = argsOf(py, call)
    const named = (key: string) => args.find((a) => a.name === key)?.value
    const text = py.textOf(call)
    const fn = enclosing(call)
    const fnName = fn ? nameOf(py, fn) : ''

    if (name === 'set_cookie' && !/\*\*/.test(text)) {
      const label = argOf(args, 0, 'key')
      if (label && !HARMLESS_COOKIE.test(py.textOf(label))) {
        if (isFalse(named('secure'))) add('cookie-without-secure', 'medium', call)
        if (isFalse(named('httponly'))) add('cookie-readable-by-scripts', 'medium', call)
      }
    }
    if (/^(?:jose\.)?jwt\.encode$/.test(full) && args[0]) {
      const payload = args[0].value
      const origin = payload.name === 'VariableName' && fn ? py.textOf(fn) : py.textOf(payload)
      if (!/["']exp["']|\bexp\s*=/.test(origin)) add('token-never-expires', 'medium', call)
    }
    if (/\bverify_exp["']\s*:\s*False/.test(text) && /decode$/.test(name)) add('token-never-expires', 'high', call)

    const digest = /^hashlib\.(md5|sha1|sha256|sha512|sha224|sha384)$/.exec(full)?.[1] ?? (full === 'hashlib.new' ? stringValue(py, args[0]?.value)?.toLowerCase().replace('-', '') : undefined)
    if (digest) {
      const statement = statementOf(call)
      const isPassword = /passw|passwd|\bpwd\b|\bpin\b/i.test(`${py.bare(statement)} ${/passw|pwd/i.test(fnName) ? fnName : ''}`) && !/reset_?token|pbkdf2|token/i.test(py.bare(statement))
      if (isPassword) add('weak-password-hash', 'high', call)
      else if (/^(?:md5|sha1|md4)$/.test(digest) && !/usedforsecurity\s*=\s*False/.test(text)) add('weak-hash', 'low', call)
    }
    if (/^random\.(?:choice|choices|randint|random|randrange|sample|getrandbits)$/.test(full)) {
      const statement = statementOf(call)
      if (TOKEN_NAME.test(`${fnName} ${statement.name === 'AssignStatement' ? py.textOf(assignmentOf(statement).targets[0] ?? statement) : ''}`)) {
        add('predictable-token', 'high', call)
      }
    }
    if (/^(?:logging|logger|log|app\.logger|current_app\.logger|self\.logger|_logger|LOGGER)\.(?:debug|info|warning|warn|error|critical|exception|log)$/.test(py.textOf(calleeOf(call))) || full === 'print') {
      if (!/(?:^|\/)(?:scripts?|seeds?|management)\/|(?:^|\/)\w*seed\w*\.py$/.test(py.path) && args.some((a) => leaks(py, a.value))) add('secret-in-log', 'high', call)
    }
    if (isFalse(named('verify')) && named('verify') && /^(?:requests|httpx)\.|^(?:get|post|put|patch|delete|request|Client|AsyncClient)$/.test(full.startsWith('requests') || full.startsWith('httpx') ? full : name)) add('encryption-check-off', 'high', call)
    if (/_create_unverified_context$/.test(full)) add('encryption-check-off', 'high', call)

    if (name === 'add_middleware' && /CORSMiddleware/.test(text) || /^(?:CORS|CORSMiddleware)$/.test(name)) {
      const origins = named('allow_origins') ?? named('origins')
      const regex = named('allow_origin_regex')
      const any = (origins && /^\[?\s*["']\*["']\s*\]?$/.test(resolved(py, origins))) || (regex && /^r?["'](?:\.\*|https\?:\/\/\.\*)["']$/.test(py.textOf(regex)))
      const login = /(?:allow_credentials|supports_credentials)\s*=\s*True/.test(text)
      if ((any && login) || (name === 'CORS' && !origins && !/resources/.test(text))) add('open-cors', login ? 'high' : 'low', call)
    }
    if (full.endsWith('PasswordResetView.as_view') || full.endsWith('LoginView.as_view')) {
      if (!world.limited && !LIMITED.test(py.textOf(statementOf(call)))) add('login-without-limit', 'medium', call, `${full.split('.').at(-2)} has no visible limit on attempts`)
    }
  }

  for (const a of py.assigns) {
    const { targets, value } = assignmentOf(a)
    if (!value || !targets[0]) continue
    const target = py.textOf(targets[0])
    const text = py.textOf(value)
    const header = /\[\s*["']([\w-]+)["']\s*\]$/.exec(target)?.[1]?.toLowerCase()
    if (header === 'access-control-allow-origin') {
      const any = /^["']\*["']$/.test(text)
      if (any || visitor.sent(value)) add('open-cors', any ? 'low' : 'high', a)
    }
    if ((header === 'x-frame-options' && /allowall/i.test(text)) || (header === 'x-xss-protection' && /^["']0["']$/.test(text))
      || (header === 'content-security-policy' && /frame-ancestors\s+\*|default-src\s+\*/.test(text))) add('protective-header-off', 'medium', a)
    if (/(?:^|\.)(?:check_hostname)$/.test(target) && text === 'False') add('encryption-check-off', 'high', a)
    if (/(?:^|\.)verify_mode$/.test(target) && /CERT_NONE/.test(text)) add('encryption-check-off', 'high', a)
    if (a.parent?.name === 'Script') {
      if (/^(?:SESSION_COOKIE_SECURE)$/.test(target) && text === 'False') add('cookie-without-secure', 'medium', a)
      if (/^(?:SESSION_COOKIE_HTTPONLY)$/.test(target) && text === 'False') add('cookie-readable-by-scripts', 'medium', a)
      if (/^(?:CORS_ORIGIN_ALLOW_ALL|CORS_ALLOW_ALL_ORIGINS)$/.test(target) && text === 'True') add('open-cors', 'high', a)
      if (target === 'WTF_CSRF_ENABLED' && text === 'False') add('forgery-check-off', 'high', a)
    }
    if (/WTF_CSRF_ENABLED["']\s*\]$/.test(target) && text === 'False') add('forgery-check-off', 'high', a)
  }

  for (const fn of py.functions) {
    const decorators = decoratorsOf(py, fn)
    const off = decorators.find((d) => /(?:^|\.)csrf_exempt$|^csrf\.exempt$/.test(d.name))
    // A webhook can't carry the app's own form token.
    if (off && !/webhook|callback/i.test(nameOf(py, fn))) add('forgery-check-off', 'medium', off.node, `${nameOf(py, fn)} accepts forms sent from other sites`)

    const name = nameOf(py, fn)
    const route = routesOf(py).find((r) => r.fn.from === fn.from)
    const top = fn.parent?.name === 'DecoratedStatement' ? fn.parent.parent : fn.parent
    const view = !route && top?.name === 'Script' && /^(?:request|req)$/.test(paramsOf(py, fn)[0]?.name ?? '') ? djangoViewOf(world.views, py, name) : undefined
    const isLogin = route ? route.methods.some((m) => m === 'POST') && (LOGIN_PATH.test(route.path) || LOGIN_NAME.test(name)) : !!view && LOGIN_NAME.test(name) && /POST/.test(py.textOf(fn))
    if (isLogin && !world.limited) {
      const whole = py.textOf(fn.parent?.name === 'DecoratedStatement' ? fn.parent : fn)
      if (!LIMITED.test(whole)) add('login-without-limit', 'medium', fn, `${name} has no visible limit on attempts`)
    }
    shownErrors(py, fn, !!route || !!view, add)
  }
}

/** Follows a plain name to its one written-out value. */
function resolved(py: PyFile, n: SyntaxNode): string {
  const values = n.name === 'VariableName' ? valuesOf(py, n) : null
  return py.textOf(values?.length === 1 && values[0] ? values[0] : n)
}

function statementOf(n: SyntaxNode): SyntaxNode {
  let at = n
  while (at.parent && !/Statement$|^(?:Body|Script)$/.test(at.name)) at = at.parent
  return at
}

/** A secret by name, or everything a visitor sent. Text in quotes doesn't count. */
function leaks(py: PyFile, start: SyntaxNode): boolean {
  if (/^(?:request|req)\.(?:headers|body|form|POST|data|cookies|COOKIES|json|get_json\(\)|get_data\(\))$/.test(py.textOf(start))) return true
  if (start.name === 'VariableName' || start.name === 'MemberExpression') {
    if (SECRET_WORD.test(py.textOf(start))) return true
    if (start.name === 'VariableName') return (valuesOf(py, start) ?? []).some((v) => !!v && /^\(?\s*(?:await\s+)?request\.(?:body\(|get_data\(|headers\b)/.test(py.textOf(v)))
    return false
  }
  if (start.name === 'CallExpression') {
    const name = calleeName(py, start)
    if (name === 'get') return /["'](?:authorization|cookie|password|token|x-api-key|api_key|secret)["']/i.test(py.textOf(start))
    if (!/^(?:str|repr|dict|format|dumps|decode)$/.test(name)) return false
    return [...argsOf(py, start).map((a) => a.value), ...(name === 'format' || name === 'decode' ? [calleeOf(start).firstChild!] : [])].some((a) => leaks(py, a))
  }
  if (start.name === 'FormatString') return childrenOf(start).some((c) => c.name === 'FormatReplacement' && !!childrenOf(c)[1] && leaks(py, childrenOf(c)[1]!))
  if (/^(?:BinaryExpression|TupleExpression|ParenthesizedExpression|DictionaryExpression)$/.test(start.name)) return childrenOf(start).some((c) => c.name !== 'String' && leaks(py, c))
  return false
}

/** Error text handed to the visitor from an `except` block. The first place per function is enough. */
function shownErrors(py: PyFile, fn: SyntaxNode, isPublic: boolean, add: Add): void {
  const body = fn.getChild('Body')
  if (!body || !/\bexcept\b|format_exc/.test(py.textOf(body))) return
  const caught = [...py.textOf(body).matchAll(/except\s+\(?([\w.,\s]+?)\)?\s+as\s+(\w+)\s*:/g)]
  // `except NotAllowed as e`: that message was written by the app itself.
  const names = new Set(caught.filter((m) => /\b(?:Exception|BaseException|OSError|\w*(?:SQL|Database|Integrity|Operational|Runtime|Key|Type|Attribute|IO)\w*Error)\b/.test(m[1]!)).map((m) => m[2]!))
  const shows = (n: SyntaxNode) => {
    const text = py.bare(n)
    return /traceback\.format_exc\(|sys\.exc_info/.test(text) || [...names].some((name) => new RegExp(`\\b(?:str|repr)\\(\\s*${name}\\b|\\{\\s*${name}\\s*[!:}]|\\b${name}\\.(?:args|message|detail)\\b|[:=,]\\s*${name}\\s*[,)}]`).test(py.textOf(n)))
  }
  const inside = (n: SyntaxNode) => n.from >= body.from && n.to <= body.to
  const call = py.calls.find((c) => inside(c) && SENDS.test(calleeName(py, c)) && shows(c))
  const back = isPublic ? py.returns.find((r) => inside(r) && shows(r)) : undefined
  const at = call ?? back
  if (at) add('error-details-shown', 'medium', at)
}
