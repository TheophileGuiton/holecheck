import type { Rule } from '../cwe.ts'
import { makeFinding } from '../finding.ts'
import { argOf, argsOf, assignmentOf, calleeName, calleeOf, childrenOf, type PyFile, type SyntaxNode } from '../python/ast.ts'
import { djangoViewOf, djangoViews, pythonFiles, routesOf, usesFlask, visitorParams } from '../python/routes.ts'
import { enclosing, Visitors } from '../python/visitor.ts'
import { isFixed, reach, valuesOf } from '../python/values.ts'
import { lineOf } from '../finding.ts'
import type { CheckResult, Finding, Project, Severity, Skipped } from '../types.ts'

const SQL_CALLS = /^(?:execute|executemany|executescript|exec_driver_sql|raw|RawSQL|extra|read_sql|read_sql_query|fetch|fetchrow|fetchval|fetch_all|fetch_one|query|exec|query_raw|execute_raw)$/
const ALWAYS_SHELL = /^(?:os\.(?:system|popen)|subprocess\.(?:getoutput|getstatusoutput)|asyncio\.create_subprocess_shell)$/
const SUBPROCESS = /^subprocess\.(?:run|call|check_call|check_output|Popen)$/
const SHELL_PROGRAM = /^(?:.*\/)?(?:(?:ba|z|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)$/i
const HTTP_CLIENT = /^(?:requests\.(?:Session|session)|httpx\.(?:Async)?Client|aiohttp\.ClientSession)$/
const HTTP_VERB = /^(?:get|post|put|patch|delete|head|options|request|stream|urlopen|urlretrieve)$/
const FILE_CALL = /^(?:open|io\.open|aiofiles\.open|os\.(?:remove|unlink|listdir)|shutil\.(?:rmtree|copy|copyfile|move)|(?:flask\.|quart\.)?send_file|(?:.*\.)?FileResponse)$/
const UNPICKLE = /^(?:(?:c?[pP]ickle|dill|cloudpickle|marshal|jsonpickle)\.(?:load|loads|decode)|joblib\.load|yaml\.(?:load|load_all|unsafe_load))$/

/** `os.getenv('DEBUG', '1') == '1'`: on for everyone who forgets to switch it off. */
const DEBUG_BY_DEFAULT = /(?:getenv|environ\.get|config|env(?:\.bool)?|env_bool|_bool)\(\s*["']\w*DEBUG\w*["']\s*,\s*(?:default\s*=\s*)?(?:["'](?:1|true|yes|on)["']|True)/i
const CLEAN_HTML = /escape|sanitize|clean|^render|^dumps$|^tojson$|^jsonify$/i
const CLEAN_PATH = /^(?:secure_filename|basename|safe_join|get_valid_filename)$/
const CLEAN_URL = /valid|allow|check|safe|^reverse$|^url_for$/i

export async function checkPythonInput(project: Project): Promise<CheckResult> {
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  const files = pythonFiles(project)
  const views = djangoViews(files)
  for (const py of files) {
    try {
      findings.push(...checkFile(py, (name) => !!djangoViewOf(views, py, name)))
    } catch {
      skipped.push({ what: py.path, reason: 'too complex to check for unsafe input' })
    }
  }
  if (files.length) findings.push(...checkTemplates(project))
  return { findings, skipped, incomplete: skipped.length > 0 }
}

function checkFile(py: PyFile, isView: (name: string) => boolean): Finding[] {
  const findings: Finding[] = []
  const add = (rule: Rule, severity: Severity, node: SyntaxNode) => findings.push(makeFinding({
    rule, category: 'input', severity, file: py.path, line: lineOf(py.text, node.from), evidence: py.shown(node), needsReview: true,
  }))
  const { publicNames, is: isVisitor, sent: fromVisitor } = new Visitors(py)
  /** Not fixed, and not merely a number FastAPI or Flask has already checked. */
  const changeable = (n: SyntaxNode, cleaned?: RegExp) => reach(py, n, cleaned).open.some((o) => !isCheckedNumber(py, o))

  for (const call of py.calls) {
    const callee = calleeOf(call)
    const full = py.qualified(callee)
    const name = calleeName(py, call)
    const bare = callee.name === 'VariableName'
    const args = argsOf(py, call)
    const first = argOf(args, 0)

    if (SQL_CALLS.test(name) && !full.startsWith('requests.')) {
      const query = argOf(args, 0, 'sql', 'query', 'statement', 'where')
      if (query && isSql(reach(py, query).text) && changeable(query)) add('sql-from-string', 'critical', call)
    }

    if (ALWAYS_SHELL.test(full) || SUBPROCESS.test(full)) {
      const command = argOf(args, 0, 'args', 'cmd', 'command')
      if (command) {
        const shell = argOf(args, 99, 'shell')
        const items = command.name === 'ArrayExpression' ? childrenOf(command).filter((c) => !/^[[\],]$/.test(c.name)) : []
        const runsShell = ALWAYS_SHELL.test(full) || (shell && py.textOf(shell) !== 'False')
          || (items[0] && SHELL_PROGRAM.test(reach(py, items[0]).text))
        if (runsShell && changeable(command)) add('shell-with-variable', 'critical', call)
      }
    }

    if (first) {
      const isEval = bare && (full === 'eval' || full === 'exec')
      const isTemplate = name === 'render_template_string' || name === 'from_string' || full === 'jinja2.Template' || /(?:^|\.)ImageMath\.(?:unsafe_)?eval$/.test(full)
      if ((isEval || isTemplate) && changeable(first)) add('dynamic-code', 'critical', call)
    }

    if (first && UNPICKLE.test(full)) {
      const loader = argOf(args, 1, 'Loader')
      const safe = full.startsWith('yaml.load') && loader && /Safe|Base/.test(py.textOf(loader))
      if (!safe && changeable(first)) add('unsafe-load', fromVisitor(first) ? 'critical' : 'medium', call)
    }

    if (isHttpCall(py, call, full, name)) {
      const address = argOf(args, /^(?:request|stream)$/.test(name) ? 1 : 0, 'url')
      if (address && hostParts(py, address).some((p) => fromVisitor(p, CLEAN_URL))) add('request-to-user-url', 'high', call)
    }

    const savesUpload = name === 'save' && callee.name === 'MemberExpression' && !!first && fromVisitor(callee.firstChild!)
    const file = FILE_CALL.test(full) || savesUpload ? argOf(args, 0, 'file', 'path', 'path_or_file', 'dst', 'filename_or_fp')
      : /^(?:read_text|read_bytes|write_text|write_bytes|unlink|open)$/.test(name) && !bare ? callee.firstChild! : undefined
    if (file && pathText(py, file) && fromVisitor(file, CLEAN_PATH) && !staysInside(py, call)) add('file-from-user-path', 'high', call)

    if (first && /^(?:Markup|mark_safe|SafeString|HTMLResponse|HttpResponse|make_response)$/.test(name)) {
      const strict = /^(?:Markup|mark_safe|SafeString)$/.test(name)
      const plain = /content_type\s*=\s*["'](?!text\/html)|mimetype\s*=\s*["'](?!text\/html)/.test(py.textOf(call))
      if (!plain && (strict ? changeable(first, CLEAN_HTML) : isHtmlFromVisitor(first))) add('raw-html', 'high', call)
    }

    const debug = name === 'run' && args.find((a) => a.name === 'debug')
    if (debug && py.textOf(debug.value) === 'True' && usesFlask(py)) add('debug-mode', 'high', call)
  }

  function isHtmlFromVisitor(n: SyntaxNode): boolean {
    const { text, open } = reach(py, n, CLEAN_HTML)
    return /<\/?[a-z]/i.test(text) && open.some(isVisitor)
  }

  // Flask sends returned text as a web page; FastAPI sends it as data.
  if (usesFlask(py)) {
    for (const r of py.returns) {
      let fn = r.parent
      while (fn && fn.name !== 'FunctionDefinition') fn = fn.parent
      const value = childrenOf(r)[1]
      if (fn && value && publicNames.has(fn.from) && value.name !== 'CallExpression' && isHtmlFromVisitor(value)) add('raw-html', 'high', r)
    }
  }

  if (/(?:^|\/)settings(?:\.py$|\/(?:__init__|base|prod|production|common)\.py$)/.test(py.path)) {
    for (const a of py.assigns) {
      const { targets, value } = assignmentOf(a)
      if (targets.some((t) => py.textOf(t) === 'DEBUG') && value && (py.textOf(value) === 'True' || DEBUG_BY_DEFAULT.test(py.textOf(value)))) add('debug-mode', 'high', a)
    }
  }

  const hooks = [
    ...routesOf(py).filter((r) => /webhook/i.test(r.path + r.name) && r.methods.some((m) => m !== 'GET')).map((r) => r.fn),
    ...py.functions.filter((fn) => /webhook/i.test(py.textOf(fn.getChild('VariableName') ?? fn)) && fn.parent?.name !== 'Body' && isView(py.textOf(fn.getChild('VariableName')!))),
  ]
  for (const fn of new Map(hooks.map((h) => [h.from, h])).values()) {
    if (!managesWebhooks(py, fn) && !checksSignature(py, fn)) {
      findings.push(makeFinding({
        rule: 'unsigned-webhook', category: 'input', severity: 'high', file: py.path, line: lineOf(py.text, fn.from),
        evidence: `webhook ${py.textOf(fn.getChild('VariableName')!)} does not check who sent the message`, needsReview: true,
      }))
    }
  }
  return findings
}

const isSql = (text: string) => (/\bselect\b/i.test(text) && /\bfrom\b/i.test(text)) || /\binsert\s{1,20}into\b/i.test(text)
  || (/\bupdate\b/i.test(text) && /\bset\b/i.test(text)) || /\bdelete\s{1,20}from\b/i.test(text)

/** A route parameter the web framework only accepts as a number. */
function isCheckedNumber(py: PyFile, n: SyntaxNode): boolean {
  if (n.name !== 'VariableName') return false
  const name = py.textOf(n)
  for (let p = n.parent; p; p = p.parent) {
    if (p.name !== 'FunctionDefinition') continue
    const route = routesOf(py).find((r) => r.fn.from === p!.from)
    if (!route) return false
    const values = valuesOf(py, n)
    return values?.length === 1 && values[0] === null && !visitorParams(route).has(name)
      && new RegExp(`[{:]${name}[}>:]|\\b${name}\\s*:\\s*(?:int|float|bool|UUID|Literal)\\b`).test(route.path + py.textOf(route.fn.getChild('ParamList')!))
  }
  return false
}

function isHttpCall(py: PyFile, call: SyntaxNode, full: string, name: string): boolean {
  if (!HTTP_VERB.test(name)) return false
  if (/^(?:requests|httpx)\.\w+$/.test(full) || /^urllib\.request\.\w+$/.test(full)) return true
  const object = calleeOf(call).firstChild
  const isClient = (n: SyntaxNode | null) => n?.name === 'CallExpression' && HTTP_CLIENT.test(py.qualified(calleeOf(n)))
  if (calleeOf(call).name !== 'MemberExpression' || !object) return false
  return isClient(object) || (object.name === 'VariableName' && (valuesOf(py, object) ?? []).some(isClient))
}

/** The parts of an address that decide which server it points to. */
function hostParts(py: PyFile, start: SyntaxNode): SyntaxNode[] {
  const parts: SyntaxNode[] = []
  const seen = new Set<number>()
  const stack = [start]
  while (stack.length) {
    const n = stack.pop()!
    if (seen.has(n.from * 2 + (n.name === 'VariableName' ? 1 : 0))) continue
    seen.add(n.from * 2 + (n.name === 'VariableName' ? 1 : 0))
    if (n.name === 'VariableName') {
      const values = valuesOf(py, n)
      if (!values || values.includes(null)) parts.push(n)
      for (const v of values ?? []) if (v) stack.push(v)
    } else if (n.name === 'FormatString') {
      const inner = childrenOf(n).filter((c) => c.name === 'FormatReplacement')
      if (!inner[0]) continue
      const start = py.text.slice(n.from, inner[0].from).replace(/^\w*(?:"""|'''|["'])/, '')
      if (/^https?:\/\/[^/]+\//.test(start)) continue
      const rest = py.text.slice(inner[0].to, inner[1]?.from ?? n.to)
      // `{base}/path/...`: only the base decides the server.
      for (const r of start === '' && rest.startsWith('/') ? [inner[0]] : inner) if (childrenOf(r)[1]) stack.push(childrenOf(r)[1]!)
    } else if (n.name === 'BinaryExpression') {
      const left = n.firstChild!
      if (/^https?:\/\/[^/]+\//.test(reach(py, left).text) && isFixed(py, left)) continue
      stack.push(left, n.lastChild!)
    } else parts.push(n)
  }
  return parts
}

/** Uploaded files are opened by the framework itself; only a path made of text is a risk. */
const pathText = (py: PyFile, n: SyntaxNode) => n.name !== 'VariableName' || !!valuesOf(py, n)

function staysInside(py: PyFile, call: SyntaxNode): boolean {
  const fn = enclosing(call)
  return !!fn && /\b(?:is_relative_to|commonpath|relative_to)\b/.test(py.bare(fn))
}

/** Managing webhooks is for logged-in users; only receiving them is for strangers. */
const LOGIN_CHECK = /login_required|current_user|get_current|require_\w*(?:role|admin|user|auth|login|perm)|Depends\(\s*(?:require|get_(?:current|admin|user))\w*|request\.user\b|permission|\bowner\b|staff_member/i
const managesWebhooks = (py: PyFile, fn: SyntaxNode) => LOGIN_CHECK.test(py.textOf(fn.parent?.name === 'DecoratedStatement' ? fn.parent : fn))

const SIGNATURE = /\b(?:construct_event\w*|compare_digest|RequestValidator|validate\w*(?:signature|request|webhook)|verify\w*(?:signature|webhook|hmac|request|sig|event|stripe|github|slack)\w*|(?:wh|webhook|Webhook\([^)]*\))\.verify)\b/i

function checksSignature(py: PyFile, fn: SyntaxNode): boolean {
  const decorated = fn.parent?.name === 'DecoratedStatement' ? fn.parent : fn
  const text = py.bare(decorated)
  if (SIGNATURE.test(text)) return true
  // One step into helpers from the same file.
  return py.functions.some((f) => {
    const name = py.textOf(f.getChild('VariableName') ?? f)
    return f.from !== fn.from && new RegExp(`\\b${name}\\b`).test(text) && SIGNATURE.test(py.bare(f))
  })
}

/** `{{ value|safe }}` and `{% autoescape false %}` switch off the cleaning that templates do. */
function checkTemplates(project: Project): Finding[] {
  return project.files.filter((f) => /\.(?:html?|jinja2?|j2)$/.test(f.path)).flatMap((f) => {
    const found = [...f.text.matchAll(/\{\{([^{}]{1,300})\|\s*safe\b[^{}]{0,100}\}\}|\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}/g)]
    return found.filter((m) => !/\|\s*(?:tojson|json_script|escapejs|bleach|sanitize\w*|clean\w*)\b/.test(m[1] ?? '')).map((m) => makeFinding({
      rule: 'raw-html', category: 'input', severity: 'high', file: f.path, line: lineOf(f.text, m.index),
      evidence: m[0].replace(/(["']).*?\1/g, '"..."').replace(/\s+/g, ' ').slice(0, 160), needsReview: true,
    }))
  })
}
