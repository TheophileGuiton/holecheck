import type { Rule } from '../cwe.ts'
import { lineOf, makeFinding } from '../finding.ts'
import { argOf, argsOf, assignmentOf, calleeName, calleeOf, childrenOf, decoratorsOf, nameOf, paramsOf, type PyFile, type SyntaxNode } from '../python/ast.ts'
import { djangoViewOf, djangoViews, pythonFiles, routesOf, topLevelValue, usesFlask, type Route } from '../python/routes.ts'
import type { CheckResult, Finding, Project, Severity, Skipped } from '../types.ts'

/** Names of decorators and dependencies that check who is asking. `get_session` alone is usually a database. */
const AUTH_NAME = /(?:login|logged|auth(?!or(?!iz))|token|jwt|permission|admin|role|signed_?in|user_passes|staff|protected|require_(?!get|post|safe|http)|api_?key|current_?user|get_user|principal|verified|verify)/i
/** Code that only makes sense when a visitor can be turned away. */
const TURNS_AWAY = /\b(?:401|403|HTTP_40[13]_\w+|PermissionDenied|Unauthorized|Forbidden|current_user|is_authenticated|get_current_user|login_manager)\b|\b(?:request|self\.request)\.user\b|\bsession(?:\.get\(\s*|\[)["'](?:user|uid|account|admin|logged|email|username)|["'](?:user|uid|account|admin|logged|email|username)\w*["']\s+(?:not\s+)?in\s+(?:flask\.)?session\b/i
const PUBLIC_PATH = /(?:^|\/)(?:log-?in|log-?out|sign-?in|sign-?up|sign-?out|register|token|callback|health\w*|ping|status|ready|live|favicon\.ico|robots\.txt|(?:password-?|forgot-?|reset-?|request-?)+(?:password|reset|forgot)?(?:\/(?:request|confirm|complete))?|\{\w+:path\}|<path:\w+>|refresh|csrf\w*)\/?$|^\/?$/i
/** Calls that only put a page together. */
const PAGE_CALL = /^(?:render|render_template|TemplateResponse|jsonify|JSONResponse|HTMLResponse|HttpResponse|JsonResponse|Response|url_for|redirect|RedirectResponse|FileResponse|dict|str|len|int|now|utcnow|isoformat)$/
const ROUTE_DECORATOR = /\.(?:get|post|put|patch|delete|route|api_route|websocket)$/
const READ_ONLY = /^(?:GET|HEAD|OPTIONS)$/
const READ_VIEW = /^(?:ListView|DetailView|ListAPIView|RetrieveAPIView|ReadOnlyModelViewSet)$/
const PAGE_VIEW = /^(?:TemplateView|RedirectView|LoginView|LogoutView|PasswordReset\w*View)$/

export async function checkPythonAccess(project: Project): Promise<CheckResult> {
  const files = pythonFiles(project)
  const world = new World(files)
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  for (const py of files) {
    try {
      findings.push(...world.checkRoutes(py), ...world.checkDjango(py), ...checkTokens(py))
    } catch {
      skipped.push({ what: py.path, reason: 'too complex to check for login' })
    }
  }
  return { findings, skipped, incomplete: skipped.length > 0 }
}

const finding = (rule: Rule, severity: Severity, py: PyFile, node: SyntaxNode, subject: string, evidence: string) =>
  makeFinding({ rule, category: 'access', severity, file: py.path, line: lineOf(py.text, node.from), subject, evidence, needsReview: true })

class World {
  private readonly functions = new Map<string, { py: PyFile; fn: SyntaxNode }[]>()
  /** Top-level `Name = value` in any file. */
  private readonly values = new Map<string, { py: PyFile; value: SyntaxNode }[]>()
  private readonly mounts: { py: PyFile; call: SyntaxNode; isApp: boolean }[] = []
  private readonly gates = new Map<string, boolean>()
  private readonly django
  private readonly defaultDenies: boolean
  private readonly djangoDenies: boolean
  private readonly hook: boolean

  constructor(files: PyFile[]) {
    for (const py of files) {
      for (const a of py.assigns) {
        const { targets, value } = assignmentOf(a)
        if (a.parent?.name !== 'Script' || !value || targets[0]?.name !== 'VariableName') continue
        const name = py.textOf(targets[0])
        this.values.set(name, [...(this.values.get(name) ?? []), { py, value }])
      }
      for (const call of py.calls) {
        const name = calleeName(py, call)
        if (name === 'FastAPI' || name === 'include_router') this.mounts.push({ py, call, isApp: name === 'FastAPI' })
      }
      for (const fn of py.functions) this.functions.set(nameOf(py, fn), [...(this.functions.get(nameOf(py, fn)) ?? []), { py, fn }])
    }
    this.django = djangoViews(files)
    const settings = files.filter((f) => /settings/.test(f.path)).map((f) => f.bare(f.root)).join('\n')
    this.defaultDenies = /DEFAULT_PERMISSION_CLASSES["']\s*:\s*[[(][^\])]*(?:IsAuthenticated["',\s]|IsAdminUser|DjangoModelPermissions["',\s])/.test(settings)
    this.djangoDenies = /LoginRequiredMiddleware/.test(settings)
    this.hook = files.some((py) => py.functions.some((fn) =>
      decoratorsOf(py, fn).some((d) => /\.(?:before_request|before_app_request|middleware)$/.test(d.name)) && TURNS_AWAY.test(py.bare(fn)))
      || py.calls.some((c) => calleeName(py, c) === 'add_middleware' && /auth/i.test(py.textOf(c))))
  }

  /** True when a function checks the visitor, judged by its name or by turning people away. */
  private isGate(name: string, depth = 0): boolean {
    const last = name.split('.').at(-1)!
    const known = this.gates.get(last)
    if (known !== undefined) return known
    const answer = this.findGate(last, depth)
    // An answer cut short by the depth limit must not be remembered.
    if (answer || depth === 0) this.gates.set(last, answer)
    return answer
  }

  private findGate(last: string, depth: number): boolean {
    const known = this.functions.get(last) ?? []
    if (known.some(({ py, fn }) => TURNS_AWAY.test(py.bare(fn)) || (depth < 3 && this.dependsOnGate(py, fn, depth + 1)))) return true
    return AUTH_NAME.test(last)
  }

  /** `Depends(x)` or `Security(x)` anywhere in this piece of code, where x checks the visitor. */
  private hasGate(py: PyFile, node: SyntaxNode | null | undefined, depth = 0): boolean {
    if (!node) return false
    const text = py.bare(node)
    return [...text.matchAll(/\b(?:Depends|Security)\s*\(\s*([\w.]+)/g)].some((m) => this.isGate(m[1]!, depth))
  }

  private dependsOnGate(py: PyFile, fn: SyntaxNode, depth = 0): boolean {
    return paramsOf(py, fn).some((p) => {
      if (this.hasGate(py, p.type, depth) || this.hasGate(py, p.value, depth)) return true
      // `CurrentUser = Annotated[User, Depends(get_current_user)]`, perhaps in another file.
      const alias = p.type?.name === 'VariableName' ? py.textOf(p.type) : ''
      return !!alias && (this.values.get(alias) ?? []).some((v) => this.hasGate(v.py, v.value, depth))
    })
  }

  /** Is the function's own code, or a helper it calls, checking the visitor? */
  private checks(py: PyFile, fn: SyntaxNode): boolean {
    // A check placed above the route decorator never runs, because the route is already registered.
    const decorators = decoratorsOf(py, fn)
    const route = decorators.findLastIndex((d) => ROUTE_DECORATOR.test(d.name))
    if (decorators.slice(route + 1).some((d) => this.isGate(d.name))) return true
    if (this.dependsOnGate(py, fn)) return true
    const body = fn.getChild('Body')
    if (!body) return false
    if (TURNS_AWAY.test(py.bare(body))) return true
    return this.callsIn(py, body).some((c) => {
      const name = calleeName(py, c)
      if (/^(?:require_|ensure_|check_|verify_)\w*(?:user|auth|login|token|admin|session|permission|key)/i.test(name)) return true
      return calleeOf(c).name === 'VariableName' && (this.functions.get(name) ?? []).some((f) => TURNS_AWAY.test(f.py.bare(f.fn)))
    })
  }

  private callsIn = (py: PyFile, node: SyntaxNode) => py.calls.filter((c) => c.from >= node.from && c.to <= node.to)

  private mountedBehindGate(r: Route): boolean {
    const made = topLevelValue(r.py, r.owner)
    if (this.hasGate(r.py, made)) return true
    const module = r.py.path.replace(/(?:\/__init__)?\.py$/, '').split('/').at(-1)!
    return this.mounts.some(({ py, call, isApp }) => {
      if (!this.hasGate(py, call)) return false
      if (isApp) return true
      const target = py.qualified(argOf(argsOf(py, call), 0, 'router') ?? null).split('.')
      return target.at(-1) === r.owner && (target.length === 1 ? py === r.py : target.at(-2) === module)
    })
  }

  checkRoutes(py: PyFile): Finding[] {
    const suffix = this.hook ? ' (app-wide check present)' : ''
    const open = routesOf(py).flatMap((r) => {
      const body = r.fn.getChild('Body')
      if (PUBLIC_PATH.test(r.path) || /webhook/i.test(r.path + r.name) || !body) return []
      if (!this.callsIn(py, body).some((c) => !PAGE_CALL.test(calleeName(py, c)))) return []
      const gateInDecorator = r.decorator.some((a) => this.hasGate(py, a.value))
      if (gateInDecorator || this.checks(py, r.fn) || this.mountedBehindGate(r)) return []
      const subject = `${r.methods.join('/')} ${r.path || '/'}`
      const severity = r.methods.every((m) => READ_ONLY.test(m)) ? 'medium' : 'high'
      return [finding('route-without-auth', severity, py, r.fn, subject, `${subject} has no visible login check${suffix}`)]
    })
    if (!usesFlask(py)) return open
    // Flask-RESTful resources and Flask's own class views.
    for (const cls of py.classes) {
      if (!argsOf(py, cls).some((b) => /^(?:.*\.)?(?:Resource|MethodView)$/.test(py.qualified(b.value)))) continue
      if (/\b(?:method_decorators|decorators)\s*=\s*\[[^\]]*(?:login|auth|jwt|token|admin)/i.test(py.bare(cls))) continue
      for (const fn of this.methods(cls)) {
        const verb = nameOf(py, fn).toUpperCase()
        if (!/^(?:GET|POST|PUT|PATCH|DELETE)$/.test(verb) || this.checks(py, fn)) continue
        const subject = `${verb} ${nameOf(py, cls)}`
        open.push(finding('route-without-auth', verb === 'GET' ? 'medium' : 'high', py, fn, subject, `${subject} has no visible login check${suffix}`))
      }
    }
    return open
  }

  private methods(cls: SyntaxNode): SyntaxNode[] {
    return childrenOf(cls.getChild('Body') ?? cls).flatMap((c) =>
      c.name === 'FunctionDefinition' ? [c] : c.name === 'DecoratedStatement' ? c.getChildren('FunctionDefinition') : [])
  }

  checkDjango(py: PyFile): Finding[] {
    if (!this.django.length) return []
    const out: Finding[] = []
    const add = (node: SyntaxNode, name: string, severity: Severity) =>
      out.push(finding('route-without-auth', severity, py, node, `view ${name}`, `view ${name} has no visible login check`))

    for (const node of [...py.functions, ...py.classes].sort((a, b) => a.from - b.from)) {
      const name = nameOf(py, node)
      const top = node.parent?.name === 'DecoratedStatement' ? node.parent.parent : node.parent
      const view = top?.name === 'Script' ? djangoViewOf(this.django, py, name) : undefined
      const decorators = decoratorsOf(py, node)
      const decorated = decorators.map((d) => py.bare(d.node)).join('\n')
      if (!view || AUTH_NAME.test(view.wrapper) || PUBLIC_PATH.test(view.path.replace(/[$^]/g, '')) || /webhook/i.test(view.path + name)) continue
      if (this.djangoDenies && !/login_not_required/.test(decorated)) continue

      if (node.name === 'FunctionDefinition') {
        if (this.checks(py, node) || /permission_classes\(\s*\[[^\]]*(?:Is|Has)\w+/.test(decorated)) continue
        const isApi = decorators.some((d) => /(?:^|\.)api_view$/.test(d.name))
        if (isApi && this.defaultDenies && !/AllowAny/.test(decorated)) continue
        const body = node.getChild('Body')
        if (!body || !this.callsIn(py, body).some((c) => !PAGE_CALL.test(calleeName(py, c)))) continue
        const writes = /\b(?:POST|PUT|PATCH|DELETE|save|create|update|delete|csrf_exempt)\b/.test(py.bare(body) + decorated)
        add(node, name, writes ? 'high' : 'medium')
        continue
      }

      const bases = argsOf(py, node).map((b) => py.textOf(b.value).split('.').at(-1)!)
      if (bases.some((b) => PAGE_VIEW.test(b) || /(?:Login|Permission|Auth|UserPassesTest|Staff|Admin)\w*Mixin|^\w*(?:Protected|Authenticated|LoginRequired)/.test(b))) continue
      const text = py.bare(node)
      const listed = /\bpermission_classes\s*=\s*([^\n]*(?:\n\s+[^\n=]*[\])])?)/.exec(text)?.[1]
      if (listed !== undefined && /\w{3,}/.test(listed.replace(/\bAllowAny\b|\bpermissions\b/g, ''))) continue
      const isRest = bases.some((b) => /APIView|ViewSet/.test(b))
      if (isRest && listed === undefined && this.defaultDenies) continue
      if (AUTH_NAME.test(decorated) || TURNS_AWAY.test(text)) continue
      const verbs = this.methods(node).map((m) => nameOf(py, m))
      const readOnly = bases.some((b) => READ_VIEW.test(b)) || (bases.some((b) => /^(?:View|APIView)$/.test(b)) && !verbs.some((v) => /^(?:post|put|patch|delete)$/.test(v)))
      add(node, name, readOnly ? 'medium' : 'high')
    }
    return out
  }
}

function checkTokens(py: PyFile): Finding[] {
  return py.calls.flatMap((c) => {
    const name = py.qualified(calleeOf(c))
    const text = py.bare(c)
    const off = /^(?:jose\.)?jwt\.decode$/.test(name)
      && (/["']verify_signature["']\s*:\s*False|\bverify\s*=\s*False/.test(text) || /algorithms\s*=\s*\[[^\]]*["']none["']/i.test(text))
    return off || /(?:^|\.)get_unverified_claims$/.test(name)
      ? [finding('unverified-token', 'critical', py, c, py.shown(c), py.shown(c))] : []
  })
}
