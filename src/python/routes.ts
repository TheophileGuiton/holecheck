import { argOf, argsOf, assignmentOf, calleeName, decoratorsOf, nameOf, paramsOf, parsePython, stringValue, isPython, isTest, type Arg, type PyFile, type SyntaxNode } from './ast.ts'
import type { Project } from '../types.ts'

export interface Route {
  py: PyFile
  fn: SyntaxNode
  name: string
  path: string
  methods: string[]
  /** Everything before the first dot of `@router.get`. */
  owner: string
  decorator: Arg[]
}

const VERB = /^(?:get|post|put|patch|delete|route|api_route|websocket)$/
const WEB = /^(?:fastapi|flask|flask_\w+|starlette|quart|sanic|litestar|apiflask)(?:\.|$)/

const projects = new WeakMap<Project, PyFile[]>()
/** The project's Python files, leaving out its tests. */
export function pythonFiles(project: Project): PyFile[] {
  let files = projects.get(project)
  if (!files) projects.set(project, (files = project.files.filter((f) => isPython(f.path) && !isTest(f.path)).map(parsePython)))
  return files
}

const uses = (py: PyFile, pattern: RegExp) => [...py.imports.values()].some((v) => pattern.test(v))
export const usesFlask = (py: PyFile) => uses(py, /^(?:flask|quart)(?:\.|$)/)

const routeCache = new WeakMap<PyFile, Route[]>()

/** Functions made public with `@app.get("/path")` and its relatives. */
export function routesOf(py: PyFile): Route[] {
  const cached = routeCache.get(py)
  if (cached) return cached
  const routes: Route[] = []
  routeCache.set(py, routes)
  if (!uses(py, WEB)) return routes
  for (const fn of py.functions) {
    for (const d of decoratorsOf(py, fn)) {
      const at = d.name.lastIndexOf('.')
      const verb = d.name.slice(at + 1)
      const path = stringValue(py, argOf(d.args, 0, 'path', 'rule'))
      if (at < 1 || !VERB.test(verb) || path === null || !/^(?:\/|$)/.test(path)) continue
      const listed = argOf(d.args, 99, 'methods')
      const methods = listed ? (py.textOf(listed).match(/[A-Za-z]+/g) ?? []).map((m) => m.toUpperCase())
        : [/^(?:route|api_route|websocket)$/.test(verb) ? 'GET' : verb.toUpperCase()]
      routes.push({ py, fn, name: nameOf(py, fn), path, methods, owner: d.name.slice(0, at), decorator: d.args })
      break
    }
  }
  return routes
}

/** Parameters of a public function that a visitor fills in with any text. */
export function visitorParams(route: Route): Set<string> {
  const fastapi = !usesFlask(route.py)
  return new Set(paramsOf(route.py, route.fn).filter((p) => {
    const type = p.type ? route.py.textOf(p.type) : ''
    const value = p.value ? route.py.textOf(p.value) : ''
    if (/^(?:self|cls|request|req|response|db|session|background_tasks|websocket|ws)$/.test(p.name)) return false
    if (/\b(?:Depends|Security)\s*\(/.test(type + value) || /(?:^|\.)(?:\w*Request|Response|\w*Session|BackgroundTasks|WebSocket)$/.test(type)) return false
    if (new RegExp(`<(?:int|float|uuid):${p.name}>`).test(route.path)) return false
    // FastAPI refuses anything that isn't of these types.
    return !(fastapi && /^(?:Optional\[)?(?:int|float|bool|UUID|uuid\.UUID|date|datetime|Literal\[.*\])\]?(?:\s*\|\s*None)?$/.test(type))
  }).map((p) => p.name))
}

/** Views named in a Django `urls.py`, with the name of anything wrapped around them. */
export interface DjangoView { name: string; module: string; wrapper: string; path: string }

export function djangoViews(files: PyFile[]): DjangoView[] {
  const views: DjangoView[] = []
  for (const py of files) {
    if (!/(?:^|\/)urls(?:\.py$|\/)/.test(py.path) && !uses(py, /^django\.urls|^rest_framework\.routers/)) continue
    for (const call of py.calls) {
      const name = calleeName(py, call)
      const isRouter = name === 'register'
      if (!isRouter && !/^(?:path|re_path|url)$/.test(name)) continue
      const args = argsOf(py, call)
      let target = argOf(args, 1, 'view', 'viewset')
      let wrapper = ''
      while (target?.name === 'CallExpression' && calleeName(py, target) !== 'as_view') {
        wrapper += ` ${calleeName(py, target)}`
        target = argsOf(py, target)[0]?.value
      }
      if (target?.name === 'CallExpression') target = target.firstChild!.firstChild!
      if (wrapper.includes(' include') || !target) continue
      const full = py.qualified(target).split('.').filter(Boolean)
      if (full.length) views.push({ name: full.at(-1)!, module: full.at(-2) ?? '', wrapper, path: stringValue(py, argOf(args, 0, 'route', 'prefix')) ?? '' })
    }
  }
  return views
}

export function djangoViewOf(views: DjangoView[], py: PyFile, name: string): DjangoView | undefined {
  // A view in a `views/` package is usually re-exported, so its folder may be the named module.
  return views.find((v) => v.name === name && (!v.module || py.path.replace(/\.py$/, '').split('/').slice(-2).includes(v.module)))
}

/** Every plain `NAME = value` at the top of a file. */
export function topLevelValue(py: PyFile, name: string): SyntaxNode | null {
  for (const a of py.assigns) {
    if (a.parent?.name !== 'Script') continue
    const { targets, value } = assignmentOf(a)
    if (targets.some((t) => py.textOf(t) === name)) return value
  }
  return null
}
