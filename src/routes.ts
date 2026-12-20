import type { File, Node } from '@babel/types'

export const isAppRoute = (p: string) => /(?:^|\/)app\/(?:.*\/)?route\.[jt]sx?$/.test(p)
export const isPagesApi = (p: string) => /(?:^|\/)pages\/api\/.*\.[jt]sx?$/.test(p)
/** Supabase Edge Functions are public web addresses too. */
export const isEdgeFunction = (p: string) => /(?:^|\/)supabase\/functions\/(?!_)[^/]+\/index\.[jt]sx?$/.test(p)

/** The called name: `f` for both `f()` and `a.b.f()`. */
export function calleeName(callee: Node): string {
  if (callee.type === 'Identifier') return callee.name
  return callee.type === 'MemberExpression' && callee.property.type === 'Identifier' ? callee.property.name : ''
}

const topLevelCache = new WeakMap<File, Map<string, Node>>()

/** Top-level functions and variables by name. */
export function topLevel(ast: File): Map<string, Node> {
  const cached = topLevelCache.get(ast)
  if (cached) return cached
  const names = new Map<string, Node>()
  for (const s of ast.program.body) {
    const d = s.type === 'ExportNamedDeclaration' || s.type === 'ExportDefaultDeclaration' ? s.declaration : s
    if (d?.type === 'FunctionDeclaration' && d.id) names.set(d.id.name, d)
    if (d?.type === 'VariableDeclaration') {
      for (const v of d.declarations) if (v.id.type === 'Identifier' && v.init) names.set(v.id.name, v.init)
    }
  }
  topLevelCache.set(ast, names)
  return names
}

/** Exported names with the code behind them, following one local reference. */
export function exportsOf(ast: File): { name: string; node: Node }[] {
  const local = topLevel(ast)
  const resolve = (node: Node): Node => (node.type === 'Identifier' && local.get(node.name)) || node
  return ast.program.body.flatMap((s) => {
    if (s.type === 'ExpressionStatement' && s.expression.type === 'AssignmentExpression') {
      const { left, right } = s.expression
      const name = commonJsExport(left)
      return name ? [{ name, node: resolve(right) }] : []
    }
    if (s.type === 'ExportDefaultDeclaration') return [{ name: 'default', node: resolve(s.declaration) }]
    if (s.type !== 'ExportNamedDeclaration') return []
    const d = s.declaration
    if (d?.type === 'FunctionDeclaration' && d.id) return [{ name: d.id.name, node: d as Node }]
    if (d?.type === 'VariableDeclaration') {
      return d.declarations.flatMap((v) => (v.id.type === 'Identifier' && v.init ? [{ name: v.id.name, node: resolve(v.init) }] : []))
    }
    return s.specifiers.flatMap((x) => {
      if (x.type !== 'ExportSpecifier' || x.exported.type !== 'Identifier') return []
      return [{ name: x.exported.name, node: resolve(x.local) }]
    })
  })
}

/** The exported name in `module.exports = ...`, `module.exports.x = ...` or `exports.x = ...`. */
function commonJsExport(left: Node): string | null {
  if (left.type !== 'MemberExpression' || left.property.type !== 'Identifier') return null
  const { object, property } = left
  if (object.type === 'Identifier' && object.name === 'module' && property.name === 'exports') return 'default'
  const onExports = (object.type === 'Identifier' && object.name === 'exports') || commonJsExport(object) === 'default'
  return onExports ? property.name : null
}
