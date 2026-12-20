import { routesOf, visitorParams } from './routes.ts'
import type { PyFile, SyntaxNode } from './ast.ts'
import { reach } from './values.ts'

const REQUEST_PART = /^(?:self\.)?(?:request|req)\.(?:args|form|json|values|data|files|headers|cookies|body|stream|GET|POST|FILES|META|COOKIES|query_params|path_params|get_json|get_data|query|url|path|full_path)\b/

/** Tells which values in a file come straight from a visitor. */
export class Visitors {
  readonly publicNames = new Map<number, Set<string>>()

  constructor(private readonly py: PyFile) {
    for (const route of routesOf(py)) this.publicNames.set(route.fn.from, visitorParams(route))
  }

  is = (n: SyntaxNode): boolean => {
    const text = this.py.textOf(n)
    if (REQUEST_PART.test(text)) return true
    if (n.name !== 'VariableName') return false
    for (let p = n.parent; p; p = p.parent) if (p.name === 'FunctionDefinition' && this.publicNames.get(p.from)?.has(text)) return true
    return false
  }

  sent = (n: SyntaxNode, cleaned?: RegExp): boolean => reach(this.py, n, cleaned).open.some(this.is)
}

export function enclosing(n: SyntaxNode): SyntaxNode | null {
  for (let p = n.parent; p; p = p.parent) if (p.name === 'FunctionDefinition') return p
  return null
}
