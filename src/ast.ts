import { parse as babelParse, type ParserPlugin } from '@babel/parser'
import type { File, Node } from '@babel/types'
import type { SourceFile } from './types.ts'

const cache = new WeakMap<SourceFile, File | null>()

export const isCode = (path: string) => /\.([cm]?[jt]s|[jt]sx)$/.test(path)

/** Returns null when the file is not valid JavaScript or TypeScript. */
export function parse(file: SourceFile): File | null {
  const cached = cache.get(file)
  if (cached !== undefined) return cached
  const plugins: ParserPlugin[] = ['typescript', 'decorators-legacy']
  // In plain TypeScript files `<T>x` is a cast, which the jsx plugin would misread.
  if (!/\.[cm]?ts$/.test(file.path)) plugins.push('jsx')
  let ast: File | null = null
  try {
    ast = babelParse(file.text, {
      sourceType: 'unambiguous', plugins,
      allowReturnOutsideFunction: true, allowAwaitOutsideFunction: true,
    }) as File
  } catch {
    // Reported by scan() as a skipped file.
  }
  cache.set(file, ast)
  return ast
}

const NOT_CHILDREN = new Set(['loc', 'comments', 'leadingComments', 'innerComments', 'trailingComments', 'tokens', 'errors', 'extra'])

function childrenOf(node: Node): Node[] {
  const out: Node[] = []
  for (const [key, value] of Object.entries(node)) {
    if (NOT_CHILDREN.has(key)) continue
    for (const child of Array.isArray(value) ? value : [value]) {
      if (child && typeof child === 'object' && typeof child.type === 'string') out.push(child as Node)
    }
  }
  return out
}

/**
 * Visits a node and everything in it, parents first. Uses its own stack, so deeply nested code
 * can't crash it. `ancestors` is reused between calls: read it during the call, don't keep it.
 */
export function visit(root: Node, fn: (node: Node, ancestors: Node[]) => void): void {
  const ancestors: Node[] = []
  const stack: (Node | null)[] = [root]
  while (stack.length) {
    const node = stack.pop()!
    if (node === null) {
      ancestors.pop()
      continue
    }
    fn(node, ancestors)
    const children = childrenOf(node)
    if (!children.length) continue
    ancestors.push(node)
    stack.push(null)
    for (let i = children.length - 1; i >= 0; i--) stack.push(children[i]!)
  }
}
