import { build } from 'esbuild'

// The output is committed: installers copy the skill folder straight from git.
const outfile = process.argv[2] ?? 'skills/check-app-security/scripts/scan.mjs'
await build({
  entryPoints: ['src/cli.ts'],
  outfile,
  bundle: true,
  platform: 'node',
  target: 'node20',
  format: 'esm',
  legalComments: 'inline',
  banner: { js: "import { createRequire as __cr } from 'node:module';\nconst require = __cr(import.meta.url);" },
})
