import type { Report } from './types.ts'

const WIDTH = 160
const short = (line: string) => (line.length > WIDTH ? `${line.slice(0, WIDTH - 3)}...` : line).replace(/\s+$/, '')

/** The same report as the JSON, one short line per item, grouped by file. Full reports of big apps are too long to read in one go. */
export function asText(report: Report): string {
  const out: string[] = []
  const grouped = <T extends { file: string; line: number }>(items: T[], show: (item: T) => string) => {
    for (const file of [...new Set(items.map((i) => i.file))].sort()) {
      out.push(file)
      for (const item of items.filter((i) => i.file === file).sort((a, b) => a.line - b.line)) out.push(short(`  ${item.line} ${show(item)}`.replace(/\s*\n\s*/g, ' ')))
    }
  }
  out.push(`Candidates: ${report.findings.length}`)
  grouped(report.findings, (f) => `${f.severity} ${f.rule} ${f.cwe} ${f.evidence}`)
  out.push('', `Ways in: ${report.waysIn.length}`)
  grouped(report.waysIn, (w) => w.name)
  out.push('', `Files read: ${report.filesRead}`, `Checked: ${report.checked.join(', ') || 'nothing'}`)
  if (report.incomplete) out.push('INCOMPLETE: part of the scan failed')
  for (const s of report.skipped) out.push(short(`Skipped: ${s.what} (${s.reason})`))
  return `${out.join('\n')}\n`
}
