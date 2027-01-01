import {
  SEVERITIES,
  countBySeverity,
  type Finding,
  type Severity,
} from './trivy.js'

// GitHub limits bodies to 65536 characters; the rest is headroom for markers
export const MAX_BODY_SIZE = 60000

const EMOJI: Record<Severity, string> = {
  CRITICAL: '🔴',
  HIGH: '🟠',
  MEDIUM: '🟡',
  LOW: '🟢',
  UNKNOWN: '⚪',
}

// Advisory text is untrusted: stop it opening HTML or mentioning accounts
function escape(text: string): string {
  return text.replace(/</g, '&lt;').replace(/@(?=\w)/g, '@\u200b')
}

const isUrl = (value: string) => /^https?:\/\/[^\s<>()]+$/.test(value)

function cell(value: string | number | undefined, fallback = 'N/A'): string {
  const text = String(value || fallback).replace(/\s*[\r\n]+\s*/g, ' ')
  return escape(text).replace(/\|/g, '\\|')
}

function truncate(text: string, maxLength: number): string {
  return text.length <= maxLength ? text : `${text.slice(0, maxLength)}...`
}

function limitSize(markdown: string, maxSize: number): string {
  if (markdown.length <= maxSize) return markdown
  const notice =
    '\n\n---\n\n⚠️ **Note:** This report was truncated due to size limitations. Please check the full Trivy report file for complete details.\n'
  return markdown.slice(0, maxSize - notice.length) + notice
}

function table(headers: string[], rows: string[][]): string {
  const line = (cells: string[]) => `| ${cells.join(' | ')} |\n`
  return (
    line(headers) +
    line(headers.map(() => '---')) +
    rows.map((row) => line(row)).join('')
  )
}

function link(finding: Finding): string {
  return finding.primaryUrl && isUrl(finding.primaryUrl)
    ? `[${cell(finding.id)}](${finding.primaryUrl})`
    : cell(finding.id)
}

const SECTIONS: Record<
  Finding['kind'],
  { headers: string[]; row: (f: Finding) => string[] }
> = {
  vulnerability: {
    headers: [
      'Package',
      'Vulnerability ID',
      'Installed Version',
      'Fixed Version',
      'Description',
    ],
    row: (f) => [
      cell(f.pkgName),
      link(f),
      cell(f.installedVersion),
      cell(f.fixedVersion, 'Not Available'),
      cell(truncate(f.description || f.title, 100), 'No description available'),
    ],
  },
  misconfiguration: {
    headers: ['Check', 'Title', 'Message', 'Resolution'],
    row: (f) => [
      link(f),
      cell(f.title),
      cell(truncate(f.description, 100)),
      cell(truncate(f.resolution ?? '', 100)),
    ],
  },
  secret: {
    headers: ['Rule', 'Title', 'Line'],
    row: (f) => [link(f), cell(f.title), cell(f.line)],
  },
}

const HEADINGS: Record<Finding['kind'], string> = {
  vulnerability: 'Vulnerabilities',
  misconfiguration: 'Misconfigurations',
  secret: 'Secrets',
}

function footer(): string {
  return `---\n\n*Report generated on: ${new Date().toISOString()}*\n\n*Powered by [Trivy](https://trivy.dev/)*\n`
}

/**
 * Report covering all findings, grouped by target, kind and severity
 */
export function generateMarkdownReport(
  findings: Finding[],
  maxSize = MAX_BODY_SIZE,
): string {
  const counts = countBySeverity(findings)

  let markdown = '# 🔒 Trivy Security Report\n\n## 📊 Summary\n\n'
  markdown += table(
    ['Severity', 'Count'],
    [
      ...SEVERITIES.filter((s) => s !== 'UNKNOWN' || counts[s] > 0).map((s) => [
        `${EMOJI[s]} ${s}`,
        String(counts[s]),
      ]),
      ['**📈 Total**', `**${findings.length}**`],
    ],
  )
  markdown += '\n'

  for (const [target, inTarget] of Map.groupBy(findings, (f) => f.target)) {
    const { type, class: targetClass } = inTarget[0]
    markdown += `---\n\n## 📦 Target: ${cell(target)}\n\n`
    markdown += `**Type:** ${cell(type)} | **Class:** ${cell(targetClass)}\n\n`

    for (const [kind, ofKind] of Map.groupBy(inTarget, (f) => f.kind)) {
      for (const severity of SEVERITIES) {
        const rows = ofKind.filter((f) => f.severity === severity)
        if (rows.length === 0) continue

        markdown += `### ${EMOJI[severity]} ${severity} ${HEADINGS[kind]} (${rows.length})\n\n`
        markdown += table(SECTIONS[kind].headers, rows.map(SECTIONS[kind].row))
        markdown += '\n'
      }
    }
  }

  return limitSize(markdown + footer(), maxSize)
}

/**
 * Report for a single vulnerability, check or rule and everywhere it occurs
 */
export function generateFindingReport(
  occurrences: Finding[],
  maxSize = MAX_BODY_SIZE,
): string {
  const [finding] = occurrences
  const { severity, id, title, description, resolution } = finding

  let markdown = `# ${EMOJI[severity]} ${severity} Severity\n\n`
  markdown += `## ${finding.kind === 'vulnerability' ? 'Vulnerability' : 'Finding'}: ${id}\n\n`
  markdown += `### 📋 Description\n\n${escape(description || 'No description available')}\n\n`

  if (title && title !== description)
    markdown += `**Title:** ${escape(title)}\n\n`
  if (resolution) markdown += `**Resolution:** ${escape(resolution)}\n\n`
  if (finding.cweIds?.length) {
    markdown += `**CWE IDs:** ${escape(finding.cweIds.join(', '))}\n\n`
  }

  if (finding.references.length > 0) {
    markdown += '### 🔗 References\n\n'
    markdown += finding.references
      .slice(0, 10)
      .map((ref) => `- ${isUrl(ref) ? ref : escape(ref)}\n`)
      .join('')
    if (finding.references.length > 10) {
      markdown += `\n*... and ${finding.references.length - 10} more references*\n`
    }
    markdown += '\n'
  }

  markdown += '### 📦 Affected Packages\n\n'
  markdown += table(
    ['Target', 'Package', 'Installed Version', 'Fixed Version', 'Line'],
    occurrences.map((o) => [
      cell(truncate(o.target, 40)),
      cell(o.pkgName),
      cell(o.installedVersion),
      cell(o.fixedVersion, 'Not Available'),
      cell(o.line),
    ]),
  )
  markdown += '\n'

  if (finding.publishedDate) {
    markdown += `**Published:** ${finding.publishedDate}\n\n`
  }
  if (finding.lastModifiedDate) {
    markdown += `**Last Modified:** ${finding.lastModifiedDate}\n\n`
  }

  return limitSize(markdown + footer(), maxSize)
}
