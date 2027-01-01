import { describe, it, expect } from 'vitest'
import { generateFindingReport, generateMarkdownReport } from './report.js'
import { getFindings, type TrivyReport } from './trivy.js'
import { reportOf, vulnerability } from './testing/fakes.js'

const render = (report: TrivyReport) =>
  generateMarkdownReport(getFindings(report))

describe('generateMarkdownReport', () => {
  it('summarises and groups by severity', () => {
    const markdown = render(
      reportOf(
        vulnerability({ VulnerabilityID: 'CVE-1', Severity: 'LOW' }),
        vulnerability({ VulnerabilityID: 'CVE-2', Severity: 'CRITICAL' }),
      ),
    )

    expect(markdown).toContain('🔴 CRITICAL | 1')
    expect(markdown).toContain('🟢 LOW | 1')
    expect(markdown.indexOf('### 🔴 CRITICAL')).toBeLessThan(
      markdown.indexOf('### 🟢 LOW'),
    )
    expect(markdown).toContain('## 📦 Target: alpine:3.22.2')
    expect(markdown).toContain('**Type:** alpine')
  })

  it('links IDs, truncates descriptions and marks missing fixes', () => {
    const markdown = render(
      reportOf(
        vulnerability({
          PrimaryURL: 'https://example.com/cve',
          Description: 'a'.repeat(200),
          FixedVersion: '',
        }),
      ),
    )

    expect(markdown).toContain('[CVE-2024-1234](https://example.com/cve)')
    expect(markdown).toContain(`${'a'.repeat(100)}...`)
    expect(markdown).not.toContain('a'.repeat(101))
    expect(markdown).toContain('Not Available')
  })

  it('keeps multi-line descriptions inside their table cell', () => {
    const markdown = render(
      reportOf(vulnerability({ Description: 'a\nb | c <!-- d' })),
    )

    expect(markdown).toContain('a b \\| c &lt;!-- d |')
  })

  it('lists misconfigurations and secrets without the secret value', () => {
    const markdown = render({
      Results: [
        {
          Target: 'Dockerfile',
          Misconfigurations: [
            { ID: 'DS002', Severity: 'HIGH', Title: 'Root user' },
            { ID: 'DS005', Severity: 'LOW', Status: 'PASS' },
          ],
          Secrets: [
            {
              RuleID: 'github-pat',
              Severity: 'CRITICAL',
              Title: 'GitHub token',
              StartLine: 3,
              Match: 'ghp_value',
            } as never,
          ],
        },
      ],
    })

    expect(markdown).toContain('DS002')
    expect(markdown).not.toContain('DS005')
    expect(markdown).toContain('| github-pat | GitHub token | 3 |')
    expect(markdown).not.toContain('ghp_value')
  })

  it('truncates oversized reports', () => {
    const many = Array.from({ length: 2000 }, (_, i) =>
      vulnerability({ VulnerabilityID: `CVE-${i}` }),
    )

    const markdown = render(reportOf(...many))

    expect(markdown.length).toBeLessThanOrEqual(60000)
    expect(markdown).toContain('This report was truncated')
  })
})

describe('generateFindingReport', () => {
  it('defuses mentions and HTML in advisory text', () => {
    const markdown = generateFindingReport(
      getFindings(
        reportOf(
          vulnerability({
            Description: 'ping @someone <!-- hidden',
            PkgName: '@babel/core',
            References: ['https://example.com/@v1'],
          }),
        ),
      ),
    )

    expect(markdown).not.toContain('<!--')
    expect(markdown).not.toContain('@someone')
    expect(markdown).not.toContain('@babel')
    expect(markdown).toContain('https://example.com/@v1')
  })

  it('describes a finding and every place it occurs', () => {
    const markdown = generateFindingReport(
      getFindings(
        reportOf(
          vulnerability({ CweIDs: ['CWE-79'], References: ['https://ref'] }),
          vulnerability({ PkgName: 'openssl' }),
        ),
      ),
    )

    expect(markdown).toContain('# 🟠 HIGH Severity')
    expect(markdown).toContain('## Vulnerability: CVE-2024-1234')
    expect(markdown).toContain('**CWE IDs:** CWE-79')
    expect(markdown).toContain('- https://ref')
    expect(markdown).toContain('busybox')
    expect(markdown).toContain('openssl')
  })
})
