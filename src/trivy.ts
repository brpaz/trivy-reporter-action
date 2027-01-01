import * as fs from 'fs/promises'

export interface TrivyReport {
  Results: TrivyResult[]
}

export interface TrivyResult {
  Target: string
  Class?: string
  Type?: string
  Vulnerabilities?: TrivyVulnerability[]
  Misconfigurations?: TrivyMisconfiguration[]
  Secrets?: TrivySecret[]
}

export interface TrivyVulnerability {
  VulnerabilityID: string
  PkgName: string
  InstalledVersion: string
  FixedVersion?: string
  Severity: string
  Title?: string
  Description?: string
  References?: string[]
  PrimaryURL?: string
  CweIDs?: string[]
  PublishedDate?: string
  LastModifiedDate?: string
}

export interface TrivyMisconfiguration {
  ID: string
  Severity: string
  Status?: string
  Title?: string
  Description?: string
  Message?: string
  Resolution?: string
  References?: string[]
  PrimaryURL?: string
}

// Match and Code are deliberately absent: they can contain the secret itself.
export interface TrivySecret {
  RuleID: string
  Severity: string
  Title?: string
  StartLine?: number
}

// Ordered from most to least severe
export const SEVERITIES = [
  'CRITICAL',
  'HIGH',
  'MEDIUM',
  'LOW',
  'UNKNOWN',
] as const

export type Severity = (typeof SEVERITIES)[number]

export interface Finding {
  kind: 'vulnerability' | 'misconfiguration' | 'secret'
  id: string
  severity: Severity
  title: string
  description: string
  target: string
  type: string
  class: string
  references: string[]
  primaryUrl?: string
  cweIds?: string[]
  publishedDate?: string
  lastModifiedDate?: string
  pkgName?: string
  installedVersion?: string
  fixedVersion?: string
  resolution?: string
  line?: number
}

export interface FindingFilter {
  severityThreshold: Severity
  ignoreUnfixed: boolean
}

export function toSeverity(value: string | undefined): Severity {
  const upper = value?.toUpperCase()
  return SEVERITIES.find((s) => s === upper) ?? 'UNKNOWN'
}

export function meetsThreshold(
  severity: Severity,
  threshold: Severity,
): boolean {
  return SEVERITIES.indexOf(severity) <= SEVERITIES.indexOf(threshold)
}

export function countBySeverity(findings: Finding[]): Record<Severity, number> {
  const counts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, UNKNOWN: 0 }
  for (const finding of findings) counts[finding.severity]++
  return counts
}

/**
 * Flatten a report into the findings that pass the filter
 */
export function getFindings(
  report: TrivyReport,
  {
    severityThreshold = 'UNKNOWN',
    ignoreUnfixed = false,
  }: Partial<FindingFilter> = {},
): Finding[] {
  const findings = report.Results.flatMap((result): Finding[] => {
    const location = {
      target: result.Target,
      type: result.Type ?? '',
      class: result.Class ?? '',
    }

    const vulnerabilities = (result.Vulnerabilities ?? [])
      .filter((v) => !ignoreUnfixed || v.FixedVersion)
      .map((v): Finding => ({
        ...location,
        kind: 'vulnerability',
        id: v.VulnerabilityID,
        severity: toSeverity(v.Severity),
        title: v.Title ?? '',
        description: v.Description ?? '',
        references: v.References ?? [],
        primaryUrl: v.PrimaryURL,
        cweIds: v.CweIDs,
        publishedDate: v.PublishedDate,
        lastModifiedDate: v.LastModifiedDate,
        pkgName: v.PkgName,
        installedVersion: v.InstalledVersion,
        fixedVersion: v.FixedVersion,
      }))

    const misconfigurations = (result.Misconfigurations ?? [])
      .filter((m) => !m.Status || m.Status === 'FAIL')
      .map((m): Finding => ({
        ...location,
        kind: 'misconfiguration',
        id: m.ID,
        severity: toSeverity(m.Severity),
        title: m.Title ?? '',
        description: m.Message ?? m.Description ?? '',
        references: m.References ?? [],
        primaryUrl: m.PrimaryURL,
        resolution: m.Resolution,
      }))

    const secrets = (result.Secrets ?? []).map((s): Finding => ({
      ...location,
      kind: 'secret',
      id: s.RuleID,
      severity: toSeverity(s.Severity),
      title: s.Title ?? '',
      description: s.Title ?? '',
      references: [],
      line: s.StartLine,
    }))

    return [...vulnerabilities, ...misconfigurations, ...secrets]
  })

  return findings.filter((f) => meetsThreshold(f.severity, severityThreshold))
}

/**
 * This function is responsible for parsing the Trivy report and return a structure with it´s output.
 */
export async function parseTrivyReport(
  reportPath: string,
): Promise<TrivyReport> {
  try {
    const report = JSON.parse(await fs.readFile(reportPath, 'utf-8'))

    // Trivy omits Results when a scan finds no targets
    if (!report.Results) {
      if (!report.SchemaVersion) {
        throw new Error('Invalid Trivy report: missing Results field')
      }
      return { ...report, Results: [] }
    }

    if (!Array.isArray(report.Results)) {
      throw new Error('Invalid Trivy report: Results must be an array')
    }

    return report
  } catch (error) {
    if (error instanceof Error) {
      let message = `Failed to parse Trivy report: ${error.message}`
      if ('code' in error && error.code === 'ENOENT') {
        message = `Trivy report file not found: ${reportPath}`
      } else if (error.name === 'SyntaxError') {
        message = `Invalid JSON in Trivy report file: ${reportPath}`
      }
      throw new Error(message, { cause: error })
    }
    throw error
  }
}
