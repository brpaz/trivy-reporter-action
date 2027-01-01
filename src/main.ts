import * as core from '@actions/core'
import { getOctokit, context } from '@actions/github'
import {
  SEVERITIES,
  countBySeverity,
  getFindings,
  meetsThreshold,
  parseTrivyReport,
  type Severity,
} from './trivy.js'
import { generateMarkdownReport } from './report.js'
import { syncIssues, syncPullRequestComment, type IssueMode } from './issue.js'

function listInput(name: string): string[] {
  return core
    .getInput(name)
    .split(',')
    .map((item) => item.trim())
    .filter(Boolean)
}

// A mistyped severity must not silently disable filtering or the failure gate
function severityInput(name: string): Severity | undefined {
  const value = core.getInput(name)
  if (!value) return undefined

  const severity = SEVERITIES.find((s) => s === value.toUpperCase())
  if (!severity) {
    throw new Error(
      `Invalid ${name} '${value}'. Expected one of: ${SEVERITIES.join(', ')}`,
    )
  }
  return severity
}

function issueModeInput(): IssueMode {
  const value = core.getInput('issue-mode')
  if (value === 'per-cve') return value
  if (value && value !== 'single') {
    core.warning(`Invalid issue-mode '${value}'. Using default 'single' mode.`)
  }
  return 'single'
}

/**
 * The main function for the action.
 * @returns {Promise<void>} Resolves when the action is complete.
 */
export async function run(): Promise<void> {
  try {
    const reportPath = core.getInput('report-path', { required: true })
    const title = core.getInput('issue-title', { required: true })
    const token = core.getInput('github-token', { required: true })
    const failOn = severityInput('fail-on')
    const filter = {
      severityThreshold: severityInput('severity-threshold') ?? 'UNKNOWN',
      ignoreUnfixed: core.getBooleanInput('ignore-unfixed'),
    }

    core.info(`📄 Parsing Trivy report from: ${reportPath}`)
    const findings = getFindings(await parseTrivyReport(reportPath), filter)

    const counts = countBySeverity(findings)
    core.setOutput('total-count', findings.length)
    for (const severity of SEVERITIES) {
      core.setOutput(`${severity.toLowerCase()}-count`, counts[severity])
    }

    if (process.env.GITHUB_STEP_SUMMARY) {
      await core.summary.addRaw(generateMarkdownReport(findings)).write()
    }

    const octokit = getOctokit(token)
    const pullNumber = context.payload.pull_request?.number

    if (core.getBooleanInput('pr-comment') && pullNumber) {
      // Issues track the repository state, which a pull request does not change
      try {
        const url = await syncPullRequestComment(
          octokit,
          context.repo,
          pullNumber,
          findings,
          title,
        )
        if (url) core.info(`💬 ${url}`)
      } catch (error) {
        if ((error as { status?: number }).status !== 403) throw error
        core.warning(
          'Could not comment on the pull request: the token cannot write to it. Tokens for pull requests from forks are read-only.',
        )
      }
    } else {
      const { active, closed, dismissed } = await syncIssues(
        octokit,
        context.repo,
        findings,
        {
          mode: issueModeInput(),
          title,
          labels: listInput('labels'),
          assignees: listInput('assignees'),
        },
      )

      if (active.length > 0) {
        core.setOutput('issue-url', active[0].url)
        core.info(`✅ Created or updated ${active.length} issue(s)`)
        for (const issue of active) {
          core.info(`   - Issue #${issue.number}: ${issue.url}`)
        }
      }
      for (const issue of dismissed) {
        core.info(`🙈 Issue #${issue.number} was dismissed: ${issue.url}`)
      }
      if (closed.length > 0) {
        core.info(`🔒 Closed ${closed.length} resolved issue(s)`)
      }
    }

    if (findings.length === 0) core.info('✅ No findings')

    const failing = failOn
      ? findings.filter((f) => meetsThreshold(f.severity, failOn)).length
      : 0
    if (failing > 0) {
      core.setFailed(`❌ ${failing} finding(s) at or above ${failOn}`)
    }
  } catch (error) {
    if (error instanceof Error) {
      core.setFailed(`❌ Action failed: ${error.message}`)
    } else {
      core.setFailed('❌ An unknown error occurred')
    }
  }
}
