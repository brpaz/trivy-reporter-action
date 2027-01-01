import { describe, it, expect, vi, beforeEach } from 'vitest'
import * as fs from 'fs/promises'
import * as os from 'os'
import * as path from 'path'
import * as core from '@actions/core'
import * as github from '@actions/github'
import { run } from './main.js'
import { fakeGitHub, reportOf, vulnerability } from './testing/fakes.js'

vi.mock('@actions/core')
vi.mock('@actions/github', () => ({ getOctokit: vi.fn(), context: {} }))

const reportPath = path.join(os.tmpdir(), `trivy-${process.pid}.json`)

async function runWith(
  inputs: Record<string, string> = {},
  payload: object = {},
) {
  const values: Record<string, string> = {
    'report-path': reportPath,
    'issue-title': 'Security Report',
    'github-token': 'token',
    ...inputs,
  }
  vi.mocked(core.getInput).mockImplementation((name) => values[name] ?? '')
  vi.mocked(core.getBooleanInput).mockImplementation(
    (name) => values[name] === 'true',
  )
  Object.assign(github.context, { repo: { owner: 'o', repo: 'r' }, payload })
  await run()
}

describe('run', () => {
  let api: ReturnType<typeof fakeGitHub>

  beforeEach(async () => {
    vi.clearAllMocks()
    vi.stubEnv('GITHUB_STEP_SUMMARY', '')
    api = fakeGitHub()
    vi.mocked(github.getOctokit).mockReturnValue(api.octokit)
    await fs.writeFile(
      reportPath,
      JSON.stringify(
        reportOf(
          vulnerability({ VulnerabilityID: 'CVE-1', Severity: 'CRITICAL' }),
          vulnerability({
            VulnerabilityID: 'CVE-2',
            Severity: 'LOW',
            FixedVersion: '',
          }),
        ),
      ),
    )
  })

  it('creates the issue and sets outputs', async () => {
    await runWith({ labels: ' security , trivy , ' })

    expect(api.issues[0].labels).toEqual(['security', 'trivy'])
    expect(core.setOutput).toHaveBeenCalledWith(
      'issue-url',
      api.issues[0].html_url,
    )
    expect(core.setOutput).toHaveBeenCalledWith('total-count', 2)
    expect(core.setOutput).toHaveBeenCalledWith('critical-count', 1)
    expect(core.setFailed).not.toHaveBeenCalled()
  })

  it.each<Record<string, string>>([
    { 'severity-threshold': 'high' },
    { 'ignore-unfixed': 'true' },
  ])('filters findings with %o', async (inputs) => {
    await runWith(inputs)

    expect(api.issues[0].body).toContain('CVE-1')
    expect(api.issues[0].body).not.toContain('CVE-2')
  })

  it('fails after reporting when fail-on is reached', async () => {
    await runWith({ 'fail-on': 'CRITICAL' })

    expect(api.issues).toHaveLength(1)
    expect(core.setFailed).toHaveBeenCalledWith(
      '❌ 1 finding(s) at or above CRITICAL',
    )
  })

  it('rejects a mistyped severity', async () => {
    await runWith({ 'fail-on': 'CRITCAL' })

    expect(api.issues).toHaveLength(0)
    expect(core.setFailed).toHaveBeenCalledWith(
      expect.stringContaining("Invalid fail-on 'CRITCAL'"),
    )
  })

  it('warns on an invalid issue-mode and uses single', async () => {
    await runWith({ 'issue-mode': 'nope' })

    expect(core.warning).toHaveBeenCalledWith(
      expect.stringContaining("Invalid issue-mode 'nope'"),
    )
    expect(api.issues).toHaveLength(1)
  })

  it('comments on the pull request instead of touching issues', async () => {
    await runWith({ 'pr-comment': 'true' }, { pull_request: { number: 7 } })

    expect(api.issues).toHaveLength(0)
    expect(api.comments[0].issue_number).toBe(7)
  })

  it('warns instead of failing when a fork token cannot comment', async () => {
    api.octokit.rest.issues.createComment.mockRejectedValue(
      Object.assign(new Error('Resource not accessible'), { status: 403 }),
    )

    await runWith({ 'pr-comment': 'true' }, { pull_request: { number: 7 } })

    expect(core.warning).toHaveBeenCalled()
    expect(core.setFailed).not.toHaveBeenCalled()
  })

  it('reports an unreadable report as a failure', async () => {
    await runWith({ 'report-path': '/nonexistent' })

    expect(core.setFailed).toHaveBeenCalledWith(
      '❌ Action failed: Trivy report file not found: /nonexistent',
    )
  })
})
