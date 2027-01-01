import { describe, it, expect } from 'vitest'
import {
  syncIssues,
  syncPullRequestComment,
  type SyncOptions,
} from './issue.js'
import { getFindings } from './trivy.js'
import { fakeGitHub, reportOf, vulnerability } from './testing/fakes.js'

const repo = { owner: 'o', repo: 'r' }
const options: SyncOptions = {
  mode: 'single',
  title: 'Security Report',
  labels: [],
  assignees: [],
}
const perCve: SyncOptions = { ...options, mode: 'per-cve' }

const findings = (...ids: string[]) =>
  getFindings(
    reportOf(...ids.map((id) => vulnerability({ VulnerabilityID: id }))),
  )

describe('single mode', () => {
  it('creates an issue once and updates it silently afterwards', async () => {
    const github = fakeGitHub()
    const withExtras = { ...options, labels: ['sec'], assignees: ['ana'] }

    await syncIssues(github.octokit, repo, findings('CVE-1'), withExtras)
    await syncIssues(github.octokit, repo, findings('CVE-1'), withExtras)

    expect(github.issues).toHaveLength(1)
    expect(github.issues[0]).toMatchObject({
      title: 'Security Report',
      labels: ['sec'],
      assignees: ['ana'],
    })
    expect(github.comments).toHaveLength(0)
  })

  it('comments with new and resolved findings when they change', async () => {
    const github = fakeGitHub()

    await syncIssues(github.octokit, repo, findings('CVE-1'), options)
    await syncIssues(github.octokit, repo, findings('CVE-2'), options)

    expect(github.comments).toHaveLength(1)
    expect(github.comments[0].body).toContain('**New (1):** `CVE-2`')
    expect(github.comments[0].body).toContain('**Resolved (1):** `CVE-1`')
  })

  it('closes the issue when clean and reopens it when findings return', async () => {
    const github = fakeGitHub()
    await syncIssues(github.octokit, repo, findings('CVE-1'), options)

    const clean = await syncIssues(github.octokit, repo, [], options)
    expect(clean.closed).toHaveLength(1)
    expect(github.issues[0].state).toBe('closed')

    await syncIssues(github.octokit, repo, findings('CVE-1'), options)
    expect(github.issues).toHaveLength(1)
    expect(github.issues[0].state).toBe('open')
    expect(github.comments.at(-1).body).toContain('Reopened')
  })

  it('reopens a dismissed issue when new findings appear', async () => {
    const github = fakeGitHub()
    await syncIssues(github.octokit, repo, findings('CVE-1'), options)
    Object.assign(github.issues[0], {
      state: 'closed',
      state_reason: 'not_planned',
    })

    const result = await syncIssues(
      github.octokit,
      repo,
      findings('CVE-2'),
      options,
    )

    expect(result.active).toHaveLength(1)
    expect(github.issues).toHaveLength(1)
    expect(github.issues[0].state).toBe('open')
  })

  it.each(['not_planned', 'duplicate'])(
    'stays closed as %s while nothing new appears',
    async (state_reason) => {
      const github = fakeGitHub()
      await syncIssues(
        github.octokit,
        repo,
        findings('CVE-1', 'CVE-2'),
        options,
      )
      Object.assign(github.issues[0], { state: 'closed', state_reason })

      const result = await syncIssues(
        github.octokit,
        repo,
        findings('CVE-1'),
        options,
      )

      expect(result.active).toEqual([])
      expect(result.dismissed).toHaveLength(1)
      expect(github.issues[0].state).toBe('closed')
    },
  )

  it('still reports changes on very large reports', async () => {
    const github = fakeGitHub()
    const many = Array.from({ length: 600 }, (_, i) => `CVE-2024-${10000 + i}`)

    await syncIssues(github.octokit, repo, findings(...many), options)
    await syncIssues(
      github.octokit,
      repo,
      findings(...many, 'CVE-NEW'),
      options,
    )

    expect(github.comments[0].body).toContain('`CVE-NEW`')
    expect(github.issues[0].body.length).toBeLessThanOrEqual(65536)
  })

  it('recognises issues of a token owner with hidden membership', async () => {
    const github = fakeGitHub()
    github.octokit.rest.users.getAuthenticated.mockResolvedValue({
      data: { login: 'ana' },
    })
    await syncIssues(github.octokit, repo, findings('CVE-1'), options)
    Object.assign(github.issues[0], {
      user: { type: 'User', login: 'ana' },
      author_association: 'NONE',
    })

    await syncIssues(github.octokit, repo, findings('CVE-1'), options)

    expect(github.issues).toHaveLength(1)
  })

  it('adopts a report created without a marker, whoever authored it', async () => {
    const github = fakeGitHub([
      {
        number: 1,
        title: 'Security Report',
        body: '*Powered by [Trivy](https://trivy.dev/)*',
        user: { type: 'User' },
        author_association: 'OWNER',
      },
    ])

    await syncIssues(github.octokit, repo, findings('CVE-1'), options)

    expect(github.issues).toHaveLength(1)
    expect(github.comments).toHaveLength(0)
  })

  it('adopts a truncated report that lost its footer', async () => {
    const github = fakeGitHub([
      {
        number: 1,
        title: 'Security Report',
        body: '# 🔒 Trivy Security Report\n\n| truncated',
      },
    ])

    await syncIssues(github.octokit, repo, findings('CVE-1'), options)

    expect(github.issues).toHaveLength(1)
  })

  it('ignores issues opened by outsiders or written by hand', async () => {
    const marker = '<!-- trivy-reporter:single:Security%20Report -->'
    const github = fakeGitHub([
      {
        number: 1,
        title: 'Security Report',
        body: marker,
        user: { type: 'User' },
        author_association: 'NONE',
      },
      { number: 2, title: 'Security Report', body: 'notes' },
    ])

    await syncIssues(github.octokit, repo, findings('CVE-1'), options)

    expect(github.octokit.rest.issues.create).toHaveBeenCalled()
    expect(github.octokit.rest.issues.update).not.toHaveBeenCalled()
  })

  it('does not create an issue when the lookup fails', async () => {
    const github = fakeGitHub()
    github.octokit.paginate.mockRejectedValue(new Error('boom'))

    await expect(
      syncIssues(github.octokit, repo, findings('CVE-1'), options),
    ).rejects.toThrow('boom')
    expect(github.octokit.rest.issues.create).not.toHaveBeenCalled()
  })
})

describe('per-cve mode', () => {
  it('opens one issue per ID and reuses it on the next run', async () => {
    const github = fakeGitHub()

    await syncIssues(github.octokit, repo, findings('CVE-1', 'CVE-2'), perCve)
    await syncIssues(github.octokit, repo, findings('CVE-1', 'CVE-2'), perCve)

    expect(github.issues.map((i) => i.title)).toEqual([
      '[Security] CVE-1: Test Vulnerability',
      '[Security] CVE-2: Test Vulnerability',
    ])
    expect(github.comments).toHaveLength(0)
  })

  it('closes resolved issues whatever the ID format', async () => {
    const github = fakeGitHub()
    await syncIssues(
      github.octokit,
      repo,
      findings('GHSA-9jrq-w75r-8gcw', 'CVE-1'),
      perCve,
    )

    const result = await syncIssues(
      github.octokit,
      repo,
      findings('CVE-1'),
      perCve,
    )

    expect(result.closed).toHaveLength(1)
    expect(github.issues[0].state).toBe('closed')
    expect(github.issues[1].state).toBe('open')
  })

  it('keeps scans with different titles apart', async () => {
    const github = fakeGitHub()
    const image = { ...perCve, title: 'Image' }
    const files = { ...perCve, title: 'Files' }

    await syncIssues(github.octokit, repo, findings('CVE-1'), image)
    const result = await syncIssues(
      github.octokit,
      repo,
      findings('CVE-2'),
      files,
    )

    expect(result.closed).toEqual([])
    expect(github.issues.map((i) => i.state)).toEqual(['open', 'open'])
  })

  it('leaves unrelated issues alone', async () => {
    const github = fakeGitHub([{ number: 1, title: '[Security] audit: todo' }])

    const result = await syncIssues(github.octokit, repo, [], perCve)

    expect(result.closed).toEqual([])
  })
})

describe('syncPullRequestComment', () => {
  it('keeps a single comment up to date', async () => {
    const github = fakeGitHub()
    const sync = (ids: string[]) =>
      syncPullRequestComment(
        github.octokit,
        repo,
        7,
        findings(...ids),
        'Security Report',
      )

    await sync(['CVE-1'])
    await sync([])

    expect(github.comments).toHaveLength(1)
    expect(github.comments[0].body).toContain('**📈 Total** | **0**')
  })

  it('stays quiet on a clean pull request', async () => {
    const github = fakeGitHub()

    await syncPullRequestComment(github.octokit, repo, 7, [], 'Security Report')

    expect(github.comments).toHaveLength(0)
  })
})
