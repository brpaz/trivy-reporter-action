import { vi } from 'vitest'
import type { TrivyReport, TrivyVulnerability } from '../trivy.js'

/* eslint-disable @typescript-eslint/no-explicit-any */

/** In-memory stand-in for the parts of the GitHub API the action uses */
export function fakeGitHub(seed: any[] = []) {
  const issues: any[] = seed.map((i) => ({
    state: 'open',
    body: '',
    user: { type: 'Bot' },
    html_url: `https://github.com/o/r/issues/${i.number}`,
    ...i,
  }))
  const comments: any[] = []

  const rest = {
    users: {
      // The workflow token is not allowed to call this
      getAuthenticated: vi.fn(async (): Promise<any> => {
        throw Object.assign(new Error('Resource not accessible'), {
          status: 403,
        })
      }),
    },
    issues: {
      // Copies, so later updates do not mutate what a caller already read
      listForRepo: vi.fn(async () => issues.map((i) => ({ ...i }))),
      listComments: vi.fn(async ({ issue_number }: any) =>
        comments.filter((c) => c.issue_number === issue_number),
      ),
      create: vi.fn(async (params: any) => {
        const number = issues.length + 100
        const issue = {
          ...params,
          number,
          state: 'open',
          user: { type: 'Bot' },
          html_url: `https://github.com/o/r/issues/${number}`,
        }
        issues.push(issue)
        return { data: issue }
      }),
      update: vi.fn(async ({ issue_number, ...params }: any) => {
        const issue = issues.find((i) => i.number === issue_number)
        Object.assign(issue, params)
        return { data: issue }
      }),
      createComment: vi.fn(async (params: any) => {
        const comment = {
          ...params,
          id: comments.length + 1,
          user: { type: 'Bot' },
          html_url: `https://github.com/o/r/c/${comments.length + 1}`,
        }
        comments.push(comment)
        return { data: comment }
      }),
      updateComment: vi.fn(async ({ comment_id, body }: any) => {
        const comment = comments.find((c) => c.id === comment_id)
        comment.body = body
        return { data: comment }
      }),
    },
  }

  // Like Octokit, paginate returns the items of every page
  const paginate = vi.fn(async (method: any, params: any) => method(params))

  return { octokit: { rest, paginate } as any, issues, comments }
}

export function vulnerability(
  overrides: Partial<TrivyVulnerability> = {},
): TrivyVulnerability {
  return {
    VulnerabilityID: 'CVE-2024-1234',
    PkgName: 'busybox',
    InstalledVersion: '1.0.0',
    FixedVersion: '1.0.1',
    Severity: 'HIGH',
    Title: 'Test Vulnerability',
    Description: 'Test description',
    References: [],
    ...overrides,
  }
}

export function reportOf(
  ...vulnerabilities: TrivyVulnerability[]
): TrivyReport {
  return {
    Results: [
      {
        Target: 'alpine:3.22.2',
        Class: 'os-pkgs',
        Type: 'alpine',
        Vulnerabilities: vulnerabilities,
      },
    ],
  }
}
