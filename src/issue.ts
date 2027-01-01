import type { getOctokit } from '@actions/github'
import { gunzipSync, gzipSync } from 'zlib'
import {
  MAX_BODY_SIZE,
  generateFindingReport,
  generateMarkdownReport,
} from './report.js'
import type { Finding } from './trivy.js'

type Octokit = ReturnType<typeof getOctokit>

export type IssueMode = 'single' | 'per-cve'

export interface Repo {
  owner: string
  repo: string
}

export interface SyncOptions {
  mode: IssueMode
  title: string
  labels: string[]
  assignees: string[]
}

export interface IssueRef {
  number: number
  url: string
}

export interface SyncResult {
  active: IssueRef[]
  closed: IssueRef[]
  /** Left closed because someone dismissed them */
  dismissed: IssueRef[]
}

interface ExistingIssue {
  number: number
  html_url: string
  title: string
  body?: string | null
  state: string
  state_reason?: string | null
  pull_request?: unknown
  user?: Author | null
  author_association?: string
}

interface Author {
  type?: string
  login?: string
}

// GitHub issue title limit
const MAX_TITLE_LENGTH = 256
// Beyond this the key list is dropped, and with it the change comment
const MAX_KEYS_LENGTH = 30000
const MAX_LISTED_CHANGES = 100

const SINGLE_PREFIX = '<!-- trivy-reporter:single:'
const CVE_PREFIX = '<!-- trivy-reporter:cve:'
const KEYS_PATTERN = /<!-- trivy-reporter-keys:(\S*) -->/

const marker = (prefix: string, ...ids: string[]) =>
  `${prefix}${ids.map(encodeURIComponent).join(':')} -->`

// A personal access token can name its user; the workflow token cannot
async function tokenLogin(octokit: Octokit): Promise<string | undefined> {
  try {
    return (await octokit.rest.users.getAuthenticated()).data.login
  } catch {
    return undefined
  }
}

/**
 * Anyone can open an issue carrying a marker on a public repository, so only
 * bots, people attached to the repository and the token's user are trusted.
 */
function isTrusted(
  item: { user?: Author | null; author_association?: string },
  login: string | undefined,
): boolean {
  return (
    item.user?.type === 'Bot' ||
    (login !== undefined && item.user?.login === login) ||
    ['OWNER', 'MEMBER', 'COLLABORATOR'].includes(item.author_association ?? '')
  )
}

// Issues created without a marker are recognised by the report layout. The
// heading matters for truncated reports, which have no footer.
function isLegacyReport(body: string): boolean {
  return (
    /^# (🔒 Trivy Security Report|\S+ [A-Z]+ Severity)\n/u.test(body) ||
    (!body.startsWith('<!-- trivy-reporter') &&
      body.includes('[Trivy](https://trivy.dev/)'))
  )
}

// The title scopes the ID, so that separate scans do not touch each other
function cveId(issue: ExistingIssue, title: string): string | undefined {
  const body = issue.body ?? ''
  const scope = `${CVE_PREFIX}${encodeURIComponent(title)}:`
  if (body.startsWith(scope)) {
    return decodeURIComponent(body.slice(scope.length, body.indexOf(' -->')))
  }
  if (!isLegacyReport(body)) return undefined
  return /^\[Security\] (\S+):/.exec(issue.title)?.[1]
}

async function listIssues(
  octokit: Octokit,
  { owner, repo }: Repo,
): Promise<ExistingIssue[]> {
  const issues: ExistingIssue[] = await octokit.paginate(
    octokit.rest.issues.listForRepo,
    { owner, repo, state: 'all', per_page: 100 },
  )
  const login = await tokenLogin(octokit)
  return issues.filter((i) => !i.pull_request && isTrusted(i, login))
}

// An open issue wins over closed ones
function preferOpen(issues: ExistingIssue[]): ExistingIssue | undefined {
  return issues.find((i) => i.state === 'open') ?? issues[0]
}

// Compressed so that large reports still fit their key list in the body
function keysLine(keys: string[]): string {
  const encoded = gzipSync(JSON.stringify(keys)).toString('base64url')
  return encoded.length <= MAX_KEYS_LENGTH
    ? `<!-- trivy-reporter-keys:${encoded} -->\n`
    : ''
}

function previousKeys(body: string): Set<string> | undefined {
  const encoded = KEYS_PATTERN.exec(body)?.[1]
  if (!encoded) return undefined
  return new Set(
    JSON.parse(gunzipSync(Buffer.from(encoded, 'base64url')).toString()),
  )
}

function describeChanges(
  previous: Set<string> | undefined,
  keys: string[],
): string | undefined {
  if (!previous) return undefined

  const added = keys.filter((k) => !previous.has(k))
  const current = new Set(keys)
  const resolved = [...previous].filter((k) => !current.has(k))
  if (added.length === 0 && resolved.length === 0) return undefined

  const list = (heading: string, items: string[]) => {
    if (items.length === 0) return ''
    const listed = items
      .slice(0, MAX_LISTED_CHANGES)
      .map((i) => `\`${i.replace(/`/g, '')}\``)
      .join(', ')
    const rest = items.length - MAX_LISTED_CHANGES
    return `\n\n**${heading} (${items.length}):** ${listed}${rest > 0 ? ` and ${rest} more` : ''}`
  }

  return `🔄 Findings changed${list('New', added)}${list('Resolved', resolved)}`
}

const isDismissed = (issue: ExistingIssue) =>
  issue.state !== 'open' &&
  ['not_planned', 'duplicate'].includes(issue.state_reason ?? '')

const ref = (issue: ExistingIssue): IssueRef => ({
  number: issue.number,
  url: issue.html_url,
})

/**
 * Create the issue for a set of findings, or update and reopen it
 */
async function upsertIssue(
  octokit: Octokit,
  repo: Repo,
  existing: ExistingIssue | undefined,
  content: {
    title: string
    id: string
    keys: string[]
    render: (maxSize: number) => string
  },
  { labels, assignees }: SyncOptions,
): Promise<IssueRef> {
  const header = `${content.id}\n${keysLine(content.keys)}`
  const fields = {
    ...repo,
    title: content.title,
    body: header + content.render(MAX_BODY_SIZE - header.length),
    labels: labels.length > 0 ? labels : undefined,
    assignees: assignees.length > 0 ? assignees : undefined,
  }

  if (!existing) {
    const { data } = await octokit.rest.issues.create(fields)
    return { number: data.number, url: data.html_url }
  }

  await octokit.rest.issues.update({
    ...fields,
    issue_number: existing.number,
    state: 'open',
  })

  const changes = describeChanges(
    previousKeys(existing.body ?? ''),
    content.keys,
  )
  const comment =
    existing.state !== 'open'
      ? ['♻️ Reopened: findings were detected again.', changes]
          .filter(Boolean)
          .join('\n\n')
      : changes
  if (comment) {
    await octokit.rest.issues.createComment({
      ...repo,
      issue_number: existing.number,
      body: comment,
    })
  }

  return ref(existing)
}

async function closeIssue(
  octokit: Octokit,
  repo: Repo,
  issue: ExistingIssue,
  reason: string,
): Promise<IssueRef> {
  await octokit.rest.issues.createComment({
    ...repo,
    issue_number: issue.number,
    body: `✅ ${reason}`,
  })
  await octokit.rest.issues.update({
    ...repo,
    issue_number: issue.number,
    state: 'closed',
    state_reason: 'completed',
  })
  return ref(issue)
}

async function syncSingle(
  octokit: Octokit,
  repo: Repo,
  findings: Finding[],
  options: SyncOptions,
): Promise<SyncResult> {
  const id = marker(SINGLE_PREFIX, options.title)
  const existing = preferOpen(
    (await listIssues(octokit, repo)).filter((i) => {
      const body = i.body ?? ''
      return (
        body.startsWith(id) ||
        (i.title === options.title && isLegacyReport(body))
      )
    }),
  )

  const result: SyncResult = { active: [], closed: [], dismissed: [] }

  if (findings.length === 0) {
    if (existing?.state === 'open') {
      result.closed.push(
        await closeIssue(
          octokit,
          repo,
          existing,
          'No findings in the latest scan.',
        ),
      )
    }
    return result
  }

  const keys = [...new Set(findings.map((f) => f.id))]

  // Dismissing the report covers only what it listed at the time
  if (existing && isDismissed(existing)) {
    const listed = previousKeys(existing.body ?? '')
    if (listed && keys.every((k) => listed.has(k))) {
      result.dismissed.push(ref(existing))
      return result
    }
  }

  result.active.push(
    await upsertIssue(
      octokit,
      repo,
      existing,
      {
        title: options.title,
        id,
        keys,
        render: (maxSize) => generateMarkdownReport(findings, maxSize),
      },
      options,
    ),
  )
  return result
}

function findingTitle({ id, title, description }: Finding): string {
  const full = `[Security] ${id}: ${title || description || 'Security finding'}`
  return full.length <= MAX_TITLE_LENGTH
    ? full
    : `${full.slice(0, MAX_TITLE_LENGTH - 3)}...`
}

async function syncPerCve(
  octokit: Octokit,
  repo: Repo,
  findings: Finding[],
  options: SyncOptions,
): Promise<SyncResult> {
  const existing = Map.groupBy(await listIssues(octokit, repo), (issue) =>
    cveId(issue, options.title),
  )
  const current = Map.groupBy(findings, (f) => f.id)
  const result: SyncResult = { active: [], closed: [], dismissed: [] }

  for (const [vulnId, occurrences] of current) {
    const issue = preferOpen(existing.get(vulnId) ?? [])
    // One issue per ID, so dismissing it covers the ID wherever it shows up
    if (issue && isDismissed(issue)) {
      result.dismissed.push(ref(issue))
      continue
    }

    result.active.push(
      await upsertIssue(
        octokit,
        repo,
        issue,
        {
          title: findingTitle(occurrences[0]),
          id: marker(CVE_PREFIX, options.title, vulnId),
          keys: [
            ...new Set(
              occurrences.map((o) =>
                o.pkgName ? `${o.pkgName}@${o.installedVersion}` : o.target,
              ),
            ),
          ],
          render: (maxSize) => generateFindingReport(occurrences, maxSize),
        },
        options,
      ),
    )
  }

  for (const [vulnId, issues] of existing) {
    if (vulnId === undefined || current.has(vulnId)) continue
    for (const issue of issues.filter((i) => i.state === 'open')) {
      result.closed.push(
        await closeIssue(
          octokit,
          repo,
          issue,
          `${vulnId} is no longer reported by the latest scan.`,
        ),
      )
    }
  }

  return result
}

/**
 * Bring the repository issues in line with the findings
 */
export async function syncIssues(
  octokit: Octokit,
  repo: Repo,
  findings: Finding[],
  options: SyncOptions,
): Promise<SyncResult> {
  const sync = options.mode === 'per-cve' ? syncPerCve : syncSingle
  return sync(octokit, repo, findings, options)
}

/**
 * Keep one report comment per title on a pull request
 */
export async function syncPullRequestComment(
  octokit: Octokit,
  repo: Repo,
  pullNumber: number,
  findings: Finding[],
  title: string,
): Promise<string | undefined> {
  const id = marker('<!-- trivy-reporter:pr:', title)
  const comments = await octokit.paginate(octokit.rest.issues.listComments, {
    ...repo,
    issue_number: pullNumber,
    per_page: 100,
  })
  const login = await tokenLogin(octokit)
  const existing = comments.find(
    (c) => c.body?.startsWith(id) && isTrusted(c, login),
  )
  if (!existing && findings.length === 0) return undefined

  const body = `${id}\n${generateMarkdownReport(findings)}`
  const { data } = existing
    ? await octokit.rest.issues.updateComment({
        ...repo,
        comment_id: existing.id,
        body,
      })
    : await octokit.rest.issues.createComment({
        ...repo,
        issue_number: pullNumber,
        body,
      })
  return data.html_url
}
