# Contributing to trivy-reporter-action

Thank you for taking the time to contribute to trivy-reporter-action.

## Ways to contribute

- Report a bug or suggest a feature in the [issues](https://github.com/brpaz/trivy-reporter-action/issues). Search the existing ones first.
- Improve the documentation.
- Send a pull request. Open an issue before starting a large change.

Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## Getting started

This project uses [devenv](https://devenv.sh/), which defines the tools, runtimes and Git hooks in `devenv.nix` using [Nix](https://nixos.org/). Everyone gets the same versions, pinned in `devenv.lock`, without installing them one by one or changing what is already on the system. It is the recommended way to work on the project.

### Prerequisites

- [devenv](https://devenv.sh/getting-started/)
- [direnv](https://direnv.net/docs/installation.html), optional: loads the environment when you enter the folder

### Setup

```bash
git clone https://github.com/brpaz/trivy-reporter-action.git
cd trivy-reporter-action
direnv allow
```

The shell provides the tools, installs the dependencies and sets up the Git hooks. Without direnv, open it with `devenv shell`.

### Alternatives

If you cannot install devenv, use the dev container, which runs the same environment:

- [GitHub Codespaces](https://codespaces.new/brpaz/trivy-reporter-action)
- [DevPod](https://github.com/skevetter/devpod): `devpod up https://github.com/brpaz/trivy-reporter-action`

## Commands

| Command                           | Does                                  |
| --------------------------------- | ------------------------------------- |
| `pnpm build`                      | Bundles the action into `dist/`       |
| `pnpm lint`                       | Lints the code                        |
| `pnpm format:check`               | Checks the formatting                 |
| `pnpm typecheck`                  | Checks the types                      |
| `pnpm lint:fix` and `pnpm format` | Fix linting and formatting            |
| `pnpm test`                       | Runs the tests, reports in `reports/` |
| `pnpm lint:actions`               | Lints the GitHub Actions workflows    |

The action runs from `dist/`, so commit it with every source change. CI fails when it is stale.

Git hooks format and lint staged files and rebuild `dist/` on commit, check the commit message, and run the tests on push.

## Commit guidelines

This project uses the [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/) specification for commit messages. It keeps the history consistent and readable. A Git hook checks that each message follows this format:

```text
<type>(<optional scope>): <description>
```

| Type          | Use for                                                   |
| ------------- | --------------------------------------------------------- |
| `feat`        | A new feature                                             |
| `fix`         | A bug fix                                                 |
| `perf`        | A performance improvement                                 |
| `refactor`    | A code change that neither fixes a bug nor adds a feature |
| `docs`        | Documentation only                                        |
| `test`        | Tests only                                                |
| `build`, `ci` | The build or the CI workflows                             |
| `chore`       | Other maintenance                                         |

A breaking change is marked with `!`, as in `feat!: drop the old API`, or with a `BREAKING CHANGE:` footer. Each commit should contain a single change.

## Pull requests

External contributors fork the repository and open the pull request from a branch based on `main`. Pull request titles follow the same Conventional Commits format, and the description explains what changes and why.

Add at least one of these labels: `feature`, `enhancement`, `bug`, `docs`, `dependencies`, `security` or `chore`.

Before asking for a review:

- Tests cover the change and pass
- Input and output changes are in `action.yml` and `README.md`
- `dist/` is rebuilt

## Releases

A push to `main` updates the draft release, grouped by pull request label. Publishing the draft releases the version, updates the changelog and moves the major version tag.

## License

Contributions are licensed under the project's [MIT license](LICENSE).
