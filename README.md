<div align="center">

# trivy-reporter-action

[![CI](https://img.shields.io/github/actions/workflow/status/brpaz/trivy-reporter-action/ci.yml?branch=main&label=CI&logo=github&style=for-the-badge)](https://github.com/brpaz/trivy-reporter-action/actions/workflows/ci.yml)
[![License](https://img.shields.io/github/license/brpaz/trivy-reporter-action?style=for-the-badge)](./LICENSE)
[![Release](https://img.shields.io/github/v/release/brpaz/trivy-reporter-action?style=for-the-badge)](https://github.com/brpaz/trivy-reporter-action/releases/latest)

</div>

> A GitHub Action to manage [Trivy](https://trivy.dev/) security reports using GitHub Issues.

## ✨ Features

- Reports vulnerabilities, misconfigurations and secrets from Trivy JSON output. Secret values are never printed.
- One consolidated issue, or one issue per finding ID.
- Closes resolved issues and reopens them when findings return. An issue closed as "not planned" or "duplicate" stays closed: in `single` mode until new findings appear, in `per-cve` mode permanently.
- Comments only when the findings change, listing what is new and resolved.
- Filters by severity and fix availability, and can fail the job.
- Writes the report to the job summary, or comments on pull requests.

## 📸 Example report

![Screenshot](./docs/assets/report_screenshot.png)

> [!TIP]
> To check an example of the generated report, see [this issue](https://github.com/brpaz/trivy-reporter-action/issues/1).

## 🚀 Getting started

Run the action after the Trivy scan:

```yaml
name: 'Test'
on:
  push:
    branches:
      - main
jobs:
  trivy-scan:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      issues: write
    steps:
      - name: Checkout repository
        uses: actions/checkout@v7

      - name: Run Trivy vulnerability scanner
        uses: aquasecurity/trivy-action@v0.36.0
        with:
          image-ref: 'docker.io/my-organization/my-app:${{ github.sha }}'
          format: 'json'
          output: 'trivy-results.json'
          # Add misconfig to scan configuration files with scan-type: 'fs'
          scanners: 'vuln,secret'

      - name: Generate Trivy report
        uses: brpaz/trivy-reporter-action@v0
        if: ${{ !cancelled() }}
        with:
          report-path: 'trivy-results.json'
          issue-title: 'Security Report - Trivy Vulnerability Scan'
          github-token: ${{ secrets.GITHUB_TOKEN }}
          labels: 'security,trivy'
```

## Usage

### Inputs

| Input                | Description                                                                                                                   | Default                 |
| -------------------- | ----------------------------------------------------------------------------------------------------------------------------- | ----------------------- |
| `report-path`        | Path to the Trivy JSON report                                                                                                 | `trivy-report.json`     |
| `github-token`       | Token with permission to write issues (required)                                                                              |                         |
| `issue-title`        | Issue title in `single` mode. Also identifies the pull request comment, and separates the `per-cve` issues of different scans | `Trivy Security Report` |
| `issue-mode`         | `single` or `per-cve`                                                                                                         | `single`                |
| `labels`             | Comma-separated labels                                                                                                        |                         |
| `assignees`          | Comma-separated users                                                                                                         |                         |
| `severity-threshold` | Lowest severity to report                                                                                                     | `UNKNOWN`               |
| `ignore-unfixed`     | Ignore vulnerabilities without a fix                                                                                          | `false`                 |
| `fail-on`            | Fail the step on reported findings of this severity or higher                                                                 |                         |
| `pr-comment`         | On pull request events, comment instead of managing issues                                                                    | `false`                 |

### Outputs

| Output                                                                       | Description                               |
| ---------------------------------------------------------------------------- | ----------------------------------------- |
| `issue-url`                                                                  | URL of the first created or updated issue |
| `total-count`                                                                | Number of reported findings               |
| `critical-count`, `high-count`, `medium-count`, `low-count`, `unknown-count` | Findings per severity                     |

### Pull request comments

Set `pr-comment: true` and grant `pull-requests: write`. Pull requests from forks get a read-only token, so the action logs a warning instead of commenting.

## 🤝 Contributing

All contributions are welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities as described in [SECURITY.md](SECURITY.md).

## 🫶 Support

If this project is useful to you, you can help by:

- Giving it a ⭐ on GitHub
- [Reporting bugs and suggesting features](https://github.com/brpaz/trivy-reporter-action/issues)
- [Contributing a pull request](CONTRIBUTING.md)
- Sponsoring its development

<div align="center">

[![Sponsor on GitHub](https://img.shields.io/badge/Sponsor-db61a2?style=for-the-badge&logo=githubsponsors&logoColor=white)](https://github.com/sponsors/brpaz)
[![Buy Me A Coffee](https://img.shields.io/badge/Buy_Me_A_Coffee-ffdd00?style=for-the-badge&logo=buymeacoffee&logoColor=black)](https://www.buymeacoffee.com/Z1Bu6asGV)

</div>

## 📃 License

This project is licensed under the MIT license - see the [LICENSE](LICENSE) file for details.

## 📩 Contact

- **Email:** [oss@brunopaz.dev](mailto:oss@brunopaz.dev)
- **Issues:** [GitHub Issues](https://github.com/brpaz/trivy-reporter-action/issues)
- **Source:** [https://github.com/brpaz/trivy-reporter-action](https://github.com/brpaz/trivy-reporter-action)
