# Trivy Reporter Action

> A GitHub Action to manage [Trivy](https://trivy.dev/) security reports using GitHub Issues.

## Features

- Reports vulnerabilities, misconfigurations and secrets from Trivy JSON output. Secret values are never printed.
- One consolidated issue, or one issue per finding ID.
- Closes resolved issues and reopens them when findings return. An issue closed as "not planned" or "duplicate" stays closed: in `single` mode until new findings appear, in `per-cve` mode permanently.
- Comments only when the findings change, listing what is new and resolved.
- Filters by severity and fix availability, and can fail the job.
- Writes the report to the job summary, or comments on pull requests.

## Example Report

![Screenshot](./docs/assets/report_screenshot.png)

> [!TIP]
> To check an example of the generated report, see [this issue](https://github.com/brpaz/trivy-reporter-action/issues/1).

## Getting Started

This GitHub Action reads the JSON output from a Trivy vulnerability scan and creates or updates a GitHub Issue with the security report. It helps you keep track of vulnerabilities found in your projects directly within GitHub.

### Usage

To use this action, include it after running the Trivy vulnerability scanner in your GitHub Actions workflow. Below is an example workflow configuration:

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

## Contributing

All contributions are welcome!

Please read the [CONTRIBUTING.md](CONTRIBUTING.md) file for details on how to contribute.

## Contact

- 📧 **Email**: [oss@brunopaz.dev](mailto:oss@brunopaz.dev)
- 🐞 **Issues**: [GitHub Issues](https://github.com/brpaz/trivy-reporter-action/issues)
- 🖇️ **Source**: [https://github.com/brpaz/trivy-reporter-action}](https://github.com/brpaz/trivy-reporter-action)

## License

This project is licensed under the MIT License - see the [LICENSE](LICENSE) file for details.
