<h1 align="center">
    <picture>
        <source media="(prefers-color-scheme: dark)" srcset="resources/brand/warden-logo-on-dark.svg">
        <img src="resources/brand/warden-logo-on-light.svg" width="326" alt="Warden">
    </picture>
</h1>

<p align="center">A deterministic security gate for Laravel CI and deployment pipelines.</p>

<p align="center">
    <a href="https://github.com/dgtlss/warden/actions"><img src="https://github.com/dgtlss/warden/actions/workflows/tests.yml/badge.svg" alt="Tests"></a>
    <a href="https://packagist.org/packages/dgtlss/warden"><img src="https://img.shields.io/packagist/v/dgtlss/warden?style=flat-square" alt="Latest Version on Packagist"></a>
    <a href="https://packagist.org/packages/dgtlss/warden"><img src="https://img.shields.io/packagist/dt/dgtlss/warden?style=flat-square" alt="Total Downloads"></a>
    <a href="https://packagist.org/packages/dgtlss/warden"><img src="https://img.shields.io/packagist/php-v/dgtlss/warden?style=flat-square" alt="PHP Version"></a>
    <a href="https://github.com/dgtlss/warden/blob/main/LICENSE"><img src="https://img.shields.io/github/license/dgtlss/warden?style=flat-square" alt="License"></a>
    <a href="https://github.com/sponsors/dgtlss"><img src="https://img.shields.io/github/sponsors/dgtlss?style=flat-square&label=Sponsor&logo=githubsponsors" alt="Sponsor Warden"></a>
</p>

## Introduction

[Read the Warden documentation](https://docs.wardenci.com/) · [CLI reference](https://docs.wardenci.com/commands/) · [Rule catalogue](https://docs.wardenci.com/rules/)

Warden audits locked production dependencies, supply-chain configuration, and high-confidence Laravel production settings without becoming part of the deployed application.

Warden is free, MIT-licensed and independently maintained. If it protects your pipelines, please consider [sponsoring its development](https://github.com/sponsors/dgtlss).

## Requirements

- PHP 8.3–8.5
- Laravel 12 or 13
- Composer 2
- The matching CLI for projects with a JavaScript lockfile (npm, pnpm, Bun or Yarn 4)

## Installation

Install Warden as a development dependency:

```bash
composer require --dev dgtlss/warden
```

Laravel discovers Warden automatically. If package discovery is disabled, register `Dgtlss\Warden\Providers\WardenServiceProvider::class` in your application's providers array.

## Usage

Run Warden **before** pruning development dependencies from the production artifact:

```bash
composer install --no-interaction
php artisan warden:audit --profile=production --scope=production
composer install --no-dev --no-interaction --optimize-autoloader
```

Initialize Warden safely and optionally generate a dedicated CI file:

```bash
php artisan warden:init --ci=github
# or: --ci=gitlab|both|none
```

`warden:init` never overwrites an existing `config/warden.php` or root GitLab pipeline. `--force` may replace only Warden-owned generated CI files. Publishing with `vendor:publish --tag=warden-config` remains available for manual setups.

### Review a scan

```bash
php artisan warden:doctor
php artisan warden:audit --format=html --output-file=warden.html
```

Open `warden.html` in your browser. The offline report opens the first recommended fix and puts gate failures first. Select a severity in the chart, switch on **Fails gate**, or press `/` to search by rule, file, package or fingerprint. **Print report** includes every finding, even when filters are active. Keep report artifacts outside the public web root.

![Sample Warden report showing a failed gate, severity breakdown, source locations and recommended fixes](docs/report.png)

For quick feedback, run `warden:audit --changed` or `warden:audit --staged`. These are partial source scans. See the [developer commands](docs/local-workflows.md) for rule explanations, route inventory, exception reviews, history, trends and custom rules.

### CI usage

For PR comparisons, pre-install inspection, authorization review, upgrade guidance and JavaScript package-manager support, see the [developer security workflow](docs/developer-security-workflow.md).

The default command uses the CI profile, audits production dependencies, reports every finding, and fails on low severity or higher:

```bash
php artisan warden:audit
```

Common examples:

```bash
# Gate only on high and critical findings while still reporting everything
php artisan warden:audit --fail-on=high

# Validate effective production configuration
php artisan warden:audit --profile=production

# Audit production and development dependencies
php artisan warden:audit --scope=all

# Select or skip audits
php artisan warden:audit --only=supply-chain,composer,laravel-config,platform,source
php artisan warden:audit --skip=npm,storage

# Produce CI artifacts
php artisan warden:audit --format=json --output-file=warden-report.json
php artisan warden:audit --format=sarif --output-file=warden.sarif
php artisan warden:audit --format=gitlab --output-file=gl-dependency-scanning-report.json
php artisan warden:audit --format=junit --output-file=warden-junit.xml
```

Machine formats never mix progress or diagnostic prose into stdout. Scanner failures are included in the report and exit with code `2`.

### Exit codes

| Code | Meaning |
|---|---|
| `0` | Every audit completed and no blocking finding met `--fail-on` |
| `1` | One or more blocking findings met `--fail-on` |
| `2` | Configuration, tool, timeout, malformed output, or audit execution failure |

### Profiles

| Profile | Behavior |
|---|---|
| `ci` | Default. Static repository and dependency checks without assuming a runtime `.env` exists |
| `production` | Adds effective Laravel configuration and deployment filesystem checks |
| `local` | Static checks suitable for a developer workstation |

CI environment variables do not disable production checks. Use `--profile=production` when the pipeline has loaded the intended deployment configuration.

### Policy presets

Choose a preset independently of the audit profile. The profile selects which checks run. The preset controls enforcement and the default failure threshold.

| `--preset` | Policy | Default threshold |
|---|---|---|
| `standard` | Existing rule defaults | Low |
| `strict` | Enforce all configurable built-in rules | Low |
| `api` | Also enforce selected token, middleware, CORS and rate limit checks | Low |
| `legacy` | Keep standard findings visible while gating high and critical issues | High |

```bash
php artisan warden:rules --preset=api --enforced
php artisan warden:audit --profile=production --preset=api
php artisan warden:audit --preset=legacy --fail-on=medium
```

The default is `standard`. Use `WARDEN_PRESET` with the bundled config or set `preset` in `config/warden.php`. An explicit `--preset` applies to one command. Individual `rule_overrides` and `--fail-on` take priority. Scan errors still return exit code 2. See [effective policy](docs/local-workflows.md#effective-policy) for the exact API rules.

### Built-in audits

- `supply-chain`: lockfile presence/synchronization, secure Composer repositories, plugin allow-listing, and JavaScript lockfile support
- `composer`: Composer advisories, malware, and abandoned production packages from `composer.lock`
- `npm`: native npm, pnpm, Bun or Yarn 4 advisories, auto-detected from the declared package manager and lockfile; npm shrinkwrap takes precedence over package-lock, and report locations identify the selected lockfile. The audit ID remains `npm` for compatibility.
- `laravel-config`: tracked `.env` detection and production application/session/tooling rules
- `platform`: offline PHP and Laravel support-window enforcement, including Composer's exact platform target
- `source`: parser-backed PHP taint analysis, Blade review, and redacted credential detection
- `authorization`: explicit protected-route middleware requirements, sensitive controller authorization, request mass assignment and broad token abilities, with advisory treatment of uncertain boundaries
- `storage`: production-only operational warnings; these do not fail the security gate

Deployment checks use Laravel's configured storage, bootstrap, and environment file paths, including custom environment filenames. Findings show paths relative to the application root when possible and absolute paths for external locations. The Git tracking check inspects the configured environment file only when it is inside the application repository.

Install the selected package manager in CI. Unsupported formats (including classic Yarn and binary Bun locks), missing tools and unverifiable workspace/resolver synchronization produce explicit incomplete-scan errors. Bun registry/configuration uncertainty and production locks with duplicate package names also return incomplete coverage. See the [coverage details](docs/developer-security-workflow.md#audit-javascript-dependencies).

### Source security model

Warden parses each selected PHP file once and distinguishes enforcement from review guidance:

- Blocking rules require a high-confidence condition such as request-controlled data reaching a command, raw output, outbound URL, redirect, deserializer, or filesystem sink. Other blocking rules cover interpolated raw SQL, disabled TLS verification, provider-format credentials, weak constant ciphers, and explicit CSRF middleware removal.
- Advisory rules highlight unescaped Blade output, forms without an obvious CSRF directive, mass-assignment disabling, debug calls, sensitive logging, weak contextual hashing/randomness, and secret-like literals.

Credentials are never copied into reports. Warden emits only the provider, location, and a redacted description; the secret contributes only a one-way hash to the stable fingerprint.

Default PHP scan paths are `app`, `bootstrap`, `config`, and `routes`; Blade templates are read from `resources/views`. File paths, exclusions, and the 1 MiB file limit are configurable under `warden.audits.source`. A selected file that cannot be read or parsed makes the scan incomplete and exits `2`. Credential discovery includes dotfiles matching the supported extensions, `.env.example`, and `.github` files. Configured exclusions and VCS-directory exclusions still apply; `.env` contents are never scanned. Every provider credential and distinct secret-like literal on a line is examined.

Unreadable directories also make the scan incomplete. Console and explicitly selected `json-v2.1` audit records expose `coverage.scanned`, `coverage.skipped`, and `coverage.errors`: scanned counts unique files for which all selected analysis passes ran (including parse attempts); skipped counts known eligible files rejected by size/readability or left unfinished at timeout. Excluded/unsupported files are outside this count. An unreadable directory can hide an unknown number of files, so incomplete-run counts are lower bounds, never a claim of full coverage.

Sanitization is sink-specific: HTML escaping only clears HTML-output taint; `escapeshellarg` only clears shell-argument taint. `escapeshellcmd`, `basename`, and `realpath` do not establish validation boundaries. Imported class aliases, typed Laravel Request parameters, and named arguments are recognized for existing rules. Name resolution preserves fingerprints for unchanged source, so existing fingerprint suppressions and baselines keep matching. Relative source paths such as `./app` and `app/.` select the same files as `app`. Analysis remains local and heuristic, not interprocedural or a proof that application input is safe.

### Rule policy

Every configurable rule has a stable ID and a built-in disposition. Override one without suppressing individual occurrences:

```php
'rule_overrides' => [
    'source.blade.unescaped-output' => 'enforced',
    'source.php.debug-call' => 'off',
],
```

Allowed values are `enforced`, `advisory`, and `off`. Unknown rule IDs and invalid values are configuration errors. Advisory findings remain visible in every report but do not affect exit `1`; suppressions and baselines still apply to them.

See the complete [rule catalogue](docs/rules.md) for stable IDs, default dispositions, and rationale.

### Supply-chain review window

Composer packages released within three days produce an advisory. A recent package becomes a blocking critical finding when it is a Composer plugin or registers `autoload.files`, because it can execute automatically. The window is offline, uses `composer.lock` timestamps, respects `--scope`, and is configurable with `warden.audits.supply_chain.minimum_release_age_days`.

### Reviewed suppressions

Suppressions are exact, documented, and expiring. Wildcards are not supported.

```php
'ignore_findings' => [
    [
        'id' => 'composer.advisory.ghsa-example',
        // Optional: paste the exact 64-character lowercase fingerprint from a report.
        // Omit the key entirely to suppress every occurrence of this rule.
        'reason' => 'Compensating control reviewed in SEC-123',
        'expires_at' => '2099-12-31',
    ],
],
```

An expired or malformed suppression is a configuration error and exits `2` before scanning. A supplied fingerprint must be a 64-character lowercase SHA-256 hash; `null`, `false`, arrays, numbers, empty strings, and malformed hashes are rejected rather than becoming rule-wide suppressions. Expiry must be an actual calendar date in `YYYY-MM-DD` format; it remains valid through the end of that day. Baselines always require a fingerprint.

### Baselines

Legacy applications can commit an explicit fingerprint baseline while continuing to fail on new findings:

```bash
php artisan warden:baseline \
  --reason="Existing findings tracked in SEC-123" \
  --expires=2099-12-31
```

This creates `warden-baseline.json`. Baseline generation refuses to write a file if any audit is incomplete. Use `warden:baseline --status` to review matches, `--check` to check exception health in CI and `--prune --dry-run` to preview cleanup. See [reviewed exceptions](docs/local-workflows.md#reviewed-exceptions).

### Reports

Warden supports:

- `console`: readable terminal report
- `markdown`: a concise pull request or merge request summary with gate status and change counts when a base report is available
- `html`: standalone interactive report with light and dark themes, grouped remediation and a print layout
- `json`: the unchanged 2.1-release JSON contract, with audits, blocking/advisory counts, findings, ignored findings, errors, and summary; validates against `resources/schemas/warden-report-2.0.0.json`
- `json-v2.1`: explicitly selected extended JSON with gate and per-audit coverage fields; validates against `resources/schemas/warden-report-2.1.0.json`
- `github`: GitHub Actions workflow annotations
- `gitlab`: GitLab dependency scanning report schema 15.2.4
- `sarif`: SARIF 2.1.0 for GitHub code scanning and compatible platforms
- `junit`: portable JUnit XML for Jenkins and other CI systems

Advisory findings render as notices in GitHub and skipped tests in JUnit. Blocking findings below `--fail-on` (including all findings with `never`) are also non-gating in these outputs. JUnit errors still represent incomplete scans. `json-v2.1` adds `gate.fail_on`, `gate.exit_code`, and `audits[].coverage` (null when unavailable); SARIF adds `runs[].properties.wardenGate` while preserving finding severity and disposition. Default `json`, `new JsonReporter()`, and direct `json_encode($report)` / `json_encode($auditResult)` preserve schema `2.0.0` without gate or coverage fields. Use `new JsonReporter(extended: true)` for schema `2.1.0`. Schema versions are independent of the package version. Programmatic reporters default to `low`; call `$report->withGate('high')` to choose another threshold.

`--output-file=-` writes to stdout. Relative file paths are resolved from the Laravel application root. Equivalent destinations (including dot segments, symlinks, and existing hard links) are rejected with exit `2` before scanning or writing any report; the error goes to stderr. Repeat `--report=format:path` to emit additional files from **one scan**, with the same timestamp, suppressions, and gate:

```bash
php artisan warden:audit --fail-on=high --format=github \
  --report=json-v2.1:warden.json --report=sarif:warden.sarif --report=junit:warden.xml --report=html:warden.html
```

### Share a review

```bash
php artisan warden:audit --redact --format=html --output-file=warden-share.html
php artisan warden:audit --compare-to=base.json --comparison-version=2 \
  --format=markdown --output-file=warden-summary.md
```

`--redact` applies to **every output from that invocation**, including additional reports and comparison files. It removes project paths, package details, custom identifiers, original fingerprints and free-form evidence. It preserves the gate result. Redacted JSON has its own schema and cannot serve as a comparison base. Keep full reports private. [Review sharing and CI behavior](docs/local-workflows.md#sharing-reports).

### CI integration

New GitHub and GitLab templates generate `warden-summary.md` alongside the full reports. GitHub displays it in the job summary. GitLab links the artifacts from the merge request. Neither posts comments. Add `--report=markdown:warden-summary.md` to an existing audit command to opt in.

New GitHub and GitLab configurations retain `warden.html` and explicitly select `json-v2.1` for `warden.json`. The GitHub summary reports an unavailable gate for legacy JSON instead of guessing an exit code. Generated GitHub workflows retain reports for 14 days, emit annotations, and write a concise job summary even after gate failure. SARIF upload is opt-in: after confirming code-scanning availability and policy, set repository variable `WARDEN_CODE_SCANNING=true` and add `security-events: write` to the generated job's permissions. Upload failure is non-gating; annotations and artifacts remain available. Fork PRs skip upload. Warden initialization does not change repository permissions, settings, or secrets.

Generated GitLab includes use the built-in `.pre` stage without replacing an existing `stages` list. Newly created root pipelines override Warden to the regular `test` stage so standalone pipelines run. Existing root pipelines remain untouched and must include `.gitlab/warden.yml`; a pipeline containing only `.pre`/`.post` jobs also needs a regular-stage job. The Composer Alpine image sets up JavaScript tools according to the lockfile. HTML, JUnit, SARIF, JSON and the GitLab report are retained even on gate failure.

### Notifications

Notifications are opt-in and never affect the audit exit code:

```bash
php artisan warden:audit --notify
```

To skip messages for completed scans when no active findings remain, use `--notify-on-finding` instead of `--notify` (or combine both flags):

```bash
php artisan warden:audit --fail-on=never --notify-on-finding --only=composer
```

To apply this filter to every `--notify` run, set `warden.notifications.only_on_findings` to `true` or `WARDEN_NOTIFY_ONLY_ON_FINDINGS=true`. The setting defaults to `false` and does not enable notifications by itself. The flag and configured filter combine with OR: `--notify` cannot override a finding-only preference, and suppressed findings do not count as active findings.

`warden.notifications.on_errors` controls incomplete reports. Missing or `null` (the default) respects existing finding-only preferences. Only the boolean `true` explicitly opts into additional error-only alerts; boolean `false` silences all incomplete reports, including those containing active findings. Existing published 2.1 configs need no new key and do not gain additional alerts.

Delivery requires `--notify` or `--notify-on-finding` **and** a configured channel in every case:

| Scan result | Finding-only filter | `on_errors` missing / `null` | `on_errors=true` | `on_errors=false` |
| --- | --- | --- | --- | --- |
| Completed, active findings | Either | Send | Send | Send |
| Completed, no active findings | Off | Send | Send | Send |
| Completed, no active findings | On | Skip | Skip | Skip |
| Incomplete, active findings | Either | Send | Send | Skip |
| Incomplete, no active findings | Off | Send | Send | Skip |
| Incomplete, no active findings | On | Skip | Send (explicit opt-in) | Skip |

Reports containing only ignored findings use the no-active-findings rows. To opt into error-only alerts, deliberately add `'on_errors' => true` to the `notifications` array of your published config. This does not enable notification delivery on its own.

Every delivered incomplete report explicitly describes the failure and never claims all-clear. Completed emails retain the existing `warden::mail.enhanced-report` view, including application overrides, recipients, and sender settings. Incomplete emails use explicit plain text because legacy findings-only templates cannot safely represent scan errors; suppress these with `on_errors=false` if that format is unsuitable. Built-in dispatch uses `ReportNotificationChannel::sendReport`; the legacy `NotificationChannel::send(array)` API remains available. Teams report payloads are limited to 28,000 encoded JSON bytes; long reports retain status and counts and mark truncation. Delivery filtering does not change reports or exit codes, including exit `2` for incomplete audits.

Configure any combination of:

```env
WARDEN_SLACK_WEBHOOK_URL=
WARDEN_DISCORD_WEBHOOK_URL=
WARDEN_TEAMS_WEBHOOK_URL=
WARDEN_EMAIL_RECIPIENTS=security@example.com
WARDEN_EMAIL_FROM=warden@example.com
```

Each channel is dispatched once. Delivery failures are written to stderr after the report is produced.

### Custom audits

Custom audits receive the immutable audit context and return a typed result:

```php
use Dgtlss\Warden\Contracts\CustomAudit;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;

final class PublicBucketAudit implements CustomAudit
{
    public function getName(): string { return 'public-bucket'; }
    public function getDescription(): string { return 'Checks the effective filesystem configuration.'; }
    public function shouldRun(AuditContext $context): bool { return $context->profile === 'production'; }

    public function run(AuditContext $context): AuditResult
    {
        $findings = config('filesystems.disks.s3.visibility') === 'public'
            ? [new Finding(
                id: 'custom.storage.public',
                source: $this->getName(),
                title: 'S3 disk is public',
                severity: Severity::High,
                description: 'The default S3 disk visibility is public.',
                remediation: 'Set the disk visibility to private.',
                path: 'config/filesystems.php',
            )]
            : [];

        return AuditResult::complete($this->getName(), $findings);
    }
}
```

Register the class in `config/warden.php` under `custom_audits`.

## Testing

```bash
composer install
composer test
composer phpstan
composer rector
composer validate --strict
```

## Changelog

Please see [the releases page](https://github.com/dgtlss/warden/releases) for a list of changes.

## Contributing

Please see [contributing.md](contributing.md) for contribution guidelines. Upgrading from Warden 1.x? Read [UPGRADE.md](UPGRADE.md) before changing the dependency constraint.

## Security Vulnerabilities

Please report security vulnerabilities privately using [GitHub Security Advisories](https://github.com/dgtlss/warden/security/advisories/new).

## Support Warden

Vulnerable dependencies and risky production settings are among the easiest ways for a Laravel application to be compromised, and Warden exists to catch them before they ship. It is free, MIT-licensed and independently maintained.

Sponsorship directly funds:

- **Maintenance**: keeping pace with new PHP and Laravel releases, Composer and npm changes, and CI platform updates
- **Advisory and rule coverage**: faster support for new advisory sources, supply-chain checks and source security rules
- **New features**: wider workspace support, more report formats, and better CI integrations

If Warden is part of your team's release process, [sponsoring on GitHub](https://github.com/sponsors/dgtlss) is the most direct way to keep it healthy. Company sponsors are very welcome. Starring the repository and reporting issues helps too.

## License

Warden is open-sourced software licensed under the [MIT license](LICENSE).
