# Warden developer commands

Run the commands below from your Laravel application. In the Warden repository, substitute `vendor/bin/testbench` for `php artisan`.

## Installation and policy

```bash
php artisan warden:doctor
php artisan warden:doctor --profile=production --scope=all
php artisan warden:rules --audit=source --enforced
php artisan warden:explain source.php.sql-dynamic-raw
php artisan warden:rules --markdown
```

Doctor lists the audits selected for a profile and dependency scope, including checks skipped by custom audit policies. It checks local tool versions, custom audit registration, rule and suppression settings, JavaScript lockfile selection and synchronization. It warns about expiring exceptions, missing settings in a published config and missing repository metadata. It does not query advisory databases. Run a complete audit for release decisions.

The [rule catalogue](rules.md) lists built-in static IDs, defaults and override support. Use `warden:rules` to see your effective policy, including custom rules. Dependency advisories also have dynamic IDs derived from scanner evidence.

## Effective policy

Use `--preset=standard|strict|api|legacy` with `warden:audit`, `warden:baseline`, `warden:rules`, `warden:explain` or `warden:doctor`. Try `php artisan warden:explain laravel.api.throttle --preset=api` to compare its default and effective disposition.

- **Standard** preserves Warden's default rule dispositions and low threshold.
- **Strict** promotes all configurable built-in advisory rules to enforced.
- **API** promotes `laravel.api.throttle`, `laravel.cors.wildcard-origin`, `laravel.sanctum.expiration`, `laravel.sanctum.stateful`, `laravel.passport.lifetime`, `source.laravel.authorization.broad-token-abilities`, `source.laravel.authorization.request-mass-assignment` and `source.laravel.authorization.route-middleware-unresolved`. Use the production profile to include deployment configuration checks.
- **Legacy** defaults to `--fail-on=high`. Lower severities still appear in reports. Use `--fail-on=medium` or `--fail-on=low` to tighten the gate over time.

The CLI preset overrides `warden.preset` for that run. Custom and fixed rules keep their original dispositions. Explicit rule overrides on configurable rules win, including `off`. The CLI threshold takes priority over every preset. Keep the same preset across comparisons to avoid counting policy changes as code changes. Full JSON 2.0 and 2.1 retain their existing fields, so they cannot detect a preset mismatch automatically.

## Local feedback

```bash
php artisan warden:audit --changed
php artisan warden:audit --staged
php artisan warden:audit --since=origin/main --format=json-v2.1
```

Choose one mode. `--changed` compares the worktree with HEAD. `--since` compares with the specified local commit or ref. Both include untracked files that Git does not ignore. `--staged` selects indexed changes and declines partially staged files because Warden reads the worktree. Deleted paths have no current source to inspect. Source paths, exclusions and file-size limits still apply.

These commands perform a **partial source scan**. They omit cross-file authorization analysis, dependency checks and deployment configuration. They support one console, HTML, Markdown or JSON output. Both JSON variants identify partial coverage with `schema_version` set to `warden.partial.v1`. Warden excludes these artifacts from comparisons and history. Keep full scans in CI.

## Route inventory

```bash
php artisan warden:routes
php artisan warden:routes --unprotected --format=json
```

Configure `warden.audits.authorization.public_routes` with intentional public patterns such as `['about', 'docs/*']`. The inventory records static route registrations, controller and route middleware evidence, source paths and line numbers. `--unprotected` selects review and unresolved rows. A route that lacks explicitly required middleware stays in review even if it has authentication or matches a public pattern. The console lists missing requirements. JSON also includes the detected middleware names without their arguments. The command exits 2 on analysis errors and otherwise exits 0. It is an inventory. Use `warden:audit --only=authorization` to enforce required middleware.

A positive authorization indicator means Warden found recognizable authorization middleware. Policies inside an action, runtime aliases, implicit route prefixes and provider registrations may affect effective access. Verify unresolved routes with application tests. Configure `api_patterns` for API paths as written in source. It defaults to `['api/*']`. Public inventory exceptions never cancel explicit middleware requirements.

## Reviewed exceptions

```bash
php artisan warden:baseline --reason="Migration work" --expires=2099-01-31 --owner=Platform --ticket=OPS-123
php artisan warden:baseline --status
php artisan warden:baseline --expiring=14
php artisan warden:baseline --check
php artisan warden:baseline --prune --dry-run
php artisan warden:baseline --prune
```

Choose a real review date for each project. Generation preserves existing review metadata for matching IDs and fingerprints. Regeneration stops with exit 2 if a matching exception has expired. Review the exception and remove it or explicitly update the review metadata before regenerating. `--owner` and `--ticket` are optional metadata for new entries.

Maintenance scans without applying the baseline. Supply the original profile, scope and selected audits. New baselines record audit IDs. Use an unfiltered scan to review or prune older baselines. To migrate an older filtered baseline, repeat its generation command. Warden requires every prior entry to match before writing a filtered migration. It preserves review dates and converts matching legacy source fingerprints to relative paths. A failed or incompatible scan leaves the file untouched. `--prune` removes unmatched entries and preserves the metadata on retained entries. Review a dry run before writing, especially after changing policy, scan paths or rule definitions. The counts describe matches under the current configuration.

`--check` exits 1 for unmatched baseline entries, upcoming expirations or unused configured suppressions. The default review window is 30 days. Matching expired entries or scan errors return 2. A suppression unused by a selected subset of audits may still apply to a different profile.

## Reports, comparisons and trends

```bash
mkdir -p storage/warden/history
php artisan warden:audit --format=html --output-file=storage/warden/report.html \
  --report="json-v2.1:storage/warden/history/$(date -u +%Y%m%dT%H%M%SZ).json"
php artisan warden:history
php artisan warden:trends --days=30 --format=json
```

Keep reports in a private directory. The first group opens automatically. Use **Expand all** to review every visible group. Select a severity beside the chart to filter findings, and select it again to clear that severity. Combine this with an audit or the **Fails gate** switch. Press `/` to search. A file or fingerprint match narrows a group to the matching occurrences. The other tabs show coverage, ignored findings and scan errors.

Use the theme button for a light background. The print button includes every section and finding, even when the view is filtered or a group is collapsed. No remote scripts, fonts or data are required.

Both history commands read an existing directory of completed Warden JSON reports, defaulting to `storage/warden/history`. Use `--directory` for another location. An invalid, incomplete or partial JSON file stops the command with exit 2. Trend reports require matching versions, audit IDs, scopes and profiles. The first row establishes the reference counts. Age measures continuous time observed in retained reports. Gaps and changes in policy can affect these numbers. The `new` count excludes reactivations and escalations. The `suppressed` count tracks active findings that became ignored, while `ignored_delta` measures the net change in ignored findings. A reactivated finding starts a new observation period. JSON trend rows include `age_days` by active fingerprint, per-audit findings and coverage. Only observations inside the selected time window contribute to age.

```bash
php artisan warden:audit --compare-to=base.json --only-new \
  --comparison-version=2 --comparison-output=changes.json
```

The default comparison contract remains 1.0.0. Both versions exclude newly suppressed occurrences from the resolved count. [Version 2.0.0](../resources/schemas/warden-comparison-2.0.0.json) separates suppressed, reactivated and escalated occurrences. `--only-new` gates introduced, reactivated and escalated findings according to severity and disposition. New GitHub workflows opt into v2. Existing full JSON schemas remain unchanged.

## Sharing reports

For a client review, write a separate report in a private directory and check it before forwarding it.

```bash
php artisan warden:audit --redact --format=html --output-file=storage/warden/share.html \
  --report=markdown:storage/warden/summary.md
```

Warden evaluates suppressions, comparisons and the gate before preparing the redacted copy. It keeps counts, severity, disposition, built-in audit names and public catalogue guidance. Scan times, coverage, profile and scope can remain visible. It withholds locations, package names, versions, references, metadata, error messages, original fingerprints, custom names and application-supplied text. HTML removes fingerprint controls. Formats requiring identifiers use report-local placeholders. Use original reports for code navigation and tracking.

All destinations follow `--redact`. Run a separate audit for private outputs. Notification flags are incompatible because delivery templates can include application details. Redaction covers Warden reports only. Review application logs, third-party output and artifact names separately.

Both redacted JSON formats use `warden.redacted.v1` with the gate and a partial-scan indicator. A redacted comparison uses `warden.redacted-comparison.v1` with counts only on success. Keep these out of history and comparison inputs.

### Pull request and merge request summaries

```bash
php artisan warden:audit --format=json-v2.1 --output-file=storage/warden/head.json \
  --compare-to=storage/warden/base.json --comparison-version=2 \
  --report=markdown:storage/warden/review.md
```

Markdown includes counts and fixed labels only. A blocking finding may fall below the threshold. The final line shows how many findings actually meet the gate criteria. Without a base, the summary shows current totals. With a base, version 2 separates new blocking and advisory findings, escalations, reactivations, suppressions and resolutions. Version 1 includes escalations and reactivations in the new counts. Use `--only-new` to limit the gate to new, escalated and reactivated findings.

New GitHub workflows use the trusted base report when available and append Markdown to the job summary. GitLab retains the Markdown with the other artifacts and exposes the artifact link on merge requests. To include a comparison on GitLab, supply `WARDEN_BASE_REPORT` as the path to a trusted full JSON report for the target commit. GitLab keeps its full gate. The summaries need no comment permissions. **The same artifact bundle also contains private reports.** Share the Markdown file individually.

## Laravel review hints

Production configuration checks review Sanctum expiry and wildcard stateful domains, Passport token lifetime policy, Horizon and Pulse dashboard middleware, Telescope recording and access, the default filesystem visibility, password broker settings and debug logging through the default channel and nested stacks. Passport and dashboard hints request a review where provider code may supply the effective policy. Password brokers with no throttle or an expiry outside 1–60 minutes receive a review hint.

Static checks review request data passed to Laravel logging calls, including `Log::withContext` and `Log::shareContext`. They also look for sensitive declared properties on queued jobs and Livewire components, common Livewire write actions without a visible authorization call, Filament panel providers without visible authentication middleware and API routes without visible throttling. Inheritance, provider code and custom abstractions can affect these results. The new checks default to advisory. Configure each by stable rule ID.

## Add a source rule

Register the class in `warden.source_rules`. Use a unique lowercase `custom.*` ID and the `source` audit. Rules receive name-resolved PHP parser nodes. Treat them as read-only. Avoid placing source literals or credentials in findings.

```php
use Dgtlss\Warden\Contracts\SourceRule;
use Dgtlss\Warden\ValueObjects\RuleDefinition;
use Dgtlss\Warden\ValueObjects\SourceContext;
use PhpParser\Node;

final class ReviewController implements SourceRule
{
    public function definition(): RuleDefinition
    {
        return new RuleDefinition(
            'custom.controller',
            'source',
            'Review controller conventions',
            'Check the controller against the project checklist.',
        );
    }

    public function inspect(Node $node, SourceContext $context): iterable
    {
        if ($node instanceof Node\Stmt\Class_ && str_ends_with($node->name?->toString() ?? '', 'Controller')) {
            yield $this->definition()->finding($context->path, $node->getStartLine());
        }
    }
}
```

Custom source rules share the standard suppression, baseline, reporting and override mechanisms. Use `CustomAudit` for checks that require an independent scan.

## Add a notification channel

Implement `Dgtlss\Warden\Contracts\ReportNotificationChannel`. Register a lazy factory in your application's service provider so Warden can isolate construction and delivery errors.

```php
$this->app->bind('acme.warden.factory', fn () => fn () => $this->app->make(MyChannel::class));
$this->app->tag('acme.warden.factory', 'warden.notification-factories');
```

Notification failures produce warnings. They leave the audit exit code unchanged.
