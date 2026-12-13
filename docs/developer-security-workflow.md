# Developer security workflow

Warden supports full-report PR comparisons, pre-install inspection, Laravel authorization review, actionable Composer guidance, and native npm, pnpm, Bun and Yarn 4 audits. Existing audit JSON schemas and exit codes remain compatible.

## Compare a PR with its base

Generate and retain a complete report on the base branch:

```bash
php artisan warden:audit --format=json-v2.1 --output-file=base-warden.json
```

A finding exit of `1` does not make a scan incomplete. Exit `2` does, and incomplete reports cannot be comparison baselines.

Run the full head scan and compare it with the trusted base artifact:

```bash
php artisan warden:audit --compare-to=base-warden.json --only-new \
  --comparison-output=warden-comparison.json \
  --format=github --report=json-v2.1:warden.json --report=sarif:warden.sarif
```

The primary and additional reports still contain every active finding. `--only-new` changes the gate to introduced findings and increases in severity or blocking disposition. Advisory findings still do not block unless a rule override explicitly enforces them. Omit `--only-new` to compare while retaining the full gate. Scan failures always exit `2`, including with `--fail-on=never`.

The comparison artifact has its own `schema_version: "1.0.0"`, `kind: "warden-comparison"`, completion status, introduced/existing/resolved arrays, counts and gate mode. A failed comparison has an error status and never claims findings are resolved. Exact fingerprints identify occurrences; moved lines or files may be reported as resolved plus introduced rather than a rename. Fingerprint matching does not suppress an increased severity or newly enforced finding.

Both reports must use the same Warden version, profile, dependency scope and audit IDs, with internally consistent completed audits. Regenerate the base report with the same scanner after upgrading. Treat the base artifact as trusted CI input; a contributor-authored JSON file is not an authoritative baseline. The comparison input cannot share a path or hard link with any output.

Use `--comparison-version=2` for the [2.0.0 comparison schema](../resources/schemas/warden-comparison-2.0.0.json). This version distinguishes newly suppressed, reactivated and escalated findings. Both versions exclude newly suppressed findings from the resolved count. With `--only-new`, reactivated and escalated findings participate in the gate alongside new findings.

Newly generated GitHub workflows use version 2 comparisons and automatically retrieve the report from a completed push run in the same repository at the exact PR base commit. They use the introduced-finding gate for PRs when that artifact exists, preserve full reports, and retain the comparison artifact. With no completed base run, the full gate applies. Missing/corrupt artifacts and incompatible reports fail explicitly. Pushes, daily scheduled scans and manual runs retain the full gate, so unchanged dependencies are still checked for newly disclosed advisories. Existing workflows are preserved; review and regenerate Warden-owned files with `warden:init --ci=github --force` when ready. GitLab and other CI systems can pass their trusted base artifact using the same CLI options.

## Inspect before installing

Install Warden in a separate trusted scanner directory or Composer global installation, then run its executable against the uninstalled project:

```bash
warden preflight /path/to/project --format=json
warden preflight /path/to/project --base-ref=origin/main --format=json
```

The executable loads the scanner installation's dependencies, never the target project's autoloader, Laravel bootstrap, PHP configuration or Composer scripts. Running a scanner installed inside the target project's `vendor` directory does not provide this isolation: Composer may already load that installation's autoloaded files. Use a separate trusted installation for pre-install inspection.

Preflight highlights Composer scripts, plugin allowances, custom repositories, executable locked dependencies, unstable references, JavaScript lifecycle scripts and recorded install/build metadata. It does not install packages, run lifecycle scripts, query a registry or audit PHP source. It is an execution-surface inventory with explicitly partial coverage, not an all-clear security audit. Run the normal Warden audit afterwards.

Without a base, discovered surfaces are introduced. With a base, introduced/changed/existing/resolved surfaces remain in the report and only introduced or changed surfaces can gate. Default `--fail-on=high` gates proven insecure settings such as unrestricted plugins and unencrypted HTTP; ambiguous executable surfaces are lower-severity review guidance. An explicit lower threshold can gate them. `--scope=production|all` controls dependency scope. Unsupported, malformed, unreadable or oversized inputs and unavailable Git references return `2`. Preflight JSON uses its separate `warden.preflight.v1` schema identifier. Script bodies, credentials and repository query strings are not emitted.

## Review Laravel access boundaries

The `authorization` audit parses selected PHP source without executing route definitions. It uses the source audit's paths, exclusions and file limits. Parse/read/timeout failures make coverage incomplete.

Partial audit configuration retains the default source paths and exclusions. An explicit empty `source.php_paths` list disables PHP source discovery.

Configure explicit route requirements in `config/warden.php`:

```php
'audits' => [
    // Keep your other audit configuration.
    'authorization' => [
        'routes' => [
            'admin' => ['auth', 'can:admin'],
            'admin/*' => ['auth', 'can:admin'],
        ],
        'sensitive_actions' => ['store', 'update', 'destroy'],
        'sensitive_controllers' => ['*Controller'],
    ],
],
```

Statically identifiable protected routes missing the configured middleware are high-severity enforced findings. Dynamic route registrations or unresolved middleware use a separate advisory rule. Route groups, resource registrations and recognizable controller middleware contribute to analysis, but runtime middleware aliases and provider-added protection still require review.

Resource action filters and action-specific middleware additions/exclusions are applied in registration order. Static controller middleware counts only through Laravel's `HasMiddleware` contract; recognizable legacy `authorizeResource()` calls contribute their generated `can:` middleware. Computed filters, unknown exclusions and later mutations of assigned route variables remain advisory when effective protection cannot be established.

Static middleware methods with control flow remain unresolved instead of combining alternative return values. Later route and controller-option mutations follow registration bindings and aliases; Warden reports uncertainty rather than executing those mutations.

Other findings are advisory: sensitive controller actions without recognizable authorization, unfiltered request data passed to model write methods, and wildcard/default Sanctum token abilities. Authentication alone does not establish authorization. Middleware, policy calls and recognizable FormRequest authorization are considered where statically visible. A finding is a review request, not proof of an access-control vulnerability; receiver types and authorization implemented in custom services can remain unknown.

Every rule supports the existing `enforced`, `advisory`, or `off` overrides. Use fingerprints and reviewed expiring suppressions for individual exceptions. Evidence, locations and remediation describe what was observed and how to verify the boundary with application tests.

## Understand dependency upgrade paths

Composer advisories include the installed lockfile version, affected range, exact-name dependency chains, incoming constraints, and review/verification commands. This offline evidence is always available when the manifest and lockfile provide it.

Optionally enable registry candidate lookup:

```php
'audits' => [
    'composer' => ['upgrade_guidance' => true],
],
```

Warden uses read-only `composer show` with plugins/scripts disabled to obtain published versions. Up to three stable upgrades outside every reported affected range are presented as candidates, alongside explicit incoming constraint blockers. A candidate is not a guarantee that the full dependency solver, platform requirements or unreported advisories permit a safe installation. Aliases and virtual `replace`/`provide` resolution are explicitly uncertain. Private/unavailable registry data never conceals the original advisory, and Warden never performs an update. Review the suggested dry run and run application tests after an approved upgrade.

## Audit JavaScript dependencies

The existing audit ID remains `npm` for compatibility, including `--only=npm` and `--skip=npm`. It selects npm, pnpm, Bun or Yarn 4 using the lockfile and optional `package.json` `packageManager` field. npm shrinkwrap retains precedence over package-lock. Multiple package-manager lockfiles, contradictory declarations and missing selected lockfiles produce explicit errors.

Supported inputs include npm lockfile versions 2/3, pnpm YAML lockfile version 9, text `bun.lock` and Yarn 4 locks (version 8). Binary `bun.lockb` and classic Yarn locks return exit 2.

For npm and pnpm workspaces, Warden checks literal child paths and single-level patterns such as `packages/*` against lockfile membership and dependency declarations. Declare npm paths in `package.json` and pnpm paths under `packages` in `pnpm-workspace.yaml`. A stale child dependency declaration produces a finding. Missing pnpm importers, complex globs, nested workspaces, pnpm local links and catalog references require separate validation and produce incomplete coverage.

Run `warden:doctor` to check local tool versions. Newly generated GitHub and GitLab pipelines print the selected JavaScript CLI version. For npm advisories, `metadata.upgrade_package` and `metadata.upgrade_version` capture an explicit scanner suggestion when available. The suggested package may be a parent. Review `upgrade_major` and test compatibility. Native advisories can also include reported patched ranges or installed Yarn tree versions. Warden never installs these upgrades.

Yarn support uses [Yarn’s native npm audit](https://yarnpkg.com/cli/npm/audit). Warden verifies one root workspace with registry dependencies. Root peer dependencies, optional dependencies, resolutions, extra workspaces and project or ancestor Yarn configuration prevent verification. Treat these cases as incomplete scans.

Bun workspace audits currently return an incomplete error because production reachability cannot be verified; pnpm's native audit covers its lockfile's workspace graph. Install the matching native executable in CI and pin the intended version; Warden runs only its audit command, with explicit production/all filtering, and never installs JavaScript dependencies or enables automatic package-manager downloads. Native scope and hook-isolation tests cover pnpm 10.33.2 and 12.27.0, including conflicting local scope settings.

Bun 1.3.14 has two additional coverage limitations: it silently omits packages assigned to separate registries, and its production traversal conflates locked versions sharing a package name. Warden therefore returns incomplete before execution when registry coverage cannot be verified or a production lock contains duplicate package names. `--scope=all` remains available for duplicate-name layouts, subject to the other coverage checks. Non-registry dependencies and explicit package registry/tarball URLs are also unverified. Any project, ancestor, or user Bun TOML configuration currently makes coverage unverified because Warden does not include a TOML parser; scoped/redirected npm registry configuration is similarly rejected. These checks include HOME/XDG configuration and explicitly configured npm user/global files. They do not certify arbitrary executable wrappers or future native configuration-loading changes.

Native command failures, unsupported output, malformed reports and missing executables are incomplete scans, not clean results. Findings identify the actual lockfile and package manager. Supply-chain synchronization checks compare supported root declarations. Workspace layouts, catalogs, overrides and other resolver configurations that cannot be verified are reported as incomplete; a native vulnerability audit alone does not prove that every workspace manifest is synchronized. Inspect the reported limitation, run the package manager's frozen-lockfile validation separately, and use `--skip=supply-chain` only when your pipeline deliberately supplies that separate validation.

pnpm project hooks are explicitly disabled during audits. Project/ancestor configuration dependencies and configuration redirection that could cause automatic installation are rejected before starting pnpm. The package-manager executable and user/global configuration remain part of the trusted developer toolchain.
