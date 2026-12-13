# Pre-install inspection

`warden preflight [path]` inventories dependency execution surfaces **before installing the inspected project**. It reads local manifests and lockfiles as data. It never loads the target's `vendor/autoload.php`, `bootstrap/app.php`, PHP configuration, Composer plugins, or package scripts. It makes no network requests and runs no installs or package-manager commands.

Install Warden in a **trusted, separate scanner directory** or a trusted global Composer installation. The executable loads its own installation's Composer autoloader, including any autoloaded files belonging to that trusted installation. A Composer bin proxy's `_composer_autoload_path` is supported. Running a scanner installed inside the untrusted project would trust that project's autoloader; use a separate installation for this workflow. Installing the scanner itself is outside the preflight boundary.

```sh
# Run the executable from the trusted scanner installation.
/opt/warden/bin/warden preflight /work/project
/opt/warden/bin/warden preflight /work/project --format=json
/opt/warden/bin/warden preflight /work/project --base-ref=origin/main --scope=all
/opt/warden/bin/warden preflight /work/project --fail-on=medium
```

The default scope is `production`. Composer `packages-dev` and npm packages marked `dev: true` are excluded. Root scripts, repositories and execution policies are always inspected, since they affect installation. `--scope=all` includes development package metadata. npm `devOptional` entries remain included because they can also be production optional dependencies. pnpm/Bun dependency reachability cannot be reliably inferred from their lifecycle metadata, so their explicit build flags are inventoried across all packages, even in production scope; the report states this limitation.

## Coverage

| Input | Static inspection |
| --- | --- |
| `composer.json` | Script names, custom repositories, disabled secure HTTP, allowed plugin patterns |
| `composer.lock` | Composer plugins, `autoload.files`, nonstable versions/mutable Git references, insecure source/dist transport |
| `package.json` | npm lifecycle script names, publish registry, Git dependencies, Bun/pnpm lifecycle execution policies |
| `.npmrc` | Root registry and scoped registry settings only; no interpolation or authentication values |
| `package-lock.json`, `npm-shrinkwrap.json` | Versions 1–3, explicit `hasInstallScript` metadata, package download locations; v1 lifecycle coverage is incomplete |
| `pnpm-lock.yaml` | Versions 6/9: explicit `requiresBuild`/`hasInstallScript` package/snapshot metadata |
| `pnpm-workspace.yaml` | Explicit dependency build allow/deny lists and unrestricted build policy |
| `bun.lock` | Text lock versions 0/1, JSON comments/trailing commas, explicit trusted dependencies and install-script metadata when present |
| `yarn.lock` | Yarn 4 lock version 8 structure and resolution fields only. The lock does not record install scripts. |

`bun.lockb` and older Yarn locks return exit 2. Invalid, unreadable, oversized, or symlinked input also returns exit 2. JSON/YAML input has a depth limit of 64; npm v1 traversal has a depth limit of 32. Files are limited to 5 MiB each. YAML aliases are rejected. Composer requires Symfony YAML 7.4.12+ or 8.0.12+ (including newer 8.x branches), which provide alias rejection and depth limits; the runtime capability check also fails closed. Unknown lockfile versions return exit 2. Missing locks are reported as coverage limitations. All supported files present are inspected, including both npm lockfiles if present.

This is **partial static metadata inspection**, not a vulnerability database audit, proof of provenance, malware detection, or a full security scan. It does not traverse workspaces, read installed dependency source, inspect package archives, resolve aliases, check lock freshness, verify integrity hashes, inspect global/user package-manager configuration, or infer undeclared lifecycle scripts. pnpm/Bun locks often omit lifecycle metadata; absence of a flag is not evidence that a package cannot execute code. Follow this with a full dependency/source audit in the appropriate trusted environment.

## Gate and comparison

The default `--fail-on=high` gates insecure HTTP/Git transport, disabled Composer secure HTTP, unrestricted Composer plugin selectors (including `*`, `**` and `*/*`), and an explicit unrestricted JavaScript build policy. Ordinary scripts, explicit plugin permissions, custom HTTPS repositories, plugin packages, autoloaded files and lifecycle metadata are advisory. These describe execution surfaces, not established vulnerabilities.

`--fail-on=low|medium|high|critical|never` selects the severity threshold, including advisory surfaces when explicitly lowered. Exit codes:

- **0**: Inspection completed and no surface met the selected gate.
- **1**: At least one introduced/changed surface met the selected gate.
- **2**: Invalid options/input, unsupported lockfile, or another operational failure; the inspection is incomplete. `--fail-on=never` does not suppress operational errors.

`--base-ref=<git-ref>` requires Git and a locally available commit in the target repository. References are verified with `git rev-parse --verify --end-of-options <ref>^{commit}`, then fixed filenames are read from that verified SHA with `git ls-tree`/`git show`. No checkout, worktree, shell, external diff, hook, fsmonitor, or package manager is used. Network protocols and lazy object fetching are disabled. Each Git command has a ten-second timeout and a 5 MiB output limit. A manifest absent at the base is expected when introducing a project. Failed commit/blob reads are operational errors. Nested project roots are supported.

Only introduced and changed surfaces can gate with a base reference. Existing and resolved surfaces remain in JSON, including their severity and default blocking classification, with `gating: false`. Hidden canonical fingerprints detect script-body and repository changes without printing their contents. Plugin-policy fingerprints include every allowed and denied selector in its original order, so removing a denial or reordering first-match rules is visible. Without a baseline, all current surfaces are classified as introduced.

## JSON contract

The separate `warden.preflight.v1` envelope contains `mode`, `status`, `scope`, `fail_on`, `comparison` (verified base commit and files present at the base, or null), `coverage`, `limitations`, `files`, `findings`, `errors` and `exit_code`. A finding has `rule`, `path`, `subject`, `title`, `severity`, `blocking`, `repository`, `status` (`introduced`, `changed`, `existing`, `resolved`) and `gating`. `blocking` records the default classification; `gating` records the actual result after the chosen threshold and baseline comparison.

Only script keys are printed, never command bodies. Repository URLs omit user information, query strings and fragments. Unstructured/private repository locations and invalid identifiers are redacted. `.npmrc` authentication values and parser/Git diagnostics are never echoed. Reports describe only fixed relative input paths and do not include target-directory or user-supplied reference text.
