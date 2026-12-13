# Warden rule catalogue

Run `php artisan warden:rules --markdown` to generate this table for your application. The table below uses the default configuration. Dependency scanners can also supply advisory-specific IDs at runtime.

Rules marked **Configurable** accept `enforced`, `advisory` or `off` in `warden.rule_overrides`. Enforced findings participate in the gate according to the severity threshold. Advisory findings appear in reports without changing the exit code. Use `php artisan warden:explain <rule-id>` for remediation advice.

| Rule | Audit | Severity | Default | Effective | Configurable | Purpose |
| --- | --- | --- | --- | --- | --- | --- |
| source.secrets.provider-credential | source | critical | enforced | enforced | yes | Recognizable provider credentials and private-key headers |
| source.secrets.suspicious-literal | source | medium | advisory | advisory | yes | Literal values assigned to secret-named keys or variables |
| source.php.sql-dynamic-raw | source | high | enforced | enforced | yes | Interpolation, concatenation, or dynamic formatting in Laravel raw SQL |
| source.php.command-tainted-input | source | critical | enforced | enforced | yes | Request input reaching shell execution functions |
| source.php.unsafe-deserialization | source | high | enforced | enforced | yes | Request input reaching unrestricted `unserialize()` |
| source.php.ssrf-tainted-url | source | high | enforced | enforced | yes | Request input selecting an HTTP client or cURL destination |
| source.php.path-traversal | source | high | enforced | enforced | yes | Request input reaching include, filesystem, or Storage paths |
| source.php.open-redirect | source | medium | enforced | enforced | yes | Request input selecting an external redirect or Location header |
| source.php.xss-tainted-output | source | high | enforced | enforced | yes | Request input reaching raw PHP output without recognized escaping |
| source.php.tls-verification-disabled | source | high | enforced | enforced | yes | Laravel, Guzzle, cURL, or stream TLS verification disabled |
| source.php.weak-cipher | source | high | enforced | enforced | yes | Deprecated or unsuitable constant cipher selection |
| source.laravel.csrf-disabled | source | critical | enforced | enforced | yes | Explicit removal of Laravel request-forgery middleware |
| source.blade.unescaped-output | source | medium | advisory | advisory | yes | Blade `{!! !!}` output requiring trust review |
| source.blade.form-missing-csrf | source | medium | advisory | advisory | yes | Mutable non-Livewire form without an obvious CSRF directive |
| source.laravel.mass-assignment-disabled | source | medium | advisory | advisory | yes | `$guarded = []` or global `Model::unguard()` |
| source.laravel.authorization.route-middleware | authorization | high | enforced | enforced | yes | Statically identifiable route missing explicitly configured required middleware |
| source.laravel.authorization.route-middleware-unresolved | authorization | medium | advisory | advisory | yes | Dynamic route or middleware configuration prevents verification of explicit requirements |
| source.laravel.authorization.sensitive-action | authorization | medium | advisory | advisory | yes | Sensitive controller action without statically recognized authorization |
| source.laravel.authorization.request-mass-assignment | authorization | medium | advisory | advisory | yes | Unfiltered request data reaches a create/update/fill operation requiring model review |
| source.laravel.authorization.broad-token-abilities | authorization | medium | advisory | advisory | yes | Token creation omits abilities or explicitly grants `*` |
| source.php.debug-call | source | low | advisory | advisory | yes | Debug/output functions left in application source |
| source.php.sensitive-log | source | medium | advisory | advisory | yes | Secret-named or request data referenced by logging code |
| source.php.weak-hash-context | source | medium | advisory | advisory | yes | MD5 or SHA-1 appearing in a security-named context |
| source.php.insecure-rng-context | source | medium | advisory | advisory | yes | Predictable randomness appearing in a security-named context |
| laravel.cors.wildcard-credentials | laravel-config | high | enforced | enforced | yes | Wildcard CORS combined with credentials |
| laravel.cors.wildcard-origin | laravel-config | low | advisory | advisory | yes | Wildcard CORS without credentials |
| laravel.debug-tool.telescope-enabled | laravel-config | high | enforced | enforced | yes | Telescope enabled in production |
| laravel.debug-tool.debugbar-enabled | laravel-config | high | enforced | enforced | yes | Laravel Debugbar enabled in production |
| laravel.debug-tool.clockwork-enabled | laravel-config | high | enforced | enforced | yes | Clockwork enabled in production |
| deployment.env.permissions | storage | medium | advisory | advisory | yes | World-readable or world-writable production `.env` |
| deployment.path.world-writable | storage | medium | advisory | advisory | yes | World-writable Laravel runtime path |
| platform.php.eol | platform | critical | enforced | enforced | yes | Unsupported PHP branch |
| platform.php.security-only | platform | low | advisory | advisory | yes | PHP in security-only or near-EOL support |
| platform.laravel.eol | platform | critical | enforced | enforced | yes | Unsupported Laravel major |
| platform.laravel.security-only | platform | low | advisory | advisory | yes | Laravel in security-only or near-EOL support |
| supply-chain.composer.recent-package | supply-chain | medium | advisory | advisory | yes | Package inside the configured release-age window |
| supply-chain.composer.recent-executable-package | supply-chain | critical | enforced | enforced | yes | Recent package using Composer plugins or `autoload.files` |
| supply-chain.composer.release-time-missing | supply-chain | low | advisory | advisory | yes | Package whose release age cannot be evaluated offline |
| laravel.sanctum.expiration | laravel-config | medium | advisory | advisory | yes | Sanctum has no global token lifetime |
| laravel.sanctum.stateful | laravel-config | medium | advisory | advisory | yes | Sanctum stateful domains include a wildcard |
| laravel.passport.lifetime | laravel-config | medium | advisory | advisory | yes | Passport token lifetime needs review |
| laravel.horizon.access | laravel-config | medium | advisory | advisory | yes | Horizon dashboard access needs review |
| laravel.telescope.access | laravel-config | medium | advisory | advisory | yes | Telescope recording and access need review |
| laravel.pulse.access | laravel-config | medium | advisory | advisory | yes | Pulse dashboard access needs review |
| laravel.livewire.property | source | medium | advisory | advisory | yes | Public Livewire property has a sensitive name |
| laravel.livewire.action | source | medium | advisory | advisory | yes | Livewire write action has no visible authorization call |
| laravel.filament.panel | source | medium | advisory | advisory | yes | Filament panel has no visible authentication middleware |
| laravel.filesystem.public | laravel-config | medium | advisory | advisory | yes | Default filesystem disk is public |
| laravel.password.reset | laravel-config | medium | advisory | advisory | yes | Password reset expiry or throttle needs review |
| laravel.queue.payload | source | medium | advisory | advisory | yes | Queued job has a sensitive property without visible encryption |
| laravel.logging.debug | laravel-config | medium | advisory | advisory | yes | Default production logging channel accepts debug messages |
| laravel.api.throttle | authorization | medium | advisory | advisory | yes | API route has no visible rate limit |
| laravel.env.tracked | laravel-config | critical | enforced | enforced | no | Environment file tracked by Git |
| laravel.debug.enabled | laravel-config | critical | enforced | enforced | no | Debug mode enabled |
| laravel.app-key.invalid | laravel-config | critical | enforced | enforced | no | Missing or invalid encryption key |
| laravel.url.insecure | laravel-config | high | enforced | enforced | no | Non-HTTPS application URL |
| laravel.session.secure | laravel-config | high | enforced | enforced | no | Session cookies allow HTTP |
| laravel.session.http-only | laravel-config | high | enforced | enforced | no | Session cookies accessible to JavaScript |
| laravel.session.same-site | laravel-config | medium | enforced | enforced | no | Missing or invalid SameSite policy |
| deployment.storage.not-writable | storage | low | advisory | advisory | no | Unwritable runtime directory |
| supply-chain.composer-lock.missing | supply-chain | high | enforced | enforced | no | Missing Composer lockfile |
| supply-chain.composer-lock.stale | supply-chain | high | enforced | enforced | no | Stale Composer lockfile |
| supply-chain.javascript-lock.missing | supply-chain | high | enforced | enforced | no | Missing JavaScript lockfile |
| supply-chain.javascript-lock.stale | supply-chain | high | enforced | enforced | no | Stale JavaScript lockfile |
| supply-chain.composer.insecure-http | supply-chain | high | enforced | enforced | no | Secure HTTP disabled |
| supply-chain.composer.plugins.unrestricted | supply-chain | high | enforced | enforced | no | Unrestricted plugins |
| supply-chain.composer.repository.insecure | supply-chain | high | enforced | enforced | no | Insecure Composer repository |
| composer.abandoned | composer | medium | enforced | enforced | no | Abandoned package |
| composer.malware | composer | critical | enforced | enforced | no | Malicious package report |

## Suspicious literals

The suspicious-literal rule keeps ambiguous values advisory, including alphabetic passwords, passphrases, and credentials containing punctuation. It excludes literal values in inline request validation arrays (`validate`, `validateWithBag`, `Validator::make`, and `validator`), arrays returned by the `rules` method of a class directly extending `FormRequest`, and returned translation arrays under `lang/` or `resources/lang/`. These exclusions use PHP syntax and source context rather than guessing whether a value looks random. Provider-format credentials are still reported in these contexts. Wildcard field names such as `%_access_token` are not treated as secret identifiers. Unrecognised contexts remain advisory findings.
