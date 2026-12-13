<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Enums\RuleDisposition;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\ValueObjects\RuleDefinition;

final class RuleCatalogue
{
    /** @return array<string, RuleDefinition> */
    public static function builtIn(): array
    {
        static $rules;
        return $rules ??= array_column([
            new RuleDefinition('source.secrets.provider-credential', 'source', 'Recognizable provider credentials and private-key headers', 'Rotate the credential, remove it from source and use a secret store.', Severity::Critical, RuleDisposition::Enforced),
            new RuleDefinition('source.secrets.suspicious-literal', 'source', 'Literal values assigned to secret-named keys or variables', 'Confirm the literal is test data or move it to a secret store.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.php.sql-dynamic-raw', 'source', 'Interpolation, concatenation, or dynamic formatting in Laravel raw SQL', 'Use parameter bindings for values in SQL expressions.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.php.command-tainted-input', 'source', 'Request input reaching shell execution functions', 'Use a fixed executable and pass validated arguments separately.', Severity::Critical, RuleDisposition::Enforced),
            new RuleDefinition('source.php.unsafe-deserialization', 'source', 'Request input reaching unrestricted `unserialize()`', 'Decode structured data with a non-executable format.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.php.ssrf-tainted-url', 'source', 'Request input selecting an HTTP client or cURL destination', 'Restrict destination hosts and protocols to those the application needs.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.php.path-traversal', 'source', 'Request input reaching include, filesystem, or Storage paths', 'Resolve paths under an allowed directory and verify containment.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.php.open-redirect', 'source', 'Request input selecting an external redirect or Location header', 'Allow only trusted redirect destinations.', Severity::Medium, RuleDisposition::Enforced),
            new RuleDefinition('source.php.xss-tainted-output', 'source', 'Request input reaching raw PHP output without recognized escaping', 'Escape HTML output before rendering.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.php.tls-verification-disabled', 'source', 'Laravel, Guzzle, cURL, or stream TLS verification disabled', 'Restore certificate verification and configure trusted authorities.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.php.weak-cipher', 'source', 'Deprecated or unsuitable constant cipher selection', 'Use a supported authenticated cipher.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.laravel.csrf-disabled', 'source', 'Explicit removal of Laravel request-forgery middleware', 'Review the exemption and restore middleware for browser requests.', Severity::Critical, RuleDisposition::Enforced),
            new RuleDefinition('source.blade.unescaped-output', 'source', 'Blade `{!! !!}` output requiring trust review', 'Use escaped Blade output or sanitize trusted HTML.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.blade.form-missing-csrf', 'source', 'Mutable non-Livewire form without an obvious CSRF directive', 'Add @csrf to state-changing forms.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.laravel.mass-assignment-disabled', 'source', '`$guarded = []` or global `Model::unguard()`', 'Declare assignable model fields explicitly.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.laravel.authorization.route-middleware', 'authorization', 'Statically identifiable route missing explicitly configured required middleware', 'Apply the required middleware and test denied requests.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('source.laravel.authorization.route-middleware-unresolved', 'authorization', 'Dynamic route or middleware configuration prevents verification of explicit requirements', 'Verify the effective route middleware in an application test.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.laravel.authorization.sensitive-action', 'authorization', 'Sensitive controller action without statically recognized authorization', 'Check for an explicit policy or Gate decision.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.laravel.authorization.request-mass-assignment', 'authorization', 'Unfiltered request data reaches a create/update/fill operation requiring model review', 'Pass validated, explicitly selected attributes.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.laravel.authorization.broad-token-abilities', 'authorization', 'Token creation omits abilities or explicitly grants `*`', 'Grant only required token abilities.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.php.debug-call', 'source', 'Debug/output functions left in application source', 'Remove debugging calls before deployment.', Severity::Low, RuleDisposition::Advisory),
            new RuleDefinition('source.php.sensitive-log', 'source', 'Secret-named or request data referenced by logging code', 'Filter sensitive values from logs.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.php.weak-hash-context', 'source', 'MD5 or SHA-1 appearing in a security-named context', 'Use the framework hashing service for passwords.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('source.php.insecure-rng-context', 'source', 'Predictable randomness appearing in a security-named context', 'Use a cryptographically secure random generator.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.cors.wildcard-credentials', 'laravel-config', 'Wildcard CORS combined with credentials', 'Allow only trusted origins with credentials.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('laravel.cors.wildcard-origin', 'laravel-config', 'Wildcard CORS without credentials', 'Review which origins need cross-origin access.', Severity::Low, RuleDisposition::Advisory),
            new RuleDefinition('laravel.debug-tool.telescope-enabled', 'laravel-config', 'Telescope enabled in production', 'Disable Telescope or restrict access and recording.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('laravel.debug-tool.debugbar-enabled', 'laravel-config', 'Laravel Debugbar enabled in production', 'Disable Debugbar in production.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('laravel.debug-tool.clockwork-enabled', 'laravel-config', 'Clockwork enabled in production', 'Disable Clockwork in production.', Severity::High, RuleDisposition::Enforced),
            new RuleDefinition('deployment.env.permissions', 'storage', 'World-readable or world-writable production `.env`', 'Limit access to the deployment account.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('deployment.path.world-writable', 'storage', 'World-writable Laravel runtime path', 'Grant write permissions only to the required deployment group.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('platform.php.eol', 'platform', 'Unsupported PHP branch', 'Upgrade to a supported PHP version.', Severity::Critical, RuleDisposition::Enforced),
            new RuleDefinition('platform.php.security-only', 'platform', 'PHP in security-only or near-EOL support', 'Plan a PHP upgrade before support ends.', Severity::Low, RuleDisposition::Advisory),
            new RuleDefinition('platform.laravel.eol', 'platform', 'Unsupported Laravel major', 'Upgrade to a supported Laravel release.', Severity::Critical, RuleDisposition::Enforced),
            new RuleDefinition('platform.laravel.security-only', 'platform', 'Laravel in security-only or near-EOL support', 'Schedule an upgrade before security support ends.', Severity::Low, RuleDisposition::Advisory),
            new RuleDefinition('supply-chain.composer.recent-package', 'supply-chain', 'Package inside the configured release-age window', 'Check the new release and review its provenance.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('supply-chain.composer.recent-executable-package', 'supply-chain', 'Recent package using Composer plugins or `autoload.files`', 'Review automatic execution before accepting this release.', Severity::Critical, RuleDisposition::Enforced),
            new RuleDefinition('supply-chain.composer.release-time-missing', 'supply-chain', 'Package whose release age cannot be evaluated offline', 'Verify the package release date manually.', Severity::Low, RuleDisposition::Advisory),
            new RuleDefinition('laravel.sanctum.expiration', 'laravel-config', 'Sanctum has no global token lifetime', 'Review per-token expiry and configure a lifetime where required.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.sanctum.stateful', 'laravel-config', 'Sanctum stateful domains include a wildcard', 'List trusted first-party domains explicitly.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.passport.lifetime', 'laravel-config', 'Passport token lifetime needs review', 'Review configured access and refresh token expiry in the service provider.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.horizon.access', 'laravel-config', 'Horizon dashboard access needs review', 'Check the viewHorizon gate and dashboard middleware.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.telescope.access', 'laravel-config', 'Telescope recording and access need review', 'Verify viewTelescope and filter sensitive entries before recording.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.pulse.access', 'laravel-config', 'Pulse dashboard access needs review', 'Check the viewPulse gate and dashboard middleware.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.livewire.property', 'source', 'Public Livewire property has a sensitive name', 'Keep confidential values out of client-visible state and authorize updates.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.livewire.action', 'source', 'Livewire write action has no visible authorization call', 'Verify that the action authorizes the current user before writing.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.filament.panel', 'source', 'Filament panel has no visible authentication middleware', 'Check panel middleware and canAccessPanel restrictions.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.filesystem.public', 'laravel-config', 'Default filesystem disk is public', 'Use a private disk for confidential files and review visibility.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.password.reset', 'laravel-config', 'Password reset expiry or throttle needs review', 'Set an explicit short expiry and enable reset throttling.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.queue.payload', 'source', 'Queued job has a sensitive property without visible encryption', 'Pass identifiers or implement ShouldBeEncrypted.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.logging.debug', 'laravel-config', 'Default production logging channel accepts debug messages', 'Review log levels and filter sensitive request context.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.api.throttle', 'authorization', 'API route has no visible rate limit', 'Check effective API middleware and set a suitable rate limiter.', Severity::Medium, RuleDisposition::Advisory),
            new RuleDefinition('laravel.env.tracked', 'laravel-config', 'Environment file tracked by Git', 'Remove the file from Git and rotate affected credentials.', Severity::Critical, RuleDisposition::Enforced, false),
            new RuleDefinition('laravel.debug.enabled', 'laravel-config', 'Debug mode enabled', 'Disable debug mode in production.', Severity::Critical, RuleDisposition::Enforced, false),
            new RuleDefinition('laravel.app-key.invalid', 'laravel-config', 'Missing or invalid encryption key', 'Configure the correct key for the selected cipher.', Severity::Critical, RuleDisposition::Enforced, false),
            new RuleDefinition('laravel.url.insecure', 'laravel-config', 'Non-HTTPS application URL', 'Set APP_URL to the public HTTPS origin.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('laravel.session.secure', 'laravel-config', 'Session cookies allow HTTP', 'Enable session.secure.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('laravel.session.http-only', 'laravel-config', 'Session cookies accessible to JavaScript', 'Enable session.http_only.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('laravel.session.same-site', 'laravel-config', 'Missing or invalid SameSite policy', 'Configure session.same_site.', Severity::Medium, RuleDisposition::Enforced, false),
            new RuleDefinition('deployment.storage.not-writable', 'storage', 'Unwritable runtime directory', 'Check the runtime user and directory permissions.', Severity::Low, RuleDisposition::Advisory, false),
            new RuleDefinition('supply-chain.composer-lock.missing', 'supply-chain', 'Missing Composer lockfile', 'Commit the generated lockfile.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('supply-chain.composer-lock.stale', 'supply-chain', 'Stale Composer lockfile', 'Synchronize and commit the lockfile.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('supply-chain.javascript-lock.missing', 'supply-chain', 'Missing JavaScript lockfile', 'Commit the package manager lockfile.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('supply-chain.javascript-lock.stale', 'supply-chain', 'Stale JavaScript lockfile', 'Synchronize the project manifest and lockfile.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('supply-chain.composer.insecure-http', 'supply-chain', 'Secure HTTP disabled', 'Restore secure-http.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('supply-chain.composer.plugins.unrestricted', 'supply-chain', 'Unrestricted plugins', 'Allow only reviewed Composer plugins.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('supply-chain.composer.repository.insecure', 'supply-chain', 'Insecure Composer repository', 'Use a trusted HTTPS repository.', Severity::High, RuleDisposition::Enforced, false),
            new RuleDefinition('composer.abandoned', 'composer', 'Abandoned package', 'Review the replacement and migrate.', Severity::Medium, RuleDisposition::Enforced, false),
            new RuleDefinition('composer.malware', 'composer', 'Malicious package report', 'Remove the dependency and investigate the affected build.', Severity::Critical, RuleDisposition::Enforced, false),
        ], null, 'id');
    }
}
