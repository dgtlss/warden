<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use Dgtlss\Warden\Contracts\AuditServiceInterface;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use JsonException;
use RuntimeException;
use Symfony\Component\Process\Process;

class SupplyChainAuditService implements AuditServiceInterface
{
    public function getName(): string
    {
        return 'supply-chain';
    }

    public function run(AuditContext $auditContext): AuditResult
    {
        $minimumAgeDays = config('warden.audits.supply_chain.minimum_release_age_days', 3);
        if (!is_int($minimumAgeDays) || $minimumAgeDays < 0 || $minimumAgeDays > 30) {
            return AuditResult::failed($this->getName(), 'invalid_configuration', 'minimum_release_age_days must be between 0 and 30.');
        }

        $composer = $this->readJson('composer.json');
        if ($composer === null) {
            return AuditResult::failed($this->getName(), 'invalid_composer_json', 'composer.json is missing or invalid JSON.');
        }

        [$composerFindings, $composerErrors] = $this->composerValidation($auditContext->timeout);
        [$javascriptFindings, $javascriptErrors] = $this->javascriptLockFindings();
        $findings = [
            ...$composerFindings,
            ...$this->composerConfigurationFindings($composer),
            ...$this->composerReleaseFindings($auditContext),
            ...$javascriptFindings,
        ];

        return new AuditResult($this->getName(), $findings, [...$composerErrors, ...$javascriptErrors]);
    }

    /** @return array{0: list<Finding>, 1: list<AuditError>} */
    private function composerValidation(int $timeout): array
    {
        if (!is_file(base_path('composer.lock'))) {
            return [[new Finding(
                id: 'supply-chain.composer-lock.missing',
                source: $this->getName(),
                title: 'Composer lockfile is missing',
                severity: Severity::High,
                description: 'Dependency versions are not pinned by composer.lock.',
                remediation: 'Run composer update and commit composer.lock.',
                path: 'composer.json',
            )], []];
        }

        $process = $this->createComposerValidationProcess();
        $process->setTimeout($timeout)->run();
        if ($process->isSuccessful()) {
            return [[], []];
        }

        $output = trim($process->getErrorOutput() . "\n" . $process->getOutput());
        if (!str_contains(strtolower($output), 'lock file')) {
            return [[], [new AuditError(
                $this->getName(),
                'composer_validation_failed',
                $output !== '' ? $output : 'Composer could not validate the dependency manifest.',
            )]];
        }

        return [[new Finding(
            id: 'supply-chain.composer-lock.stale',
            source: $this->getName(),
            title: 'Composer lockfile is not synchronized',
            severity: Severity::High,
            description: $output,
            remediation: 'Run composer update for the changed constraints and commit the refreshed lockfile.',
            path: 'composer.lock',
        )], []];
    }

    protected function createComposerValidationProcess(): Process
    {
        return new Process(
            ['composer', 'validate', '--no-check-publish', '--no-interaction'],
            base_path(),
        );
    }

    /**
     * @param array<string, mixed> $composer
     * @return list<Finding>
     */
    private function composerConfigurationFindings(array $composer): array
    {
        $findings = [];
        $config = is_array($composer['config'] ?? null) ? $composer['config'] : [];

        if (($config['secure-http'] ?? true) === false) {
            $findings[] = new Finding(
                id: 'supply-chain.composer.insecure-http',
                source: $this->getName(),
                title: 'Composer secure HTTP is disabled',
                severity: Severity::High,
                description: 'Composer is allowed to download packages over unencrypted HTTP.',
                remediation: 'Remove secure-http=false and use HTTPS repositories.',
                path: 'composer.json',
            );
        }

        $allowPlugins = $config['allow-plugins'] ?? null;
        if ($allowPlugins === true || (is_array($allowPlugins) && ($allowPlugins['*'] ?? false) === true)) {
            $findings[] = new Finding(
                id: 'supply-chain.composer.plugins.unrestricted',
                source: $this->getName(),
                title: 'Composer plugins are unrestricted',
                severity: Severity::High,
                description: 'Any dependency may execute Composer plugin code during installation.',
                remediation: 'Allow only explicitly reviewed plugin package names.',
                path: 'composer.json',
            );
        }

        $repositories = $composer['repositories'] ?? [];
        if (is_array($repositories)) {
            foreach ($repositories as $repository) {
                if (!is_array($repository)) {
                    continue;
                }

                $url = $repository['url'] ?? null;
                if (is_string($url) && str_starts_with(strtolower($url), 'http://')) {
                    $findings[] = new Finding(
                        id: 'supply-chain.composer.repository.insecure',
                        source: $this->getName(),
                        title: 'Insecure Composer repository URL',
                        severity: Severity::High,
                        description: sprintf('Composer repository %s uses unencrypted HTTP.', $url),
                        remediation: 'Use an HTTPS or authenticated SSH repository URL.',
                        reference: $url,
                        path: 'composer.json',
                    );
                }
            }
        }

        return $findings;
    }

    /** @return array{0: list<Finding>, 1: list<AuditError>} */
    private function javascriptLockFindings(): array
    {
        try {
            $lock = JavaScriptLockfile::detect();
            if (!$lock instanceof JavaScriptLockfile) {
                return [[], []];
            }

            if ($lock->path === null) {
                return [[new Finding(
                    id: 'supply-chain.javascript-lock.missing',
                    source: $this->getName(),
                    title: 'JavaScript lockfile is missing',
                    severity: Severity::High,
                    description: 'JavaScript dependency versions are not pinned.',
                    remediation: sprintf('Generate and commit the lockfile for %s.', $lock->manager),
                    path: 'package.json',
                )], []];
            }

            $problem = $lock->synchronizationProblem();
            if ($problem === null) {
                return [[], []];
            }

            return [[new Finding(
                id: 'supply-chain.javascript-lock.stale',
                source: $this->getName(),
                title: 'JavaScript lockfile is not synchronized',
                severity: Severity::High,
                description: $problem,
                remediation: sprintf('Refresh the lockfile with %s and commit %s.', $lock->manager, $lock->path),
                path: $lock->path,
            )], []];
        } catch (RuntimeException $runtimeException) {
            return [[], [new AuditError($this->getName(), 'javascript_lock_unverified', $runtimeException->getMessage())]];
        }
    }

    /** @return list<Finding> */
    private function composerReleaseFindings(AuditContext $auditContext): array
    {
        $minimumAgeDays = config('warden.audits.supply_chain.minimum_release_age_days', 3);
        if ($minimumAgeDays === 0) {
            return [];
        }

        $lock = $this->readJson('composer.lock');
        if ($lock === null) {
            return [];
        }

        $sections = $auditContext->scope === 'production' ? ['packages'] : ['packages', 'packages-dev'];
        $threshold = $auditContext->scanTime()->subDays($minimumAgeDays);
        $findings = [];

        foreach ($sections as $section) {
            $packages = $lock[$section] ?? [];
            if (!is_array($packages)) {
                continue;
            }

            foreach ($packages as $package) {
                if (!is_array($package) || !is_string($package['name'] ?? null)) {
                    continue;
                }

                $name = $package['name'];
                $version = is_string($package['version'] ?? null) ? $package['version'] : 'unknown';
                $releasedAt = is_string($package['time'] ?? null) ? $package['time'] : null;
                if ($releasedAt === null) {
                    $findings[] = $this->releaseTimeMissingFinding($name, $version);
                    continue;
                }

                try {
                    $release = \Carbon\CarbonImmutable::parse($releasedAt);
                } catch (\Throwable) {
                    $release = null;
                }

                if (!$release instanceof \Carbon\CarbonImmutable) {
                    $findings[] = $this->releaseTimeMissingFinding($name, $version);
                    continue;
                }

                if ($release->lessThan($threshold)) {
                    continue;
                }

                $autoload = is_array($package['autoload'] ?? null) ? $package['autoload'] : [];
                $hasAutoloadFiles = is_array($autoload['files'] ?? null) && $autoload['files'] !== [];
                $isPlugin = ($package['type'] ?? null) === 'composer-plugin';
                $executable = $hasAutoloadFiles || $isPlugin;

                $findings[] = new Finding(
                    id: $executable ? 'supply-chain.composer.recent-executable-package' : 'supply-chain.composer.recent-package',
                    source: $this->getName(),
                    title: $executable ? 'Recently released package can execute code automatically' : 'Composer package was released recently',
                    severity: $executable ? Severity::Critical : Severity::Medium,
                    description: sprintf('%s %s was released at %s%s.', $name, $version, $release->toISOString(), $executable ? ' and registers automatic execution behavior' : ''),
                    remediation: $executable
                        ? 'Verify the release provenance and source diff before allowing it into the deployment.'
                        : 'Delay deployment until the review window passes or explicitly accept the advisory.',
                    package: $name,
                    path: 'composer.lock',
                    blocking: $executable,
                    metadata: ['released_at' => $release->toISOString(), 'scope' => $section === 'packages-dev' ? 'development' : 'production'],
                    identity: $name . '@' . $version,
                );
            }
        }

        return $findings;
    }

    private function releaseTimeMissingFinding(string $name, string $version): Finding
    {
        return new Finding(
            id: 'supply-chain.composer.release-time-missing',
            source: $this->getName(),
            title: 'Composer package release time is unavailable',
            severity: Severity::Low,
            description: sprintf('%s %s cannot be evaluated by the release-age policy.', $name, $version),
            remediation: 'Review the private package provenance and provide release metadata when possible.',
            package: $name,
            path: 'composer.lock',
            blocking: false,
            identity: $name . '@' . $version,
        );
    }

    /** @return array<string, mixed>|null */
    private function readJson(string $path): ?array
    {
        $contents = @file_get_contents(base_path($path));
        if (!is_string($contents)) {
            return null;
        }

        try {
            $decoded = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException) {
            return null;
        }

        return is_array($decoded) ? $decoded : null;
    }
}
