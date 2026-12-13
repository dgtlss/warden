<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use Dgtlss\Warden\Contracts\AuditServiceInterface;
use Dgtlss\Warden\Enums\DependencyScope;
use Dgtlss\Warden\Enums\PackageManager;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Services\Dependencies\YarnAudit;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use JsonException;
use RuntimeException;
use Symfony\Component\Process\Exception\ProcessTimedOutException;
use Symfony\Component\Process\Process;
use UnexpectedValueException;

class NpmAuditService implements AuditServiceInterface
{
    public function getName(): string
    {
        return 'npm';
    }

    public function run(AuditContext $auditContext): AuditResult
    {
        try {
            $lock = JavaScriptLockfile::detect();
            $coverageProblem = $lock?->auditCoverageProblem($auditContext->scope);
        } catch (RuntimeException $runtimeException) {
            return AuditResult::failed($this->getName(), 'lockfile_selection_failed', $runtimeException->getMessage());
        }

        if (!$lock instanceof JavaScriptLockfile) {
            return AuditResult::complete($this->getName());
        }

        if ($coverageProblem !== null) {
            return AuditResult::failed($this->getName(), 'workspace_coverage_unverified', $coverageProblem);
        }

        if ($lock->path === null) {
            return AuditResult::failed($this->getName(), 'missing_lockfile', sprintf('Commit a %s lockfile before auditing JavaScript dependencies.', $lock->manager));
        }

        $command = PackageManager::from($lock->manager)->auditCommand(DependencyScope::from($auditContext->scope));
        try {
            $process = $this->createProcess($command, $auditContext->timeout);
            $process->run();
        } catch (ProcessTimedOutException) {
            return AuditResult::failed($this->getName(), 'timeout', $lock->manager . ' audit exceeded the configured timeout.');
        } catch (RuntimeException $exception) {
            return AuditResult::failed($this->getName(), 'scanner_failed', $exception->getMessage());
        }

        if (in_array($process->getExitCode(), [126, 127], true)) {
            return AuditResult::failed($this->getName(), 'scanner_unavailable', sprintf('%s could not be executed: %s', $lock->manager, trim($process->getErrorOutput())));
        }

        if ($lock->manager === 'yarn') {
            return YarnAudit::result($process);
        }

        try {
            $decoded = json_decode($process->getOutput(), true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $jsonException) {
            return AuditResult::failed(
                $this->getName(),
                'malformed_output',
                trim($process->getErrorOutput()) ?: $jsonException->getMessage(),
            );
        }

        if (!is_array($decoded) || !str_starts_with(ltrim($process->getOutput()), '{')) {
            return AuditResult::failed($this->getName(), 'malformed_output', $lock->manager . ' audit returned an unexpected JSON value.');
        }

        if ($lock->manager !== 'bun' && (isset($decoded['error']) || isset($decoded['code']))) {
            return AuditResult::failed($this->getName(), 'scanner_failed', $this->scannerError($decoded, $process, $lock->manager));
        }

        try {
            $findings = $lock->manager === 'npm'
                ? $this->findingsFrom($decoded['vulnerabilities'] ?? null, $lock->path)
                : $this->nativeFindingsFrom($decoded, $lock);
        } catch (UnexpectedValueException $unexpectedValueException) {
            return AuditResult::failed($this->getName(), 'malformed_output', $unexpectedValueException->getMessage());
        }

        if (!in_array($process->getExitCode(), [0, 1], true) || (!$process->isSuccessful() && $findings === [])) {
            return AuditResult::failed(
                $this->getName(),
                'scanner_failed',
                $this->scannerError($decoded, $process, $lock->manager),
            )->withFindings($findings);
        }

        return AuditResult::complete($this->getName(), $findings);
    }

    /** @param list<string> $command */
    protected function createProcess(array $command, int $timeout): Process
    {
        $process = new Process($command, base_path(), [
            'COREPACK_ENABLE_NETWORK' => '0',
            'YARN_IGNORE_PATH' => '1',
            'YARN_ENABLE_TELEMETRY' => '0',
            'YARN_ENABLE_SCRIPTS' => '0',
            'npm_config_manage_package_manager_versions' => 'false',
        ]);
        $process->setTimeout($timeout);

        return $process;
    }

    /** @return list<Finding> */
    private function findingsFrom(mixed $vulnerabilities, string $lockfile): array
    {
        if (!is_array($vulnerabilities)) {
            throw new UnexpectedValueException('npm audit did not return a vulnerabilities map.');
        }

        $findings = [];
        foreach ($vulnerabilities as $package => $vulnerability) {
            if (!is_string($package) || !is_array($vulnerability) || !in_array($vulnerability['severity'] ?? null, ['info', 'low', 'moderate', 'high', 'critical'], true)) {
                throw new UnexpectedValueException('npm audit returned an invalid vulnerability.');
            }

            $via = $vulnerability['via'] ?? [];
            if (!is_array($via)) {
                throw new UnexpectedValueException('npm audit returned an invalid advisory list.');
            }

            foreach ($via as $entry) {
                if ((!is_string($entry) && !is_array($entry))
                    || (is_array($entry) && array_key_exists('severity', $entry)
                        && !in_array($entry['severity'], ['info', 'low', 'moderate', 'high', 'critical'], true))) {
                    throw new UnexpectedValueException('npm audit returned an invalid advisory.');
                }
            }

            $advisories = array_values(array_filter($via, 'is_array'));
            if ($advisories === []) {
                $advisories = [$vulnerability];
            }

            foreach ($advisories as $advisory) {
                $url = is_string($advisory['url'] ?? null) ? $advisory['url'] : null;
                $identifier = is_int($advisory['source'] ?? null)
                    ? (string) $advisory['source']
                    : ($url ?? (is_string($advisory['title'] ?? null) ? $advisory['title'] : 'unknown'));
                $severity = $advisory['severity'] ?? $vulnerability['severity'];
                $range = $advisory['range'] ?? $vulnerability['range'] ?? null;
                $guidance = $this->npmGuidance($vulnerability, $range);
                $findings[] = new Finding(
                    id: 'npm.advisory.' . hash('sha256', $identifier),
                    source: $this->getName(),
                    title: is_string($advisory['title'] ?? null) ? $advisory['title'] : 'Dependency security advisory',
                    severity: $severity === 'info' ? Severity::Low : Severity::fromScannerValue($severity),
                    description: sprintf('%s contains a known vulnerability.', $package),
                    remediation: $guidance['remediation'],
                    package: $package,
                    reference: $url,
                    path: $lockfile,
                    metadata: $guidance['metadata'],
                );
            }
        }

        return $findings;
    }

    /**
     * @param array<string, mixed> $vulnerability
     * @return array{remediation: string, metadata: array<string, string|bool>}
     */
    private function npmGuidance(array $vulnerability, mixed $range): array
    {
        $fix = $vulnerability['fixAvailable'] ?? null;
        $metadata = ['package_manager' => 'npm'];
        $steps = ['Trace the dependency with npm explain.'];
        if (is_string($range) && $range !== '') {
            $metadata['affected_versions'] = $range;
            $steps[] = "Review a release outside the affected range $range.";
        }
        if (is_array($fix) && is_string($fix['name'] ?? null) && is_string($fix['version'] ?? null)) {
            // npm may suggest updating a parent rather than the affected package itself.
            $metadata['upgrade_package'] = $fix['name'];
            $metadata['upgrade_version'] = $fix['version'];
            $steps[] = sprintf('npm suggests reviewing %s@%s.', $fix['name'], $fix['version']);
            if (is_bool($fix['isSemVerMajor'] ?? null)) {
                $metadata['upgrade_major'] = $fix['isSemVerMajor'];
                if ($fix['isSemVerMajor']) {
                    $steps[] = 'Check breaking changes before this major upgrade.';
                }
            }
        } elseif ($fix === false) {
            $steps[] = 'npm reported no automatic fix. Review the parent dependency or a replacement.';
        }
        $steps[] = 'Refresh the lockfile, test the application and rerun npm audit.';
        return ['remediation' => implode(' ', $steps), 'metadata' => $metadata];
    }

    /** @param array<string, mixed> $decoded */
    private function scannerError(array $decoded, Process $process, string $manager): string
    {
        $error = $decoded['error'] ?? null;
        $message = is_array($error) ? ($error['summary'] ?? $error['detail'] ?? null) : $error;
        $message ??= $decoded['message'] ?? null;

        return is_string($message) && $message !== ''
            ? $message
            : (trim($process->getErrorOutput()) ?: sprintf('%s audit exited with code %d.', $manager, $process->getExitCode()));
    }

    /**
     * @param array<string, mixed> $decoded
     * @return list<Finding>
     */
    private function nativeFindingsFrom(array $decoded, JavaScriptLockfile $lock): array
    {
        $advisories = $lock->manager === 'pnpm' ? ($decoded['advisories'] ?? null) : $decoded;
        if (!is_array($advisories)) {
            throw new UnexpectedValueException($lock->manager . ' audit did not return an advisories map.');
        }

        $findings = [];
        foreach ($advisories as $name => $entries) {
            if ($lock->manager === 'pnpm') {
                $entries = [$entries];
            } elseif (!is_string($name) || !is_array($entries) || !array_is_list($entries) || $entries === []) {
                throw new UnexpectedValueException('bun audit returned an invalid package advisories list.');
            }

            foreach ($entries as $entry) {
                if (!is_array($entry)) {
                    throw new UnexpectedValueException($lock->manager . ' audit returned an invalid advisory.');
                }

                $package = $lock->manager === 'pnpm' ? ($entry['module_name'] ?? null) : $name;
                foreach ([$package, $entry['title'] ?? null, $entry['url'] ?? null, $entry['vulnerable_versions'] ?? null] as $required) {
                    if (!is_string($required) || $required === '') {
                        throw new UnexpectedValueException($lock->manager . ' audit returned an advisory without required fields.');
                    }
                }

                if (!in_array($entry['severity'] ?? null, ['info', 'low', 'moderate', 'high', 'critical'], true) || (!is_int($entry['id'] ?? null) && !is_string($entry['id'] ?? null))) {
                    throw new UnexpectedValueException($lock->manager . ' audit returned an invalid advisory severity or ID.');
                }

                $metadata = ['affected_versions' => $entry['vulnerable_versions'], 'package_manager' => $lock->manager];
                $upgrade = 'a release outside ' . $entry['vulnerable_versions'];
                if (is_string($entry['patched_versions'] ?? null) && $entry['patched_versions'] !== '') {
                    $metadata['patched_versions'] = $entry['patched_versions'];
                    $upgrade = 'the reported patched range ' . $entry['patched_versions'];
                }
                $findings[] = new Finding(
                    id: 'npm.advisory.' . hash('sha256', (string) $entry['id']),
                    source: $this->getName(),
                    title: $entry['title'],
                    severity: $entry['severity'] === 'info' ? Severity::Low : Severity::fromScannerValue($entry['severity']),
                    description: sprintf('%s contains a known vulnerability.', $package),
                    remediation: sprintf('Trace the dependency with %s why. Review %s, refresh the lockfile and rerun %s audit.', $lock->manager, $upgrade, $lock->manager),
                    package: $package,
                    reference: $entry['url'],
                    path: $lock->path,
                    metadata: $metadata,
                );
            }
        }

        return $findings;
    }
}
