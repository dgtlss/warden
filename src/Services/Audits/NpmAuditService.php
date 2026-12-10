<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use Dgtlss\Warden\Contracts\AuditServiceInterface;
use Dgtlss\Warden\Enums\Severity;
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

        $command = [$lock->manager, 'audit', '--json'];
        if ($lock->manager === 'npm') {
            $command[] = '--package-lock-only';
            $command[] = '--include=prod';
            $command[] = '--include=optional';
            $command[] = '--include=peer';
        }

        if ($lock->manager === 'pnpm') {
            $command[] = '--config.ignore-pnpmfile=true';
            // --only was removed in pnpm 12; the config override also resets pnpm 10's local selector.
            array_push($command, ...($auditContext->scope === 'production'
                ? ['--prod', '--dev=false', '--config.only=prod', '--optional']
                : ['--prod=false', '--dev=false', '--config.only=null', '--optional']));
            $command[] = '--audit-level=low';
        } elseif ($auditContext->scope === 'production') {
            $command[] = $lock->manager === 'npm' ? '--omit=dev' : '--prod';
        } elseif ($lock->manager === 'npm') {
            $command[] = '--include=dev';
        }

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
                if (!is_string($entry) && !is_array($entry)) {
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
                $findings[] = new Finding(
                    id: 'npm.advisory.' . hash('sha256', $identifier),
                    source: $this->getName(),
                    title: is_string($advisory['title'] ?? null) ? $advisory['title'] : 'Dependency security advisory',
                    severity: Severity::fromScannerValue($advisory['severity'] ?? $vulnerability['severity']),
                    description: sprintf('%s contains a known vulnerability.', $package),
                    remediation: 'Upgrade the dependency using the remediation provided by npm.',
                    package: $package,
                    reference: $url,
                    path: $lockfile,
                    metadata: array_filter([
                        'affected_versions' => is_string($advisory['range'] ?? null)
                            ? $advisory['range']
                            : (is_string($vulnerability['range'] ?? null) ? $vulnerability['range'] : null),
                    ], static fn (mixed $value): bool => $value !== null),
                );
            }
        }

        return $findings;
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

                $findings[] = new Finding(
                    id: 'npm.advisory.' . hash('sha256', (string) $entry['id']),
                    source: $this->getName(),
                    title: $entry['title'],
                    severity: $entry['severity'] === 'info' ? Severity::Low : Severity::fromScannerValue($entry['severity']),
                    description: sprintf('%s contains a known vulnerability.', $package),
                    remediation: sprintf('Upgrade the dependency using the remediation provided by %s.', $lock->manager),
                    package: $package,
                    reference: $entry['url'],
                    path: $lock->path,
                    metadata: ['affected_versions' => $entry['vulnerable_versions'], 'package_manager' => $lock->manager],
                );
            }
        }

        return $findings;
    }
}
