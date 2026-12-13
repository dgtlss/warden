<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Dependencies;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use Symfony\Component\Process\Process;

final class YarnAudit
{
    public static function result(Process $process): AuditResult
    {
        $lines = trim($process->getOutput());
        $findings = [];
        foreach ($lines === '' ? [] : explode("\n", $lines) as $line) {
            $row = json_decode($line, true, 64);
            $fields = $row['children'] ?? [];
            if (!is_string($row['value'] ?? null) || !is_array($fields)
                || !is_string($fields['Issue'] ?? null) || $fields['Issue'] === ''
                || !is_string($fields['Vulnerable Versions'] ?? null)
                || !in_array($fields['Severity'] ?? null, ['info', 'low', 'moderate', 'high', 'critical'], true)
                || !is_numeric($fields['ID'] ?? null) || !is_string($fields['URL'] ?? null)) {
                return AuditResult::failed('npm', 'malformed_output', 'Unrecognized Yarn audit record.');
            }
            $metadata = ['package_manager' => 'yarn', 'affected_versions' => $fields['Vulnerable Versions']];
            $versions = $fields['Tree Versions'] ?? null;
            if (is_array($versions) && $versions !== [] && array_filter($versions, 'is_string') === $versions) {
                $metadata['installed_versions'] = implode(', ', array_unique($versions));
            }
            $findings[] = new Finding('npm.advisory.' . hash('sha256', (string) $fields['ID']), 'npm', $fields['Issue'],
                $fields['Severity'] === 'info' ? Severity::Low : Severity::fromScannerValue($fields['Severity']),
                'Yarn reported a dependency advisory for ' . $row['value'] . '.',
                'Use yarn why to trace the dependency, review an upgrade outside ' . $fields['Vulnerable Versions'] . ' and rerun yarn npm audit -A -R.',
                package: $row['value'], reference: $fields['URL'], path: 'yarn.lock',
                metadata: $metadata);
        }
        if ($process->getExitCode() !== ($findings === [] ? 0 : 1) || trim($process->getErrorOutput()) !== '') {
            return AuditResult::failed('npm', 'scanner_failed', 'Yarn did not complete a verified audit.')->withFindings($findings);
        }
        return AuditResult::complete('npm', $findings);
    }
}
