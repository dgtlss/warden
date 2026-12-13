<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Enums\ComparisonStatus;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;

/** Build a shareable copy after suppression, comparison and gate selection. */
final class ReportRedactor
{
    public function report(AuditReport $report): AuditReport
    {
        $audits = [];
        $selected = [];
        foreach ($report->introducedFindings ?? [] as $finding) {
            $selected[spl_object_id($finding)] = true;
        }
        $introduced = $report->introducedFindings === null ? null : [];
        $sequence = 0;
        foreach ($report->audits as $index => $audit) {
            $findings = [];
            foreach ($audit->findings as $finding) {
                $safe = $this->finding($finding, ++$sequence);
                $findings[] = $safe;
                if (isset($selected[spl_object_id($finding)])) {
                    $introduced[] = $safe;
                }
            }
            $coverage = $audit->coverage;
            $audits[] = new AuditResult(
                $this->source($audit->audit, $index + 1),
                $findings,
                array_map($this->error(...), $audit->errors),
                $audit->durationMs,
                $coverage === null ? null : [
                    'scanned' => (int) $coverage['scanned'],
                    'skipped' => (int) $coverage['skipped'],
                    'errors' => (int) $coverage['errors'],
                ],
            );
        }

        $ignored = [];
        foreach ($report->ignoredFindings as $finding) {
            $ignored[] = $this->finding($finding, ++$sequence);
        }
        $context = $report->context;

        return new AuditReport(
            new AuditContext($context->profile, $context->scope, scannedAt: $context->scannedAt,
                files: $context->files === null ? null : [], preset: $context->preset),
            $audits,
            $ignored,
            array_map($this->error(...), $report->configurationErrors),
            $report->scannedAt,
            $report->failOn,
            $introduced,
            redacted: true,
        );
    }

    /**
     * @param array<string, mixed> $comparison
     * @return array<string, mixed>
     */
    public function comparison(array $comparison, AuditReport $report): array
    {
        $safe = ['schema_version' => 'warden.redacted-comparison.v1'];
        if ($comparison['status'] !== ComparisonStatus::Completed->value) {
            return $safe + ['status' => ComparisonStatus::Failed->value];
        }

        // Rebuild counts so future comparison metadata stays private by default.
        $summary = [];
        foreach (['introduced', 'existing', 'resolved', 'suppressed', 'reactivated', 'escalated'] as $key) {
            if (isset($comparison[$key])) {
                $summary[$key] = count($comparison[$key]);
            }
        }

        return $safe + [
            'status' => ComparisonStatus::Completed->value,
            'gate' => [
                'mode' => $report->introducedFindings === null ? 'all' : 'introduced',
                'fail_on' => $report->failOn,
                'exit_code' => $report->exitCode(),
            ],
            'summary' => $summary,
            'introduced_blocking' => count(array_filter($comparison['introduced'], static fn (array $row): bool => $row['blocking'])),
        ];
    }

    private function source(string $name, ?int $number = null): string
    {
        return isset(AuditRegistry::BUILT_IN[$name]) ? $name : ($number === null ? 'custom' : 'custom-' . $number);
    }

    private function error(AuditError $error): AuditError
    {
        return new AuditError($this->source($error->audit), 'redacted', 'Review the private report for details.');
    }

    private function finding(Finding $finding, int $number): Finding
    {
        // Trust only the shipped catalogue. Even titles, rule IDs and fixes can come from applications.
        $rule = RuleCatalogue::builtIn()[$finding->id] ?? null;
        $title = $rule->description ?? 'Finding details withheld';

        return new Finding(
            $rule->id ?? 'redacted',
            $this->source($finding->source),
            $title,
            $finding->severity,
            $title,
            $rule->remediation ?? 'Review the private report for details.',
            blocking: $finding->blocking,
            // Formats requiring identifiers get distinct report-local placeholders.
            identity: 'redacted-' . $number,
        );
    }
}
