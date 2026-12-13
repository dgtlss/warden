<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Enums\ComparisonStatus;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Throwable;

final readonly class AuditPipeline
{
    public function __construct(private SuppressionService $suppressionService, private ReportComparisonService $comparisons) {}

    /**
     * @param callable(string, string, ?float): void|null $progress
     * @param array<string, mixed>|null $baseReport
     * @return array{AuditReport, array<string, mixed>|null}
     */
    public function run(AuditRunner $auditRunner, AuditContext $auditContext, ?callable $progress, string $failOn, ?array $baseReport, bool $onlyNew, bool $extended): array
    {
        $suppressionErrors = $this->suppressionService->errors(now: $auditContext->scanTime());
        $auditReport = $suppressionErrors === []
            ? $this->suppressionService->apply($auditRunner->run($auditContext, $progress))
            : new AuditReport($auditContext, [], configurationErrors: $suppressionErrors, scannedAt: $auditContext->scanTime());

        $auditReport = $auditReport->withGate($failOn);

        $comparison = null;
        if ($baseReport !== null) {
            try {
                $comparison = $this->comparisons->compare($baseReport, $auditReport, $extended);
                if ($onlyNew) {
                    $auditReport = $this->comparisons->applyGate($auditReport, $comparison);
                }
                $comparison['gate'] = ['mode' => $onlyNew ? 'introduced' : 'all',
                    'fail_on' => $failOn, 'exit_code' => $auditReport->exitCode()];
            } catch (Throwable $throwable) {
                $auditReport = $auditReport->withFilteredFindings($auditReport->audits, $auditReport->ignoredFindings,
                    [...$auditReport->configurationErrors, new AuditError('comparison', 'comparison_failed', $throwable->getMessage())]);
                $comparison = ['schema_version' => $extended ? '2.0.0' : '1.0.0', 'kind' => 'warden-comparison', 'status' => ComparisonStatus::Failed->value, 'errors' => [$throwable->getMessage()]];
            }
        }

        return [$auditReport, $comparison];
    }
}
