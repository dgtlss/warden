<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Illuminate\Contracts\Container\Container;

class AuditRunner
{
    private readonly AuditRegistry $registry;

    public function __construct(
        Container $container,
        private readonly AuditExecutor $auditExecutor,
        private readonly RulePolicy $rulePolicy,
    ) {
        $this->registry = new AuditRegistry($container);
    }

    /**
     * @param callable(string, string, ?float): void|null $onProgress
     */
    public function run(AuditContext $auditContext, ?callable $onProgress = null): AuditReport
    {
        $policyErrors = $this->rulePolicy->errors();
        if ($policyErrors !== []) {
            return new AuditReport($auditContext, [], configurationErrors: $policyErrors, scannedAt: $auditContext->scanTime());
        }

        [$services, $errors] = $this->registry->services($auditContext);
        if ($errors !== []) {
            return new AuditReport($auditContext, [], configurationErrors: $errors, scannedAt: $auditContext->scanTime());
        }

        $results = $this->rulePolicy->apply($this->auditExecutor->execute($auditContext, $services, $onProgress), $auditContext->preset);

        return new AuditReport($auditContext, $results, configurationErrors: $errors, scannedAt: $auditContext->scanTime());
    }

    /** @return list<string> */
    public function availableAuditIds(): array
    {
        return $this->registry->ids();
    }
}
