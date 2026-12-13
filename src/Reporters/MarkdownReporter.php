<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Reporters;

use Dgtlss\Warden\Contracts\ReportFormatter;
use Dgtlss\Warden\ValueObjects\AuditReport;

/** Only emit counts and fixed labels. Audit evidence may contain Markdown or mentions. */
final readonly class MarkdownReporter implements ReportFormatter
{
    /** @param array<string, mixed>|null $comparison */
    public function __construct(private ?array $comparison = null) {}

    public function format(AuditReport $auditReport): string
    {
        $summary = $auditReport->jsonSerialize()['summary'];
        $exit = $auditReport->exitCode();
        $status = ['Gate passed', 'Gate failed', 'Scan incomplete'][$exit];
        $context = $auditReport->context;
        $gate = $auditReport->introducedFindings === null ? 'All findings' : 'New, escalated and reactivated findings';
        $lines = [
            '## Warden Security Review',
            '',
            "**$status** · Exit $exit · {$context->preset->value} preset · {$context->profile} profile",
            '',
            "$gate · Failure threshold {$auditReport->failOn}",
            '',
        ];

        if ($context->files !== null) {
            $lines[] = '**Partial source scan.** Run the complete audit before merging.';
            $lines[] = '';
        }
        if ($exit === 2) {
            $lines[] = '**Incomplete results.** Review the scan errors before merging.';
            $lines[] = '';
        }

        if (($this->comparison['status'] ?? null) === 'completed') {
            $delta = $this->comparison['summary'];
            $blocking = $this->comparison['introduced_blocking'] ?? count(array_filter(
                $this->comparison['introduced'], static fn (array $row): bool => $row['blocking'],
            ));
            $advisory = $delta['introduced'] - $blocking;
            $lines[] = '| New blocking | New advisory | Resolved | Existing |';
            $lines[] = '| ---: | ---: | ---: | ---: |';
            $lines[] = "| $blocking | $advisory | {$delta['resolved']} | {$delta['existing']} |";
            $lines[] = '';
            $lines[] = isset($delta['escalated'])
                ? "{$delta['escalated']} escalated · {$delta['reactivated']} reactivated · {$delta['suppressed']} newly suppressed"
                : 'New counts include escalated and reactivated findings in comparison v1.';
        } else {
            $lines[] = $this->comparison === null
                ? 'No base comparison. Counts cover the current scan.'
                : '**Comparison unavailable.** Changes could not be calculated.';
        }

        $failing = count(array_filter($auditReport->findings(), $auditReport->failsGate(...)));
        $lines[] = '';
        $lines[] = "**Current scan** · {$summary['total']} active · {$summary['blocking']} blocking · {$summary['advisory']} advisory · {$summary['ignored']} ignored";
        if ($summary['errors'] > 0) {
            $lines[] = '';
            $lines[] = $summary['errors'] === 1 ? '1 scan error' : "{$summary['errors']} scan errors";
        }
        $lines[] = '';
        $lines[] = $failing === 1 ? '1 finding meets the gate criteria.' : "$failing findings meet the gate criteria.";

        return implode("\n", $lines) . "\n";
    }
}
