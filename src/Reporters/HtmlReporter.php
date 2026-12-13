<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Reporters;

use Dgtlss\Warden\Contracts\ReportFormatter;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\Finding;
use RuntimeException;
use Throwable;

final readonly class HtmlReporter implements ReportFormatter
{
    private const DIRECTORY = __DIR__ . '/../../resources/report/';

    /** @param array<string, mixed>|null $comparison */
    public function __construct(private ?array $comparison = null) {}

    public function format(AuditReport $auditReport): string
    {
        $escape = static fn (string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
        $data = $auditReport->jsonSerialize();
        $summary = $data['summary'];
        $gate = $auditReport->exitCode();
        $failures = [];
        $other = [];
        foreach ($auditReport->findings() as $finding) {
            if ($auditReport->failsGate($finding)) {
                $failures[] = $finding;
            } else {
                $other[] = $finding;
            }
        }
        $status = ['Gate passed', 'Gate failed', 'Scan incomplete'][$gate];
        $failureCount = count($failures);
        $reason = $this->reason($gate, $failureCount, $summary['errors'], $summary['total']);
        $partial = $auditReport->context->files !== null;
        $date = new \DateTimeImmutable($data['run']['scanned_at']);
        $duration = array_sum(array_column($auditReport->audits, 'durationMs'));
        $elapsed = static fn (float $ms): string => $ms >= 1000 ? number_format($ms / 1000, 2) . ' s' : round($ms, 1) . ' ms';
        // A single rule may include both new and pre-existing occurrences.
        $groups = [...FindingGroups::groups($failures), ...FindingGroups::groups($other)];
        $impactLabel = static fn (Finding $finding, bool $fails): string => match (true) {
            $fails => 'Fails gate',
            !$finding->blocking => 'Advisory',
            $auditReport->failOn === 'never' => 'Gate off',
            $finding->severity->weight() < Severity::from($auditReport->failOn)->weight() => 'Below threshold',
            default => 'Existing',
        };
        $comparison = $this->comparison;
        $segments = $this->segments($summary['severity'], $summary['total']);
        $tabs = [
            'findings' => ['Findings', $summary['total'], 'list'],
            'coverage' => ['Coverage', count($auditReport->audits), 'layers'],
            'ignored' => ['Ignored', $summary['ignored'], 'eye'],
            'errors' => ['Errors', $summary['errors'], 'alert'],
        ];
        $logo = $this->asset('../brand/warden-logo-on-dark.svg');
        $style = $this->asset('report.css');
        $script = $this->asset('report.js');
        $styleHash = base64_encode(hash('sha256', $style, true));
        $scriptHash = base64_encode(hash('sha256', $script, true));
        $icons = require self::DIRECTORY . 'icons.php';
        $icon = static fn (string $key): string => '<svg class="icon" aria-hidden="true" viewBox="0 0 24 24"><path d="' . $icons[$key] . '"/></svg>';
        $label = static fn (string $value): string => match ($value) {
            'npm' => 'JavaScript', 'composer' => 'Composer', 'laravel-config' => 'Laravel config', 'supply-chain' => 'Supply chain',
            default => ucfirst(str_replace('-', ' ', $value)),
        };
        ob_start();
        try {
            require self::DIRECTORY . 'report.php';
            return (string) ob_get_clean();
        } catch (Throwable $throwable) {
            ob_end_clean();
            throw $throwable;
        }
    }

    private function asset(string $file): string
    {
        $contents = file_get_contents(self::DIRECTORY . $file);
        if ($contents === false) {
            throw new RuntimeException('Missing HTML report asset ' . $file);
        }
        return str_replace("\r\n", "\n", $contents);
    }

    private function reason(int $gate, int $failed, int $errors, int $total): string
    {
        return match ($gate) {
            2 => $errors === 1 ? 'Review 1 scan error and rerun the audit.' : "Review $errors scan errors and rerun the audit.",
            1 => $failed === 1 ? 'Resolve 1 finding to pass the gate.' : "Resolve $failed findings to pass the gate.",
            default => $total === 0 ? 'No active findings in this scan.' : 'No findings block this gate.',
        };
    }

    /**
     * @param array<string, int> $counts
     * @return array<string, array{length: float, offset: float}>
     */
    private function segments(array $counts, int $total): array
    {
        $segments = [];
        $offset = 0.0;
        $gap = count(array_filter($counts)) > 1 ? 0.8 : 0.0;
        foreach ($counts as $severity => $count) {
            if ($count === 0) {
                continue;
            }
            $portion = 100 * $count / max(1, $total);
            $space = min($gap, $portion / 3);
            $segments[$severity] = ['length' => $portion - $space, 'offset' => -$offset - $space / 2];
            $offset += $portion;
        }
        return $segments;
    }
}
