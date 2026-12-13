<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Reporters;

use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use Symfony\Component\Console\Formatter\OutputFormatter;

/** @internal Labels, counts and column layout for console audits. */
final class ConsoleSummary
{
    /** @param list<Finding> $findings */
    public function severitySummary(array $findings): string
    {
        $parts = [];
        foreach ($this->severityCounts($findings) as $severity => $count) {
            if ($count > 0) {
                $parts[] = sprintf('%s %d', $this->severityLabel($severity), $count);
            }
        }

        return $parts === [] ? '<fg=green>Clean</>' : implode('  ', $parts);
    }

    public function auditSummary(AuditResult $auditResult): string
    {
        $status = $auditResult->succeeded() ? '<fg=green>✓</>' : '<fg=red>✗</>';
        $label = str_pad($this->auditLabel($auditResult->audit), 20);
        $findingCount = count($auditResult->findings);
        $resultText = match (true) {
            $findingCount > 0 => sprintf('%d finding%s', $findingCount, $findingCount === 1 ? '' : 's'),
            !$auditResult->succeeded() => 'incomplete',
            default => 'clean',
        };
        $result = str_pad($resultText, 13);
        $counts = $this->severityCounts($auditResult->findings);
        $severity = $findingCount === 0
            ? str_repeat(' ', 26)
            : sprintf('C %3d  H %3d  M %3d  L %3d', $counts['critical'], $counts['high'], $counts['medium'], $counts['low']);
        $blocking = count(array_filter($auditResult->findings, static fn (Finding $finding): bool => $finding->blocking));
        $disposition = $findingCount === 0
            ? str_repeat(' ', 26)
            : sprintf('%3d blocking  %3d advisory', $blocking, $findingCount - $blocking);
        $errorCount = count($auditResult->errors);
        $errors = str_pad($errorCount === 0 ? '' : sprintf('%d error%s', $errorCount, $errorCount === 1 ? '' : 's'), 10);
        $time = str_pad($this->duration($auditResult->durationMs), 9, ' ', STR_PAD_LEFT);
        $resultStyle = match (true) {
            !$auditResult->succeeded() && $findingCount === 0 => 'red',
            $findingCount === 0 => 'green',
            default => 'default',
        };

        return sprintf(
            '%s  <options=bold>%s</> <fg=%s>%s</> <fg=gray>%s</> <fg=gray>%s</> <fg=red>%s</> <fg=gray>%s</>',
            $status,
            OutputFormatter::escape($label),
            $resultStyle,
            OutputFormatter::escape($result),
            OutputFormatter::escape($severity),
            OutputFormatter::escape($disposition),
            OutputFormatter::escape($errors),
            OutputFormatter::escape($time),
        );
    }

    /** @param list<Finding> $findings */
    public function plainSeveritySummary(array $findings): string
    {
        $labels = ['critical' => 'C', 'high' => 'H', 'medium' => 'M', 'low' => 'L'];
        $counts = $this->severityCounts($findings);
        $parts = [];
        foreach ($labels as $severity => $label) {
            $count = $counts[$severity];
            if ($count > 0) {
                $parts[] = $label . ' ' . $count;
            }
        }

        return implode('  ', $parts);
    }

    /**
     * @param list<Finding> $findings
     * @return array{critical: int, high: int, medium: int, low: int}
     */
    private function severityCounts(array $findings): array
    {
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        foreach ($findings as $finding) {
            $counts[$finding->severity->value]++;
        }

        return $counts;
    }

    public function auditLabel(string $audit): string
    {
        return strtoupper(str_replace('-', ' ', $audit));
    }

    public function severityLabel(string $severity): string
    {
        $color = match ($severity) {
            'critical' => 'red',
            'high' => 'magenta',
            'medium' => 'yellow',
            default => 'blue',
        };

        return sprintf('<fg=%s;options=bold>%s</>', $color, strtoupper($severity));
    }

    public function duration(float $milliseconds): string
    {
        return $milliseconds >= 1000
            ? number_format($milliseconds / 1000, 2) . 's'
            : number_format($milliseconds, 1) . 'ms';
    }
}
