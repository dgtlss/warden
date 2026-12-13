<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Reporters;

use Dgtlss\Warden\Contracts\ReportFormatter;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\Finding;
use Symfony\Component\Console\Formatter\OutputFormatter;

final class ConsoleReporter implements ReportFormatter
{
    private const WIDTH = 96;

    private const CHECK_TABLE_WIDTH = 112;

    private readonly OutputFormatter $outputFormatter;

    public function __construct(bool $decorated = false)
    {
        $this->outputFormatter = new OutputFormatter($decorated);
    }

    public function format(AuditReport $auditReport): string
    {
        $summary = new ConsoleSummary();
        $findings = $auditReport->findings();
        $errors = $auditReport->errors();
        $duration = array_sum(array_map(static fn ($audit): float => $audit->durationMs, $auditReport->audits));
        $completed = count(array_filter($auditReport->audits, static fn ($audit): bool => $audit->succeeded()));
        $failed = count($auditReport->audits) - $completed;
        $blocking = count(array_filter($findings, static fn (Finding $finding): bool => $finding->blocking));

        $lines = [
            '',
            sprintf('<fg=cyan;options=bold>WARDEN %s</>  <options=bold>%sSECURITY AUDIT</>', $this->escape($auditReport->wardenVersion()), $auditReport->context->files === null ? '' : 'PARTIAL '),
            sprintf(
                '<fg=gray>%s profile  •  %s dependencies  •  %s</>',
                $this->escape(strtoupper($auditReport->context->profile)),
                $this->escape($auditReport->context->scope),
                $summary->duration($duration),
            ),
            '',
            sprintf(
                '<fg=green>%d audit%s completed</>%s  •  <options=bold>%d active finding%s</>  •  %d ignored',
                $completed,
                $completed === 1 ? '' : 's',
                $failed > 0 ? sprintf('  •  <fg=red>%d failed</>', $failed) : '',
                count($findings),
                count($findings) === 1 ? '' : 's',
                count($auditReport->ignoredFindings),
            ),
            sprintf(
                '%s  •  <options=bold>%d blocking</>  •  <fg=gray>%d advisory</>',
                $summary->severitySummary($findings),
                $blocking,
                count($findings) - $blocking,
            ),
        ];

        $lines[] = sprintf('Gate: --fail-on=%s; exit %d', $auditReport->failOn, $auditReport->exitCode());

        if ($auditReport->context->preset !== \Dgtlss\Warden\Enums\PolicyPreset::Standard) {
            $lines[] = 'Policy preset: ' . $auditReport->context->preset->value;
        }

        if ($auditReport->audits !== []) {
            $lines[] = '';
            $lines[] = '<options=bold>CHECK RESULTS</>';
            $lines[] = '<fg=gray>' . str_repeat('─', self::CHECK_TABLE_WIDTH) . '</>';
            $lines[] = '<fg=gray>' . $this->escape(sprintf(
                '   %-20s %-13s %-26s %-26s %-10s %9s',
                'CHECK',
                'RESULT',
                'SEVERITY',
                'DISPOSITION',
                'ERRORS',
                'TIME',
            )) . '</>';
            foreach ($auditReport->audits as $audit) {
                $lines[] = $summary->auditSummary($audit);
                if ($audit->coverage !== null) {
                    $lines[] = sprintf('   Coverage: %d scanned; %d skipped; %d errors', $audit->coverage['scanned'], $audit->coverage['skipped'], $audit->coverage['errors']);
                }
            }
        }

        if ($errors !== []) {
            $lines[] = '';
            $lines[] = '<fg=red;options=bold>SCAN INCOMPLETE</>  <fg=red>' . count($errors) . ' error' . (count($errors) === 1 ? '' : 's') . '</>';
            $lines[] = '<fg=red>' . str_repeat('─', 72) . '</>';
            foreach ($errors as $error) {
                $lines[] = sprintf(
                    '<fg=red>●</> <options=bold>%s</>  <fg=gray>%s</>',
                    $this->escape($summary->auditLabel($error->audit)),
                    $this->escape($error->code),
                );
                array_push($lines, ...$this->detail('Message', $error->message));
                $lines[] = '';
            }
        }

        if ($findings === []) {
            $lines[] = '';
            $lines[] = $errors === []
                ? '<fg=green;options=bold>✓ No active security findings.</>'
                : '<fg=gray>No findings were reported before the scan stopped.</>';

            return $this->render($lines);
        }

        foreach ($auditReport->audits as $audit) {
            if ($audit->findings === []) {
                continue;
            }

            $lines[] = '';
            $lines[] = sprintf(
                '<fg=cyan;options=bold>%s</>  <options=bold>%d finding%s</>  <fg=gray>• %s</>%s',
                $this->escape($summary->auditLabel($audit->audit)),
                count($audit->findings),
                count($audit->findings) === 1 ? '' : 's',
                $this->escape($summary->plainSeveritySummary($audit->findings)),
                $audit->succeeded() ? '' : '  <fg=red;options=bold>INCOMPLETE</>',
            );
            $lines[] = '<fg=cyan>' . str_repeat('━', 72) . '</>';

            $groups = FindingGroups::groups($audit->findings);
            foreach (['critical', 'high', 'medium', 'low'] as $severity) {
                $section = array_values(array_filter($groups, static fn (array $group): bool => $group['severity'] === $severity));
                if ($section === []) {
                    continue;
                }

                $sectionCount = array_sum(array_map(static fn (array $group): int => count($group['findings']), $section));
                $lines[] = sprintf('%s  <fg=gray>%d</>', $summary->severityLabel($severity), $sectionCount);

                foreach ($section as $group) {
                    $count = count($group['findings']);
                    $suffix = $count > 1 ? sprintf('  <fg=gray>· %d occurrences</>', $count) : '';
                    $advisory = $group['blocking'] ? '' : '  <fg=yellow>ADVISORY</>';
                    $lines[] = sprintf('  ● <options=bold>%s</>%s%s', $this->escape($group['title']), $suffix, $advisory);
                    $lines[] = sprintf('    <fg=gray>%s</>', $this->escape($group['id']));

                    $descriptions = array_values(array_unique(array_map(static fn (Finding $finding): string => $finding->description, $group['findings'])));
                    if (count($descriptions) === 1) {
                        array_push($lines, ...$this->detail('Why', $descriptions[0]));
                    }

                    $packages = array_values(array_unique(array_filter(array_map(static fn (Finding $finding): ?string => $finding->package, $group['findings']))));
                    if ($packages !== []) {
                        array_push($lines, ...$this->detail('Package', implode(', ', $packages)));
                    }

                    $locations = FindingGroups::locations($group['findings']);
                    if ($locations !== []) {
                        array_push($lines, ...$this->locationLines($locations));
                    }

                    $references = array_values(array_unique(array_filter(array_map(static fn (Finding $finding): ?string => $finding->reference, $group['findings']))));
                    foreach ($references as $reference) {
                        array_push($lines, ...$this->detail('Reference', $reference));
                    }

                    if ($group['remediation'] !== null) {
                        array_push($lines, ...$this->detail('Fix', $group['remediation'], '<fg=green>'));
                    }

                    $lines[] = '';
                }
            }
        }

        if ($auditReport->ignoredFindings !== []) {
            $lines[] = sprintf(
                '<fg=gray>%d finding%s suppressed by reviewed policy or baseline.</>',
                count($auditReport->ignoredFindings),
                count($auditReport->ignoredFindings) === 1 ? '' : 's',
            );
        }

        return $this->render($lines);
    }

    /**
     * @param list<string> $locations
     * @return list<string>
     */
    private function locationLines(array $locations): array
    {
        $lines = [];
        foreach ($locations as $index => $location) {
            $branch = $index === array_key_last($locations) ? '└─' : '├─';
            $label = $index === 0 ? '    Where      ' : '               ';
            $lines[] = sprintf('<fg=gray>%s%s %s</>', $label, $branch, $this->escape($location));
        }

        return $lines;
    }

    /** @return list<string> */
    private function detail(string $label, string $text, string $style = '<fg=gray>'): array
    {
        $prefix = '    ' . str_pad($label, 10) . ' ';
        $wrapped = explode("\n", wordwrap($text, self::WIDTH - strlen($prefix), "\n", false));
        $lines = [];
        foreach ($wrapped as $index => $line) {
            $lines[] = sprintf('%s%s%s</>', $style, $index === 0 ? $prefix : str_repeat(' ', strlen($prefix)), $this->escape($line));
        }

        return $lines;
    }

    /** @param list<string> $lines */
    private function render(array $lines): string
    {
        return $this->outputFormatter->format(implode(PHP_EOL, $lines) . PHP_EOL) ?? '';
    }

    private function escape(string $value): string
    {
        return OutputFormatter::escape($value);
    }
}
