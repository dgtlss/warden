<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Carbon\CarbonImmutable;
use Dgtlss\Warden\Support\Paths;
use RuntimeException;

final readonly class ReportHistory
{
    public function __construct(private ReportComparisonService $comparisons) {}

    /** @return list<array<string, mixed>> */
    public function load(string $directory, int $days): array
    {
        if ($directory === '' || $days < 1 || $days > 36500) {
            throw new RuntimeException('Provide a report directory and a positive number of days.');
        }
        $directory = Paths::application($directory);
        $reports = [];
        foreach (glob(rtrim($directory, '/') . '/*.json') ?: [] as $path) {
            $report = $this->comparisons->read($path);
            $time = CarbonImmutable::parse($report['run']['scanned_at']);
            if ($time->greaterThanOrEqualTo(CarbonImmutable::now()->subDays($days))) {
                $report['time'] = $time;
                $reports[] = $report;
            }
        }
        if ($reports === []) {
            throw new RuntimeException('No complete reports found. Store dated Warden JSON reports in the history directory.');
        }
        usort($reports, static fn (array $a, array $b): int => $a['time'] <=> $b['time']);
        return $reports;
    }

    /** @param list<array<string, mixed>> $reports
     * @return list<array<string, mixed>>
     */
    public function trends(array $reports): array
    {
        $rows = [];
        $seen = [];
        $previous = null;
        foreach ($reports as $report) {
            $changes = $previous === null ? null : $this->comparisons->compareReports($previous, $report, true)['summary'];
            $current = array_count_values(array_column($report['findings'], 'fingerprint'));
            $seen = array_intersect_key($seen, $current);
            $age = 0;
            $ages = [];
            foreach (array_keys($current) as $key) {
                $seen[$key] ??= $report['time'];
                $ages[$key] = (int) $seen[$key]->diffInDays($report['time']);
                $age = max($age, $ages[$key]);
            }
            $rows[] = [
                'time' => $report['time']->toIso8601String(), 'active' => $report['summary']['total'],
                'new' => $changes['introduced'] ?? null, 'resolved' => $changes['resolved'] ?? null,
                'suppressed' => $changes['suppressed'] ?? null, 'reactivated' => $changes['reactivated'] ?? null,
                'escalated' => $changes['escalated'] ?? null,
                'ignored_delta' => $previous === null ? null : $report['summary']['ignored'] - $previous['summary']['ignored'],
                'age_days' => $ages,
                'ignored' => $report['summary']['ignored'], 'oldest_days' => $age,
                'duration_ms' => round(array_sum(array_column($report['audits'], 'duration_ms')), 1),
                'audits' => array_column($report['audits'], 'findings', 'id'),
                'coverage' => array_column($report['audits'], 'coverage', 'id'),
            ];
            $previous = $report;
        }
        return $rows;
    }
}
