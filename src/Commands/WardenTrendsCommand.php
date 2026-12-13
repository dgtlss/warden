<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Services\ReportHistory;
use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

final class WardenTrendsCommand extends Command
{
    protected $signature = 'warden:trends {--directory=storage/warden/history} {--days=30} {--format=console}';

    protected $description = 'Compare retained scans and show finding age, duration and coverage';

    public function handle(ReportHistory $history): int
    {
        try {
            $rows = $history->trends($history->load((string) $this->option('directory'), (int) $this->option('days')));
            if ($this->option('format') === 'json') {
                $this->output->writeln(json_encode($rows, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT), OutputInterface::OUTPUT_RAW);
            } elseif ($this->option('format') === 'console') {
                $this->table(['Date', 'Active', 'New', 'Resolved', 'Suppressed', 'Reactivated', 'Escalated', 'Ignored', 'Oldest (days)', 'ms', 'Findings / scanned by audit'],
                    array_map(static function (array $row): array {
                        $counts = [];
                        foreach ($row['audits'] as $id => $count) {
                            $counts[] = $id . ' ' . $count . '/' . ($row['coverage'][$id]['scanned'] ?? '—');
                        }
                        return [$row['time'], $row['active'], $row['new'] ?? '—', $row['resolved'] ?? '—',
                            $row['suppressed'] ?? '—', $row['reactivated'] ?? '—', $row['escalated'] ?? '—', $row['ignored'],
                            $row['oldest_days'], $row['duration_ms'], implode("\n", $counts)];
                    }, $rows));
            } else {
                return 2;
            }
            return 0;
        } catch (Throwable $throwable) {
            fwrite(STDERR, $throwable->getMessage() . PHP_EOL);
            return 2;
        }
    }
}
