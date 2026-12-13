<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Services\ReportHistory;
use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;
use Throwable;

final class WardenHistoryCommand extends Command
{
    protected $signature = 'warden:history {--directory=storage/warden/history} {--days=36500} {--format=console}';

    protected $description = 'List completed Warden reports retained locally';

    public function handle(ReportHistory $history): int
    {
        try {
            $reports = $history->load((string) $this->option('directory'), (int) $this->option('days'));
            $rows = array_map(static fn (array $report): array => [
                'time' => $report['run']['scanned_at'], 'version' => $report['warden_version'],
                'profile' => $report['run']['profile'], 'scope' => $report['run']['scope'],
                'active' => $report['summary']['total'], 'ignored' => $report['summary']['ignored'],
                'exit' => $report['gate']['exit_code'] ?? 'unknown',
            ], $reports);
            if ($this->option('format') === 'json') {
                $this->output->writeln(json_encode($rows, JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT), OutputInterface::OUTPUT_RAW);
            } elseif ($this->option('format') === 'console') {
                $this->table(array_keys($rows[0]), $rows);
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
