<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Support\Paths;
use Symfony\Component\Console\Output\OutputInterface;

final class ReportWriter
{
    public function __construct(private readonly ReportFormatterFactory $formatters) {}

    /**
     * @param list<array{string, string}> $destinations
     * @param array<string, mixed>|null $comparison
     */
    public function publish(
        OutputInterface $output,
        \Dgtlss\Warden\ValueObjects\AuditReport $report,
        array $destinations,
        ?array $comparison = null,
        string $comparisonPath = '',
        bool $redact = false,
    ): bool {
        if ($redact) {
            $redactor = new ReportRedactor();
            $report = $redactor->report($report);
            $comparison = $comparison === null ? null : $redactor->comparison($comparison, $report);
        }
        if ($comparison !== null && $comparisonPath !== '') {
            $json = json_encode($comparison, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);
            if (!$this->writeReport($output, $json . PHP_EOL, $comparisonPath, $redact)) {
                return false;
            }
        }
        foreach ($destinations as [$format, $path]) {
            $decorated = $format === 'console' && $path === '-' && $output->isDecorated();
            $contents = $this->formatters->make($format, $decorated, $comparison)->format($report);
            if (!$this->writeReport($output, $contents, $path, $redact)) {
                return false;
            }
        }
        return true;
    }

    /** @param list<string> $destinations */
    public function distinct(array $destinations): bool
    {
        $seen = [];
        foreach ($destinations as $destination) {
            if ($destination === '-' || $destination === '') {
                continue;
            }

            $path = $this->canonicalReportPath($this->reportPath($destination));
            $stat = @stat($path);
            // Existing hard links share an inode even though realpath differs.
            $key = is_array($stat) && $stat['ino'] !== 0
                ? sprintf('inode:%s:%s', $stat['dev'], $stat['ino'])
                : 'path:' . (DIRECTORY_SEPARATOR === '\\' ? strtolower($path) : $path);
            if (isset($seen[$key])) {
                return false;
            }

            $seen[$key] = true;
        }

        return true;
    }

    public function reportPath(string $outputFile): string
    {
        return Paths::application($outputFile);
    }

    private function canonicalReportPath(string $path, int $links = 0): string
    {
        $resolved = realpath($path);
        if ($resolved !== false) {
            return $resolved;
        }

        // Resolve the parent when the report does not exist yet, including directory symlinks.
        $parent = realpath(dirname($path));
        $path = ($parent !== false ? $parent : dirname($path)) . DIRECTORY_SEPARATOR . basename($path);
        if ($links < 40 && is_link($path)) {
            $target = readlink($path);
            if ($target !== false) {
                return $this->canonicalReportPath(
                    Paths::absolute($target) ? $target : dirname($path) . DIRECTORY_SEPARATOR . $target,
                    $links + 1,
                );
            }
        }

        return $path;
    }

    public function writeReport(OutputInterface $output, string $report, string $outputFile, bool $redact = false): bool
    {
        if ($outputFile === '-') {
            $output->write($report, false, OutputInterface::OUTPUT_RAW);

            return true;
        }

        $path = $this->reportPath($outputFile);
        if (@file_put_contents($path, $report) !== strlen($report)) {
            fwrite(STDERR, $redact ? 'Unable to write redacted report.' . PHP_EOL : sprintf('Unable to write report to %s.', $outputFile) . PHP_EOL);

            return false;
        }

        return true;
    }
}
