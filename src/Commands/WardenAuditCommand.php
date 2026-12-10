<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Carbon\CarbonImmutable;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Services\NotificationDispatcher;
use Dgtlss\Warden\Services\ReportFormatterFactory;
use Dgtlss\Warden\Services\ReportComparisonService;
use Dgtlss\Warden\Services\SuppressionService;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Illuminate\Console\Command;
use Symfony\Component\Console\Formatter\OutputFormatter;
use Throwable;

final class WardenAuditCommand extends Command
{
    protected $signature = 'warden:audit
        {--profile=ci : Audit profile (ci|production|local)}
        {--scope=production : Dependency scope (production|all)}
        {--fail-on=low : Failure threshold (low|medium|high|critical|never)}
        {--format=console : Report format (console|json|json-v2.1|github|gitlab|sarif|junit)}
        {--output-file=- : Write the report to stdout (-) or a file}
        {--report=* : Additional report as format:path (repeatable; same scan and gate)}
        {--only= : Comma-separated audit IDs to run}
        {--skip= : Comma-separated audit IDs to skip}
        {--compare-to= : Complete base-branch Warden JSON report to compare against}
        {--only-new : Gate introduced or escalated findings while retaining the full report}
        {--comparison-output= : Write introduced, existing and resolved findings as a separate JSON report}
        {--notify : Send opt-in notifications after report generation}
        {--notify-on-finding : Send opt-in notifications only when active findings remain}';

    protected $description = 'Run deterministic security audits for a Laravel deployment.';

    public function __construct(
        private readonly AuditRunner $auditRunner,
        private readonly SuppressionService $suppressionService,
        private readonly ReportFormatterFactory $reportFormatterFactory,
        private readonly NotificationDispatcher $notificationDispatcher,
    ) {
        parent::__construct();
    }

    public function handle(): int
    {
        $profile = (string) $this->option('profile');
        $scope = (string) $this->option('scope');
        $failOn = (string) $this->option('fail-on');
        $format = (string) $this->option('format');
        $outputFile = (string) $this->option('output-file');
        $only = $this->csvOption('only');
        $skip = $this->csvOption('skip');
        $timeout = config('warden.audits.timeout', 300);

        // A destination conflict must not even overwrite the primary report with an error.
        if (!$this->reportDestinationsAreDistinct($outputFile)) {
            $this->writeError('Report output paths must be distinct.');
            return 2;
        }

        $validationError = $this->validateOptions($profile, $scope, $failOn, $format, $outputFile, $timeout, $only, $skip);
        if ($validationError !== null) {
            return $this->renderInvalidConfiguration($validationError, $profile, $scope, $format, $outputFile, $failOn);
        }

        $scannedAt = CarbonImmutable::now();
        $baseReport = null;
        if ((string) $this->option('compare-to') !== '') {
            try {
                $baseReport = (new ReportComparisonService())->read($this->reportPath((string) $this->option('compare-to')));
            } catch (Throwable $throwable) {
                return $this->renderInvalidConfiguration($throwable->getMessage(), $profile, $scope, $format, $outputFile, $failOn);
            }
        }

        $auditContext = new AuditContext(
            profile: $profile,
            scope: $scope,
            timeout: (int) $timeout,
            only: $only,
            skip: $skip,
            scannedAt: $scannedAt,
        );
        $progress = $format === 'console' && $outputFile === '-'
            ? function (string $audit, string $status, ?float $duration): void {
                if ($status !== 'running') {
                    $symbol = $status === 'done' ? '<fg=green>✓</>' : '<fg=red>✗</>';
                    $this->line(sprintf(
                        '%s  <options=bold>%-20s</> <fg=gray>%9s</>',
                        $symbol,
                        OutputFormatter::escape($audit),
                        number_format($duration ?? 0, 1) . 'ms',
                    ));
                }
            }
            : null;

        $suppressionErrors = $this->suppressionService->errors(now: $scannedAt);
        $auditReport = $suppressionErrors === []
            ? $this->suppressionService->apply($this->auditRunner->run($auditContext, $progress))
            : new AuditReport($auditContext, [], configurationErrors: $suppressionErrors, scannedAt: $scannedAt);

        $auditReport = $auditReport->withGate($failOn);

        $comparison = null;
        if ($baseReport !== null) {
            try {
                $comparison = (new ReportComparisonService())->compare($baseReport, $auditReport);
                if ((bool) $this->option('only-new')) {
                    $auditReport = $auditReport->withIntroducedFindings(array_column($comparison['introduced'], 'fingerprint'));
                }
                $comparison['gate'] = ['mode' => (bool) $this->option('only-new') ? 'introduced' : 'all',
                    'fail_on' => $failOn, 'exit_code' => $auditReport->exitCode()];
            } catch (Throwable $throwable) {
                $auditReport = $auditReport->withFilteredFindings($auditReport->audits, $auditReport->ignoredFindings,
                    [...$auditReport->configurationErrors, new AuditError('comparison', 'comparison_failed', $throwable->getMessage())]);
                $comparison = ['schema_version' => '1.0.0', 'kind' => 'warden-comparison', 'status' => 'failed', 'errors' => [$throwable->getMessage()]];
            }
        }

        if ($comparison !== null && (string) $this->option('comparison-output') !== '') {
            if (!$this->writeReport(json_encode($comparison, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL,
                (string) $this->option('comparison-output'))) {
                return 2;
            }
        }

        try {
            $rendered = $this->reportFormatterFactory->make(
                $format,
                $format === 'console' && $outputFile === '-' && $this->output->isDecorated(),
            )->format($auditReport);
        } catch (Throwable $throwable) {
            $this->writeError('Report generation failed: ' . $throwable->getMessage());

            return 2;
        }

        if (!$this->writeReport($rendered, $outputFile)) {
            return 2;
        }

        if (($comparison['status'] ?? null) === 'completed' && $format === 'console' && $outputFile === '-') {
            $this->line(sprintf('Comparison: %d introduced, %d existing, %d resolved findings. Gate: %s.',
                $comparison['summary']['introduced'], $comparison['summary']['existing'], $comparison['summary']['resolved'],
                $comparison['gate']['mode']));
        }

        foreach ($this->additionalReports() as [$reportFormat, $reportPath]) {
            try {
                if (!$this->writeReport($this->reportFormatterFactory->make($reportFormat)->format($auditReport), $reportPath)) {
                    return 2;
                }
            } catch (Throwable $throwable) {
                $this->writeError('Report generation failed: ' . $throwable->getMessage());
                return 2;
            }
        }

        $notifyOnFinding = (bool) $this->option('notify-on-finding');
        if ((bool) $this->option('notify') || $notifyOnFinding) {
            foreach ($this->notificationDispatcher->send($auditReport, onlyOnFindings: $notifyOnFinding) as $warning) {
                $this->writeError($warning);
            }
        }

        return $auditReport->exitCode();
    }

    /** @return list<array{string, string}> */
    private function additionalReports(): array
    {
        $reports = [];
        foreach ((array) $this->option('report') as $report) {
            $parts = explode(':', (string) $report, 2);
            $reports[] = [$parts[0], $parts[1] ?? ''];
        }

        return $reports;
    }

    /** @return list<string> */
    private function csvOption(string $name): array
    {
        $value = $this->option($name);
        if (!is_string($value) || trim($value) === '') {
            return [];
        }

        $items = array_map('trim', explode(',', $value));
        $items = array_values(array_unique(array_filter($items, static fn (string $item): bool => $item !== '')));
        sort($items);

        return $items;
    }

    /**
     * @param list<string> $only
     * @param list<string> $skip
     */
    private function validateOptions(
        string $profile,
        string $scope,
        string $failOn,
        string $format,
        string $outputFile,
        mixed $timeout,
        array $only,
        array $skip,
    ): ?string {
        $valid = [
            'profile' => ['ci', 'production', 'local'],
            'scope' => ['production', 'all'],
            'fail-on' => ['low', 'medium', 'high', 'critical', 'never'],
            'format' => ['console', 'json', 'json-v2.1', 'github', 'gitlab', 'sarif', 'junit'],
        ];

        if (((bool) $this->option('only-new') || (string) $this->option('comparison-output') !== '')
            && (string) $this->option('compare-to') === '') {
            return '--only-new and --comparison-output require --compare-to.';
        }

        if ((string) $this->option('comparison-output') === '-') {
            return '--comparison-output requires a file path; stdout is reserved for the primary report.';
        }

        foreach (['profile' => $profile, 'scope' => $scope, 'fail-on' => $failOn, 'format' => $format] as $option => $value) {
            if (!in_array($value, $valid[$option], true)) {
                return sprintf('Invalid --%s value "%s". Expected one of: %s.', $option, $value, implode(', ', $valid[$option]));
            }
        }

        foreach ($this->additionalReports() as [$reportFormat, $reportPath]) {
            if (!in_array($reportFormat, $valid['format'], true) || $reportPath === '' || $reportPath === '-') {
                return '--report requires format:path with a supported format and a file path.';
            }
        }

        if ($outputFile === '') {
            return '--output-file cannot be empty.';
        }

        if (!is_int($timeout) || $timeout < 1 || $timeout > 3600) {
            return 'warden.audits.timeout must be an integer between 1 and 3600 seconds.';
        }

        $overlap = array_intersect($only, $skip);
        if ($overlap !== []) {
            return sprintf('The same audit cannot be selected and skipped: %s.', implode(', ', $overlap));
        }

        if ($only !== [] || $skip !== []) {
            $available = $this->auditRunner->availableAuditIds();
            foreach ([...$only, ...$skip] as $audit) {
                if (!in_array($audit, $available, true)) {
                    return sprintf('Unknown audit "%s". Available audits: %s.', $audit, implode(', ', $available));
                }
            }
        }

        return null;
    }

    private function renderInvalidConfiguration(
        string $message,
        string $profile,
        string $scope,
        string $format,
        string $outputFile,
        string $failOn,
    ): int {
        $this->writeError($message);
        if (!in_array($format, ['json', 'json-v2.1', 'github', 'gitlab', 'sarif', 'junit'], true)) {
            return 2;
        }

        $auditContext = new AuditContext(
            profile: in_array($profile, ['ci', 'production', 'local'], true) ? $profile : 'ci',
            scope: in_array($scope, ['production', 'all'], true) ? $scope : 'production',
        );
        $auditReport = new AuditReport(
            $auditContext,
            [],
            configurationErrors: [new AuditError('configuration', 'invalid_option', $message)],
            scannedAt: CarbonImmutable::now(),
            failOn: in_array($failOn, ['low', 'medium', 'high', 'critical', 'never'], true) ? $failOn : 'low',
        );
        $rendered = $this->reportFormatterFactory->make($format)->format($auditReport);
        $this->writeReport($rendered, $outputFile === '' ? '-' : $outputFile);

        return 2;
    }

    private function reportDestinationsAreDistinct(string $outputFile): bool
    {
        $destinations = [...array_column($this->additionalReports(), 1), $outputFile,
            (string) $this->option('comparison-output'), (string) $this->option('compare-to')];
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

    private function reportPath(string $outputFile): string
    {
        return str_starts_with($outputFile, DIRECTORY_SEPARATOR) ? $outputFile : base_path($outputFile);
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
                    str_starts_with($target, DIRECTORY_SEPARATOR) ? $target : dirname($path) . DIRECTORY_SEPARATOR . $target,
                    $links + 1,
                );
            }
        }

        return $path;
    }

    private function writeReport(string $report, string $outputFile): bool
    {
        if ($outputFile === '-') {
            $this->output->write($report);

            return true;
        }

        $path = $this->reportPath($outputFile);
        if (@file_put_contents($path, $report) === false) {
            $this->writeError(sprintf('Unable to write report to %s.', $outputFile));

            return false;
        }

        return true;
    }

    private function writeError(string $message): void
    {
        fwrite(STDERR, $message . PHP_EOL);
    }
}
