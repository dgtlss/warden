<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Carbon\CarbonImmutable;
use Dgtlss\Warden\Enums\ComparisonStatus;
use Dgtlss\Warden\Enums\FailureThreshold;
use Dgtlss\Warden\Enums\PolicyPreset;
use Dgtlss\Warden\Enums\ReportFormat;
use Dgtlss\Warden\Services\AuditPipeline;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Services\ChangedFiles;
use Dgtlss\Warden\Services\NotificationDispatcher;
use Dgtlss\Warden\Services\ReportComparisonService;
use Dgtlss\Warden\Services\ReportFormatterFactory;
use Dgtlss\Warden\Services\ReportWriter;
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
        {--preset= : Policy preset (standard|strict|api|legacy)}
        {--profile=ci : Audit profile (ci|production|local)}
        {--scope=production : Dependency scope (production|all)}
        {--fail-on= : Override preset threshold (low|medium|high|critical|never)}
        {--format=console : Report format (console|json|json-v2.1|github|gitlab|sarif|junit|html|markdown)}
        {--redact : Remove project details from all output reports}
        {--output-file=- : Write the report to stdout (-) or a file}
        {--report=* : Additional report as format:path (repeatable; same scan and gate)}
        {--only= : Comma-separated audit IDs to run}
        {--skip= : Comma-separated audit IDs to skip}
        {--changed : Partial source scan of changes against HEAD and untracked files}
        {--staged : Partial source scan of staged files without unstaged edits}
        {--since= : Partial source scan of changes against a Git revision}
        {--comparison-version=1 : Comparison contract (1 or 2)}
        {--compare-to= : Complete base-branch Warden JSON report to compare against}
        {--only-new : Gate introduced or escalated findings while retaining the full report}
        {--comparison-output= : Write introduced, existing and resolved findings as a separate JSON report}
        {--notify : Send opt-in notifications after report generation}
        {--notify-on-finding : Send opt-in notifications only when active findings remain}';

    protected $description = 'Run deterministic security audits for a Laravel deployment.';

    private readonly ReportWriter $writer;

    private readonly AuditPipeline $pipeline;

    public function __construct(
        private readonly AuditRunner $auditRunner,
        SuppressionService $suppressionService,
        ReportFormatterFactory $reportFormatterFactory,
        private readonly NotificationDispatcher $notificationDispatcher,
        private readonly ChangedFiles $changedFiles = new ChangedFiles(),
        private readonly ReportComparisonService $comparisons = new ReportComparisonService(),
    ) {
        parent::__construct();
        $this->writer = new ReportWriter($reportFormatterFactory);
        $this->pipeline = new AuditPipeline($suppressionService, $this->comparisons);
    }

    public function handle(): int
    {
        $redact = (bool) $this->option('redact');
        $destinations = AuditOptions::destinations($this->input);
        // Never write an error report over an input or a second destination.
        if (!$this->writer->distinct([...array_column($destinations, 1),
            (string) $this->option('comparison-output'), (string) $this->option('compare-to')])) {
            $this->writeError('Report output paths must be distinct.');
            return 2;
        }

        try {
            $options = AuditOptions::fromInput($this->input, $this->auditRunner, $this->changedFiles, $destinations);
            $base = $options->basePath === '' ? null : $this->comparisons->read($this->writer->reportPath($options->basePath));
        } catch (Throwable $throwable) {
            return $this->renderInvalidConfiguration($throwable->getMessage());
        }

        if ($options->context->files !== null) {
            $this->writeError('Partial source scan. Run the full audit in CI.');
        }
        [$auditReport, $comparison] = $this->pipeline->run(
            $this->auditRunner, $options->context, $options->console() && !$redact ? $this->progress() : null,
            $options->threshold->value, $base, $options->onlyNew, $options->extended,
        );

        try {
            if (!$this->writer->publish($this->output, $auditReport, $options->destinations, $comparison, $options->comparisonPath, $redact)) {
                return 2;
            }
        } catch (Throwable $throwable) {
            $this->writeError($redact ? 'Redacted report generation failed.' : 'Report generation failed: ' . $throwable->getMessage());
            return 2;
        }

        if (($comparison['status'] ?? null) === ComparisonStatus::Completed->value && $options->console()) {
            if (isset($comparison['summary']['suppressed'])) {
                $this->line(sprintf('%d suppressed, %d reactivated, %d escalated.', $comparison['summary']['suppressed'], $comparison['summary']['reactivated'], $comparison['summary']['escalated']));
            }
            $this->line(sprintf('Comparison: %d introduced, %d existing, %d resolved findings. Gate: %s.',
                $comparison['summary']['introduced'], $comparison['summary']['existing'], $comparison['summary']['resolved'],
                $comparison['gate']['mode']));
        }

        if ($options->notify) {
            foreach ($this->notificationDispatcher->send($auditReport, onlyOnFindings: $options->notifyOnFinding) as $warning) {
                $this->writeError($warning);
            }
        }

        return $auditReport->exitCode();
    }

    /** @return callable(string, string, ?float): void */
    private function progress(): callable
    {
        return function (string $audit, string $status, ?float $duration): void {
            if ($status !== 'running') {
                $symbol = $status === 'done' ? '<fg=green>✓</>' : '<fg=red>✗</>';
                $this->line(sprintf(
                    '%s  <options=bold>%-20s</> <fg=gray>%9s</>',
                    $symbol,
                    OutputFormatter::escape($audit),
                    number_format($duration ?? 0, 1) . 'ms',
                ));
            }
        };
    }

    private function renderInvalidConfiguration(string $message): int
    {
        $value = $this->option('preset') ?? config('warden.preset', 'standard');
        $preset = is_string($value) ? PolicyPreset::tryFrom($value) : null;
        $preset ??= PolicyPreset::Standard;
        $profile = (string) $this->option('profile');
        $scope = (string) $this->option('scope');
        $failOn = (string) ($this->option('fail-on') ?? $preset->threshold()->value);
        $format = (string) $this->option('format');
        $outputFile = (string) $this->option('output-file');
        $redact = (bool) $this->option('redact');
        if ($redact) {
            $message = $this->option('notify') || $this->option('notify-on-finding')
                ? 'Redacted reports cannot be combined with notifications.'
                : 'Invalid scan configuration. Review options and comparison input privately.';
        }
        $this->writeError($message);
        if (ReportFormat::tryFrom($format) === null || $format === 'console') {
            return 2;
        }

        $auditContext = new AuditContext(
            profile: \Dgtlss\Warden\Enums\AuditProfile::tryFrom($profile)->value ?? 'ci',
            scope: \Dgtlss\Warden\Enums\DependencyScope::tryFrom($scope)->value ?? 'production',
            preset: $preset,
        );
        $auditReport = new AuditReport(
            $auditContext,
            [],
            configurationErrors: [new AuditError('configuration', 'invalid_option', $message)],
            scannedAt: CarbonImmutable::now(),
            failOn: FailureThreshold::tryFrom($failOn)->value ?? 'low',
        );
        $this->writer->publish($this->output, $auditReport, [[$format, $outputFile === '' ? '-' : $outputFile]], redact: $redact);

        return 2;
    }

    private function writeError(string $message): void
    {
        fwrite(STDERR, $message . PHP_EOL);
    }
}
