<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Enums\FailureThreshold;
use Dgtlss\Warden\Enums\ReportFormat;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Services\ChangedFiles;
use Dgtlss\Warden\ValueObjects\AuditContext;
use InvalidArgumentException;
use Symfony\Component\Console\Input\InputInterface;

/** @internal Validated options for one invocation of warden:audit. */
final readonly class AuditOptions
{
    /** @param list<array{string, string}> $destinations */
    private function __construct(
        public AuditContext $context,
        public FailureThreshold $threshold,
        public array $destinations,
        public string $basePath,
        public string $comparisonPath,
        public bool $onlyNew,
        public bool $extended,
        public bool $notify,
        public bool $notifyOnFinding,
    ) {}

    public function console(): bool
    {
        return $this->destinations[0] === [ReportFormat::Console->value, '-'];
    }

    /** @return list<array{string, string}> */
    public static function destinations(InputInterface $input): array
    {
        $reports = [[(string) $input->getOption('format'), (string) $input->getOption('output-file')]];
        foreach ((array) $input->getOption('report') as $report) {
            $parts = explode(':', (string) $report, 2);
            $reports[] = [$parts[0], $parts[1] ?? ''];
        }
        return $reports;
    }

    /** @param list<array{string, string}> $destinations */
    public static function fromInput(InputInterface $input, AuditRunner $runner, ChangedFiles $changes, array $destinations): self
    {
        $context = AuditSelection::context($input, $runner);
        $version = (string) $input->getOption('comparison-version');
        $base = (string) $input->getOption('compare-to');
        $comparison = (string) $input->getOption('comparison-output');
        $onlyNew = (bool) $input->getOption('only-new');
        if (!in_array($version, ['1', '2'], true)) {
            throw new InvalidArgumentException('Unsupported comparison version.');
        }
        if (($onlyNew || $comparison !== '') && $base === '') {
            throw new InvalidArgumentException('--only-new and --comparison-output require --compare-to.');
        }
        if ($comparison === '-') {
            throw new InvalidArgumentException('--comparison-output requires a file path; stdout is reserved for the primary report.');
        }

        $threshold = (string) ($input->getOption('fail-on') ?? $context->preset->threshold()->value);
        $format = $destinations[0][0];
        if (FailureThreshold::tryFrom($threshold) === null) {
            throw new InvalidArgumentException(sprintf('Invalid --fail-on value "%s". Expected one of: %s.', $threshold, implode(', ', array_column(FailureThreshold::cases(), 'value'))));
        }
        if (ReportFormat::tryFrom($format) === null) {
            throw new InvalidArgumentException(sprintf('Invalid --format value "%s". Expected one of: %s.', $format, implode(', ', array_column(ReportFormat::cases(), 'value'))));
        }
        if ($destinations[0][1] === '') {
            throw new InvalidArgumentException('--output-file cannot be empty.');
        }
        foreach (array_slice($destinations, 1) as [$type, $path]) {
            if (ReportFormat::tryFrom($type) === null || $path === '' || $path === '-') {
                throw new InvalidArgumentException('--report requires format:path with a supported format and a file path.');
            }
        }

        $onFinding = (bool) $input->getOption('notify-on-finding');
        $notify = $onFinding || $input->getOption('notify');
        if ($notify && $input->getOption('redact')) {
            throw new InvalidArgumentException('Redacted reports cannot be combined with notifications.');
        }
        $staged = (bool) $input->getOption('staged');
        $since = $input->getOption('since');
        $modes = (int) $input->getOption('changed') + (int) $staged + (int) ($since !== null);
        if ($modes > 0) {
            if ($modes !== 1 || $base !== '' || $context->skip !== [] || !in_array($context->only, [[], ['source']], true)
                || $since === '' || $notify || count($destinations) !== 1 || !in_array($format, ['console', 'json', 'json-v2.1', 'html', 'markdown'], true)) {
                throw new InvalidArgumentException('Select one incremental mode with console, HTML, Markdown or JSON. Partial scans are source-only without comparisons, notifications or additional reports.');
            }

            $files = $changes->select($staged, (string) $since, $context->timeout);
            $context = new AuditContext($context->profile, $context->scope, $context->timeout,
                only: ['source'], scannedAt: $context->scannedAt, files: $files, preset: $context->preset);
        }

        return new self($context, FailureThreshold::from($threshold), $destinations, $base, $comparison, $onlyNew, $version === '2', $notify, $onFinding);
    }
}
