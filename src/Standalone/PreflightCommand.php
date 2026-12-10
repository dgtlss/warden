<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone;

use RuntimeException;
use Symfony\Component\Console\Command\Command;
use Symfony\Component\Console\Input\InputArgument;
use Symfony\Component\Console\Input\InputInterface;
use Symfony\Component\Console\Input\InputOption;
use Symfony\Component\Console\Output\OutputInterface;

final class PreflightCommand extends Command
{
    protected function configure(): void
    {
        $this->setName('preflight')
            ->setDescription('Inspect dependency execution surfaces without loading the target application')
            ->addArgument('path', InputArgument::OPTIONAL, 'Target project root', '.')
            ->addOption('base-ref', null, InputOption::VALUE_REQUIRED, 'Compare against a local Git commit reference')
            ->addOption('format', null, InputOption::VALUE_REQUIRED, 'console|json', 'console')
            ->addOption('fail-on', null, InputOption::VALUE_REQUIRED, 'low|medium|high|critical|never (default: high)', 'high')
            ->addOption('scope', null, InputOption::VALUE_REQUIRED, 'production|all', 'production');
    }

    protected function execute(InputInterface $input, OutputInterface $output): int
    {
        $format = $input->getOption('format');
        $report = self::emptyReport();
        try {
            $scope = $input->getOption('scope');
            $failOn = $input->getOption('fail-on');
            $baseRef = $input->getOption('base-ref');
            $path = $input->getArgument('path');
            if (!in_array($format, ['console', 'json'], true)
                || !in_array($scope, ['production', 'all'], true)
                || !in_array($failOn, ['low', 'medium', 'high', 'critical', 'never'], true)
                || ($baseRef !== null && (!is_string($baseRef) || $baseRef === ''))
                || !is_string($path)) {
                throw new RuntimeException('Invalid preflight options; see warden preflight --help.');
            }
            $report['scope'] = $scope;
            $report['fail_on'] = $failOn;
            $current = (new PreflightInspector())->inspect(new PreflightFiles($path), $scope);
            $base = null;
            if ($baseRef !== null) {
                $baseFiles = new PreflightFiles($path, $baseRef);
                $base = (new PreflightInspector())->inspect($baseFiles, $scope, false);
                $report['comparison'] = ['base_commit' => $baseFiles->commit, 'base_files' => $base['files']];
            }
            $report['files'] = $current['files'];
            $report['limitations'] = array_values(array_unique([...$report['limitations'], ...$current['limitations'], ...($base['limitations'] ?? [])]));
            $report['findings'] = $this->compare($current['findings'], $base['findings'] ?? null, $failOn);
            $report['status'] = 'completed';
            $exit = count(array_filter($report['findings'], static fn (array $finding): bool => $finding['gating'])) > 0 ? 1 : 0;
        } catch (RuntimeException $exception) {
            $report['errors'][] = $exception->getMessage();
            $exit = 2;
        } catch (\Throwable) {
            // Dependency/parser diagnostics may echo raw, untrusted input, including credentials.
            $report['errors'][] = 'Preflight could not complete. Check the scanner installation and input files.';
            $exit = 2;
        }
        $report['exit_code'] = $exit;
        if ($format === 'json') {
            $output->writeln(json_encode($report, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR), OutputInterface::OUTPUT_RAW);
        } else {
            $output->writeln('Warden preflight — partial static execution-surface inspection', OutputInterface::OUTPUT_RAW);
            foreach ($report['findings'] as $finding) {
                $output->writeln(sprintf('[%s] %s %s: %s (%s)%s',
                    $finding['status'], $finding['severity'], $finding['path'], $finding['title'],
                    $finding['subject'], $finding['gating'] ? ' [gate]' : '',
                ), OutputInterface::OUTPUT_RAW);
            }
            foreach ($report['errors'] as $error) {
                $output->writeln('Error: ' . $error, OutputInterface::OUTPUT_RAW);
            }
            $output->writeln('Coverage is partial: metadata only; no vulnerability lookup, source review, network or installation.', OutputInterface::OUTPUT_RAW);
            foreach (array_slice($report['limitations'], 1) as $limitation) {
                $output->writeln('Coverage: ' . $limitation, OutputInterface::OUTPUT_RAW);
            }
            $output->writeln('Exit ' . $exit . ($exit === 0 ? ': no surfaces met the selected gate.' : ($exit === 1 ? ': review gated surfaces.' : ': inspection incomplete.')), OutputInterface::OUTPUT_RAW);
        }

        return $exit;
    }

    /** @return array<string, mixed> */
    public static function emptyReport(): array
    {
        return [
            'schema_version' => 'warden.preflight.v1', 'mode' => 'preflight', 'status' => 'error',
            'scope' => null, 'fail_on' => null, 'comparison' => null, 'coverage' => 'partial',
            'limitations' => ['Static metadata only; no vulnerability lookup, source review, workspace traversal or proof that dependencies are safe.'],
            'files' => [], 'findings' => [], 'errors' => [], 'exit_code' => 2,
        ];
    }

    /** @param list<array<string, mixed>> $current
     * @param list<array<string, mixed>>|null $base
     * @return list<array<string, mixed>>
     */
    private function compare(array $current, ?array $base, string $failOn): array
    {
        $old = [];
        foreach ($base ?? [] as $finding) {
            $old[$finding['_key']] = $finding;
        }
        $result = [];
        $weights = ['low' => 1, 'medium' => 2, 'high' => 3, 'critical' => 4, 'never' => 5];
        foreach ($current as $finding) {
            $previous = $old[$finding['_key']] ?? null;
            unset($old[$finding['_key']]);
            $finding['status'] = $previous === null ? 'introduced' : ($previous['_fingerprint'] === $finding['_fingerprint'] ? 'existing' : 'changed');
            $finding['gating'] = $finding['status'] !== 'existing' && $weights[$finding['severity']] >= $weights[$failOn];
            unset($finding['_key'], $finding['_fingerprint']);
            $result[] = $finding;
        }
        foreach ($old as $finding) {
            $finding['status'] = 'resolved';
            $finding['gating'] = false;
            unset($finding['_key'], $finding['_fingerprint']);
            $result[] = $finding;
        }

        return $result;
    }
}
