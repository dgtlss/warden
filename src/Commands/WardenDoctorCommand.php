<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Enums\PolicyPreset;
use Dgtlss\Warden\Services\AuditRegistry;
use Dgtlss\Warden\Services\Audits\JavaScriptLockfile;
use Dgtlss\Warden\Services\BaselineMaintenance;
use Dgtlss\Warden\Services\CustomAuditWrapper;
use Dgtlss\Warden\Services\RulePolicy;
use Dgtlss\Warden\Services\SuppressionService;
use Dgtlss\Warden\Support\Paths;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Illuminate\Console\Command;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;
use Throwable;

final class WardenDoctorCommand extends Command
{
    protected $signature = 'warden:doctor {--profile=ci} {--scope=production} {--preset= : Policy preset (standard|strict|api|legacy)}';

    protected $description = 'Check Warden configuration, audit registration and local tools without running scans';

    public function handle(AuditRegistry $registry, RulePolicy $policy, SuppressionService $suppressions, BaselineMaintenance $maintenance): int
    {
        $this->line('PHP ' . PHP_VERSION . ' · Laravel ' . app()->version());
        $errors = [...$policy->errors(), ...$suppressions->errors()];
        $failed = false;
        try {
            $preset = PolicyPreset::resolve($this->option('preset'));
            $this->line('Policy preset ' . $preset->value . ' · default threshold ' . $preset->threshold()->value);
            $context = new AuditContext(
                profile: (string) $this->option('profile'),
                scope: (string) $this->option('scope'),
                timeout: AuditSelection::timeout(),
                preset: $preset,
            );
        } catch (Throwable $throwable) {
            $this->error($throwable->getMessage());
            return 2;
        }
        try {
            [$audits, $issues] = $registry->services($context);
            $rows = [];
            foreach ($audits as $audit) {
                $name = $audit->getName();
                $rows[] = [$name, match (true) {
                    $audit instanceof CustomAuditWrapper => $audit->shouldRun($context) ? 'Selected' : 'Skipped by audit policy',
                    $name === 'storage' && $context->profile !== 'production' => 'Skipped outside production',
                    $name === 'laravel-config' && $context->profile !== 'production' => 'Tracked environment file only',
                    $name === 'composer' && !is_file(base_path('composer.lock')) => 'Skipped without composer.lock',
                    $name === 'npm' => 'Requires a JavaScript project',
                    default => 'Selected',
                }];
            }
            $this->table(['Audit', $context->profile . ' profile · ' . $context->scope . ' dependencies'], $rows);
            array_push($errors, ...$issues);
        } catch (Throwable $throwable) {
            $this->error($throwable->getMessage());
            $failed = true;
        }
        foreach ($errors as $issue) {
            $this->error($issue->message);
        }
        if (is_file(config_path('warden.php'))) {
            $defaults = require __DIR__ . '/../config/warden.php';
            $missing = array_diff_key(\Illuminate\Support\Arr::dot($defaults), \Illuminate\Support\Arr::dot((array) config('warden')));
            if ($missing !== []) {
                $this->warn('Review missing settings in published config — ' . implode(', ', array_keys($missing)));
            }
        }
        $entries = (array) config('warden.ignore_findings', []);
        $baseline = config('warden.baseline.file', 'warden-baseline.json');
        $path = is_string($baseline) ? Paths::application($baseline) : '';
        if (is_file($path) && $errors === []) {
            try {
                $data = $maintenance->read($path);
                $this->line('Baseline — ' . count($data['findings']) . ' reviewed exceptions');
                $entries = [...$entries, ...$data['findings']];
            } catch (Throwable $throwable) {
                $this->error($throwable->getMessage());
                $failed = true;
            }
        }
        $soon = now()->addDays(30)->toDateString();
        foreach ($entries as $entry) {
            if (is_array($entry) && is_string($entry['expires_at'] ?? null) && $entry['expires_at'] <= $soon && is_string($entry['id'] ?? null)) {
                $this->warn($entry['id'] . ' · expiry ' . $entry['expires_at']);
            }
        }
        $tools = ['git', 'composer'];
        try {
            $lock = JavaScriptLockfile::detect();
            if ($lock instanceof JavaScriptLockfile) {
                $this->line('JavaScript — ' . $lock->manager . ' · ' . ($lock->path ?? 'no lockfile'));
                $tools[] = $lock->manager;
                if ($lock->path === null || ($problem = $lock->auditCoverageProblem($context->scope)) !== null) {
                    $this->error($problem ?? 'Missing JavaScript lockfile.');
                    $failed = true;
                } elseif ($lock->manager !== 'yarn' && ($stale = $lock->synchronizationProblem()) !== null) {
                    $this->warn($stale);
                }
            } else {
                $this->line('JavaScript — no project detected, dependency scan skipped.');
            }
        } catch (Throwable $throwable) {
            $this->error($throwable->getMessage());
            $failed = true;
        }
        foreach ($tools as $tool) {
            $path = (new ExecutableFinder())->find($tool);
            try {
                if ($path === null) {
                    throw new \RuntimeException();
                }
                $command = $tool === 'composer' ? [$path, '--no-plugins', '--no-scripts', '--version'] : [$path, '--version'];
                $process = new Process($command, sys_get_temp_dir(), ['COREPACK_ENABLE_NETWORK' => '0'], null, min($context->timeout, 5));
                $process->mustRun();
                $this->line($tool . ' — ' . strtok($process->getOutput(), "\n"));
            } catch (Throwable) {
                $this->error("$tool unavailable");
                $failed = true;
            }
        }
        if (!is_file(base_path('composer.lock'))) {
            $this->warn('Missing composer.lock');
        }
        if (!is_dir(base_path('.git')) && !is_file(base_path('.git'))) {
            $this->warn('No Git metadata in application root.');
        }
        if ($failed || $errors !== []) {
            return 2;
        }
        $this->info('Configuration and tool checks passed.');
        return 0;
    }
}
