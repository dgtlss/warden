<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Carbon\CarbonImmutable;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Services\BaselineMaintenance;
use Dgtlss\Warden\Services\SuppressionService;
use Dgtlss\Warden\Support\Paths;
use Illuminate\Console\Command;
use Throwable;

final class WardenBaselineCommand extends Command
{
    protected $signature = 'warden:baseline
        {--preset= : Policy preset (standard|strict|api|legacy)}
        {--profile=ci : Audit profile (ci|production|local)}
        {--scope=production : Dependency scope (production|all)}
        {--only= : Comma-separated audit IDs to run}
        {--skip= : Comma-separated audit IDs to skip}
        {--status : Show baseline health}
        {--check : Exit 1 for stale entries or upcoming expirations}
        {--expiring= : Review entries expiring within this many days}
        {--prune : Remove resolved entries after a matching complete scan}
        {--dry-run : Preview changes without writing}
        {--owner= : Review owner for new entries}
        {--ticket= : Tracking reference for new entries}
        {--file= : Baseline path relative to the application root}
        {--reason= : Review reason for new baseline entries}
        {--expires= : Expiry date for new entries in YYYY-MM-DD format}';

    protected $description = 'Generate an explicit, expiring baseline from the current findings.';

    public function __construct(
        private readonly AuditRunner $auditRunner,
        private readonly SuppressionService $suppressionService,
    ) {
        parent::__construct();
    }

    public function handle(): int
    {
        $maintenance = new BaselineMaintenance($this->suppressionService);
        $reason = trim((string) $this->option('reason'));
        $expires = trim((string) $this->option('expires'));
        $file = $this->option('file') ?? config('warden.baseline.file', 'warden-baseline.json');
        $file = is_string($file) ? trim($file) : '';

        $review = $this->option('status') || $this->option('check') || $this->option('prune') || $this->option('expiring') !== null;
        $days = (string) ($this->option('expiring') ?? '30');
        if ($file === '' || preg_match('/^\d{1,4}$/D', $days) !== 1) {
            $this->error('Invalid path or expiry window.');
            return 2;
        }
        $path = Paths::application($file);
        try {
            $auditContext = AuditSelection::context($this->input, $this->auditRunner);
            $existing = $review || is_file($path) ? $maintenance->read($path) : null;
            if (!$review) {
                $expiry = CarbonImmutable::createFromFormat('!Y-m-d', $expires);
                if ($reason === '' || !$expiry instanceof \Carbon\CarbonImmutable || $expiry->format('Y-m-d') !== $expires || $expiry->endOfDay()->isPast()) {
                    throw new \InvalidArgumentException('Provide --reason and a valid --expires date.');
                }
            }
        } catch (Throwable $throwable) {
            $this->error($throwable->getMessage());
            return 2;
        }

        $suppressionErrors = $this->suppressionService->errors(includeBaseline: false);
        if ($suppressionErrors !== []) {
            foreach ($suppressionErrors as $suppressionError) {
                $this->error(sprintf('[%s:%s] %s', $suppressionError->audit, $suppressionError->code, $suppressionError->message));
            }

            return 2;
        }

        $auditReport = $this->auditRunner->run($auditContext);
        if (!$review) {
            $auditReport = $this->suppressionService->apply($auditReport, includeBaseline: false);
        }
        if ($auditReport->errors() !== []) {
            foreach ($auditReport->errors() as $auditError) {
                $this->error(sprintf('[%s:%s] %s', $auditError->audit, $auditError->code, $auditError->message));
            }

            return 2;
        }

        try {
            if ($review) {
                $stats = $maintenance->review($existing, $auditReport, (int) $days);
                $this->line(sprintf('%d matching, %d resolved, %d expired, %d expiring in %d days, %d unused configured suppressions.',
                    count($stats['kept']), $stats['resolved'], $stats['expired'], $stats['expiring'], $days, $stats['unused']));
                foreach ($stats['kept'] as $entry) {
                    if ($entry['expires_at'] <= CarbonImmutable::today()->addDays((int) $days)->toDateString()) {
                        $this->line($entry['id'] . ' · ' . $entry['expires_at'] . ' · ' . ($entry['owner'] ?? 'unassigned') . ' ' . ($entry['ticket'] ?? ''));
                    }
                }
                if ($this->option('prune') && !$this->option('dry-run') && $stats['resolved'] > 0) {
                    $existing['findings'] = $stats['kept'];
                    $maintenance->save($path, $existing);
                }
                if ($stats['expired'] > 0) {
                    return 2;
                }
                return $this->option('check') && $stats['resolved'] + $stats['expiring'] + $stats['unused'] > 0 ? 1 : 0;
            }
            $previous = [];
            foreach ($existing['findings'] ?? [] as $entry) {
                $previous[$entry['id']][$entry['fingerprint']] = $entry;
            }
            $entries = [];
            foreach ($auditReport->findings() as $finding) {
                $prior = null;
                if (isset($previous[$finding->id])) {
                    foreach ($this->suppressionService->fingerprints($finding) as $hash) {
                        if (isset($previous[$finding->id][$hash])) {
                            $prior = $previous[$finding->id][$hash];
                            $prior['fingerprint'] = $finding->fingerprint();
                            break;
                        }
                    }
                }
                $entries[] = $prior ?? array_filter([
                    'id' => $finding->id, 'fingerprint' => $finding->fingerprint(),
                    'reason' => $reason, 'expires_at' => $expires,
                    'owner' => $this->option('owner'), 'ticket' => $this->option('ticket'),
                ], static fn ($value): bool => $value !== null);
            }
            $audits = array_column($auditReport->audits, 'audit');
            sort($audits);
            if ($existing !== null && $maintenance->review($existing, $auditReport, (int) $days, regenerating: true)['expired'] > 0) {
                $this->error('Review matching expired exceptions before regenerating the baseline.');
                return 2;
            }
            if (!$this->option('dry-run')) {
                $maintenance->save($path, [
                    'schema_version' => '1.0.0', 'generated_at' => CarbonImmutable::now()->toISOString(),
                    'profile' => $auditContext->profile, 'scope' => $auditContext->scope, 'audits' => $audits, 'findings' => $entries,
                ]);
            }
            $this->info(sprintf('%s %d baseline finding(s) to %s.', $this->option('dry-run') ? 'Would write' : 'Wrote', count($entries), $file));
            return 0;
        } catch (Throwable $throwable) {
            $this->error($throwable->getMessage());
            return 2;
        }
    }
}
