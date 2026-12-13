<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Carbon\CarbonImmutable;
use Dgtlss\Warden\ValueObjects\AuditReport;
use RuntimeException;

final class BaselineMaintenance
{
    public function __construct(private readonly SuppressionService $suppressions) {}

    /** @return array<string, mixed> */
    public function read(string $path): array
    {
        $contents = @file_get_contents($path);
        if ($contents === false) {
            throw new RuntimeException('Unable to read the baseline.');
        }
        $data = json_decode($contents, true, 64, JSON_THROW_ON_ERROR);
        if (!is_array($data) || ($data['schema_version'] ?? null) !== '1.0.0' || !is_array($data['findings'] ?? null) || !array_is_list($data['findings'])) {
            throw new RuntimeException('Unsupported baseline structure.');
        }
        // Expired entries must remain reviewable, including when pruning.
        foreach ($this->suppressions->baselineErrors($data['findings']) as $error) {
            if ($error->code !== 'suppression_expired') {
                throw new RuntimeException($error->message);
            }
        }
        foreach ($data['findings'] as $entry) {
            foreach (['owner', 'ticket'] as $field) {
                if (isset($entry[$field]) && !is_string($entry[$field])) {
                    throw new RuntimeException('Review owner and ticket must be strings.');
                }
            }
        }
        return $data;
    }

    /**
     * @param array<string, mixed> $data
     * @return array{kept: list<array<string, mixed>>, resolved: int, expired: int, expiring: int, unused: int}
     */
    public function review(array $data, AuditReport $report, int $days, bool $regenerating = false): array
    {
        $legacySubset = !array_key_exists('audits', $data)
            && ($report->context->only !== [] || $report->context->skip !== []);
        $audits = array_column($report->audits, 'audit');
        sort($audits);
        if ($report->errors() !== [] || ($data['profile'] ?? null) !== $report->context->profile
            || ($data['scope'] ?? null) !== $report->context->scope || $report->context->files !== null
            || (array_key_exists('audits', $data) && $data['audits'] !== $audits)
            || ($legacySubset && !$regenerating)) {
            throw new RuntimeException('Review requires a complete scan matching the baseline profile, scope and audit selection.');
        }
        $seen = [];
        foreach ($report->findings() as $finding) {
            foreach ($this->suppressions->fingerprints($finding) as $hash) {
                $seen[$finding->id][$hash] = true;
            }
        }
        $today = CarbonImmutable::today();
        $kept = [];
        $resolved = 0;
        $expired = 0;
        $expiring = 0;
        $unused = 0;
        foreach ($data['findings'] as $entry) {
            if (!isset($seen[$entry['id']][$entry['fingerprint']])) {
                $resolved++;
                continue;
            }
            $kept[] = $entry;
            if ($entry['expires_at'] < $today->toDateString()) {
                $expired++;
            } elseif ($entry['expires_at'] <= $today->addDays($days)->toDateString()) {
                $expiring++;
            }
        }
        if ($legacySubset && $resolved > 0) {
            throw new RuntimeException('A filtered scan cannot remove legacy baseline entries. Run a full review first.');
        }
        foreach (config('warden.ignore_findings', []) as $entry) {
            if (!isset($seen[$entry['id']]) || (isset($entry['fingerprint']) && !isset($seen[$entry['id']][$entry['fingerprint']]))) {
                $unused++;
            }
        }
        return ['kept' => $kept, 'resolved' => $resolved, 'expired' => $expired, 'expiring' => $expiring, 'unused' => $unused];
    }

    /** @param array<string, mixed> $data */
    public function save(string $path, array $data): void
    {
        if (is_link($path) || !is_dir(dirname($path))) {
            throw new RuntimeException('Invalid baseline destination.');
        }
        $json = json_encode($data, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR) . PHP_EOL;
        $temp = tempnam(dirname($path), '.warden-');
        if ($temp === false) {
            throw new RuntimeException('Cannot create temporary baseline.');
        }
        try {
            if (file_put_contents($temp, $json) !== strlen($json) || !rename($temp, $path)) {
                throw new RuntimeException('Unable to write baseline.');
            }
        } finally {
            if (is_file($temp)) {
                unlink($temp);
            }
        }
    }
}
