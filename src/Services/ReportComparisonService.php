<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Enums\ComparisonStatus;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\ValueObjects\AuditReport;
use InvalidArgumentException;
use Opis\JsonSchema\Validator;

final class ReportComparisonService
{
    /** @return array<string, mixed> */
    public function read(string $path): array
    {
        $size = @filesize($path);
        if ($size === false || $size > 20 * 1024 * 1024) {
            throw new InvalidArgumentException('Comparison report must be readable and no larger than 20 MiB.');
        }

        $contents = @file_get_contents($path);
        if ($contents === false) {
            throw new InvalidArgumentException('Unable to read comparison report.');
        }

        $data = json_decode($contents, false, 128, JSON_THROW_ON_ERROR);
        $version = is_object($data) ? ($data->schema_version ?? null) : null;
        if (!in_array($version, ['2.0.0', '2.1.0'], true)) {
            throw new InvalidArgumentException('Comparison requires a Warden JSON 2.0.0 or 2.1.0 report.');
        }

        $schema = json_decode((string) file_get_contents(__DIR__ . '/../../resources/schemas/warden-report-' . $version . '.json'), false, 128, JSON_THROW_ON_ERROR);
        if (!(new Validator())->validate($data, $schema)->isValid()) {
            throw new InvalidArgumentException('Comparison report does not satisfy its declared Warden schema.');
        }

        $report = json_decode($contents, true, 128, JSON_THROW_ON_ERROR);
        $this->assertComplete($report);

        return $report;
    }

    /**
     * @param array<string, mixed> $base
     * @return array<string, mixed>
     */
    public function compare(array $base, AuditReport $current, bool $extended = false): array
    {
        $head = json_decode(json_encode($current, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR);
        if ($current->context->files !== null) {
            throw new InvalidArgumentException('Partial scans cannot be compared.');
        }
        return $this->compareReports($base, $head, $extended);
    }

    /**
     * Compare two complete reports, including historical pairs read from disk.
     *
     * @param array<string, mixed> $base
     * @param array<string, mixed> $head
     * @return array<string, mixed>
     */
    public function compareReports(array $base, array $head, bool $extended): array
    {
        $this->assertComplete($base);
        $this->assertComplete($head);
        foreach (['profile', 'scope'] as $key) {
            if ($base['run'][$key] !== $head['run'][$key]) {
                throw new InvalidArgumentException('Comparison reports must use the same profile and dependency scope.');
            }
        }

        if ($base['warden_version'] !== $head['warden_version']) {
            throw new InvalidArgumentException('Comparison reports must use the same Warden version. Regenerate the base report after upgrading.');
        }

        $baseAudits = array_column($base['audits'], 'id');
        $headAudits = array_column($head['audits'], 'id');
        sort($baseAudits);
        sort($headAudits);
        if ($baseAudits !== $headAudits) {
            throw new InvalidArgumentException('Comparison reports must cover the same audit IDs.');
        }

        $before = [];
        foreach ($base['findings'] as $finding) {
            $before[$finding['fingerprint']][] = $finding;
        }
        $newlySuppressed = [];
        $reactivated = [];
        $escalated = [];
        $ignoredBefore = array_count_values(array_column($base['ignored_findings'] ?? [], 'fingerprint'));
        $ignoredNow = array_count_values(array_column($head['ignored_findings'], 'fingerprint'));
        // A continuing exception cannot also account for a new suppression or reactivation.
        foreach (array_intersect_key($ignoredBefore, $ignoredNow) as $key => $count) {
            $unchanged = min($count, $ignoredNow[$key]);
            $ignoredBefore[$key] -= $unchanged;
            $ignoredNow[$key] -= $unchanged;
        }
        $introduced = [];
        $existing = [];
        $matched = [];
        // Reserve unchanged severity/disposition pairs before comparing transitions.
        foreach ($head['findings'] as $index => $finding) {
            foreach ($before[$finding['fingerprint']] ?? [] as $key => $previous) {
                if ($previous['severity'] === $finding['severity'] && $previous['blocking'] === $finding['blocking']) {
                    $matched[$index] = $previous;
                    unset($before[$finding['fingerprint']][$key]);
                    break;
                }
            }
        }
        foreach ($head['findings'] as $index => $finding) {
            $fingerprint = $finding['fingerprint'];
            $previous = $matched[$index] ?? (isset($before[$fingerprint]) ? array_shift($before[$fingerprint]) : null);
            if ($previous === null || (!$previous['blocking'] && $finding['blocking'])
                || Severity::from($finding['severity'])->weight() > Severity::from($previous['severity'])->weight()) {
                if ($extended && $previous !== null) {
                    $escalated[] = $finding;
                } elseif ($extended && ($ignoredBefore[$fingerprint] ?? 0) > 0) {
                    $reactivated[] = $finding;
                    $ignoredBefore[$fingerprint]--;
                } else {
                    $introduced[] = $finding;
                }
            } else {
                $existing[] = $finding;
            }
        }

        $resolved = [];
        foreach ($before as $fingerprint => $remaining) {
            foreach ($remaining as $finding) {
                if (($ignoredNow[$fingerprint] ?? 0) > 0) {
                    $newlySuppressed[] = $finding;
                    $ignoredNow[$fingerprint]--;
                } else {
                    $resolved[] = $finding;
                }
            }
        }

        $result = [
            'schema_version' => '1.0.0',
            'kind' => 'warden-comparison',
            'status' => ComparisonStatus::Completed->value,
            'summary' => ['introduced' => count($introduced), 'existing' => count($existing), 'resolved' => count($resolved)],
            'introduced' => $introduced,
            'existing' => $existing,
            'resolved' => $resolved,
        ];
        if ($extended) {
            $result['schema_version'] = '2.0.0';
            foreach (['suppressed' => $newlySuppressed, 'reactivated' => $reactivated, 'escalated' => $escalated] as $key => $items) {
                $result[$key] = $items;
                $result['summary'][$key] = count($items);
            }
        }
        return $result;
    }

    /** @param array<string, mixed> $report */
    private function assertComplete(array $report): void
    {
        if (($report['run']['status'] ?? null) !== 'completed' || ($report['errors'] ?? null) !== []
            || ($report['summary']['errors'] ?? null) !== 0 || !is_array($report['audits'] ?? null)
            || !is_array($report['findings'] ?? null)) {
            throw new InvalidArgumentException('Incomplete audit reports cannot be used for a security comparison.');
        }

        $ids = [];
        $count = 0;
        foreach ($report['audits'] as $audit) {
            if ($audit['status'] !== 'completed' || $audit['errors'] !== [] || ($audit['coverage']['errors'] ?? 0) !== 0 || isset($ids[$audit['id']])) {
                throw new InvalidArgumentException('Comparison requires unique, completed audits without errors.');
            }

            $ids[$audit['id']] = true;
            $count += $audit['findings'];
        }

        $fingerprints = array_column($report['findings'], 'fingerprint');
        if ($count !== count($fingerprints)
            || ($report['summary']['total'] ?? null) !== $count) {
            throw new InvalidArgumentException('Comparison report has inconsistent finding counts.');
        }
    }

    /** @param array<string, mixed> $comparison */
    public function applyGate(AuditReport $current, array $comparison): AuditReport
    {
        $remaining = [];
        foreach ([...$comparison['introduced'], ...($comparison['reactivated'] ?? []), ...($comparison['escalated'] ?? [])] as $finding) {
            $key = hash('sha256', json_encode($finding, JSON_THROW_ON_ERROR));
            $remaining[$key] = ($remaining[$key] ?? 0) + 1;
        }

        $introduced = [];
        foreach ($current->findings() as $finding) {
            $key = hash('sha256', json_encode($finding, JSON_THROW_ON_ERROR));
            if (($remaining[$key] ?? 0) > 0) {
                $introduced[] = $finding;
                $remaining[$key]--;
            }
        }

        return $current->withIntroducedFindings($introduced);
    }
}
