<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Reporters;

use Dgtlss\Warden\ValueObjects\Finding;

final class FindingGroups
{
    /**
     * @param list<Finding> $findings
     * @return list<array{severity: string, blocking: bool, id: string, title: string, remediation: ?string, findings: list<Finding>}>
     */
    public static function groups(array $findings): array
    {
        $groups = [];
        foreach ($findings as $finding) {
            $key = hash('sha256', implode('|', [
                $finding->severity->value,
                $finding->blocking ? 'blocking' : 'advisory',
                $finding->source,
                $finding->id,
                $finding->title,
                $finding->remediation ?? '',
            ]));
            if (!isset($groups[$key])) {
                $groups[$key] = [
                    'severity' => $finding->severity->value,
                    'blocking' => $finding->blocking,
                    'id' => $finding->id,
                    'title' => $finding->title,
                    'remediation' => $finding->remediation,
                    'findings' => [],
                ];
            }

            $groups[$key]['findings'][] = $finding;
        }

        return array_values($groups);
    }

    /**
     * @param list<Finding> $findings
     * @return list<string>
     */
    public static function locations(array $findings): array
    {
        $locations = [];
        foreach ($findings as $finding) {
            if ($finding->path === null) {
                continue;
            }

            $locations[] = $finding->path . ($finding->line === null ? '' : ':' . $finding->line);
        }

        return array_values(array_unique($locations));
    }

}
