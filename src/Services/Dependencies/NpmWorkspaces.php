<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Dependencies;

use RuntimeException;

final class NpmWorkspaces
{
    /** @param array<string, mixed> $manifest
     * @param array<mixed> $packages
     */
    public static function synchronizationProblem(array $manifest, array $packages): ?string
    {
        $patterns = $manifest['workspaces'] ?? null;
        if (!is_array($patterns) || !array_is_list($patterns) || $patterns === []) {
            throw new RuntimeException('Expected a nonempty list of npm workspace paths.');
        }
        if (($packages['']['workspaces'] ?? null) !== $patterns) {
            return 'Workspace declarations differ from the npm lockfile.';
        }
        $files = WorkspaceManifests::resolve($patterns);
        $locked = array_filter(array_keys($packages), static fn ($key): bool => $key !== '' && !str_contains((string) $key, 'node_modules/'));
        if (array_diff($locked, array_keys($files)) || array_diff(array_keys($files), $locked)) {
            return 'Workspace membership differs from the npm lockfile.';
        }
        foreach ($files as $path => $file) {
            $child = WorkspaceManifests::read($file);
            if (!is_array($packages[$path])) {
                throw new RuntimeException('Invalid npm workspace lockfile entry at ' . $path);
            }
            foreach (['dependencies','devDependencies','optionalDependencies','peerDependencies'] as $field) {
                $declared = $child[$field] ?? [];
                $actual = $packages[$path][$field] ?? [];
                if (!is_array($declared) || !is_array($actual) || count(array_filter($declared, 'is_string')) !== count($declared)) {
                    throw new RuntimeException('Malformed npm workspace dependency declarations.');
                }
                ksort($declared);
                ksort($actual);
                if ($declared !== $actual) {
                    return 'Workspace dependency declarations differ at ' . $path;
                }
            }
        }
        return null;
    }
}
