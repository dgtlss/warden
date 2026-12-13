<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits\JavaScript;

use Dgtlss\Warden\Services\Dependencies\WorkspaceManifests;
use RuntimeException;
use Symfony\Component\Yaml\Yaml;

trait ReadsPnpmImporter
{
    /** @param array<string, mixed> $manifest */
    private function pnpmSynchronizationProblem(array $manifest): ?string
    {
        if (!class_exists(Yaml::class)) {
            throw new RuntimeException('Symfony Yaml is required to verify pnpm lockfile synchronization.');
        }

        $files = [];
        if (is_file(base_path('pnpm-workspace.yaml'))) {
            $workspace = Yaml::parseFile(base_path('pnpm-workspace.yaml'), Yaml::PARSE_EXCEPTION_ON_ALIAS, 64, 0);
            if (!is_array($workspace) || array_intersect(array_keys($workspace), ['catalog', 'catalogs', 'overrides', 'patchedDependencies', 'packageExtensions', 'configDependencies']) !== []) {
                throw new RuntimeException('Cannot verify pnpm workspace or resolver configuration synchronization.');
            }
            if (array_key_exists('packages', $workspace)) {
                if (!is_array($workspace['packages'])) {
                    throw new RuntimeException('Invalid pnpm workspace package patterns.');
                }
                $files = WorkspaceManifests::resolve($workspace['packages']);
            }
        }

        $lock = Yaml::parseFile(base_path($this->path ?? 'pnpm-lock.yaml'), Yaml::PARSE_EXCEPTION_ON_ALIAS, 64, 0);
        if (!is_array($lock) || !in_array($lock['lockfileVersion'] ?? null, [9, 9.0, '9', '9.0'], true)) {
            throw new RuntimeException('Cannot verify pnpm synchronization: only lockfileVersion 9 is supported.');
        }

        if (!empty($lock['settings']['excludeLinksFromLockfile']) || !empty($lock['overrides']) || !empty($lock['patchedDependencies'])) {
            throw new RuntimeException('Cannot verify pnpm synchronization with excluded links, overrides, or patches.');
        }

        $importers = $lock['importers'] ?? null;
        if (!is_array($importers) || count($importers) !== count($files) + 1 || !is_array($importers['.'] ?? null)) {
            throw new RuntimeException('Cannot verify pnpm synchronization: workspace membership differs from lockfile importers.');
        }

        foreach ($files as $path => $file) {
            if (!is_array($importers[$path] ?? null)) {
                throw new RuntimeException('Missing pnpm workspace importer for ' . $path);
            }
            if ($this->dependencyProblem(WorkspaceManifests::read($file), $importers[$path]) !== null) {
                return 'Dependency declarations differ in pnpm workspace ' . $path;
            }
        }
        return $this->dependencyProblem($manifest, $importers['.']);
    }
}
