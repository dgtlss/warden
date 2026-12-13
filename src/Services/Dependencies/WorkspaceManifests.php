<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Dependencies;

use RuntimeException;

/** @internal Literal workspace paths and a single trailing wildcard. */
final class WorkspaceManifests
{
    /**
     * @param array<mixed> $patterns
     * @return array<string, string>
     */
    public static function resolve(array $patterns): array
    {
        if ($patterns === [] || !array_is_list($patterns)) {
            throw new RuntimeException('Expected a list of workspace paths.');
        }
        $files = [];
        foreach ($patterns as $pattern) {
            if (!is_string($pattern) || preg_match('~^[\w-]+(?:/[\w-]+)*(?:/\*)?$~D', $pattern) !== 1) {
                throw new RuntimeException('Unsupported workspace pattern. Use literal paths or one trailing /*.');
            }
            $matches = glob(base_path($pattern . '/package.json'));
            if (!$matches) {
                throw new RuntimeException('No manifests matched a workspace pattern.');
            }
            foreach ($matches as $file) {
                if (!str_starts_with((string) realpath($file), realpath(base_path()) . DIRECTORY_SEPARATOR)) {
                    throw new RuntimeException('External workspace requires separate verification.');
                }
                $files[str_replace('\\', '/', substr(dirname($file), strlen(base_path()) + 1))] = $file;
            }
        }
        return $files;
    }

    /** @return array<string, mixed> */
    public static function read(string $file): array
    {
        $child = json_decode((string) @file_get_contents($file), true);
        if (!is_array($child) || !is_string($child['name'] ?? null) || $child['name'] === ''
            || array_intersect(array_keys($child), ['workspaces', 'overrides', 'resolutions', 'peerDependenciesMeta',
                'dependenciesMeta', 'pnpm', 'catalog', 'catalogs', 'patchedDependencies'])) {
            throw new RuntimeException('Unsupported workspace manifest at ' . basename(dirname($file)));
        }
        return $child;
    }
}
