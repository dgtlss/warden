<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits\JavaScript;

trait ChecksBunCoverage
{
    private function bunCoverageProblem(string $scope): ?string
    {
        if ($this->path === null) {
            return null;
        }

        $lock = self::readJson($this->path, true);
        if (!empty($this->manifest['workspaces']) || is_array($lock['workspaces'] ?? null) && count($lock['workspaces']) > 1) {
            return 'Bun workspace audit coverage cannot be verified for every workspace and scope; audit workspace projects separately.';
        }

        $registryProblem = $this->bunRegistryProblem();
        if ($registryProblem !== null) {
            return $registryProblem;
        }

        if (!in_array($lock['lockfileVersion'] ?? null, [0, 1], true) || !is_array($lock['packages'] ?? null)) {
            return 'Bun audit coverage cannot be verified for this lockfile format.';
        }

        $names = [];
        foreach ($lock['packages'] as $package) {
            if (!is_array($package) || !is_string($package[0] ?? null) || preg_match('~^(@[^/]+/[^@/]+|[^@/]+)@\d+\.\d+\.\d+(?:[-+].*)?$~D', $package[0], $identity) !== 1 || ($package[1] ?? null) !== '') {
                return 'Bun audit registry coverage cannot be verified for non-registry dependencies or explicit package registry/tarball URLs.';
            }

            // Bun 1.3.14 filters and visits by name, conflating locked versions and skipping their descendants.
            if ($scope === 'production' && isset($names[$identity[1]])) {
                return 'Bun production audit coverage cannot be verified for duplicate locked package names; native traversal may include development versions or omit production descendants.';
            }

            $names[$identity[1]] = true;
        }

        return null;
    }

    private function bunRegistryProblem(): ?string
    {
        $directories = [];
        $directory = base_path();
        while (true) {
            $directories[] = $directory;
            $parent = dirname($directory);
            if ($parent === $directory) {
                break;
            }
            $directory = $parent;
        }

        // Bun 1.3.14 loads user config from XDG_CONFIG_HOME or HOME in addition to project config.
        foreach (['HOME', 'XDG_CONFIG_HOME'] as $variable) {
            $homeDirectory = getenv($variable);
            if (is_string($homeDirectory) && $homeDirectory !== '') {
                $directories[] = $homeDirectory;
            }
        }

        $npmrcPaths = [];
        foreach (array_unique($directories) as $directory) {
            foreach (['bunfig.toml', '.bunfig.toml'] as $filename) {
                if (file_exists($directory . '/' . $filename)) {
                    // Without a TOML parser, even quoted/inline install.scopes cannot be ruled out safely.
                    return 'Bun registry coverage cannot be verified with project, ancestor, or user Bun configuration; validate registry coverage separately.';
                }
            }
            $npmrcPaths[] = $directory . '/.npmrc';
        }
        foreach (['npm_config_userconfig', 'NPM_CONFIG_USERCONFIG', 'npm_config_globalconfig', 'NPM_CONFIG_GLOBALCONFIG'] as $variable) {
            $path = getenv($variable);
            if (is_string($path) && $path !== '') {
                $npmrcPaths[] = $path;
            }
        }

        foreach (array_unique($npmrcPaths) as $path) {
            if (!file_exists($path)) {
                continue;
            }
            $contents = @file_get_contents($path);
            if ($contents === false) {
                return 'Bun registry configuration could not be read before invoking the audit.';
            }
            foreach (preg_split('/\R/', $contents) ?: [] as $line) {
                $line = trim($line);
                if ($line === '' || str_starts_with($line, '#') || str_starts_with($line, ';')) {
                    continue;
                }
                $key = strtolower(trim(explode('=', $line, 2)[0], " \t\"'"));
                if (str_starts_with($line, '[') || str_contains($key, ':registry') || in_array($key, ['userconfig', 'globalconfig'], true)) {
                    return 'Bun audit JSON omits dependencies assigned to separate registries; scoped or redirected npm registry configuration leaves audit coverage unverified.';
                }
            }
        }

        return null;
    }

}
