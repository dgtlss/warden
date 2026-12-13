<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone\Manifests;

/** @internal */
trait InspectsNpm
{
    /** @param array<string, mixed> $manifest */
    private function npm(array $manifest, string $scope): void
    {
        $lifecycle = ['preinstall', 'install', 'postinstall', 'prepublish', 'preprepare', 'prepare', 'postprepare', 'prepublishOnly', 'prepack', 'postpack', 'publish', 'postpublish', 'dependencies', 'preuninstall', 'uninstall', 'postuninstall'];
        foreach ($this->map($manifest, 'scripts', 'package.json') as $key => $script) {
            if (!is_string($key) || !is_string($script)) {
                $this->invalid('package.json', 'scripts');
            }
            if (in_array($key, $lifecycle, true)) {
                $this->add('npm.lifecycle-script', 'package.json', (string) $key, 'Root npm lifecycle script', $script, 'medium');
            }
        }
        $publish = $this->map($manifest, 'publishConfig', 'package.json');
        if (isset($publish['registry'])) {
            if (!is_string($publish['registry'])) {
                $this->invalid('package.json', 'publishConfig.registry');
            }
            $this->registry('package.json', 'publishConfig.registry', $publish['registry']);
        }
        $this->buildPolicy($manifest, 'package.json');
        $this->buildPolicy($this->map($manifest, 'pnpm', 'package.json'), 'package.json');
        foreach (['dependencies', 'optionalDependencies', 'devDependencies'] as $field) {
            foreach ($this->map($manifest, $field, 'package.json') as $name => $version) {
                if (!is_string($version)) {
                    $this->invalid('package.json', $field);
                }
                if (($scope === 'all' || $field !== 'devDependencies') && preg_match('/(?:git(?:\+|:)|github:|gitlab:|bitbucket:|#)/i', $version) === 1) {
                    $this->add('npm.git-reference', 'package.json', (string) $name, 'Git reference dependency', $version);
                }
            }
        }
    }

    private function npmrc(string $raw): void
    {
        foreach (preg_split('/\R/', $raw) ?: [] as $line) {
            if (preg_match('/^\s*((?:@[A-Za-z0-9_.-]+:)?registry)\s*=\s*(.*?)\s*$/i', $line, $match) === 1) {
                $url = trim($match[2], "\"'");
                $this->registry('.npmrc', $match[1], $url);
            }
        }
    }

    private function registry(string $path, string $key, string $url): void
    {
        $this->add('npm.registry', $path, $key, 'Configured npm registry', $url, $this->insecure($url) ? 'high' : 'low', $url);
    }

    /** @param array<string, mixed> $lock */
    private function npmLock(array $lock, string $path, string $scope): void
    {
        $version = $lock['lockfileVersion'] ?? null;
        if (!in_array($version, [1, 2, 3], true)) {
            throw new \RuntimeException($path . ' has an unsupported or missing lockfileVersion.');
        }
        if ($version === 1) {
            $this->limitations[] = $path . ': npm v1 does not reliably record install scripts.';
            $this->npmPackages($this->map($lock, 'dependencies', $path), $path, $scope, true);
        } else {
            if (!array_key_exists('packages', $lock)) {
                $this->invalid($path, 'packages');
            }
            $this->npmPackages($this->map($lock, 'packages', $path), $path, $scope, false);
        }
    }

    /** @param array<array-key, mixed> $packages */
    private function npmPackages(array $packages, string $path, string $scope, bool $nested, string $prefix = '', int $depth = 0): void
    {
        if ($depth > 32) {
            throw new \RuntimeException($path . ' exceeds the package nesting limit.');
        }
        foreach ($packages as $name => $package) {
            if (!is_array($package)) {
                $this->invalid($path, 'packages');
            }
            foreach (['dev', 'hasInstallScript'] as $flag) {
                if (isset($package[$flag]) && !is_bool($package[$flag])) {
                    $this->invalid($path, $flag);
                }
            }
            if ($scope === 'production' && ($package['dev'] ?? false) === true) {
                continue;
            }
            $identity = $prefix . $name;
            if (($package['hasInstallScript'] ?? false) === true) {
                $this->add('npm.lock.install-script', $path, $identity, 'Locked package declares an install script', $package, 'medium');
            }
            $resolved = $package['resolved'] ?? null;
            if ($resolved !== null && !is_string($resolved)) {
                $this->invalid($path, 'resolved');
            }
            if (is_string($resolved) && (str_contains($resolved, '://') || str_starts_with($resolved, 'git+'))) {
                $this->add('npm.lock.source', $path, $identity, 'Locked package download source', $resolved, $this->insecure($resolved) ? 'high' : 'low', $resolved);
            }
            if ($nested) {
                $this->npmPackages($this->map($package, 'dependencies', $path), $path, $scope, true, $identity . '/', $depth + 1);
            }
        }
    }
}
