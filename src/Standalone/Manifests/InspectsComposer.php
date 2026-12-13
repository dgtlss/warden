<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone\Manifests;

/** @internal */
trait InspectsComposer
{
    /** @param array<string, mixed> $manifest */
    private function composer(array $manifest): void
    {
        foreach ($this->map($manifest, 'scripts', 'composer.json') as $key => $script) {
            if (!is_string($key) || (!is_string($script) && !is_array($script))) {
                $this->invalid('composer.json', 'scripts');
            }
            if (is_array($script)) {
                foreach ($script as $command) {
                    if (!is_string($command)) {
                        $this->invalid('composer.json', 'scripts');
                    }
                }
            }
            $this->add('composer.script', 'composer.json', $key, 'Root Composer script', $script);
        }
        $config = $this->map($manifest, 'config', 'composer.json');
        if (array_key_exists('secure-http', $config) && !is_bool($config['secure-http'])) {
            $this->invalid('composer.json', 'config.secure-http');
        }
        if (($config['secure-http'] ?? true) === false) {
            $this->add('composer.insecure-http', 'composer.json', 'secure-http', 'Composer secure HTTP is disabled', false, 'high');
        }
        $plugins = array_key_exists('allow-plugins', $config) ? $config['allow-plugins'] : false;
        if (!is_bool($plugins) && !is_array($plugins)) {
            $this->invalid('composer.json', 'config.allow-plugins');
        }
        if ($plugins === true) {
            $this->add('composer.plugin-policy', 'composer.json', '*', 'All Composer plugins are allowed', true, 'high');
        } elseif (is_array($plugins)) {
            $policy = [];
            foreach ($plugins as $name => $allowed) {
                if (!is_bool($allowed)) {
                    $this->invalid('composer.json', 'config.allow-plugins');
                }
                $policy[] = ['pattern' => (string) $name, 'allowed' => $allowed];
            }
            $policyIdentity = hash('sha256', json_encode($policy, JSON_THROW_ON_ERROR));
            foreach ($plugins as $name => $allowed) {
                if ($allowed) {
                    $unrestricted = preg_match('/^\*+(?:\/\*+)?$/D', (string) $name) === 1;
                    $this->add('composer.plugin-policy', 'composer.json', (string) $name, 'Composer plugin execution is allowed', $policyIdentity, $unrestricted ? 'high' : 'low');
                }
            }
        }
        foreach ($this->map($manifest, 'repositories', 'composer.json') as $key => $repository) {
            if ($repository === false) {
                continue;
            }
            if (!is_array($repository) || !is_string($repository['type'] ?? null)) {
                $this->invalid('composer.json', 'repositories');
            }
            $url = $repository['url'] ?? null;
            if ($url !== null && !is_string($url)) {
                $this->invalid('composer.json', 'repositories.url');
            }
            $this->add('composer.repository', 'composer.json', (string) $key, 'Custom Composer repository', $repository,
                is_string($url) && $this->insecure($url) ? 'high' : 'low', is_string($url) ? $url : null);
        }
    }

    /** @param array<string, mixed> $lock */
    private function composerLock(array $lock, string $scope): void
    {
        if (!array_key_exists('packages', $lock)) {
            $this->invalid('composer.lock', 'packages');
        }
        foreach (['packages', 'packages-dev'] as $section) {
            foreach ($this->map($lock, $section, 'composer.lock') as $package) {
                if (!is_array($package) || !is_string($package['name'] ?? null) || !is_string($package['version'] ?? null)) {
                    $this->invalid('composer.lock', $section);
                }
                if ($section === 'packages-dev' && $scope === 'production') {
                    continue;
                }
                $name = $package['name'];
                $autoload = $this->map($package, 'autoload', 'composer.lock');
                if (($package['type'] ?? '') === 'composer-plugin') {
                    $this->add('composer.lock.plugin', 'composer.lock', $name, 'Locked Composer plugin', $package, 'medium');
                }
                $autoloadFiles = $this->map($autoload, 'files', 'composer.lock');
                if ($autoloadFiles !== []) {
                    $this->add('composer.lock.autoload-files', 'composer.lock', $name, 'Package registers automatic PHP file loading', $package, 'medium');
                }
                if (preg_match('/(?:dev|alpha|beta|RC|#)/i', $package['version']) === 1) {
                    $this->add('composer.lock.nonstable', 'composer.lock', $name, 'Nonstable or Git reference dependency', $package, 'low');
                }
                foreach (['source', 'dist'] as $source) {
                    $metadata = $this->map($package, $source, 'composer.lock');
                    if (isset($metadata['url']) && !is_string($metadata['url'])) {
                        $this->invalid('composer.lock', $source . '.url');
                    }
                    if (is_string($metadata['url'] ?? null) && $this->insecure($metadata['url'])) {
                        $this->add('composer.lock.insecure-transport', 'composer.lock', $name . ':' . $source, 'Package download uses insecure transport', $metadata, 'high', $metadata['url']);
                    }
                    if ($source === 'source' && ($metadata['type'] ?? '') === 'git'
                        && is_string($metadata['reference'] ?? null) && preg_match('/\A[0-9a-f]{40,64}\z/i', $metadata['reference']) !== 1) {
                        $this->add('composer.lock.git-reference', 'composer.lock', $name, 'Package source uses a mutable Git reference', $metadata);
                    }
                }
            }
        }
    }
}
