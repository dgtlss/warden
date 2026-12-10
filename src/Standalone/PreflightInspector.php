<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone;

use RuntimeException;
use Symfony\Component\Yaml\Yaml;

/** Static execution-surface inventory, deliberately independent of Laravel and project autoloaders. */
final class PreflightInspector
{
    /** @var list<array<string, mixed>> */
    private array $findings = [];

    /** @var list<string> */
    private array $files = [];

    /** @var list<string> */
    private array $limitations = [];

    /** @return array{findings: list<array<string, mixed>>, files: list<string>, limitations: list<string>} */
    public function inspect(PreflightFiles $files, string $scope, bool $requireManifest = true): array
    {
        $this->findings = [];
        $this->files = [];
        $this->limitations = [];
        $data = [];
        foreach (PreflightFiles::PATHS as $path) {
            $raw = $files->read($path);
            if ($raw === null) {
                continue;
            }
            $this->files[] = $path;
            if (in_array($path, ['yarn.lock', 'bun.lockb'], true)) {
                throw new RuntimeException($path . ' is unsupported; preflight coverage is incomplete.');
            }
            if ($path === '.npmrc') {
                $this->npmrc($raw);
                continue;
            }
            $data[$path] = $this->decode($raw, $path);
        }

        if ($requireManifest && !isset($data['composer.json']) && !isset($data['package.json'])) {
            throw new RuntimeException('No composer.json or package.json was found in the target root.');
        }
        if (isset($data['composer.json'])) {
            $this->composer($data['composer.json']);
            if (!isset($data['composer.lock'])) {
                $this->limitations[] = 'composer.lock is absent; locked Composer package metadata is unavailable.';
            }
        }
        if (isset($data['composer.lock'])) {
            $this->composerLock($data['composer.lock'], $scope);
        }
        if (isset($data['package.json'])) {
            $this->npm($data['package.json'], $scope);
            if (array_intersect(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'bun.lock'], array_keys($data)) === []) {
                $this->limitations[] = 'No supported JavaScript lockfile is present; locked package metadata is unavailable.';
            }
        }
        foreach (['package-lock.json', 'npm-shrinkwrap.json'] as $path) {
            if (isset($data[$path])) {
                $this->npmLock($data[$path], $path, $scope);
            }
        }
        if (isset($data['pnpm-lock.yaml'])) {
            $this->pnpm($data['pnpm-lock.yaml']);
        }
        if (isset($data['pnpm-workspace.yaml'])) {
            $this->buildPolicy($data['pnpm-workspace.yaml'], 'pnpm-workspace.yaml');
        }
        if (isset($data['bun.lock'])) {
            $this->bun($data['bun.lock']);
        }

        return ['findings' => $this->findings, 'files' => $this->files, 'limitations' => array_values(array_unique($this->limitations))];
    }

    /** @return array<string, mixed> */
    private function decode(string $raw, string $path): array
    {
        if (str_ends_with($path, '.yaml') && !defined(Yaml::class . '::PARSE_EXCEPTION_ON_ALIAS')) {
            throw new RuntimeException('YAML inspection requires a security-patched Symfony YAML parser with depth and alias limits.');
        }
        try {
            if (str_ends_with($path, '.yaml')) {
                $decoded = Yaml::parse($raw, Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE | Yaml::PARSE_EXCEPTION_ON_ALIAS, 64, 0);
            } else {
                $json = $path === 'bun.lock' ? $this->jsonc($raw) : $raw;
                if (!str_starts_with(ltrim($json), '{')) {
                    throw new RuntimeException('Expected an object.');
                }
                $decoded = json_decode($json, true, 64, JSON_THROW_ON_ERROR);
            }
            if (!is_array($decoded) || ($decoded !== [] && array_is_list($decoded))) {
                throw new RuntimeException('Expected a mapping.');
            }
        } catch (\Throwable) {
            throw new RuntimeException($path . ' is invalid or exceeds the supported parsing limits.');
        }

        return $decoded;
    }

    /** Bun text locks are JSON with comments and trailing commas, not executable JavaScript. */
    private function jsonc(string $raw): string
    {
        $result = '';
        $quoted = false;
        $length = strlen($raw);
        for ($i = 0; $i < $length; $i++) {
            $char = $raw[$i];
            if ($quoted) {
                $result .= $char;
                if ($char === '\\' && $i + 1 < $length) {
                    $result .= $raw[++$i];
                } elseif ($char === '"') {
                    $quoted = false;
                }
            } elseif ($char === '"') {
                $quoted = true;
                $result .= $char;
            } elseif ($char === '/' && ($raw[$i + 1] ?? '') === '/') {
                while ($i < $length && $raw[$i] !== "\n") {
                    $i++;
                }
                $result .= "\n";
            } elseif ($char === '/' && ($raw[$i + 1] ?? '') === '*') {
                $end = strpos($raw, '*/', $i + 2);
                if ($end === false) {
                    throw new RuntimeException('Unterminated JSON comment.');
                }
                $i = $end + 1;
                $result .= ' ';
            } else {
                $result .= $char;
            }
        }

        $quoted = false;
        $length = strlen($result);
        for ($i = 0; $i < $length; $i++) {
            if ($quoted && $result[$i] === '\\') {
                $i++;
            } elseif ($result[$i] === '"') {
                $quoted = !$quoted;
            } elseif (!$quoted && $result[$i] === ',') {
                $next = $i + 1;
                while ($next < $length && ctype_space($result[$next])) {
                    $next++;
                }
                if (in_array($result[$next] ?? '', [']', '}'], true)) {
                    $result[$i] = ' ';
                }
            }
        }

        return $result;
    }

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
            throw new RuntimeException($path . ' has an unsupported or missing lockfileVersion.');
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
            throw new RuntimeException($path . ' exceeds the package nesting limit.');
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

    /** @param array<string, mixed> $lock */
    private function pnpm(array $lock): void
    {
        $version = $lock['lockfileVersion'] ?? null;
        if ((!is_string($version) && !is_int($version) && !is_float($version))
            || !in_array((string) $version, ['6.0', '6', '9.0', '9'], true)) {
            throw new RuntimeException('pnpm-lock.yaml has an unsupported or missing lockfileVersion (supported: 6 and 9).');
        }
        $this->limitations[] = 'pnpm-lock.yaml: build flags are inventoried across all packages; production reachability and absent flags cannot be inferred.';
        foreach (['packages', 'snapshots'] as $section) {
            foreach ($this->map($lock, $section, 'pnpm-lock.yaml') as $name => $package) {
                if (!is_array($package)) {
                    $this->invalid('pnpm-lock.yaml', $section);
                }
                foreach (['requiresBuild', 'hasInstallScript'] as $flag) {
                    if (isset($package[$flag]) && !is_bool($package[$flag])) {
                        $this->invalid('pnpm-lock.yaml', $flag);
                    }
                    if (($package[$flag] ?? false) === true) {
                        $this->add('pnpm.lock.build', 'pnpm-lock.yaml', $section . ':' . $name, 'Locked pnpm package declares build execution', $package, 'medium');
                        break;
                    }
                }
            }
        }
    }

    /** @param array<string, mixed> $data */
    private function buildPolicy(array $data, string $path): void
    {
        foreach ($this->map($data, 'allowBuilds', $path) as $name => $allowed) {
            if (!is_string($name) || !is_bool($allowed)) {
                $this->invalid($path, 'allowBuilds');
            }
            $this->add('javascript.build-policy', $path, 'allowBuilds:' . $name, 'JavaScript lifecycle execution policy entry', $allowed);
        }
        foreach (['trustedDependencies', 'onlyBuiltDependencies', 'ignoredBuiltDependencies', 'neverBuiltDependencies'] as $field) {
            foreach ($this->map($data, $field, $path) as $name) {
                if (!is_string($name)) {
                    $this->invalid($path, $field);
                }
                $this->add('javascript.build-policy', $path, $field . ':' . $name, 'JavaScript lifecycle execution policy entry', $field . ':' . $name);
            }
        }
        if (isset($data['dangerouslyAllowAllBuilds']) && !is_bool($data['dangerouslyAllowAllBuilds'])) {
            $this->invalid($path, 'dangerouslyAllowAllBuilds');
        }
        if (($data['dangerouslyAllowAllBuilds'] ?? false) === true) {
            $this->add('javascript.unrestricted-builds', $path, 'dangerouslyAllowAllBuilds', 'All dependency build scripts are allowed', true, 'high');
        }
    }

    /** @param array<string, mixed> $lock */
    private function bun(array $lock): void
    {
        if (!in_array($lock['lockfileVersion'] ?? null, [0, 1], true)) {
            throw new RuntimeException('bun.lock has an unsupported or missing lockfileVersion (supported: 0 and 1).');
        }
        $this->limitations[] = 'bun.lock: only explicit lifecycle metadata and trustedDependencies are inspected; absent script flags and production reachability cannot be inferred.';
        $this->buildPolicy($lock, 'bun.lock');
        foreach ($this->map($lock, 'packages', 'bun.lock') as $name => $package) {
            if (!is_array($package)) {
                $this->invalid('bun.lock', 'packages');
            }
            foreach ($package as $metadata) {
                if (is_array($metadata) && ($metadata['hasInstallScript'] ?? false) === true) {
                    $this->add('bun.lock.install-script', 'bun.lock', (string) $name, 'Locked Bun package declares an install script', $package, 'medium');
                }
            }
        }
    }

    /** @param array<array-key, mixed> $data
     * @return array<array-key, mixed>
     */
    private function map(array $data, string $key, string $path): array
    {
        if (array_key_exists($key, $data) && !is_array($data[$key])) {
            $this->invalid($path, $key);
        }

        return $data[$key] ?? [];
    }

    private function invalid(string $path, string $field): never
    {
        throw new RuntimeException($path . ' contains invalid ' . $field . ' metadata.');
    }

    private function insecure(string $url): bool
    {
        return preg_match('/\A(?:git\+)?(?:http|git):\/\//i', trim($url)) === 1;
    }

    private function safeLabel(string $label): string
    {
        return preg_match('/\A[A-Za-z0-9_@.*:\/+()=,~-]{1,200}\z/', $label) === 1 ? $label : '[redacted identifier]';
    }

    private function safeUrl(string $url): string
    {
        $parts = parse_url(trim($url));
        if (!is_array($parts) || !isset($parts['scheme'], $parts['host']) || preg_match('/\A[a-zA-Z0-9.+-]+\z/', $parts['scheme']) !== 1) {
            return '[non-URL or private repository location]';
        }

        return preg_replace('/[\x00-\x20\x7f]/', '', $parts['scheme'] . '://' . $parts['host']
            . (isset($parts['port']) ? ':' . $parts['port'] : '') . ($parts['path'] ?? '')) ?? '[redacted URL]';
    }

    private function add(string $rule, string $path, string $subject, string $title, mixed $value, string $severity = 'low', ?string $url = null): void
    {
        $this->findings[] = [
            'rule' => $rule, 'path' => $path, 'subject' => $this->safeLabel($subject), 'title' => $title,
            'severity' => $severity, 'blocking' => $severity === 'high',
            'repository' => $url === null ? null : $this->safeUrl($url),
            '_key' => hash('sha256', $rule . "\0" . $path . "\0" . $subject),
            '_fingerprint' => hash('sha256', json_encode($this->canonical($value), JSON_THROW_ON_ERROR)),
        ];
    }

    private function canonical(mixed $value): mixed
    {
        if (is_array($value)) {
            if (!array_is_list($value)) {
                ksort($value);
            }
            return array_map($this->canonical(...), $value);
        }

        return $value;
    }
}
