<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use JsonException;
use RuntimeException;
use Symfony\Component\Yaml\Yaml;

final readonly class JavaScriptLockfile
{
    /** @param array<string, mixed>|null $manifest */
    private function __construct(
        public string $manager,
        public ?string $path,
        public ?array $manifest,
    ) {
    }

    public static function detect(): ?self
    {
        $manifest = is_file(base_path('package.json')) ? self::readJson('package.json') : null;
        $declared = $manifest['packageManager'] ?? null;
        if ($declared !== null && (!is_string($declared) || preg_match('/^(npm|pnpm|bun|yarn)@\S+$/D', $declared) !== 1)) {
            throw new RuntimeException('package.json packageManager must identify npm, pnpm, or bun with a version.');
        }

        $manager = is_string($declared) ? explode('@', $declared, 2)[0] : null;
        $locks = [];
        foreach ([
            'npm' => ['npm-shrinkwrap.json', 'package-lock.json'],
            'pnpm' => ['pnpm-lock.yaml'],
            'bun' => ['bun.lock', 'bun.lockb'],
            'yarn' => ['yarn.lock'],
        ] as $candidate => $paths) {
            foreach ($paths as $path) {
                if (is_file(base_path($path))) {
                    $locks[$candidate] = $path;
                    break;
                }
            }
        }

        if (count($locks) > 1) {
            throw new RuntimeException('Ambiguous JavaScript lockfiles: ' . implode(', ', $locks) . '. Keep the lockfile for the intended package manager.');
        }

        $lockedManager = array_key_first($locks);
        if ($manager !== null && $lockedManager !== null && $manager !== $lockedManager) {
            throw new RuntimeException(sprintf('packageManager selects %s but the lockfile belongs to %s.', $manager, $lockedManager));
        }

        $manager ??= $lockedManager;
        if ($manager === null && $manifest === null) {
            return null;
        }

        $manager ??= 'npm';
        $path = $locks[$manager] ?? null;
        if ($manager === 'yarn' || $path === 'bun.lockb') {
            throw new RuntimeException('JavaScript auditing requires an npm lockfile, pnpm-lock.yaml, or modern bun.lock; yarn.lock and binary bun.lockb are unsupported.');
        }

        if ($manager !== 'npm' && $manifest === null) {
            throw new RuntimeException(sprintf('package.json is required to audit %s.', $path ?? $manager));
        }

        return new self($manager, $path, $manifest);
    }

    public function auditCoverageProblem(string $scope = 'all'): ?string
    {
        if ($this->manager === 'pnpm') {
            if (!empty($this->manifest['configDependencies']) || !empty($this->manifest['pnpm']['configDependencies'])) {
                return 'pnpm configuration dependencies may install or execute code during audit; use a separately reviewed configuration.';
            }
            $directory = base_path();
            while (true) {
                $workspace = $directory . '/pnpm-workspace.yaml';
                if (is_file($workspace)) {
                    try {
                        $settings = Yaml::parseFile($workspace, Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE);
                    } catch (\Throwable) {
                        return 'pnpm workspace configuration could not be safely verified before invoking the audit.';
                    }
                    if (!is_array($settings) || !empty($settings['configDependencies']) || !empty($settings['config-dependencies'])) {
                        return 'pnpm configuration dependencies may install or execute code during audit; use a separately reviewed configuration.';
                    }
                }
                $npmrc = $directory . '/.npmrc';
                if (is_file($npmrc)) {
                    $contents = @file_get_contents($npmrc);
                    if ($contents === false || preg_match('/^\s*(?:config[-_]?dependencies|userconfig|globalconfig|workspace[-_]?dir|lockfile[-_]?dir)\b/im', $contents) === 1) {
                        return 'pnpm configuration dependencies or redirected configuration cannot be safely audited.';
                    }
                }
                $parent = dirname($directory);
                if ($parent === $directory) {
                    break;
                }
                $directory = $parent;
            }
        }
        if ($this->manager !== 'bun' || $this->path === null) {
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
                    // shortcut: without a TOML parser, even quoted/inline install.scopes cannot be ruled out safely.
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

    /** A message means stale; exceptions mean synchronization could not be verified. */
    public function synchronizationProblem(): ?string
    {
        if ($this->manifest === null || $this->path === null) {
            throw new RuntimeException('A JavaScript manifest and lockfile are required to verify synchronization.');
        }

        // shortcut: workspace manifests and resolver configuration need manager-specific validation before claiming synchronization.
        foreach (['workspaces', 'overrides', 'resolutions', 'pnpm', 'catalog', 'catalogs', 'patchedDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'publishConfig'] as $key) {
            if (!empty($this->manifest[$key])) {
                throw new RuntimeException(sprintf('Cannot verify JavaScript lockfile synchronization for package.json %s; validate it with the package manager separately.', $key));
            }
        }

        if ($this->manager === 'pnpm') {
            $root = $this->pnpmRoot();
        } else {
            $lock = self::readJson($this->path, $this->manager === 'bun');
            $roots = $this->manager === 'bun' ? ($lock['workspaces'] ?? null) : ($lock['packages'] ?? []);
            if (!is_array($roots)) {
                throw new RuntimeException(sprintf('Cannot verify synchronization for this %s format; regenerate a modern lockfile.', $this->path));
            }

            if ($this->manager === 'bun' && (!in_array($lock['lockfileVersion'] ?? null, [0, 1], true) || count($roots) !== 1 || !is_array($roots[''] ?? null))) {
                throw new RuntimeException('Cannot verify synchronization for this Bun lockfile version or workspace layout.');
            }

            if ($this->manager === 'npm' && isset($lock['lockfileVersion']) && !in_array($lock['lockfileVersion'], [2, 3], true)) {
                throw new RuntimeException('Cannot verify synchronization for this npm lockfile version; versions 2 and 3 are supported.');
            }

            if ($this->manager === 'npm' && count(array_filter(array_keys($roots), static fn (mixed $path): bool => is_string($path) && $path !== '' && !str_contains($path, 'node_modules/'))) > 0) {
                throw new RuntimeException('Cannot verify synchronization for npm workspace manifests.');
            }

            $root = $roots[''] ?? [];
        }

        if (!is_array($root)) {
            throw new RuntimeException(sprintf('%s has an invalid root dependency declaration.', $this->path));
        }

        foreach (['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as $key) {
            $declared = $this->dependencies($this->manifest[$key] ?? [], $key);
            $locked = $this->dependencies($root[$key] ?? [], $key);
            if ($this->manager === 'pnpm' && $key === 'peerDependencies' && $declared !== []) {
                throw new RuntimeException('pnpm importers do not record root peer dependency declarations; synchronization cannot be fully verified.');
            }

            if ($this->manager === 'pnpm') {
                foreach ($locked as $name => $entry) {
                    if (!is_array($entry) || !is_string($entry['specifier'] ?? null) || !is_string($entry['version'] ?? null)) {
                        throw new RuntimeException('Cannot verify pnpm dependency specifiers in this lockfile format.');
                    }

                    $locked[$name] = $entry['specifier'];
                }
            }

            foreach ([$declared, $locked] as $dependencies) {
                foreach ($dependencies as $name => $specifier) {
                    if (!is_string($name) || !is_string($specifier)) {
                        throw new RuntimeException(sprintf('%s must map package names to string specifiers.', $key));
                    }

                    if ($this->manager === 'pnpm' && preg_match('/^(link:|file:|workspace:|catalog:)/', $specifier) === 1) {
                        throw new RuntimeException('Cannot verify pnpm synchronization for local, workspace, or catalog dependency specifiers.');
                    }
                }
            }

            if ($this->manager === 'pnpm' && in_array($key, ['dependencies', 'devDependencies'], true) || $this->manager === 'npm' && $key === 'dependencies') {
                $declared = array_diff_key($declared, $this->dependencies($this->manifest['optionalDependencies'] ?? [], 'optionalDependencies'));
            }

            if ($this->manager === 'pnpm' && $key === 'devDependencies') {
                $declared = array_diff_key($declared, $this->dependencies($this->manifest['dependencies'] ?? [], 'dependencies'));
            }

            ksort($declared);
            ksort($locked);
            if ($declared !== $locked) {
                return sprintf('%s differs between package.json and %s.', $key, $this->path);
            }
        }

        if ($this->manager === 'npm' && !isset($roots[''])) {
            throw new RuntimeException('The npm lockfile does not contain a root package declaration.');
        }

        return null;
    }

    /** @return array<string, mixed> */
    private function pnpmRoot(): array
    {
        if (!class_exists(Yaml::class)) {
            throw new RuntimeException('Symfony Yaml is required to verify pnpm lockfile synchronization.');
        }

        if (is_file(base_path('pnpm-workspace.yaml'))) {
            $workspace = Yaml::parseFile(base_path('pnpm-workspace.yaml'));
            if (!is_array($workspace) || array_intersect(array_keys($workspace), ['packages', 'catalog', 'catalogs', 'overrides', 'patchedDependencies', 'packageExtensions']) !== []) {
                throw new RuntimeException('Cannot verify pnpm workspace or resolver configuration synchronization.');
            }
        }

        $lock = Yaml::parseFile(base_path($this->path ?? 'pnpm-lock.yaml'));
        if (!is_array($lock) || !in_array($lock['lockfileVersion'] ?? null, [9, 9.0, '9', '9.0'], true)) {
            throw new RuntimeException('Cannot verify pnpm synchronization: only lockfileVersion 9 is supported.');
        }

        if (!empty($lock['settings']['excludeLinksFromLockfile']) || !empty($lock['overrides']) || !empty($lock['patchedDependencies'])) {
            throw new RuntimeException('Cannot verify pnpm synchronization with excluded links, overrides, or patches.');
        }

        $importers = $lock['importers'] ?? null;
        if (!is_array($importers) || count($importers) !== 1 || !is_array($importers['.'] ?? null)) {
            throw new RuntimeException('Cannot verify pnpm synchronization: expected one root importer; workspace manifests need separate validation.');
        }

        return $importers['.'];
    }

    /** @return array<array-key, mixed> */
    private function dependencies(mixed $value, string $key): array
    {
        if (!is_array($value)) {
            throw new RuntimeException(sprintf('%s must be a dependency map.', $key));
        }

        return $value;
    }

    /** @return array<string, mixed> */
    private static function readJson(string $path, bool $jsonc = false): array
    {
        $contents = @file_get_contents(base_path($path));
        if (!is_string($contents)) {
            throw new RuntimeException(sprintf('Cannot read %s.', $path));
        }

        if ($jsonc) {
            // Preserve quoted strings while removing JSONC comments and trailing commas.
            $strings = '"(?:[^"\\\\]|\\\\.)*"(*SKIP)(*F)|';
            $contents = preg_replace('~' . $strings . '//[^\r\n]*|/\*[\s\S]*?\*/~', ' ', $contents) ?? '';
            $contents = preg_replace('~' . $strings . ',\s*(?=[}\]])~', '', $contents) ?? '';
        }

        try {
            $decoded = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
        } catch (JsonException $jsonException) {
            throw new RuntimeException(sprintf('%s is invalid: %s', $path, $jsonException->getMessage()), 0, $jsonException);
        }

        if (!is_array($decoded) || !str_starts_with(ltrim($contents), '{')) {
            throw new RuntimeException(sprintf('%s must contain an object.', $path));
        }

        return $decoded;
    }
}
