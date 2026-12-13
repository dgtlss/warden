<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use Dgtlss\Warden\Services\Dependencies\NpmWorkspaces;
use Dgtlss\Warden\Services\Dependencies\YarnLock;
use JsonException;
use RuntimeException;
use Symfony\Component\Yaml\Yaml;

final readonly class JavaScriptLockfile
{
    use JavaScript\ChecksBunCoverage;
    use JavaScript\ReadsPnpmImporter;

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
            throw new RuntimeException('package.json packageManager must identify npm, pnpm, yarn, or bun with a version.');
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
        if ($path === 'bun.lockb') {
            throw new RuntimeException('Binary bun.lockb is unsupported. Commit a modern text bun.lock.');
        }

        if ($manager !== 'npm' && $manifest === null) {
            throw new RuntimeException(sprintf('package.json is required to audit %s.', $path ?? $manager));
        }

        if ($manager === 'yarn' && $path !== null) {
            if (is_string($declared) && !str_starts_with($declared, 'yarn@4.')) {
                throw new RuntimeException('Only Yarn 4 is supported.');
            }
            YarnLock::decode((string) @file_get_contents(base_path($path)));
        }
        return new self($manager, $path, $manifest);
    }

    public function auditCoverageProblem(string $scope = 'all'): ?string
    {
        if ($this->manager === 'yarn' && $this->path !== null) {
            return $this->synchronizationProblem();
        }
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
        return $this->manager === 'bun' ? $this->bunCoverageProblem($scope) : null;
    }

    /** A message means stale; exceptions mean synchronization could not be verified. */
    public function synchronizationProblem(): ?string
    {
        if ($this->manifest === null || $this->path === null) {
            throw new RuntimeException('A JavaScript manifest and lockfile are required to verify synchronization.');
        }

        // Unsupported resolver settings prevent a reliable comparison of declared and locked dependencies.
        foreach (['workspaces', 'overrides', 'resolutions', 'pnpm', 'catalog', 'catalogs', 'patchedDependencies', 'dependenciesMeta', 'peerDependenciesMeta', 'publishConfig'] as $key) {
            if ($key === 'workspaces' && $this->manager === 'npm') {
                continue;
            }
            if (!empty($this->manifest[$key])) {
                throw new RuntimeException(sprintf('Cannot verify JavaScript lockfile synchronization for package.json %s; validate it with the package manager separately.', $key));
            }
        }

        if ($this->manager === 'yarn') {
            return YarnLock::synchronizationProblem($this->manifest);
        }
        if ($this->manager === 'pnpm') {
            return $this->pnpmSynchronizationProblem($this->manifest);
        }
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

        if ($this->manager === 'npm' && !empty($this->manifest['workspaces'])) {
            $problem = NpmWorkspaces::synchronizationProblem($this->manifest, $roots);
            if ($problem !== null) {
                return $problem;
            }
        } elseif ($this->manager === 'npm' && count(array_filter(array_keys($roots), static fn (mixed $path): bool => is_string($path) && $path !== '' && !str_contains($path, 'node_modules/'))) > 0) {
            throw new RuntimeException('Cannot verify synchronization for npm workspace manifests.');
        }

        $root = $roots[''] ?? [];

        if (!is_array($root)) {
            throw new RuntimeException(sprintf('%s has an invalid root dependency declaration.', $this->path));
        }

        $problem = $this->dependencyProblem($this->manifest, $root);
        if ($problem !== null) {
            return $problem;
        }

        if ($this->manager === 'npm' && !isset($roots[''])) {
            throw new RuntimeException('The npm lockfile does not contain a root package declaration.');
        }

        return null;
    }

    /**
     * @param array<string, mixed> $manifest
     * @param array<mixed> $root
     */
    private function dependencyProblem(array $manifest, array $root): ?string
    {
        foreach (['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as $key) {
            $declared = $this->dependencies($manifest[$key] ?? [], $key);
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
                $declared = array_diff_key($declared, $this->dependencies($manifest['optionalDependencies'] ?? [], 'optionalDependencies'));
            }

            if ($this->manager === 'pnpm' && $key === 'devDependencies') {
                $declared = array_diff_key($declared, $this->dependencies($manifest['dependencies'] ?? [], 'dependencies'));
            }

            ksort($declared);
            ksort($locked);
            if ($declared !== $locked) {
                return sprintf('%s differs between package.json and %s.', $key, $this->path);
            }
        }

        return null;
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
            $contents = \Dgtlss\Warden\Support\JsonComments::strip($contents);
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
