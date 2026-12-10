<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Dependencies;

use Composer\Semver\Semver;
use JsonException;
use UnexpectedValueException;

/** Read-only evidence; a candidate outside advisory ranges is not a solver result. */
final class ComposerUpgradeGuidance
{
    /** @var array<string, mixed> */
    private readonly array $manifest;

    /** @var array<string, array<string, mixed>> */
    private array $packages = [];

    /** @var array<string, string> */
    private array $roots = [];

    private bool $hasAliases;

    private readonly bool $includeDev;

    public function __construct(string $basePath, string $scope)
    {
        $this->includeDev = $scope !== 'production';
        $this->manifest = $this->readJson($basePath . '/composer.json');
        $lock = $this->readJson($basePath . '/composer.lock');
        $this->hasAliases = !empty($lock['aliases']);
        foreach ($scope === 'production' ? ['packages'] : ['packages', 'packages-dev'] as $section) {
            foreach (is_array($lock[$section] ?? null) ? $lock[$section] : [] as $package) {
                if (is_array($package) && is_string($package['name'] ?? null)) {
                    $this->packages[$package['name']] = $package;
                }
            }
        }

        foreach ($scope === 'production' ? ['require'] : ['require', 'require-dev'] as $section) {
            foreach ($this->constraints($this->manifest, $section) as $name => $constraint) {
                $this->roots[$name] = isset($this->roots[$name]) ? $this->roots[$name] . ', ' . $constraint : $constraint;
            }
        }
    }

    public function validPackageName(string $name): bool
    {
        return preg_match('{^[a-z0-9](?:[_.-]?[a-z0-9]+)*/[a-z0-9](?:[_.-]?[a-z0-9]+)*$}D', $name) === 1;
    }

    /**
     * @param array<mixed> $advisory
     * @param array<mixed> $issues
     * @param array<mixed>|null $publishedVersions
     * @return array{metadata: array<string, string>, remediation: string}
     */
    public function forAdvisory(string $name, array $advisory, array $issues, ?array $publishedVersions): array
    {
        $installed = $this->packages[$name]['version'] ?? null;
        $installed = is_string($installed) ? $installed : 'unknown (not found in scoped composer.lock)';

        $affected = is_string($advisory['affectedVersions'] ?? null) ? $advisory['affectedVersions'] : 'unknown';
        $chains = $this->chains($name);
        $incoming = $this->incoming($name);
        $candidates = $this->candidates($installed, $issues, $publishedVersions);
        $metadata = [
            'installed_version' => $installed,
            'affected_versions' => $affected,
            'dependency_chains' => $chains === [] ? 'unknown (no exact-name path; aliases, replace/provide or stale lock may be involved)' : implode('; ', $chains),
            'incoming_constraints' => $incoming === [] ? 'unknown' : implode('; ', $incoming),
            'upgrade_guidance' => $publishedVersions === null ? 'Registry versions not verified (lookup disabled, failed or package unavailable).' : 'Registry versions checked; candidates are stable releases outside all reported affected ranges, not verified installable upgrades.',
        ];
        $parts = [
            'Installed: ' . $installed . '; affected: ' . $affected . '.',
            'Dependency chain: ' . $metadata['dependency_chains'] . '.',
            'Constraints: ' . $metadata['incoming_constraints'] . '.',
        ];
        if ($this->hasAliases || $this->usesVirtualPackage($name)) {
            $metadata['resolution_caveat'] = 'Aliases or replace/provide are present; virtual and alias resolution is unknown. Confirm with Composer.';
            $parts[] = $metadata['resolution_caveat'];
        }

        if ($candidates !== []) {
            $metadata['fixed_versions'] = implode(', ', $candidates);
            $metadata['fixed_versions_evidence'] = 'composer show --all JSON versions; Composer semver excludes every reported advisory range for this package.';
            $parts[] = 'Published candidates outside reported affected ranges: ' . $metadata['fixed_versions'] . ' (not a guarantee against other advisories).';
            $blockers = [];
            foreach ($candidates as $candidate) {
                $blocked = $this->blockers($name, $candidate);
                $blockers[] = $candidate . ': ' . ($blocked === [] ? 'no explicit incoming blocker found; full solver and platform compatibility unverified' : implode('; ', $blocked));
            }

            $metadata['upgrade_blockers'] = implode(' | ', $blockers);
            $parts[] = 'Blockers: ' . $metadata['upgrade_blockers'] . '.';
        } else {
            $parts[] = 'No fixed release verified. ' . $metadata['upgrade_guidance'];
        }

        if ($this->validPackageName($name)) {
            $package = escapeshellarg($name);
            if ($candidates !== []) {
                $candidate = escapeshellarg($candidates[0]);
                $parts[] = 'Review blockers:' . "\n" . 'composer prohibits --locked --no-plugins --no-scripts -- ' . $package . ' ' . $candidate . "\n";
                $parts[] = 'After reviewing constraints, preview:' . "\n" . 'composer update --dry-run --with-all-dependencies --no-plugins --no-scripts -- ' . escapeshellarg($name . ':' . $candidates[0]) . "\n";
            } else {
                $parts[] = 'Review available releases:' . "\n" . 'composer show --all --format=json --no-plugins --no-scripts -- ' . $package . "\n";
            }

            $parts[] = 'After an approved update, verify:' . "\n" . 'composer audit --locked --no-plugins --no-scripts' . "\n" . 'Run the application tests.';
        } else {
            $parts[] = 'Package name is invalid; no executable guidance generated. Review the advisory source.';
        }

        return ['metadata' => $metadata, 'remediation' => implode(' ', $parts)];
    }

    /** @return list<string> */
    private function chains(string $target): array
    {
        $chains = [];
        foreach ($this->roots as $root => $constraint) {
            $queue = [[$root, 'root requires ' . $root . ' (' . $constraint . ')']];
            $visited = [];
            for ($index = 0; $index < count($queue); $index++) {
                [$name, $path] = $queue[$index];
                if (isset($visited[$name])) {
                    continue;
                }

                $visited[$name] = true;
                if ($name === $target && isset($this->packages[$name])) {
                    $chains[] = $path;
                    break;
                }

                foreach ($this->constraints($this->packages[$name] ?? [], 'require') as $dependency => $requires) {
                    if (isset($this->packages[$dependency]) && !isset($visited[$dependency])) {
                        $queue[] = [$dependency, $path . ' -> ' . $dependency . ' (' . $requires . ')'];
                    }
                }
            }
        }

        return $chains;
    }

    /** @return list<string> */
    private function incoming(string $name): array
    {
        $incoming = [];
        if (isset($this->roots[$name])) {
            $incoming[] = 'root requires ' . $name . ' ' . $this->roots[$name];
        }

        foreach ($this->packages as $parent => $package) {
            $constraint = $this->constraints($package, 'require')[$name] ?? null;
            if ($constraint !== null) {
                $incoming[] = $parent . ' requires ' . $name . ' ' . $constraint;
            }
        }

        return $incoming;
    }

    /**
     * @param array<mixed> $issues
     * @param array<mixed>|null $versions
     * @return list<string>
     */
    private function candidates(string $installed, array $issues, ?array $versions): array
    {
        if ($versions === null || $issues === [] || preg_match('/^v?\d+(?:\.\d+){1,3}$/D', $installed) !== 1) {
            return [];
        }

        $candidates = [];
        try {
            foreach ($versions as $version) {
                if (!is_string($version) || preg_match('/^v?\d+(?:\.\d+){1,3}$/D', $version) !== 1 || !Semver::satisfies($version, '>' . $installed)) {
                    continue;
                }

                foreach ($issues as $issue) {
                    if (!is_array($issue) || !is_string($issue['affectedVersions'] ?? null) || Semver::satisfies($version, $issue['affectedVersions'])) {
                        continue 2;
                    }
                }

                $candidates[] = $version;
            }

            // Keep the first three published upgrades; never infer publication from range boundaries.
            return array_slice(Semver::sort(array_values(array_unique($candidates))), 0, 3);
        } catch (UnexpectedValueException) {
            return [];
        }
    }

    /** @return list<string> */
    private function blockers(string $name, string $version): array
    {
        $blockers = [];
        foreach (['root' => $this->manifest, ...$this->packages] as $parent => $package) {
            $sections = $parent === 'root' && $this->includeDev ? ['require', 'require-dev', 'conflict'] : ['require', 'conflict'];
            foreach ($sections as $section) {
                $constraint = $this->constraints($package, $section)[$name] ?? null;
                if ($constraint === null) {
                    continue;
                }

                try {
                    $matches = Semver::satisfies($version, $constraint);
                    if ($section === 'conflict' ? $matches : !$matches) {
                        $blockers[] = $parent . ' ' . $section . ' ' . $name . ' ' . $constraint;
                    }
                } catch (UnexpectedValueException) {
                    $blockers[] = $parent . ' ' . $section . ' ' . $name . ' ' . $constraint . ' (constraint resolution unknown)';
                }
            }
        }

        return $blockers;
    }

    private function usesVirtualPackage(string $name): bool
    {
        foreach ([$this->manifest, ...array_values($this->packages)] as $package) {
            if (isset($this->constraints($package, 'replace')[$name]) || isset($this->constraints($package, 'provide')[$name])) {
                return true;
            }
        }

        return false;
    }

    /**
     * @param array<string, mixed> $package
     * @return array<string, string>
     */
    private function constraints(array $package, string $section): array
    {
        $constraints = [];
        foreach (is_array($package[$section] ?? null) ? $package[$section] : [] as $name => $constraint) {
            if (is_string($name) && is_string($constraint)) {
                $constraints[$name] = $constraint;
            }
        }

        return $constraints;
    }

    /** @return array<string, mixed> */
    private function readJson(string $path): array
    {
        $contents = @file_get_contents($path);
        if ($contents === false) {
            return [];
        }

        try {
            $decoded = json_decode($contents, true, 512, JSON_THROW_ON_ERROR);
            return is_array($decoded) ? $decoded : [];
        } catch (JsonException) {
            return [];
        }
    }
}
