<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone\Manifests;

/** @internal */
trait InspectsPnpm
{
    /** @param array<string, mixed> $lock */
    private function pnpm(array $lock): void
    {
        $version = $lock['lockfileVersion'] ?? null;
        if ((!is_string($version) && !is_int($version) && !is_float($version))
            || !in_array((string) $version, ['6.0', '6', '9.0', '9'], true)) {
            throw new \RuntimeException('pnpm-lock.yaml has an unsupported or missing lockfileVersion (supported: 6 and 9).');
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
}
