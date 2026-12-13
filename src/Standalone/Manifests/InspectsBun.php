<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone\Manifests;

/** @internal */
trait InspectsBun
{
    /** @param array<string, mixed> $lock */
    private function bun(array $lock): void
    {
        if (!in_array($lock['lockfileVersion'] ?? null, [0, 1], true)) {
            throw new \RuntimeException('bun.lock has an unsupported or missing lockfileVersion (supported: 0 and 1).');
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
}
