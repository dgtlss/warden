<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Dependencies;

use RuntimeException;
use Symfony\Component\Yaml\Yaml;

final class YarnLock
{
    /** @return array<string, mixed> */
    public static function decode(string $raw): array
    {
        try {
            $data = Yaml::parse($raw, Yaml::PARSE_EXCEPTION_ON_INVALID_TYPE | Yaml::PARSE_EXCEPTION_ON_ALIAS, 64, 0);
        } catch (\Throwable) {
            throw new RuntimeException('Cannot parse this Yarn lockfile.');
        }
        if (!is_array($data) || ($data['__metadata']['version'] ?? null) !== 8) {
            throw new RuntimeException('Yarn auditing requires a Yarn 4 lockfile (version 8).');
        }
        unset($data['__metadata']);
        foreach ($data as $selector => $entry) {
            if (!is_string($selector) || !is_array($entry) || !is_string($entry['resolution'] ?? null)) {
                throw new RuntimeException('Invalid Yarn lockfile entry.');
            }
        }
        return $data;
    }

    /** @param array<string, mixed> $manifest */
    public static function synchronizationProblem(array $manifest): ?string
    {
        if (!empty($manifest['workspaces']) || !empty($manifest['resolutions']) || !empty($manifest['peerDependencies']) || !empty($manifest['optionalDependencies'])) {
            throw new RuntimeException('Cannot verify Yarn workspaces, peer, optional or overridden dependencies.');
        }
        for ($dir = base_path(); ; $dir = dirname($dir)) {
            if (is_file($dir . '/.yarnrc.yml') || is_file($dir . '/.yarnrc')) {
                throw new RuntimeException('Project or ancestor Yarn configuration requires separate verification.');
            }
            if ($dir === dirname($dir)) {
                break;
            }
        }
        $data = self::decode((string) @file_get_contents(base_path('yarn.lock')));
        $locked = null;
        $selectors = [];
        foreach ($data as $selector => $entry) {
            if (str_ends_with($entry['resolution'], '@workspace:.') && $locked === null) {
                $locked = $entry['dependencies'] ?? [];
            } elseif (!str_contains($entry['resolution'], '@npm:')) {
                throw new RuntimeException('Only registry dependencies and one Yarn root workspace are supported.');
            }
            foreach (explode(', ', $selector) as $key) {
                $selectors[$key] = true;
            }
        }
        if (!is_array($locked)) {
            throw new RuntimeException('Yarn root workspace is missing or malformed.');
        }
        $expected = [];
        foreach (['dependencies', 'devDependencies'] as $group) {
            $deps = $manifest[$group] ?? [];
            if (!is_array($deps)) {
                throw new RuntimeException('Invalid Yarn manifest.');
            }
            foreach ($deps as $name => $specifier) {
                if (!is_string($name) || !is_string($specifier) || str_contains($specifier, ':') && !str_starts_with($specifier, 'npm:')) {
                    throw new RuntimeException('Unsupported Yarn dependency specifier.');
                }
                $range = str_starts_with($specifier, 'npm:') ? $specifier : 'npm:' . $specifier;
                if (!isset($selectors[$name . '@' . $range])) {
                    return 'Missing Yarn dependency selector.';
                }
                $expected[$name] = $range;
            }
        }
        ksort($expected);
        ksort($locked);
        return $expected === $locked ? null : 'Yarn root dependency declarations differ from package.json.';
    }
}
