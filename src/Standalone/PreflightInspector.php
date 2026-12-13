<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone;

use RuntimeException;
use Symfony\Component\Yaml\Yaml;

/** Static execution-surface inventory, deliberately independent of Laravel and project autoloaders. */
final class PreflightInspector
{
    use Manifests\InspectsComposer;
    use Manifests\InspectsNpm;
    use Manifests\InspectsPnpm;
    use Manifests\InspectsBun;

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
            if ($path === 'yarn.lock') {
                $data[$path] = \Dgtlss\Warden\Services\Dependencies\YarnLock::decode($raw);
                $this->limitations[] = 'Yarn 4 registry entries do not record install scripts. Verify lifecycle behavior separately.';
                continue;
            }
            if ($path === 'bun.lockb') {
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
            if (array_intersect(['package-lock.json', 'npm-shrinkwrap.json', 'pnpm-lock.yaml', 'bun.lock', 'yarn.lock'], array_keys($data)) === []) {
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
                $json = $path === 'bun.lock' ? \Dgtlss\Warden\Support\JsonComments::strip($raw) : $raw;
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
