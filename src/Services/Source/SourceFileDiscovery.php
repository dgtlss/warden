<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Support\Paths;
use Dgtlss\Warden\ValueObjects\AuditError;
use Symfony\Component\Finder\Finder;
use Symfony\Component\Finder\SplFileInfo;

final class SourceFileDiscovery
{
    /** @var list<AuditError> */
    private array $discoveryErrors = [];

    /** @return array{php: list<SplFileInfo>, blade: list<SplFileInfo>, secrets: list<SplFileInfo>, errors: list<AuditError>, skipped: int} */
    public function discover(?SourceWorkspace $workspace = null, bool $phpOnly = false): array
    {
        $this->discoveryErrors = [];
        $maxKb = config('warden.audits.source.max_file_size_kb', 1024);
        // Laravel merges published package configuration shallowly; partial audits must retain discovery defaults.
        $exclude = config('warden.audits.source.exclude', ['vendor', 'node_modules', 'storage', 'bootstrap/cache', 'tests', 'database', 'public/build', '.git']);
        $phpPaths = config('warden.audits.source.php_paths', ['app', 'bootstrap', 'config', 'routes']);
        $bladePaths = config('warden.audits.source.blade_paths', ['resources/views']);

        if (!is_int($maxKb) || $maxKb < 1 || $maxKb > 10240 || !is_array($exclude) || !is_array($phpPaths) || !is_array($bladePaths)) {
            return ['skipped' => 0, 'php' => [], 'blade' => [], 'secrets' => [], 'errors' => [new AuditError('source', 'invalid_configuration', 'Source paths, exclusions, and max_file_size_kb must be valid.')]];
        }

        if (!$this->validPaths($exclude) || !$this->validPaths($phpPaths) || !$this->validPaths($bladePaths)) {
            return ['skipped' => 0, 'php' => [], 'blade' => [], 'secrets' => [], 'errors' => [new AuditError('source', 'invalid_configuration', 'Source paths must be non-empty paths relative to the application root.')]];
        }

        $phpPaths = $this->stringList($phpPaths);
        $bladePaths = $this->stringList($bladePaths);
        $excludedPaths = $this->stringList($exclude);
        $workspace ??= new SourceWorkspace();
        if ($workspace->candidates === null) {
            $workspace->candidates = $this->filesWithin(['*.php', '*.blade.php', '*.js', '*.ts', '*.json', '*.yaml', '*.yml', '.env.example'], $excludedPaths);
            $workspace->errors = $this->discoveryErrors;
        }
        $php = [];
        $blade = [];
        $secrets = [];
        $errors = $workspace->errors;
        $skipped = 0;
        foreach ($workspace->candidates as $file) {
            $path = Paths::source($file);
            if ($workspace->selected !== null && !isset($workspace->selected[$path])) {
                continue;
            }
            $isPhp = str_ends_with($path, '.php') && $this->withinPaths($file, $phpPaths);
            if ($phpOnly && !$isPhp) {
                continue;
            }
            if (!$file->isReadable() || $file->getSize() > $maxKb * 1024) {
                $errors[] = !$file->isReadable()
                    ? new AuditError('source', 'unreadable_file', sprintf('Unable to read %s.', $path))
                    : new AuditError('source', 'file_too_large', sprintf('%s exceeds the configured source file limit.', $path));
                $skipped++;
                continue;
            }
            if ($isPhp) {
                $php[] = $file;
            }
            if (!$phpOnly) {
                $secrets[] = $file;
                if (str_ends_with($path, '.blade.php') && $this->withinPaths($file, $bladePaths)) {
                    $blade[] = $file;
                }
            }
        }
        return ['php' => $php, 'blade' => $blade, 'secrets' => $secrets, 'errors' => $errors, 'skipped' => $skipped];
    }

    /**
     * @param list<string> $names
     * @param list<string> $exclude
     * @return list<SplFileInfo>
     */
    private function filesWithin(array $names, array $exclude): array
    {
        $finder = Finder::create()->files()->ignoreDotFiles(false)->ignoreVCS(true)->in(base_path());
        foreach ($names as $name) {
            $finder->name($name);
        }

        foreach ($exclude as $path) {
            $finder->notPath($path)->exclude($path);
        }

        $files = [];
        try {
            foreach ($this->iterate($finder) as $file) {
                $files[] = $file;
            }
        } catch (\Symfony\Component\Finder\Exception\AccessDeniedException $accessDeniedException) {
            $this->discoveryErrors[] = new AuditError('source', 'unreadable_directory', $accessDeniedException->getMessage());
        }

        usort($files, static fn (SplFileInfo $a, SplFileInfo $b): int => Paths::source($a) <=> Paths::source($b));

        return $files;
    }

    /** @param list<string> $paths */
    private function withinPaths(SplFileInfo $file, array $paths): bool
    {
        foreach ($paths as $path) {
            // Finder returns paths relative to the root, without dot segments.
            $segments = array_filter(explode('/', Paths::normalize($path)), static fn (string $segment): bool => $segment !== '' && $segment !== '.');
            $path = implode('/', $segments);
            $relativePath = Paths::source($file);
            if ($path === '' || str_starts_with($relativePath, $path . '/')) {
                return true;
            }
        }

        return false;
    }

    /**
     * @return iterable<SplFileInfo>
     * @throws \Symfony\Component\Finder\Exception\AccessDeniedException
     */
    private function iterate(Finder $finder): iterable
    {
        yield from $finder;
    }

    /**
     * @param array<string> $items
     * @return list<string>
     */
    private function stringList(array $items): array
    {
        return array_values(array_map(Paths::normalize(...), $items));
    }

    /**
     * @param array<mixed> $paths
     * @phpstan-assert-if-true array<string> $paths
     */
    private function validPaths(array $paths): bool
    {
        foreach ($paths as $path) {
            if (!is_string($path) || trim($path) === '' || Paths::absolute($path) || in_array('..', explode('/', Paths::normalize($path)), true)) {
                return false;
            }
        }

        return true;
    }
}
