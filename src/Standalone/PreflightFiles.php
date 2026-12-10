<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Standalone;

use RuntimeException;
use Symfony\Component\Process\Process;

/** Reads a fixed set of files as data; never invokes a package manager or project PHP. */
final class PreflightFiles
{
    public const LIMIT = 5 * 1024 * 1024;

    public const PATHS = [
        'composer.json', 'composer.lock', 'package.json', 'package-lock.json',
        'npm-shrinkwrap.json', '.npmrc', 'pnpm-lock.yaml', 'pnpm-workspace.yaml',
        'bun.lock', 'bun.lockb', 'yarn.lock',
    ];

    public readonly string $root;

    public ?string $commit = null;

    private string $prefix = '';

    public function __construct(string $root, ?string $baseRef = null)
    {
        $resolved = realpath($root);
        if ($resolved === false || !is_dir($resolved) || !is_readable($resolved)) {
            throw new RuntimeException('The target must be a readable local directory.');
        }
        $this->root = $resolved;

        if ($baseRef !== null) {
            $this->commit = trim($this->git(['rev-parse', '--verify', '--end-of-options', $baseRef . '^{commit}']));
            if (preg_match('/\A[0-9a-f]{40,64}\z/', $this->commit) !== 1) {
                throw new RuntimeException('The base reference could not be resolved to a commit.');
            }
            $this->prefix = rtrim($this->git(['rev-parse', '--show-prefix']), "\r\n");
        }
    }

    public function read(string $path): ?string
    {
        if (!in_array($path, self::PATHS, true)) {
            throw new RuntimeException('Unsupported preflight input path.');
        }

        if ($this->commit !== null) {
            $gitPath = $this->prefix . $path;
            $entry = $this->git(['ls-tree', '--full-tree', '-z', $this->commit, '--', $gitPath]);
            if ($entry === '') {
                return null; // A manifest introduced since the base is expected to be absent there.
            }
            if (preg_match('/\A100(?:644|755) blob [0-9a-f]+\t/', $entry) !== 1) {
                throw new RuntimeException($path . ' at the base must be a regular file.');
            }

            return $this->git(['show', $this->commit . ':' . $gitPath]);
        }

        $absolute = $this->root . DIRECTORY_SEPARATOR . $path;
        if (!file_exists($absolute) && !is_link($absolute)) {
            return null;
        }
        if (is_link($absolute) || !is_file($absolute) || !is_readable($absolute)) {
            throw new RuntimeException($path . ' must be a readable regular file, not a symlink.');
        }
        $contents = @file_get_contents($absolute, false, null, 0, self::LIMIT + 1);
        if (!is_string($contents) || strlen($contents) > self::LIMIT) {
            throw new RuntimeException($path . ' could not be read or exceeds the 5 MiB limit.');
        }

        return $contents;
    }

    /** @param list<string> $arguments */
    private function git(array $arguments): string
    {
        // Read commands have no hooks; disable optional helpers and lazy object fetches as well.
        $process = new Process([
            'git', '--no-pager', '--no-optional-locks', '--literal-pathspecs', '-c', 'core.fsmonitor=false',
            '-c', 'core.hooksPath=/dev/null', '-c', 'protocol.allow=never', ...$arguments,
        ], $this->root, [
            'GIT_CONFIG_NOSYSTEM' => '1', 'GIT_CONFIG_GLOBAL' => '/dev/null',
            'GIT_NO_REPLACE_OBJECTS' => '1', 'GIT_NO_LAZY_FETCH' => '1',
            'GIT_TERMINAL_PROMPT' => '0', 'GIT_EXTERNAL_DIFF' => false,
            'GIT_DIR' => false, 'GIT_WORK_TREE' => false, 'GIT_INDEX_FILE' => false,
        ], null, 10);
        $bytes = 0;
        try {
            $process->run(static function (string $type, string $chunk) use (&$bytes): void {
                $bytes += strlen($chunk);
                if ($bytes > self::LIMIT) {
                    throw new RuntimeException('Git input exceeds the 5 MiB limit.');
                }
            });
        } catch (\Throwable) {
            throw new RuntimeException('Git could not read the base within the time and size limits.');
        }
        if (!$process->isSuccessful()) {
            // Git stderr can contain repository credentials or attacker-controlled file contents.
            throw new RuntimeException('Git could not resolve or read the base; verify Git, the repository and the reference.');
        }

        return $process->getOutput();
    }
}
