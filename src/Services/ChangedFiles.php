<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use RuntimeException;
use Symfony\Component\Process\Process;

final class ChangedFiles
{
    /** @return list<string> */
    public function select(bool $staged, string $since, int $timeout): array
    {
        $options = ['--relative', '--no-renames', '--name-only', '--diff-filter=ACMT', '-z'];
        if ($staged) {
            $paths = $this->paths(['diff', '--cached', ...$options, '--', '.'], $timeout);
            // Analyze only staged paths whose worktree content matches the index.
            $dirty = $this->paths(['diff', '--relative', '--no-renames', '--name-only', '-z', '--', '.'], $timeout);
            if (array_intersect($paths, $dirty) !== []) {
                throw new RuntimeException('Partially staged files require staging or reverting their remaining edits before scanning.');
            }
            return $paths;
        }
        $commit = trim($this->git(['rev-parse', '--verify', '--end-of-options', ($since ?: 'HEAD') . '^{commit}'], $timeout));
        if (preg_match('/^[a-f0-9]{40,64}$/D', $commit) !== 1) {
            throw new RuntimeException('Invalid comparison commit.');
        }
        return array_values(array_unique([
            ...$this->paths(['diff', ...$options, $commit, '--', '.'], $timeout),
            ...$this->paths(['ls-files', '--others', '--exclude-standard', '-z', '--', '.'], $timeout),
        ]));
    }

    /** @param list<string> $args
     * @return list<string>
     */
    private function paths(array $args, int $timeout): array
    {
        $output = $this->git($args, $timeout);
        return $output === '' ? [] : explode("\0", rtrim($output, "\0"));
    }

    /** @param list<string> $args */
    private function git(array $args, int $timeout): string
    {
        $process = new Process(['git', ...$args], base_path(), null, null, $timeout);
        if ($process->run() !== 0) {
            throw new RuntimeException('Git could not select changed files. Check the repository and revision.');
        }
        return $process->getOutput();
    }
}
