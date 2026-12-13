<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Support\Paths;
use Dgtlss\Warden\ValueObjects\AuditError;
use PhpParser\Node;
use PhpParser\Parser;
use Symfony\Component\Finder\SplFileInfo;

/** One workspace per runner invocation. Only original trees are shared. */
final class SourceWorkspace
{
    /** @var list<SplFileInfo>|null */
    public ?array $candidates = null;

    /** @var list<AuditError> */
    public array $errors = [];

    /** @var array<string, true> Files awaiting a second analysis pass. */
    private array $pending = [];

    /** @var array<string, array<Node\Stmt>> */
    private array $parsed = [];

    /** @var array<string, true>|null */
    public readonly ?array $selected;

    /** @param list<string>|null $files */
    public function __construct(?array $files = null, private readonly bool $retain = false)
    {
        $this->selected = $files === null ? null : array_fill_keys($files, true);
    }

    /** @param list<SplFileInfo> $files */
    public function expectPhpAnalysis(array $files): void
    {
        foreach ($files as $file) {
            $this->pending[Paths::source($file)] = true;
        }
    }

    /** @return array<Node\Stmt> */
    public function parseForSource(Parser $parser, string $path, string $contents): array
    {
        return $this->parse($parser, $path, $contents, last: !$this->retain);
    }

    /** @return array<Node\Stmt> */
    public function parse(Parser $parser, string $path, string $contents, bool $last = false): array
    {
        $key = $path . ':' . hash('sha256', $contents);
        $nodes = $this->parsed[$key] ?? $parser->parse($contents) ?? [];
        if (!$last && isset($this->pending[$path])) {
            $this->parsed[$key] = $nodes;
        } else {
            unset($this->parsed[$key], $this->pending[$path]);
        }
        return $nodes;
    }
}
