<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use Closure;
use PhpParser\Node;
use PhpParser\NodeFinder;

/** @internal Indexes named declarations without loading application classes. */
final class ClassIndex
{
    /** @var array<string, array{node: Node\Stmt\Class_, path: string}> */
    public array $classes = [];

    /** @var array<string, Node\Stmt\Interface_> */
    public array $interfaces = [];

    /** @param Closure(): bool $deadline */
    public function __construct(private readonly Closure $deadline) {}

    /** @param array<Node> $nodes */
    public function add(string $path, array $nodes): void
    {
        $types = (new NodeFinder())->find($nodes, static fn (Node $node): bool =>
            $node instanceof Node\Stmt\Class_ || $node instanceof Node\Stmt\Interface_);
        foreach ($types as $type) {
            if ($type instanceof Node\Stmt\Class_ && isset($type->namespacedName)) {
                $this->classes[$type->namespacedName->toString()] = ['node' => $type, 'path' => $path];
            } elseif ($type instanceof Node\Stmt\Interface_ && isset($type->namespacedName)) {
                $this->interfaces[$type->namespacedName->toString()] = $type;
            }
        }
    }

    public function implementsInterface(string $name, string $interface): bool
    {
        $pending = [$name];
        $visited = [];
        while ($pending !== []) {
            if (($this->deadline)()) {
                return false;
            }
            $name = array_pop($pending);
            if ($name === $interface) {
                return true;
            }
            if (isset($visited[$name])) {
                continue;
            }
            $visited[$name] = true;
            $class = $this->classes[$name]['node'] ?? null;
            $parents = $class === null ? ($this->interfaces[$name]->extends ?? []) : [...$class->implements, ...($class->extends === null ? [] : [$class->extends])];
            foreach ($parents as $parent) {
                $pending[] = $parent->toString();
            }
        }
        return false;
    }
}
