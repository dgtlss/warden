<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Services\RuleCatalogue;
use Dgtlss\Warden\ValueObjects\Finding;
use PhpParser\Node;
use PhpParser\NodeFinder;

final class LaravelClassReview
{
    /** @return list<Finding> */
    public function inspect(Node\Stmt\Class_ $class, string $path): array
    {
        $base = $class->extends?->toString();
        $interfaces = array_map(static fn (Node\Name $name): string => $name->toString(), $class->implements);
        $queued = in_array(\Illuminate\Contracts\Queue\ShouldQueue::class, $interfaces, true)
            && !in_array(\Illuminate\Contracts\Queue\ShouldBeEncrypted::class, $interfaces, true);
        $livewire = $base === 'Livewire\Component';
        $filament = $base === 'Filament\PanelProvider';
        if (!$queued && !$livewire && !$filament) {
            return [];
        }
        $rules = RuleCatalogue::builtIn();
        $findings = [];
        foreach ($class->getProperties() as $property) {
            foreach ($property->props as $prop) {
                if (preg_match('/password|secret|privatekey|token/i', $prop->name->toString()) !== 1) {
                    continue;
                }
                if ($queued || ($livewire && $property->isPublic())) {
                    $findings[] = $rules[$queued ? 'laravel.queue.payload' : 'laravel.livewire.property']->finding($path, $prop->getStartLine());
                }
            }
        }
        $finder = new NodeFinder();
        foreach ($class->getMethods() as $method) {
            $name = $method->name->toString();
            if ($filament && $name === 'panel') {
                $id = 'laravel.filament.panel';
                $expected = 'authMiddleware';
            } elseif ($livewire && $method->isPublic() && in_array($name, ['save', 'store', 'update', 'delete', 'destroy'], true)) {
                $id = 'laravel.livewire.action';
                $expected = 'authorize';
            } else {
                continue;
            }
            $check = $finder->findFirst($method, static fn (Node $node): bool =>
                ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall)
                && $node->name instanceof Node\Identifier && $node->name->toString() === $expected);
            if (!$check instanceof \PhpParser\Node) {
                $findings[] = $rules[$id]->finding($path, $method->getStartLine());
            }
        }
        return $findings;
    }
}
