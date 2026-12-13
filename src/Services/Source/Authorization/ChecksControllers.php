<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use PhpParser\Node;
use PhpParser\NodeFinder;

/** @internal */
trait ChecksControllers
{
    private function controllerAuthorized(string $name, string $action): bool
    {
        return RouteMiddleware::authorizes($this->controllerMiddleware($name, $action)['middleware']) || $this->constructorAuthorized($name);
    }

    private function callsParent(Node $node, string $method): bool
    {
        return (new NodeFinder())->findFirst($node, fn (Node $call): bool => $call instanceof Node\Expr\StaticCall && strtolower($this->name($call->class)) === 'parent' && $this->name($call->name) === $method) instanceof \PhpParser\Node;
    }

    private function constructorAuthorized(string $name, int $depth = 0): bool
    {
        if ($depth > 20 || !isset($this->context->index->classes[$name])) {
            return false;
        }
        $class = $this->context->index->classes[$name]['node'];
        $constructor = $class->getMethod('__construct');
        return ($constructor !== null && $this->authorized($constructor))
            || ($class->extends !== null && ($constructor === null || $this->callsParent($constructor, '__construct'))
                && $this->constructorAuthorized($class->extends->toString(), $depth + 1));
    }

    private function authorized(Node $node): bool
    {
        return (new NodeFinder())->findFirst($node, function (Node $call): bool {
            if ($call instanceof Node\Expr\CallLike && $call->isFirstClassCallable()) {
                return false;
            }
            if ($call instanceof Node\Expr\MethodCall) {
                if (!$this->isThis($call->var)) {
                    return false;
                }
                $operation = $this->name($call->name);
                return in_array($operation, ['authorize', 'authorizeForUser'], true);
            }
            return $call instanceof Node\Expr\StaticCall && in_array(strtolower($this->name($call->class)), ['gate', 'illuminate\\support\\facades\\gate'], true)
                && $this->name($call->name) === 'authorize';
        }) instanceof \PhpParser\Node;
    }
}
