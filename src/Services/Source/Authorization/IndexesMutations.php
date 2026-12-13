<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use PhpParser\Node;
use PhpParser\NodeFinder;

/** @internal */
trait IndexesMutations
{
    /**
     * @param Node|array<Node>|null $nodes
     * @param array<string, array<int, true>> $bindings
     */
    private function indexMutations(Node|array|null $nodes, array &$bindings): void
    {
        if ($nodes === null || $this->expired($this->context->deadline)) {
            return;
        }
        if (is_array($nodes)) {
            foreach ($nodes as $node) {
                $this->indexMutations($node, $bindings);
                if ($this->expired($this->context->deadline)) {
                    return;
                }
            }
            return;
        }
        if ($nodes instanceof Node\FunctionLike) {
            $local = [];
            if ($nodes instanceof Node\Expr\Closure) {
                foreach ($nodes->uses as $use) {
                    if (is_string($use->var->name)) {
                        $local[$use->var->name] = $bindings[$use->var->name] ?? [];
                        if ($use->byRef) {
                            $this->context->mutatedExpressions += $local[$use->var->name];
                        }
                    }
                }
            } elseif ($nodes instanceof Node\Expr\ArrowFunction) {
                foreach ((new NodeFinder())->findInstanceOf($nodes->expr, Node\Expr\Variable::class) as $variable) {
                    if (is_string($variable->name) && isset($bindings[$variable->name])) {
                        $local[$variable->name] = $bindings[$variable->name];
                    }
                }
                foreach ($nodes->params as $param) {
                    if ($param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                        unset($local[$param->var->name]);
                    }
                }
            }
            $this->indexMutations($nodes instanceof Node\Expr\ArrowFunction ? $nodes->expr : $nodes->getStmts(), $local);
            return;
        }
        if ($nodes instanceof Node\Expr\Assign || $nodes instanceof Node\Expr\AssignRef) {
            $this->indexMutations($nodes->expr, $bindings);
            if ($nodes->var instanceof Node\Expr\Variable && is_string($nodes->var->name)) {
                $value = $nodes->expr;
                while ($value instanceof Node\Expr\Assign) {
                    $value = $value->expr;
                }
                $receiver = $value;
                while ($receiver instanceof Node\Expr\MethodCall) {
                    $receiver = $receiver->var;
                }
                $bindings[$nodes->var->name] = $receiver instanceof Node\Expr\Variable && is_string($receiver->name)
                    ? ($bindings[$receiver->name] ?? [spl_object_id($value) => true]) : [spl_object_id($value) => true];
                if ($nodes instanceof Node\Expr\AssignRef) {
                    $this->context->mutatedExpressions += $bindings[$nodes->var->name];
                }
            }
            return;
        }
        if ($nodes instanceof Node\Expr\MethodCall && !$nodes->isFirstClassCallable()
            && in_array(strtolower($this->name($nodes->name)), ['middleware', 'withoutmiddleware', 'can', 'only', 'except', 'middlewarefor', 'withoutmiddlewarefor'], true)) {
            $receiver = $nodes->var;
            while ($receiver instanceof Node\Expr\MethodCall) {
                $receiver = $receiver->var;
            }
            if ($receiver instanceof Node\Expr\Variable && is_string($receiver->name)) {
                $this->context->mutatedExpressions += $bindings[$receiver->name] ?? [];
            }
        }
        // Branch and loop assignments may leave the previous binding intact.
        $conditional = $nodes instanceof Node\Stmt && !$nodes instanceof Node\Stmt\Expression
            && !$nodes instanceof Node\Stmt\Namespace_ && !$nodes instanceof Node\Stmt\ClassLike;
        $local = $conditional ? $bindings : [];
        foreach ($nodes->getSubNodeNames() as $key) {
            $value = $nodes->$key;
            if ($value instanceof Node || is_array($value)) {
                if ($conditional) {
                    $this->indexMutations($value, $local);
                } else {
                    $this->indexMutations($value, $bindings);
                }
            }
        }
        if ($conditional) {
            foreach ($local as $name => $identities) {
                $bindings[$name] = ($bindings[$name] ?? []) + $identities;
            }
        }
    }
}
