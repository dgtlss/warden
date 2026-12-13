<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use PhpParser\Node;
use PhpParser\NodeFinder;

/** @internal */
trait ChecksFormRequests
{
    private function formRequestAuthorized(Node\Stmt\ClassMethod $method): bool
    {
        foreach ($method->params as $param) {
            $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;
            if (!$type instanceof Node\Name || !$this->extendsClass($type->toString(), \Illuminate\Foundation\Http\FormRequest::class)) {
                continue;
            }
            $name = $type->toString();
            for ($depth = 0; $depth < 20 && isset($this->context->index->classes[$name]); $depth++) {
                $class = $this->context->index->classes[$name]['node'];
                $authorize = $class->getMethod('authorize');
                if ($authorize !== null) {
                    if ($this->authorized($authorize)) {
                        return true;
                    }
                    // A generated authorize(): true is not an authorization decision.
                    foreach ((new NodeFinder())->findInstanceOf($authorize->stmts ?? [], Node\Stmt\Return_::class) as $return) {
                        if ($return->expr !== null && (!$return->expr instanceof Node\Expr\ConstFetch || strtolower($return->expr->name->toString()) !== 'true')
                            && (new NodeFinder())->findFirst($return->expr, fn (Node $node): bool => $node instanceof Node\Expr\MethodCall && in_array($this->name($node->name), ['can', 'canAny', 'cannot'], true)
                                || $node instanceof Node\Expr\StaticCall && in_array(strtolower($this->name($node->class)), ['gate', 'illuminate\\support\\facades\\gate'], true) && in_array($this->name($node->name), ['allows', 'denies', 'check', 'any'], true)) instanceof \PhpParser\Node) {
                            return true;
                        }
                    }
                    break;
                }
                if ($class->extends === null) {
                    break;
                }
                $name = $class->extends->toString();
            }
        }
        return false;
    }

    private function extendsClass(string $name, string $parent): bool
    {
        for ($depth = 0; $depth < 20; $depth++) {
            if ($name === $parent) {
                return true;
            }
            $class = $this->context->index->classes[$name]['node'] ?? null;
            if ($class === null || $class->extends === null) {
                return false;
            }
            $name = $class->extends->toString();
        }
        return false;
    }
}
