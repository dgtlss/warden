<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use PhpParser\Node;

/** @internal */
trait AnalyzesRequestData
{
    /** @param Node|array<Node>|null $nodes
     *  @param array<string, true> $requests
     *  @param array<string, true> $raw
     */
    private function calls(Node|array|null $nodes, string $path, array $requests = [], array $raw = []): void
    {
        if ($nodes === null || $this->expired($this->context->deadline)) {
            return;
        }
        if (is_array($nodes)) {
            foreach ($nodes as $node) {
                $this->calls($node, $path, $requests, $raw);
                if ($node instanceof Node\Stmt\Expression && $node->expr instanceof Node\Expr\Assign && $node->expr->var instanceof Node\Expr\Variable && is_string($node->expr->var->name)) {
                    $name = $node->expr->var->name;
                    unset($raw[$name]);
                    if ($this->rawRequest($node->expr->expr, $requests, $raw)) {
                        $raw[$name] = true;
                    }
                }
            }
            return;
        }
        if ($nodes instanceof Node\FunctionLike) {
            $requests = [];
            $raw = [];
            foreach ($nodes->getParams() as $param) {
                $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;
                if ($type instanceof Node\Name && ($type->toString() === \Illuminate\Http\Request::class || $this->extendsClass($type->toString(), \Illuminate\Foundation\Http\FormRequest::class))
                    && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                    $requests[$param->var->name] = true;
                }
            }
        }
        if (($nodes instanceof Node\Expr\MethodCall || $nodes instanceof Node\Expr\StaticCall) && !$nodes->isFirstClassCallable()) {
            $operation = strtolower($this->name($nodes->name));
            if (in_array($operation, ['create', 'update', 'fill', 'forcefill', 'forcecreate'], true)
                && $this->rawRequest($this->argument($nodes, 0, 'attributes'), $requests, $raw)
                && !$this->queryBuilder($nodes)) {
                $this->add('request-mass-assignment', 'Raw request data may reach a model write',
                    'An unfiltered request all()/input() result reaches a create/update/fill-style call. The receiver and model fillable/guarded rules cannot always be proven statically; this is a potential mass-assignment risk.',
                    'Pass validated, explicitly allowlisted attributes and enforce authorization. Verify protected fields cannot be changed by submitting extra request keys; review the actual receiver and model guards.', $path, $nodes);
            }
            if ($operation === 'createtoken') {
                $abilities = $this->argument($nodes, 1, 'abilities');
                if ((!$abilities instanceof \PhpParser\Node && !$this->hasUnpackedArguments($nodes)) || in_array('*', $this->strings($abilities) ?? [], true)) {
                    $this->add('broad-token-abilities', 'Token creation may grant every ability',
                        'A createToken call omits abilities (Sanctum defaults to ["*"]) or explicitly includes the wildcard. Receiver identity and intended privilege require review.',
                        'Provide the narrow abilities needed by this token and enforce token abilities together with user authorization. Test a token cannot perform unrelated privileged operations.', $path, $nodes);
                }
            }
        }
        foreach ($nodes->getSubNodeNames() as $key) {
            $value = $nodes->$key;
            if ($value instanceof Node || is_array($value)) {
                $this->calls($value, $path, $requests, $raw);
            }
        }
    }

    /** @param array<string, true> $requests
     *  @param array<string, true> $raw
     */
    private function rawRequest(?Node $node, array $requests, array $raw): bool
    {
        if ($node instanceof Node\Expr\Variable && is_string($node->name)) {
            return isset($raw[$node->name]);
        }
        if (!$node instanceof Node\Expr\MethodCall && !$node instanceof Node\Expr\StaticCall) {
            return false;
        }
        if ($node->isFirstClassCallable() || !in_array($this->name($node->name), ['all', 'input'], true)
            || ($node->args !== [] && !(count($node->args) === 1 && $node->getArgs()[0]->value instanceof Node\Expr\ConstFetch && strtolower($node->getArgs()[0]->value->name->toString()) === 'null'))) {
            return false;
        }
        if ($node instanceof Node\Expr\StaticCall) {
            return in_array(strtolower($this->name($node->class)), ['request', 'illuminate\\support\\facades\\request'], true);
        }
        return $node->var instanceof Node\Expr\Variable && is_string($node->var->name) && ($node->var->name === 'request' || isset($requests[$node->var->name]))
            || $node->var instanceof Node\Expr\FuncCall && $this->name($node->var->name) === 'request' && $node->var->args === [];
    }

    private function queryBuilder(Node\Expr\MethodCall|Node\Expr\StaticCall $call): bool
    {
        $receiver = $call instanceof Node\Expr\MethodCall ? $call->var : $call;
        while ($receiver instanceof Node\Expr\MethodCall) {
            $receiver = $receiver->var;
        }
        return $receiver instanceof Node\Expr\StaticCall && in_array(strtolower($this->name($receiver->class)), ['db', 'illuminate\\support\\facades\\db'], true);
    }
}
