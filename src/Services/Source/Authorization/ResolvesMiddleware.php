<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use Illuminate\Support\Str;
use PhpParser\Node;

/** @internal */
trait ResolvesMiddleware
{
    /** @return array{middleware: list<string>, uncertain: bool} */
    private function controllerMiddleware(string $name, string $action, int $depth = 0, ?string $inheritedMethod = null, ?string $controllerName = null): array
    {
        if ($depth > 20 || !isset($this->context->index->classes[$name])) {
            return ['middleware' => [], 'uncertain' => $name !== \Illuminate\Routing\Controller::class];
        }
        $controllerName ??= $name;
        $class = $this->context->index->classes[$name]['node'];
        $methodName = $inheritedMethod ?? ($this->context->index->implementsInterface($name, \Illuminate\Routing\Controllers\HasMiddleware::class) ? 'middleware' : '__construct');
        $method = $class->getMethod($methodName);
        $result = ['middleware' => [], 'uncertain' => false];
        if ($class->extends !== null && ($method === null || $this->callsParent($method, $methodName))) {
            $result = $this->controllerMiddleware($class->extends->toString(), $action, $depth + 1, $methodName, $controllerName);
        }
        if ($method === null) {
            return $result;
        }
        $statements = $method->stmts ?? [];
        if ($methodName === 'middleware' && (count($statements) !== 1 || !$statements[0] instanceof Node\Stmt\Return_)) {
            return ['middleware' => [], 'uncertain' => true];
        }
        foreach ($statements as $statement) {
            if ($this->expired($this->context->deadline)) {
                return ['middleware' => [], 'uncertain' => true];
            }
            if ($statement instanceof Node\Stmt\Return_ && $methodName === 'middleware') {
                if (!$statement->expr instanceof Node\Expr\Array_) {
                    $result['uncertain'] = true;
                    continue;
                }
                foreach ($statement->expr->items as $item) {
                    $value = $item->value;
                    $applies = true;
                    if ($item->unpack) {
                        $result['uncertain'] = true;
                        continue;
                    }
                    if ($value instanceof Node\Expr\New_ && $this->name($value->class) === \Illuminate\Routing\Controllers\Middleware::class) {
                        $applies = $this->middlewareApplies($action, $this->middlewareFilter($this->argument($value, 1, 'only')), $this->middlewareFilter($this->argument($value, 2, 'except')));
                        $value = $this->argument($value, 0, 'middleware');
                    }
                    if ($applies === false) {
                        continue;
                    }
                    $values = $this->strings($value);
                    $result['uncertain'] = $result['uncertain'] || $applies === null || $values === null;
                    if ($applies === true) {
                        array_push($result['middleware'], ...($values ?? []));
                    }
                }
            } elseif ($statement instanceof Node\Stmt\Expression && $methodName === '__construct') {
                $call = $statement->expr;
                while ($call instanceof Node\Expr\Assign) {
                    $call = $call->expr;
                }
                if (isset($this->context->mutatedExpressions[spl_object_id($call)])) {
                    $result['uncertain'] = true;
                    continue;
                }
                $setters = [];
                while ($call instanceof Node\Expr\MethodCall && !$call->isFirstClassCallable()) {
                    if ($this->isThis($call->var)) {
                        $operation = $this->name($call->name);
                        if ($operation === 'authorizeResource') {
                            $resource = $this->resourceAuthorization($controllerName, $action, $call);
                            array_push($result['middleware'], ...$resource['middleware']);
                            $result['uncertain'] = $result['uncertain'] || $resource['uncertain'];
                        } elseif ($operation === 'middleware') {
                            $only = null;
                            $except = null;
                            $options = $this->argument($call, 1, 'options');
                            if ($options instanceof Node\Expr\Array_) {
                                foreach ($options->items as $item) {
                                    if ($item->unpack || $this->literal($item->key) === null) {
                                        $only = false;
                                        $except = false;
                                    } elseif ($this->literal($item->key) === 'only') {
                                        $only = $this->middlewareFilter($item->value);
                                    } elseif ($this->literal($item->key) === 'except') {
                                        $except = $this->middlewareFilter($item->value);
                                    }
                                }
                            } elseif ($options instanceof Node) {
                                $only = false;
                                $except = false;
                            }
                            foreach (array_reverse($setters) as $setter) {
                                if ($this->name($setter->name) === 'only') {
                                    $only = $this->stringArguments($setter) ?? false;
                                } elseif ($this->name($setter->name) === 'except') {
                                    $except = $this->stringArguments($setter) ?? false;
                                }
                            }
                            $applies = $this->middlewareApplies($action, $only, $except);
                            if ($applies !== false) {
                                $values = $this->strings($this->argument($call, 0, 'middleware'));
                                $result['uncertain'] = $result['uncertain'] || $applies === null || $values === null;
                                if ($applies === true) {
                                    array_push($result['middleware'], ...($values ?? []));
                                }
                            }
                        }
                        break;
                    }
                    $setters[] = $call;
                    $call = $call->var;
                }
            } else {
                $result['uncertain'] = true;
            }
        }
        return $result;
    }

    /** @return list<string>|false|null */
    private function middlewareFilter(?Node $node): array|false|null
    {
        if (!$node instanceof Node || ($node instanceof Node\Expr\ConstFetch && strtolower($node->name->toString()) === 'null')) {
            return null;
        }
        return $this->strings($node) ?? false;
    }

    /**
     * @param list<string>|false|null $only
     * @param list<string>|false|null $except
     */
    private function middlewareApplies(string $action, array|false|null $only, array|false|null $except): ?bool
    {
        if ((is_array($only) && !in_array($action, $only, true)) || (is_array($except) && in_array($action, $except, true))) {
            return false;
        }
        return $only === false || $except === false ? null : true;
    }

    /** @return array{middleware: list<string>, uncertain: bool} */
    private function resourceAuthorization(string $class, string $action, Node\Expr\MethodCall $call): array
    {
        $unresolved = ['middleware' => [], 'uncertain' => true];
        $model = $this->className($this->argument($call, 0, 'model'));
        $parameterNode = $this->argument($call, 1, 'parameter');
        $parameter = $this->literal($parameterNode);
        if ($model === null || ($parameter === null && $parameterNode instanceof Node && (!$parameterNode instanceof Node\Expr\ConstFetch || strtolower($parameterNode->name->toString()) !== 'null'))) {
            return $unresolved;
        }
        $parameter = $parameter ?: Str::snake(class_basename($model));
        $map = ['index' => 'viewAny', 'show' => 'view', 'create' => 'create', 'store' => 'create', 'edit' => 'update', 'update' => 'update', 'destroy' => 'delete'];
        $withoutModels = ['index', 'create', 'store'];
        for ($depth = 0, $name = $class, $seen = []; $depth < 20 && isset($this->context->index->classes[$name]); $depth++) {
            $node = $this->context->index->classes[$name]['node'];
            if ($node->getMethod('authorizeResource') !== null) {
                return $unresolved;
            }
            foreach (['resourceAbilityMap', 'resourceMethodsWithoutModels'] as $methodName) {
                if (isset($seen[$methodName])) {
                    continue;
                }
                $method = $node->getMethod($methodName);
                if ($method === null) {
                    continue;
                }
                $seen[$methodName] = true;
                if (count($method->stmts ?? []) !== 1 || !$method->stmts[0] instanceof Node\Stmt\Return_ || !$method->stmts[0]->expr instanceof Node\Expr\Array_) {
                    return $unresolved;
                }
                $array = $method->stmts[0]->expr;
                if ($methodName === 'resourceMethodsWithoutModels') {
                    $withoutModels = $this->strings($array);
                    if ($withoutModels === null) {
                        return $unresolved;
                    }
                } else {
                    $map = [];
                    foreach ($array->items as $item) {
                        $key = $this->literal($item->key);
                        $value = $this->literal($item->value);
                        if ($item->unpack || $key === null || $value === null) {
                            return $unresolved;
                        }
                        $map[$key] = $value;
                    }
                }
            }
            foreach ($node->getTraitUses() as $use) {
                foreach ($use->traits as $trait) {
                    if ($trait->toString() !== \Illuminate\Foundation\Auth\Access\AuthorizesRequests::class) {
                        return $unresolved;
                    }
                }
            }
            if ($node->extends === null) {
                break;
            }
            $name = $node->extends->toString();
            if (!isset($this->context->index->classes[$name]) && $name !== \Illuminate\Routing\Controller::class) {
                return $unresolved;
            }
        }
        if (!isset($map[$action])) {
            return ['middleware' => [], 'uncertain' => false];
        }
        $options = $this->argument($call, 2, 'options');
        if ($options instanceof Node && !$options instanceof Node\Expr\Array_) {
            return $unresolved;
        }
        foreach ($options->items ?? [] as $item) {
            $key = $this->literal($item->key);
            if ($item->unpack || $key === null) {
                return $unresolved;
            }
            // Laravel overwrites options['only'] with the methods for each ability.
            if ($key === 'except') {
                $methods = $this->strings($item->value);
                if ($methods === null) {
                    return $unresolved;
                }
                if (in_array($action, $methods, true)) {
                    return ['middleware' => [], 'uncertain' => false];
                }
            }
        }
        return ['middleware' => ['can:' . $map[$action] . ',' . (in_array($action, $withoutModels, true) ? $model : $parameter)], 'uncertain' => false];
    }
}
