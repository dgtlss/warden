<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use PhpParser\Node;

/** @internal */
trait AnalyzesRoutes
{
    /**
     * @param Node|array<Node>|null $nodes
     * @param list<string> $middleware
     * @param list<string> $removed
     * @param array<string, list<string>> $requirements
     */
    private function routes(Node|array|null $nodes, string $path, ?string $prefix, array $middleware, array $removed, bool $uncertain, array $requirements, bool $unknownRemoved = false): void
    {
        if ($nodes === null || $this->expired($this->context->deadline)) {
            return;
        }
        if (is_array($nodes)) {
            foreach ($nodes as $node) {
                if ($this->expired($this->context->deadline)) {
                    return;
                }
                $this->routes($node, $path, $prefix, $middleware, $removed, $uncertain, $requirements, $unknownRemoved);
            }
            return;
        }
        if ($nodes instanceof Node\Stmt\Expression) {
            $expression = $nodes->expr;
            while ($expression instanceof Node\Expr\Assign) {
                $expression = $expression->expr;
            }
            $mutated = isset($this->context->mutatedExpressions[spl_object_id($expression)]);
            $uncertain = $uncertain || $mutated;
            $unknownRemoved = $unknownRemoved || $mutated;
            $chain = $this->routeChain($expression);
            if ($chain !== []) {
                $route = null;
                $only = null;
                $except = [];
                $resourceOffset = null;
                $middlewareFor = [];
                $withoutFor = [];
                foreach ($chain as $call) {
                    $name = strtolower($this->name($call->name));
                    if ($name === 'middleware' || $name === 'withoutmiddleware') {
                        $values = $this->strings($this->argument($call, 0, 'middleware'));
                        if ($name === 'middleware') {
                            $uncertain = $uncertain || $values === null;
                            if ($resourceOffset !== null) {
                                $middleware = array_slice($middleware, 0, $resourceOffset);
                                foreach ($middlewareFor as &$actionValues) {
                                    $uncertain = $uncertain || $actionValues === null;
                                    $actionValues = [...($actionValues ?? []), ...($values ?? [])];
                                }
                                unset($actionValues);
                            }
                            $middleware = [...$middleware, ...($values ?? [])];
                        } else {
                            $unknownRemoved = $unknownRemoved || $values === null;
                            $removed = [...$removed, ...($values ?? [])];
                        }
                    } elseif ($name === 'middlewarefor' || $name === 'withoutmiddlewarefor') {
                        $methods = $this->strings($this->argument($call, 0, 'methods'));
                        $values = $this->strings($this->argument($call, 1, 'middleware'));
                        if ($methods === null) {
                            $uncertain = true;
                            $unknownRemoved = $unknownRemoved || $name === 'withoutmiddlewarefor';
                            if ($name === 'middlewarefor') {
                                // Unknown actions can replace any existing per-action entry, but preserve shared guarantees.
                                foreach ($middlewareFor as &$actionValues) {
                                    $actionValues = array_slice($middleware, $resourceOffset ?? 0);
                                }
                                unset($actionValues);
                            }
                        } else {
                            foreach ($methods as $method) {
                                if ($name === 'middlewarefor') {
                                    $uncertain = $uncertain || $values === null;
                                    $middlewareFor[$method] = [...array_slice($middleware, $resourceOffset ?? 0), ...($values ?? [])];
                                } else {
                                    $withoutFor[$method] = $values;
                                }
                            }
                        }
                    } elseif ($name === 'can') {
                        $value = $this->canMiddleware($this->argument($call, 0, 'ability'), $this->argument($call, 1, 'models'));
                        $uncertain = $uncertain || $value === null;
                        if ($value !== null) {
                            $middleware[] = $value;
                        }
                    } elseif ($name === 'prefix') {
                        $value = $this->literal($this->argument($call, 0, 'prefix'));
                        $uncertain = $uncertain || $value === null;
                        $prefix = $prefix === null || $value === null ? null : trim($prefix . '/' . $value, '/');
                    } elseif ($name === 'group') {
                        $group = $this->argument($call, 0, 'attributes');
                        if ($group instanceof Node\Expr\Array_) {
                            foreach ($group->items as $item) {
                                $key = $this->literal($item->key);
                                if ($key === 'middleware') {
                                    $values = $this->strings($item->value);
                                    $uncertain = $uncertain || $values === null;
                                    $middleware = [...$middleware, ...($values ?? [])];
                                } elseif ($key === 'prefix') {
                                    $value = $this->literal($item->value);
                                    $uncertain = $uncertain || $value === null;
                                    $prefix = $prefix === null || $value === null ? null : trim($prefix . '/' . $value, '/');
                                }
                            }
                            $group = $this->argument($call, 1, 'routes');
                        }
                        if ($group instanceof Node\Expr\Closure || $group instanceof Node\Expr\ArrowFunction) {
                            $body = $group instanceof Node\Expr\Closure ? $group->stmts : new Node\Stmt\Expression($group->expr);
                            $this->routes($body, $path, $prefix, $middleware, $removed, $uncertain, $requirements, $unknownRemoved);
                        } elseif ($requirements !== []) {
                            $this->add('route-middleware-unresolved', 'Protected route middleware could not be resolved',
                                'A route group uses a dynamic callback or external route file. Configured protection requirements cannot be verified statically.',
                                'Review the effective route middleware with route:list and add tests for unauthenticated and unauthorized requests.', $path, $call);
                        }
                        return;
                    } elseif (in_array($name, ['get', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'resource', 'apiresource', 'resources', 'apiresources'], true)) {
                        $route = $call;
                        if (in_array($name, ['resource', 'apiresource', 'resources', 'apiresources'], true)) {
                            $resourceOffset = count($middleware);
                            $only = str_starts_with($name, 'api') ? ['index', 'show', 'store', 'update', 'destroy'] : null;
                            $explicitOnly = false;
                            $options = $this->argument($call, in_array($name, ['resources', 'apiresources'], true) ? 1 : 2, 'options');
                            if ($options instanceof Node\Expr\Array_) {
                                foreach ($options->items as $item) {
                                    $key = $this->literal($item->key);
                                    $values = $this->strings($item->value);
                                    if ($item->unpack) {
                                        $uncertain = true;
                                        $unknownRemoved = true;
                                    } elseif ($key === 'only') {
                                        $explicitOnly = true;
                                        $only = $values;
                                        $uncertain = $uncertain || $values === null;
                                    } elseif ($key === 'except') {
                                        $except = $values ?? [];
                                        $uncertain = $uncertain || $values === null;
                                    } elseif ($key === 'middleware') {
                                        array_push($middleware, ...($values ?? []));
                                        $uncertain = $uncertain || $values === null;
                                    } elseif ($key === 'excluded_middleware') {
                                        array_push($removed, ...($values ?? []));
                                        $unknownRemoved = $unknownRemoved || $values === null;
                                    } elseif (in_array($key, ['middleware_for', 'excluded_middleware_for'], true) && $item->value instanceof Node\Expr\Array_) {
                                        foreach ($item->value->items as $actionItem) {
                                            $actionName = $this->literal($actionItem->key);
                                            if ($actionItem->unpack || $actionName === null) {
                                                $uncertain = true;
                                                $unknownRemoved = true;
                                            } elseif ($key === 'middleware_for') {
                                                $middlewareFor[$actionName] = $this->strings($actionItem->value);
                                            } else {
                                                $withoutFor[$actionName] = $this->strings($actionItem->value);
                                            }
                                        }
                                    } else {
                                        $uncertain = true;
                                        $unknownRemoved = $unknownRemoved || $key === null || in_array($key, ['middleware_for', 'excluded_middleware_for'], true);
                                    }
                                }
                            } elseif ($options instanceof Node) {
                                $uncertain = true;
                                $unknownRemoved = true;
                            }
                            if (str_starts_with($name, 'api') && !$explicitOnly && $only !== null) {
                                $only = array_values(array_diff($only, $except));
                            }
                        }
                    } elseif ($name === 'only') {
                        $only = $this->stringArguments($call);
                        $uncertain = $uncertain || $only === null;
                    } elseif ($name === 'except') {
                        $values = $this->stringArguments($call);
                        $except = $values ?? [];
                        $uncertain = $uncertain || $values === null;
                    }
                }
                if ($route !== null) {
                    $name = strtolower($this->name($route->name));
                    $uri = $this->literal($this->argument($route, $name === 'match' ? 1 : 0, in_array($name, ['resource', 'apiresource'], true) ? 'name' : 'uri'));
                    $action = $this->argument($route, $name === 'match' ? 2 : 1, in_array($name, ['resource', 'apiresource'], true) ? 'controller' : 'action');
                    if (in_array($name, ['resource', 'apiresource', 'resources', 'apiresources'], true)) {
                        $plural = in_array($name, ['resources', 'apiresources'], true);
                        $registrations = [[$uri, $action]];
                        if ($plural) {
                            $registrations = [];
                            $map = $this->argument($route, 0, 'resources');
                            if ($map instanceof Node\Expr\Array_) {
                                foreach ($map->items as $item) {
                                    $registrations[] = [$this->literal($item->key), $item->value];
                                }
                            } else {
                                $this->add('route-middleware-unresolved', 'Resource routes could not be resolved',
                                    'A plural resource registration uses a dynamic resource map.',
                                    'Review the effective route list and test configured protected paths.', $path, $route);
                            }
                        }
                        foreach ($registrations as [$resource, $controller]) {
                            $this->resourceRoutes($path, $route, $resource, $controller,
                                $only, $except, $prefix, $middleware, $removed, $uncertain, $requirements, $unknownRemoved, $resourceOffset ?? 0, $middlewareFor, $withoutFor);
                        }
                    } else {
                        [$class, $method] = $this->controllerAction($action);
                        $this->route($path, $route, $uri === null || $prefix === null ? null : trim($prefix . '/' . $uri, '/'), $middleware, $removed, $uncertain, $class, $method, $requirements, $unknownRemoved);
                    }
                }
                return;
            }
        }
        foreach ($nodes->getSubNodeNames() as $key) {
            $value = $nodes->$key;
            if ($value instanceof Node || is_array($value)) {
                $this->routes($value, $path, $prefix, $middleware, $removed, $uncertain, $requirements, $unknownRemoved);
            }
        }
    }
}
