<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Services\RulePolicy;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Support\Str;
use PhpParser\Node;
use PhpParser\NodeFinder;
use PhpParser\PrettyPrinter\Standard;

/** Static hints only: target application code is never loaded or executed. */
final class AuthorizationSourceAnalyzer
{
    /** @var array<string, array{node: Node\Stmt\Class_, path: string}> */
    private array $classes = [];

    /** @var list<Finding> */
    private array $findings = [];

    /** @var array<string, list<list<string>>> */
    private array $actionMiddleware = [];

    /** @var array<string, bool> */
    private array $actionAuthorizationRemoved = [];

    /** @var array<string, int> */
    private array $identities = [];

    /** @var \Closure(): bool */
    private \Closure $deadline;

    public function __construct(private readonly RulePolicy $policy)
    {
    }

    /**
     * @param array<string, array<Node>> $sources
     * @param array<string, list<string>> $requirements
     * @param list<string> $sensitiveActions
     * @param list<string> $sensitiveControllers
     * @param callable(): bool $timedOut
     * @return array{findings: list<Finding>, timed_out: bool}
     */
    public function analyze(array $sources, array $requirements, array $sensitiveActions, array $sensitiveControllers, callable $timedOut): array
    {
        $this->classes = [];
        $this->findings = [];
        $this->actionMiddleware = [];
        $this->actionAuthorizationRemoved = [];
        $this->identities = [];
        $this->deadline = \Closure::fromCallable($timedOut);
        $finder = new NodeFinder();
        foreach ($sources as $path => $nodes) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->findings, 'timed_out' => true];
            }
            foreach ($finder->findInstanceOf($nodes, Node\Stmt\Class_::class) as $class) {
                if (isset($class->namespacedName)) {
                    $this->classes[$class->namespacedName->toString()] = ['node' => $class, 'path' => $path];
                }
            }
        }
        foreach ($sources as $path => $nodes) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->findings, 'timed_out' => true];
            }
            $this->routes($nodes, $path, '', [], [], false, $requirements);
        }
        foreach ($this->classes as $name => $entry) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->findings, 'timed_out' => true];
            }
            if (!Str::is($sensitiveControllers, $name)) {
                continue;
            }
            foreach ($entry['node']->getMethods() as $method) {
                $action = $method->name->toString();
                if (!$method->isPublic() || !in_array($action, $sensitiveActions, true) || $method->stmts === null) {
                    continue;
                }
                $routes = $this->actionMiddleware[$name . '@' . $action] ?? [];
                $controllerAuthorized = $routes === [] ? $this->controllerAuthorized($name, $action)
                    : (!($this->actionAuthorizationRemoved[$name . '@' . $action] ?? false) && $this->constructorAuthorized($name, $action));
                if (!$this->authorized($method, $action) && !$controllerAuthorized
                    && !$this->formRequestAuthorized($method)) {
                    if ($routes !== [] && array_filter($routes, fn (array $middleware): bool => !$this->hasAuthorizationMiddleware($middleware)) === []) {
                        continue;
                    }
                    $this->add('sensitive-action', 'Sensitive controller action may lack authorization',
                        'A configured sensitive public action has no statically recognized policy, Gate authorization, authorizing FormRequest, or authorization middleware. Authentication alone does not authorize access.',
                        'Authorize the operation with a policy or Gate and test that an authenticated user without permission receives HTTP 403. Review inherited or external authorization before treating this hint as a vulnerability.',
                        $entry['path'], $method);
                }
            }
        }
        foreach ($sources as $path => $nodes) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->findings, 'timed_out' => true];
            }
            $this->calls($nodes, $path);
        }

        return ['findings' => $this->findings, 'timed_out' => $this->expired($timedOut)];
    }

    /**
     * @param Node|array<Node>|null $nodes
     * @param list<string> $middleware
     * @param list<string> $removed
     * @param array<string, list<string>> $requirements
     */
    private function routes(Node|array|null $nodes, string $path, ?string $prefix, array $middleware, array $removed, bool $uncertain, array $requirements): void
    {
        if ($nodes === null || $this->expired($this->deadline)) {
            return;
        }
        if (is_array($nodes)) {
            foreach ($nodes as $node) {
                $this->routes($node, $path, $prefix, $middleware, $removed, $uncertain, $requirements);
            }
            return;
        }
        if ($nodes instanceof Node\Stmt\Expression) {
            $chain = $this->routeChain($nodes->expr);
            if ($chain !== []) {
                $route = null;
                $only = null;
                $except = [];
                foreach ($chain as $call) {
                    $name = strtolower($this->name($call->name));
                    if ($name === 'middleware' || $name === 'withoutmiddleware') {
                        $values = $this->strings($this->argument($call, 0, 'middleware'));
                        $uncertain = $uncertain || $values === null;
                        if ($name === 'middleware') {
                            $middleware = [...$middleware, ...($values ?? [])];
                        } else {
                            $removed = [...$removed, ...($values ?? [])];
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
                            $this->routes($body, $path, $prefix, $middleware, $removed, $uncertain, $requirements);
                        } elseif ($requirements !== []) {
                            $this->add('route-middleware-unresolved', 'Protected route middleware could not be resolved',
                                'A route group uses a dynamic callback or external route file. Configured protection requirements cannot be verified statically.',
                                'Review the effective route middleware with route:list and add tests for unauthenticated and unauthorized requests.', $path, $call);
                        }
                        return;
                    } elseif (in_array($name, ['get', 'post', 'put', 'patch', 'delete', 'options', 'any', 'match', 'resource', 'apiresource', 'resources', 'apiresources'], true)) {
                        $route = $call;
                    } elseif ($name === 'only') {
                        $only = $this->stringArguments($call);
                    } elseif ($name === 'except') {
                        $except = $this->stringArguments($call) ?? [];
                    }
                }
                if ($route !== null) {
                    $name = strtolower($this->name($route->name));
                    $uri = $this->literal($this->argument($route, $name === 'match' ? 1 : 0, in_array($name, ['resource', 'apiresource'], true) ? 'name' : 'uri'));
                    $action = $this->argument($route, $name === 'match' ? 2 : 1, in_array($name, ['resource', 'apiresource'], true) ? 'controller' : 'action');
                    if (in_array($name, ['resource', 'apiresource', 'resources', 'apiresources'], true)) {
                        $plural = in_array($name, ['resources', 'apiresources'], true);
                        $options = $this->argument($route, $plural ? 1 : 2, 'options');
                        if ($options instanceof Node\Expr\Array_) {
                            foreach ($options->items as $item) {
                                $key = $this->literal($item->key);
                                $values = $this->strings($item->value);
                                $uncertain = $uncertain || $values === null;
                                if ($key === 'only') {
                                    $only = $values;
                                } elseif ($key === 'except') {
                                    $except = $values ?? [];
                                } elseif ($key === 'middleware') {
                                    array_push($middleware, ...($values ?? []));
                                } elseif ($key === 'withoutMiddleware') {
                                    array_push($removed, ...($values ?? []));
                                } else {
                                    $uncertain = true;
                                }
                            }
                        } elseif ($options instanceof \PhpParser\Node) {
                            $uncertain = true;
                        }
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
                            $this->resourceRoutes($path, $route, $resource, $controller, str_starts_with($name, 'api'),
                                $only, $except, $prefix, $middleware, $removed, $uncertain, $requirements);
                        }
                    } else {
                        [$class, $method] = $this->controllerAction($action);
                        $this->route($path, $route, $uri === null || $prefix === null ? null : trim($prefix . '/' . $uri, '/'), $middleware, $removed, $uncertain, $class, $method, $requirements);
                    }
                }
                return;
            }
        }
        foreach ($nodes->getSubNodeNames() as $key) {
            $value = $nodes->$key;
            if ($value instanceof Node || is_array($value)) {
                $this->routes($value, $path, $prefix, $middleware, $removed, $uncertain, $requirements);
            }
        }
    }

    /**
     * @param list<string>|null $only
     * @param list<string> $except
     * @param list<string> $middleware
     * @param list<string> $removed
     * @param array<string, list<string>> $requirements
     */
    private function resourceRoutes(string $path, Node $node, ?string $resource, ?Node $controller, bool $api, ?array $only,
        array $except, ?string $prefix, array $middleware, array $removed, bool $uncertain, array $requirements): void
    {
        $segments = $resource === null ? [] : explode('.', $resource);
        $parts = [];
        foreach ($segments as $index => $segment) {
            $parts[] = $segment;
            if ($index < count($segments) - 1) {
                $parts[] = '{' . str_replace('-', '_', Str::singular(basename($segment))) . '}';
            }
        }
        $uri = $resource === null ? null : implode('/', $parts);
        $parameter = $resource === null ? 'resource' : str_replace('-', '_', Str::singular(basename($segments[count($segments) - 1])));
        $actions = ['index' => '', 'create' => '/create', 'store' => '', 'show' => '/{' . $parameter . '}',
            'edit' => '/{' . $parameter . '}/edit', 'update' => '/{' . $parameter . '}', 'destroy' => '/{' . $parameter . '}'];
        foreach ($actions as $method => $suffix) {
            if (($api && in_array($method, ['create', 'edit'], true)) || ($only !== null && !in_array($method, $only, true)) || in_array($method, $except, true)) {
                continue;
            }
            $this->route($path, $node, $uri === null || $prefix === null ? null : trim($prefix . '/' . $uri . $suffix, '/'),
                $middleware, $removed, $uncertain, $this->className($controller), $method, $requirements);
        }
    }

    /** @return list<string>|null */
    private function stringArguments(Node\Expr\CallLike $call): ?array
    {
        $values = [];
        foreach ($call->getArgs() as $argument) {
            $strings = $this->strings($argument->value);
            if ($argument->unpack || $strings === null) {
                return null;
            }
            array_push($values, ...$strings);
        }
        return $values;
    }

    private function canMiddleware(?Node $ability, ?Node $models): ?string
    {
        $name = $this->literal($ability);
        if ($name === null) {
            return null;
        }
        $values = [];
        if ($models instanceof \PhpParser\Node && !$models instanceof Node\Expr\Array_) {
            $model = $this->className($models);
            return $model === null ? null : 'can:' . $name . ',' . $model;
        }
        foreach ($models instanceof Node\Expr\Array_ ? $models->items : [] as $item) {
            $value = $this->className($item->value);
            if ($item->unpack || $value === null) {
                return null;
            }
            $values[] = $value;
        }
        return 'can:' . $name . ($values === [] ? '' : ',' . implode(',', $values));
    }

    /** @param list<string> $middleware
     *  @param list<string> $removed
     *  @param array<string, list<string>> $requirements
     */
    private function route(string $path, Node $node, ?string $uri, array $middleware, array $removed, bool $uncertain, ?string $class, ?string $method, array $requirements): void
    {
        if ($class !== null && $method !== null) {
            $middleware = [...$middleware, ...$this->controllerMiddleware($class, $method)];
            $uncertain = $uncertain || $this->controllerMiddlewareUncertain($class);
        }
        $middleware = array_values(array_filter($middleware, fn (string $value): bool => !$this->containsMiddleware($removed, $value)));
        if ($class !== null && $method !== null) {
            $this->actionMiddleware[$class . '@' . $method][] = $middleware;
            $this->actionAuthorizationRemoved[$class . '@' . $method] = ($this->actionAuthorizationRemoved[$class . '@' . $method] ?? false)
                || $this->hasAuthorizationMiddleware($removed) || in_array('can', $removed, true);
        }
        if ($requirements === []) {
            return;
        }
        if ($uri === null) {
            $this->add('route-middleware-unresolved', 'Protected route middleware could not be resolved',
                'A route URI is dynamic, so configured protected path patterns cannot be checked statically.',
                'Inspect the effective route list and test each configured protected path for its required middleware.', $path, $node);
            return;
        }
        foreach ($requirements as $pattern => $required) {
            if (!Str::is(ltrim($pattern, '/'), $uri)) {
                continue;
            }
            $missing = array_filter($required, fn (string $value): bool => !$this->containsMiddleware($middleware, $value));
            if ($missing !== []) {
                $this->add($uncertain ? 'route-middleware-unresolved' : 'route-middleware', $uncertain ? 'Protected route middleware could not be resolved' : 'Protected route is missing configured middleware',
                    'A route matching an explicitly configured protected path pattern has no statically recognized required middleware. Dynamic registrations, middleware aliases, and provider-added middleware require manual verification.',
                    'Attach the configured middleware to the route or its group; inspect route:list -v and test that unauthorized requests are rejected.', $path, $node, !$uncertain, $uri . '|' . $method . '|' . $pattern);
            }
        }
    }

    /** @return list<Node\Expr\StaticCall|Node\Expr\MethodCall> */
    private function routeChain(Node $node): array
    {
        $chain = [];
        while ($node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall) {
            array_unshift($chain, $node);
            if ($node->isFirstClassCallable()) {
                return [];
            }
            if ($node instanceof Node\Expr\StaticCall) {
                return in_array(strtolower($this->name($node->class)), ['route', 'illuminate\\support\\facades\\route'], true) ? $chain : [];
            }
            $node = $node->var;
        }
        return [];
    }

    /** @return list<string> */
    private function controllerMiddleware(string $name, string $action, int $depth = 0, ?string $inheritedMethod = null): array
    {
        if ($depth > 20 || !isset($this->classes[$name])) {
            return [];
        }
        $class = $this->classes[$name]['node'];
        $middleware = [];
        foreach ($inheritedMethod === null ? ['__construct', 'middleware'] : [$inheritedMethod] as $methodName) {
            $method = $class->getMethod($methodName);
            if ($class->extends !== null && ($method === null || $this->callsParent($method, $methodName))) {
                $middleware = [...$middleware, ...$this->controllerMiddleware($class->extends->toString(), $action, $depth + 1, $methodName)];
            }
            if ($method === null) {
                continue;
            }
            foreach ((new NodeFinder())->find($method->stmts ?? [], static fn (Node $node): bool => $node instanceof Node\Stmt\Expression || $node instanceof Node\Stmt\Return_) as $statement) {
                if ($statement instanceof Node\Stmt\Return_ && $statement->expr instanceof Node\Expr\Array_) {
                    foreach ($statement->expr->items as $item) {
                        if ($item->value instanceof Node\Expr\New_ && $this->name($item->value->class) === \Illuminate\Routing\Controllers\Middleware::class) {
                            $only = $this->strings($this->argument($item->value, 1, 'only'));
                            $except = $this->strings($this->argument($item->value, 2, 'except')) ?? [];
                            if (($only === null || in_array($action, $only, true)) && !in_array($action, $except, true)) {
                                $middleware = [...$middleware, ...($this->strings($this->argument($item->value, 0, 'middleware')) ?? [])];
                            }
                        } else {
                            $middleware = [...$middleware, ...($this->strings($item->value) ?? [])];
                        }
                    }
                } elseif ($statement instanceof Node\Stmt\Expression) {
                    $call = $statement->expr;
                    $only = null;
                    $except = [];
                    while ($call instanceof Node\Expr\MethodCall) {
                        $operation = $this->name($call->name);
                        if ($operation === 'only') {
                            $only = $this->strings($this->argument($call, 0, 'methods'));
                        } elseif ($operation === 'except') {
                            $except = $this->strings($this->argument($call, 0, 'methods')) ?? [];
                        } elseif ($operation === 'middleware' && $this->isThis($call->var)
                            && ($only === null || in_array($action, $only, true)) && !in_array($action, $except, true)) {
                            $middleware = [...$middleware, ...($this->strings($this->argument($call, 0, 'middleware')) ?? [])];
                        }
                        $call = $call->var;
                    }
                }
            }
        }
        return $middleware;
    }

    private function controllerMiddlewareUncertain(string $name, int $depth = 0): bool
    {
        if ($depth > 20) {
            return true;
        }
        $class = $this->classes[$name]['node'] ?? null;
        if ($class === null) {
            return !in_array($name, [\Illuminate\Routing\Controller::class, \Illuminate\Foundation\Auth\Access\AuthorizesRequests::class], true);
        }
        foreach (['__construct', 'middleware'] as $methodName) {
            $method = $class->getMethod($methodName);
            if ($method === null) {
                continue;
            }
            foreach ((new NodeFinder())->findInstanceOf($method->stmts ?? [], Node\Expr\MethodCall::class) as $call) {
                if ($this->isThis($call->var) && $this->name($call->name) === 'middleware' && $this->strings($this->argument($call, 0, 'middleware')) === null) {
                    return true;
                }
            }
            if ($methodName === 'middleware') {
                foreach ((new NodeFinder())->findInstanceOf($method->stmts ?? [], Node\Stmt\Return_::class) as $return) {
                    if (!$return->expr instanceof Node\Expr\Array_) {
                        return true;
                    }
                }
            }
        }
        return $class->extends !== null && $this->controllerMiddlewareUncertain($class->extends->toString(), $depth + 1);
    }

    private function controllerAuthorized(string $name, string $action): bool
    {
        return $this->hasAuthorizationMiddleware($this->controllerMiddleware($name, $action)) || $this->constructorAuthorized($name, $action);
    }

    private function callsParent(Node $node, string $method): bool
    {
        return (new NodeFinder())->findFirst($node, fn (Node $call): bool => $call instanceof Node\Expr\StaticCall && strtolower($this->name($call->class)) === 'parent' && $this->name($call->name) === $method) instanceof \PhpParser\Node;
    }

    private function constructorAuthorized(string $name, string $action, int $depth = 0): bool
    {
        if ($depth > 20 || !isset($this->classes[$name])) {
            return false;
        }
        $class = $this->classes[$name]['node'];
        $constructor = $class->getMethod('__construct');
        return ($constructor !== null && $this->authorized($constructor, $action))
            || ($class->extends !== null && ($constructor === null || $this->callsParent($constructor, '__construct'))
                && $this->constructorAuthorized($class->extends->toString(), $action, $depth + 1));
    }

    private function authorized(Node $node, ?string $action = null): bool
    {
        return (new NodeFinder())->findFirst($node, function (Node $call) use ($action): bool {
            if ($call instanceof Node\Expr\CallLike && $call->isFirstClassCallable()) {
                return false;
            }
            if ($call instanceof Node\Expr\MethodCall) {
                if (!$this->isThis($call->var)) {
                    return false;
                }
                $operation = $this->name($call->name);
                if ($operation === 'authorizeResource') {
                    if (!in_array($action, ['index', 'show', 'create', 'store', 'edit', 'update', 'destroy'], true)) {
                        return false;
                    }
                    $options = $this->argument($call, 2, 'options');
                    if ($options instanceof \PhpParser\Node && !$options instanceof Node\Expr\Array_) {
                        return false;
                    }
                    foreach ($options->items ?? [] as $item) {
                        $key = $this->literal($item->key);
                        $methods = $this->strings($item->value);
                        if (($key === 'only' && ($methods === null || !in_array($action, $methods, true)))
                            || ($key === 'except' && ($methods === null || in_array($action, $methods, true)))) {
                            return false;
                        }
                    }
                    return true;
                }
                return in_array($operation, ['authorize', 'authorizeForUser'], true);
            }
            return $call instanceof Node\Expr\StaticCall && in_array(strtolower($this->name($call->class)), ['gate', 'illuminate\\support\\facades\\gate'], true)
                && $this->name($call->name) === 'authorize';
        }) instanceof \PhpParser\Node;
    }

    private function formRequestAuthorized(Node\Stmt\ClassMethod $method): bool
    {
        foreach ($method->params as $param) {
            $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;
            if (!$type instanceof Node\Name || !$this->extendsClass($type->toString(), \Illuminate\Foundation\Http\FormRequest::class)) {
                continue;
            }
            $name = $type->toString();
            for ($depth = 0; $depth < 20 && isset($this->classes[$name]); $depth++) {
                $class = $this->classes[$name]['node'];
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
            $class = $this->classes[$name]['node'] ?? null;
            if ($class === null || $class->extends === null) {
                return false;
            }
            $name = $class->extends->toString();
        }
        return false;
    }

    /** @param Node|array<Node>|null $nodes
     *  @param array<string, true> $requests
     *  @param array<string, true> $raw
     */
    private function calls(Node|array|null $nodes, string $path, array $requests = [], array $raw = []): void
    {
        if ($nodes === null || $this->expired($this->deadline)) {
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

    /** @return array{?string, ?string} */
    private function controllerAction(?Node $node): array
    {
        if ($node instanceof Node\Expr\Array_ && count($node->items) === 2) {
            return [$this->className($node->items[0]->value), $this->literal($node->items[1]->value)];
        }
        $value = $this->literal($node);
        if ($value !== null && str_contains($value, '@')) {
            [$class, $method] = explode('@', $value, 2);
            return [ltrim($class, '\\'), $method];
        }
        $class = $this->className($node);
        return [$class, $class === null ? null : '__invoke'];
    }

    private function className(?Node $node): ?string
    {
        return $node instanceof Node\Expr\ClassConstFetch && strtolower($this->name($node->name)) === 'class' && $node->class instanceof Node\Name
            ? $node->class->toString() : $this->literal($node);
    }

    private function literal(?Node $node): ?string
    {
        return $node instanceof Node\Scalar\String_ ? $node->value : null;
    }

    /** @return list<string>|null */
    private function strings(?Node $node): ?array
    {
        if ($node instanceof Node\Scalar\String_) {
            return [$node->value];
        }
        if (!$node instanceof Node\Expr\Array_) {
            return null;
        }
        $values = [];
        foreach ($node->items as $item) {
            if ($item->unpack || !$item->value instanceof Node\Scalar\String_) {
                return null;
            }
            $values[] = $item->value->value;
        }
        return $values;
    }

    private function name(Node|string $node): string
    {
        return $node instanceof Node\Name || $node instanceof Node\Identifier ? $node->toString() : (is_string($node) ? $node : '');
    }

    private function isThis(Node $node): bool
    {
        return $node instanceof Node\Expr\Variable && $node->name === 'this';
    }

    private function argument(Node\Expr\CallLike $call, int $position, string $name): ?Node
    {
        return $call->getArg($name, $position)?->value;
    }

    private function hasUnpackedArguments(Node\Expr\CallLike $call): bool
    {
        foreach ($call->getArgs() as $arg) {
            if ($arg->unpack) {
                return true;
            }
        }
        return false;
    }

    /** @param callable(): bool $timedOut
     *  @phpstan-impure
     */
    private function expired(callable $timedOut): bool
    {
        return $timedOut();
    }

    /** @param list<string> $middleware */
    private function containsMiddleware(array $middleware, string $required): bool
    {
        foreach ($middleware as $value) {
            if ($value === $required || (!str_contains($required, ':') && str_starts_with($value, $required . ':'))) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $middleware */
    private function hasAuthorizationMiddleware(array $middleware): bool
    {
        return array_filter($middleware, static fn (string $value): bool => str_starts_with($value, 'can:') || str_starts_with($value, 'Illuminate\\Auth\\Middleware\\Authorize:')) !== [];
    }

    private function add(string $suffix, string $title, string $description, string $remediation, string $path, Node $node, bool $blocking = false, string $context = ''): void
    {
        $id = 'source.laravel.authorization.' . $suffix;
        if (!$this->policy->enabled($id)) {
            return;
        }
        $signature = hash('sha256', $id . '|' . $path . '|' . $context . '|' . (new Standard())->prettyPrint([$node]));
        $occurrence = $this->identities[$signature] ?? 0;
        $this->identities[$signature] = $occurrence + 1;
        $this->findings[] = new Finding($id, 'authorization', $title, $blocking ? Severity::High : Severity::Medium,
            $description, $remediation, path: $path, line: max(1, $node->getStartLine()), blocking: $blocking,
            metadata: ['evidence' => 'Static PHP syntax analysis; no target application code was executed.', 'verification' => 'Review effective middleware and test denied access with an authenticated user lacking permission.'],
            identity: $signature . ':' . $occurrence);
    }
}
