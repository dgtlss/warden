<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Services\RulePolicy;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Support\Str;
use PhpParser\Node;
use PhpParser\PrettyPrinter\Standard;

/** Static hints only: target application code is never loaded or executed. */
final class AuthorizationSourceAnalyzer
{
    use Authorization\IndexesMutations;
    use Authorization\AnalyzesRoutes;
    use Authorization\ExpandsResourceRoutes;
    use Authorization\ResolvesMiddleware;
    use Authorization\ChecksControllers;
    use Authorization\ChecksFormRequests;
    use Authorization\AnalyzesRequestData;

    private Authorization\AnalysisContext $context;

    /** @return list<array<string, mixed>> */
    public function routesReviewed(): array
    {
        return $this->context->routes ?? [];
    }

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
        $this->context = new Authorization\AnalysisContext($timedOut);
        foreach ($sources as $path => $nodes) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->context->findings, 'timed_out' => true];
            }
            $this->context->index->add($path, $nodes);
        }
        foreach ($sources as $nodes) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->context->findings, 'timed_out' => true];
            }
            $bindings = [];
            $this->indexMutations($nodes, $bindings);
        }
        foreach ($sources as $path => $nodes) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->context->findings, 'timed_out' => true];
            }
            $this->routes($nodes, $path, '', [], [], false, $requirements);
        }
        foreach ($this->context->index->classes as $name => $entry) {
            if ($this->expired($timedOut)) {
                return ['findings' => $this->context->findings, 'timed_out' => true];
            }
            if (!Str::is($sensitiveControllers, $name)) {
                continue;
            }
            foreach ($entry['node']->getMethods() as $method) {
                $action = $method->name->toString();
                if (!$method->isPublic() || !in_array($action, $sensitiveActions, true) || $method->stmts === null) {
                    continue;
                }
                $routes = $this->context->actionMiddleware[$name . '@' . $action] ?? [];
                $controllerAuthorized = $routes === [] ? $this->controllerAuthorized($name, $action)
                    : (!($this->context->actionAuthorizationRemoved[$name . '@' . $action] ?? false) && $this->constructorAuthorized($name));
                if (!$this->authorized($method) && !$controllerAuthorized
                    && !$this->formRequestAuthorized($method)) {
                    if ($routes !== [] && array_filter($routes, fn (array $middleware): bool => !Authorization\RouteMiddleware::authorizes($middleware)) === []) {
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
                return ['findings' => $this->context->findings, 'timed_out' => true];
            }
            $this->calls($nodes, $path);
        }

        return ['findings' => $this->context->findings, 'timed_out' => $this->expired($timedOut)];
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
    private function route(string $path, Node $node, ?string $uri, array $middleware, array $removed, bool $uncertain, ?string $class, ?string $method, array $requirements, bool $unknownRemoved = false): void
    {
        if ($class !== null && $method !== null) {
            $controller = $this->controllerMiddleware($class, $method);
            $middleware = [...$middleware, ...$controller['middleware']];
            $uncertain = $uncertain || $controller['uncertain'];
        }
        $middleware = $unknownRemoved ? [] : array_values(array_filter($middleware, fn (string $value): bool => !Authorization\RouteMiddleware::contains($removed, $value)));
        $uncertain = $uncertain || $unknownRemoved;
        if ($class !== null && $method !== null) {
            $this->context->actionMiddleware[$class . '@' . $method][] = $middleware;
            $this->context->actionAuthorizationRemoved[$class . '@' . $method] = ($this->context->actionAuthorizationRemoved[$class . '@' . $method] ?? false)
                || $unknownRemoved || Authorization\RouteMiddleware::authorizes($removed) || in_array('can', $removed, true);
        }
        $verb = $node instanceof Node\Expr\MethodCall || $node instanceof Node\Expr\StaticCall ? strtoupper($this->name($node->name)) : 'UNKNOWN';
        if (str_contains($verb, 'RESOURCE')) {
            $verb = match ($method) {
                'store' => 'POST', 'destroy' => 'DELETE', 'update' => 'PUT/PATCH', default => 'GET',
            };
        }
        $evidence = new Authorization\RouteMiddleware($middleware, $uri, $uncertain, $requirements,
            config('warden.audits.authorization.public_routes', []));
        $this->context->routes[] = [
            'method' => $verb, 'uri' => $uri, 'path' => $path, 'line' => $node->getStartLine(),
            ...$evidence->toArray(),
        ];
        $patterns = config('warden.audits.authorization.api_patterns', ['api/*']);
        if ($uri !== null && is_array($patterns) && Str::is($patterns, $uri) && !$evidence->throttled) {
            $this->context->findings[] = \Dgtlss\Warden\Services\RuleCatalogue::builtIn()['laravel.api.throttle']->finding($path, $node->getStartLine(), $uri . '|' . $verb . '|' . $method);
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
        foreach (array_keys($evidence->missing) as $pattern) {
            $this->add($uncertain ? 'route-middleware-unresolved' : 'route-middleware', $uncertain ? 'Protected route middleware could not be resolved' : 'Protected route is missing configured middleware',
                'A route matching an explicitly configured protected path pattern has no statically recognized required middleware. Dynamic registrations, middleware aliases, and provider-added middleware require manual verification.',
                'Attach the required middleware to the route or group. Check route:list -v and test denied requests.', $path, $node, !$uncertain, $uri . '|' . $method . '|' . $pattern);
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

    private function add(string $suffix, string $title, string $description, string $remediation, string $path, Node $node, bool $blocking = false, string $context = ''): void
    {
        $id = 'source.laravel.authorization.' . $suffix;
        if (!$this->policy->enabled($id)) {
            return;
        }
        $signature = hash('sha256', $id . '|' . $path . '|' . $context . '|' . (new Standard())->prettyPrint([$node]));
        $occurrence = $this->context->identities[$signature] ?? 0;
        $this->context->identities[$signature] = $occurrence + 1;
        $this->context->findings[] = new Finding($id, 'authorization', $title, $blocking ? Severity::High : Severity::Medium,
            $description, $remediation, path: $path, line: max(1, $node->getStartLine()), blocking: $blocking,
            metadata: ['evidence' => 'Static PHP syntax analysis; no target application code was executed.', 'verification' => 'Review effective middleware and test denied access with an authenticated user lacking permission.'],
            identity: $signature . ':' . $occurrence);
    }
}
