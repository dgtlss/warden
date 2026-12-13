<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use Illuminate\Support\Str;
use PhpParser\Node;

/** @internal */
trait ExpandsResourceRoutes
{
    /**
     * @param list<string>|null $only
     * @param list<string> $except
     * @param list<string> $middleware
     * @param list<string> $removed
     * @param array<string, list<string>> $requirements
     * @param array<string, list<string>|null> $middlewareFor
     * @param array<string, list<string>|null> $withoutFor
     */
    private function resourceRoutes(string $path, Node $node, ?string $resource, ?Node $controller, ?array $only,
        array $except, ?string $prefix, array $middleware, array $removed, bool $uncertain, array $requirements, bool $unknownRemoved, int $resourceOffset, array $middlewareFor, array $withoutFor): void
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
            if (($only !== null && !in_array($method, $only, true)) || in_array($method, $except, true)) {
                continue;
            }
            $actionMiddleware = array_key_exists($method, $middlewareFor)
                ? [...array_slice($middleware, 0, $resourceOffset), ...($middlewareFor[$method] ?? [])] : $middleware;
            $this->route($path, $node, $uri === null || $prefix === null ? null : trim($prefix . '/' . $uri . $suffix, '/'),
                $actionMiddleware, [...$removed, ...($withoutFor[$method] ?? [])],
                $uncertain || (array_key_exists($method, $middlewareFor) && $middlewareFor[$method] === null),
                $this->className($controller), $method, $requirements,
                $unknownRemoved || (array_key_exists($method, $withoutFor) && $withoutFor[$method] === null));
        }
    }
}
