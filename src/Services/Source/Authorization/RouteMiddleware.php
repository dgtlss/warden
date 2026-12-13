<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use Illuminate\Support\Str;

/** @internal Effective middleware after group inheritance and explicit removals. */
final readonly class RouteMiddleware
{
    /** @var array<string, list<string>> */
    public array $missing;

    public bool $throttled;

    public bool $authenticated;

    public string $status;

    /**
     * @param list<string> $middleware
     * @param array<string, list<string>> $requirements
     * @param list<string> $publicRoutes
     */
    public function __construct(private array $middleware, ?string $uri, bool $uncertain, array $requirements, array $publicRoutes)
    {
        $missing = [];
        foreach ($requirements as $pattern => $required) {
            if ($uri === null || !Str::is(ltrim($pattern, '/'), $uri)) {
                continue;
            }
            foreach ($required as $name) {
                if (!self::contains($middleware, $name)) {
                    $missing[$pattern][] = $name;
                }
            }
        }
        $this->missing = $missing;
        $this->authenticated = self::contains($middleware, 'auth') || self::contains($middleware, \Illuminate\Auth\Middleware\Authenticate::class);
        $this->throttled = self::contains($middleware, 'throttle') || self::contains($middleware, \Illuminate\Routing\Middleware\ThrottleRequests::class);
        $this->status = match (true) {
            $uncertain || $uri === null => 'unresolved',
            $missing !== [] => 'review',
            $this->authenticated => 'detected',
            Str::is($publicRoutes, $uri) => 'public',
            default => 'review',
        };
    }

    /** @return array<string, mixed> */
    public function toArray(): array
    {
        // Do not copy middleware arguments from application code into the inventory.
        $names = array_map(static fn (string $value): string => explode(':', $value, 2)[0], $this->middleware);
        return [
            'authentication' => $this->authenticated,
            'authorization' => self::authorizes($this->middleware),
            'throttled' => $this->throttled,
            'status' => $this->status,
            'middleware' => array_values(array_unique($names)),
            'missing' => array_values(array_unique(array_merge([], ...array_values($this->missing)))),
        ];
    }

    /** @param list<string> $middleware */
    public static function contains(array $middleware, string $required): bool
    {
        foreach ($middleware as $value) {
            if ($value === $required || (!str_contains($required, ':') && str_starts_with($value, $required . ':'))) {
                return true;
            }
        }
        return false;
    }

    /** @param list<string> $middleware */
    public static function authorizes(array $middleware): bool
    {
        return array_filter($middleware, static fn (string $value): bool => str_starts_with($value, 'can:') || str_starts_with($value, 'Illuminate\\Auth\\Middleware\\Authorize:')) !== [];
    }
}
