<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

use Dgtlss\Warden\ValueObjects\RuleDefinition;
use InvalidArgumentException;

enum PolicyPreset: string
{
    case Standard = 'standard';
    case Strict = 'strict';
    case Api = 'api';
    case Legacy = 'legacy';

    public static function resolve(mixed $option): self
    {
        $value = $option ?? config('warden.preset', 'standard');
        $preset = is_string($value) ? self::tryFrom($value) : null;

        return $preset ?? throw new InvalidArgumentException('Invalid policy preset. Expected standard, strict, api or legacy.');
    }

    public function threshold(): FailureThreshold
    {
        return $this === self::Legacy ? FailureThreshold::High : FailureThreshold::Low;
    }

    public function disposition(RuleDefinition $rule): RuleDisposition
    {
        if (!$rule->configurable || str_starts_with($rule->id, 'custom.')) {
            return $rule->default;
        }

        $enforce = $this === self::Strict || ($this === self::Api && in_array($rule->id, [
            'laravel.api.throttle',
            'laravel.cors.wildcard-origin',
            'laravel.sanctum.expiration',
            'laravel.sanctum.stateful',
            'laravel.passport.lifetime',
            'source.laravel.authorization.broad-token-abilities',
            'source.laravel.authorization.request-mass-assignment',
            'source.laravel.authorization.route-middleware-unresolved',
        ], true));

        return $enforce ? RuleDisposition::Enforced : $rule->default;
    }
}
