<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Carbon\CarbonImmutable;
use Dgtlss\Warden\Enums\AuditProfile;
use Dgtlss\Warden\Enums\DependencyScope;
use Dgtlss\Warden\Enums\PolicyPreset;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\ValueObjects\AuditContext;
use InvalidArgumentException;
use Symfony\Component\Console\Input\InputInterface;

final class AuditSelection
{
    public static function context(InputInterface $input, AuditRunner $runner): AuditContext
    {
        $profile = (string) $input->getOption('profile');
        $scope = (string) $input->getOption('scope');
        $only = self::csv($input->getOption('only'));
        $skip = self::csv($input->getOption('skip'));
        $timeout = self::timeout();

        $error = self::validate($runner, $profile, $scope, $only, $skip);
        if ($error !== null) {
            throw new InvalidArgumentException($error);
        }

        return new AuditContext($profile, $scope, $timeout, $only, $skip, CarbonImmutable::now(), preset: PolicyPreset::resolve($input->getOption('preset')));
    }

    public static function timeout(): int
    {
        $timeout = config('warden.audits.timeout', 300);
        if (!is_int($timeout) || $timeout < 1 || $timeout > 3600) {
            throw new InvalidArgumentException('warden.audits.timeout must be an integer between 1 and 3600 seconds.');
        }

        return $timeout;
    }

    /** @return list<string> */
    private static function csv(mixed $value): array
    {
        if (!is_string($value)) {
            return [];
        }
        $items = array_values(array_unique(array_filter(array_map('trim', explode(',', $value)), static fn (string $item): bool => $item !== '')));
        sort($items);
        return $items;
    }

    /** @param list<string> $only
     * @param list<string> $skip
     */
    private static function validate(AuditRunner $runner, string $profile, string $scope, array $only, array $skip): ?string
    {
        foreach (['profile' => AuditProfile::class, 'scope' => DependencyScope::class] as $option => $type) {
            $value = $option === 'profile' ? $profile : $scope;
            if ($type::tryFrom($value) === null) {
                return sprintf('Invalid --%s value "%s". Expected one of: %s.', $option, $value, implode(', ', array_column($type::cases(), 'value')));
            }
        }
        $overlap = array_intersect($only, $skip);
        if ($overlap !== []) {
            return 'The same audit cannot be selected and skipped: ' . implode(', ', $overlap);
        }
        if ($only !== [] || $skip !== []) {
            $available = $runner->availableAuditIds();
            foreach ([...$only, ...$skip] as $audit) {
                if (!in_array($audit, $available, true)) {
                    return sprintf('Unknown audit "%s". Available audits: %s.', $audit, implode(', ', $available));
                }
            }
        }
        return null;
    }
}
