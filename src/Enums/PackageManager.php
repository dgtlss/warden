<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Enums;

enum PackageManager: string
{
    case Npm = 'npm';
    case Pnpm = 'pnpm';
    case Bun = 'bun';
    case Yarn = 'yarn';

    /** @return list<string> */
    public function auditCommand(DependencyScope $scope): array
    {
        $production = $scope === DependencyScope::Production;
        return match ($this) {
            self::Npm => ['npm', 'audit', '--json', '--package-lock-only', '--include=prod', '--include=optional',
                '--include=peer', $production ? '--omit=dev' : '--include=dev'],
            // Reset pnpm 10's project selector without using --only, removed in pnpm 12.
            self::Pnpm => ['pnpm', 'audit', '--json', '--config.ignore-pnpmfile=true',
                $production ? '--prod' : '--prod=false', '--dev=false', $production ? '--config.only=prod' : '--config.only=null',
                '--optional', '--audit-level=low'],
            self::Bun => $production ? ['bun', 'audit', '--json', '--prod'] : ['bun', 'audit', '--json'],
            self::Yarn => ['yarn', 'npm', 'audit', '--all', '--recursive', '--environment', $scope->value, '--no-deprecations', '--json'],
        };
    }
}
