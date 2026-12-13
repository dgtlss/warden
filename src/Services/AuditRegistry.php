<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Contracts\AuditServiceInterface;
use Dgtlss\Warden\Contracts\CustomAudit;
use Dgtlss\Warden\Services\Audits\AuthorizationAuditService;
use Dgtlss\Warden\Services\Audits\ComposerAuditService;
use Dgtlss\Warden\Services\Audits\LaravelConfigAuditService;
use Dgtlss\Warden\Services\Audits\NpmAuditService;
use Dgtlss\Warden\Services\Audits\PlatformAuditService;
use Dgtlss\Warden\Services\Audits\SourceAuditService;
use Dgtlss\Warden\Services\Audits\StorageAuditService;
use Dgtlss\Warden\Services\Audits\SupplyChainAuditService;
use Dgtlss\Warden\Services\Source\SourceWorkspace;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Illuminate\Contracts\Container\Container;
use Throwable;

final class AuditRegistry
{
    public const BUILT_IN = [
        'supply-chain' => SupplyChainAuditService::class,
        'composer' => ComposerAuditService::class,
        'npm' => NpmAuditService::class,
        'laravel-config' => LaravelConfigAuditService::class,
        'platform' => PlatformAuditService::class,
        'source' => SourceAuditService::class,
        'authorization' => AuthorizationAuditService::class,
        'storage' => StorageAuditService::class,
    ];

    /** @var array{list<AuditServiceInterface>, list<AuditError>}|null */
    private ?array $prepared = null;

    public function __construct(private readonly Container $container) {}

    /** @return list<string> */
    public function ids(): array
    {
        $this->prepared = $this->custom();
        return [...array_keys(self::BUILT_IN), ...array_map(static fn (AuditServiceInterface $audit): string => $audit->getName(), $this->prepared[0])];
    }

    /** @return array{list<AuditServiceInterface>, list<AuditError>} */
    public function services(AuditContext $auditContext): array
    {
        $services = [];
        $errors = [];
        $workspace = new SourceWorkspace($auditContext->files, $auditContext->includes('source') && $auditContext->includes('authorization'));
        foreach (self::BUILT_IN as $id => $class) {
            try {
                $params = in_array($id, ['authorization', 'source'], true) ? ['workspace' => $workspace] : [];
                $services[] = $this->container->make($class, $params);
            } catch (Throwable $throwable) {
                $errors[] = new AuditError(
                    'configuration',
                    'builtin_audit_initialization_failed',
                    sprintf('%s: %s', $class, $throwable->getMessage()),
                );
            }
        }

        [$custom, $issues] = $this->prepared ?? $this->custom();
        $this->prepared = null;
        array_push($errors, ...$issues);
        $services = [...$services, ...$custom];
        $available = array_map(static fn (AuditServiceInterface $auditService): string => $auditService->getName(), $services);
        foreach ([...$auditContext->only, ...$auditContext->skip] as $requested) {
            if (!in_array($requested, $available, true)) {
                $errors[] = new AuditError('configuration', 'unknown_audit', sprintf('Unknown audit "%s".', $requested));
            }
        }

        $selected = array_values(array_filter(
            $services,
            static fn (AuditServiceInterface $auditService): bool => $auditContext->includes($auditService->getName()),
        ));

        return [$selected, $errors];
    }

    /** @return array{list<AuditServiceInterface>, list<AuditError>} */
    private function custom(): array
    {
        $services = [];
        $errors = [];
        $customAudits = config('warden.custom_audits', []);
        if (!is_array($customAudits)) {
            $errors[] = new AuditError('configuration', 'invalid_custom_audits', 'warden.custom_audits must be an array.');
            $customAudits = [];
        }

        foreach ($customAudits as $class) {
            if (!is_string($class) || !class_exists($class)) {
                $errors[] = new AuditError('configuration', 'custom_audit_not_found', sprintf('Custom audit class %s was not found.', is_scalar($class) ? (string) $class : 'unknown'));
                continue;
            }

            try {
                $customAudit = $this->container->make($class);
                if (!$customAudit instanceof CustomAudit) {
                    $errors[] = new AuditError('configuration', 'invalid_custom_audit', sprintf('%s must implement %s.', $class, CustomAudit::class));
                    continue;
                }

                $customName = $customAudit->getName();
                if (isset(self::BUILT_IN[$customName]) || in_array($customName, array_map(static fn (AuditServiceInterface $auditService): string => $auditService->getName(), $services), true)) {
                    $errors[] = new AuditError('configuration', 'duplicate_audit_id', sprintf('Audit ID "%s" is already registered.', $customName));
                    continue;
                }

                $services[] = new CustomAuditWrapper($customAudit);
            } catch (Throwable $throwable) {
                $errors[] = new AuditError('configuration', 'custom_audit_initialization_failed', sprintf('%s: %s', $class, $throwable->getMessage()));
            }
        }

        return [$services, $errors];
    }
}
