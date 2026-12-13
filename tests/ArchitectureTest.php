<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests;

use Dgtlss\Warden\Contracts\AuditServiceInterface;
use Dgtlss\Warden\Services\AuditRegistry;
use Dgtlss\Warden\Services\RuleCatalogue;
use Dgtlss\Warden\Services\ReportFormatterFactory;
use Dgtlss\Warden\Enums\ReportFormat;
use Symfony\Component\Finder\Finder;

final class ArchitectureTest extends TestCase
{
    public function testAuditAndFormatterRegistrationMatchesPublicIdentifiers(): void
    {
        foreach (AuditRegistry::BUILT_IN as $name => $class) {
            $service = $this->app->make($class);
            self::assertInstanceOf(AuditServiceInterface::class, $service);
            self::assertSame($name, $service->getName());
        }
        foreach (ReportFormat::cases() as $format) {
            self::assertInstanceOf(\Dgtlss\Warden\Contracts\ReportFormatter::class, (new ReportFormatterFactory())->make($format->value));
        }
        foreach (RuleCatalogue::builtIn() as $id => $definition) {
            self::assertArrayHasKey($definition->audit, AuditRegistry::BUILT_IN);
            self::assertSame($id, $definition->id);
        }
    }

    public function testServicesAreIndependentOfCommandsAndPreflightDoesNotBootstrapLaravel(): void
    {
        $root = __DIR__.'/../src/';
        foreach (Finder::create()->files()->name('*.php')->in([$root.'Services', $root.'Standalone']) as $file) {
            self::assertStringNotContainsString('Dgtlss\\Warden\\Commands\\', $file->getContents(), $file->getPathname());
        }
        foreach (Finder::create()->files()->name('*.php')->in($root.'Standalone') as $file) {
            self::assertStringNotContainsString('Illuminate\\', $file->getContents());
            self::assertDoesNotMatchRegularExpression('/\b(config|app|base_path)\s*\(/', $file->getContents());
        }
    }
}
