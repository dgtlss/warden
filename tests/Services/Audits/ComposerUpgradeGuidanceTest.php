<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Services\Audits;

use Dgtlss\Warden\Services\Audits\ComposerAuditService;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\Reporters\ConsoleReporter;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Process\Process;

final class ComposerUpgradeGuidanceTest extends TestCase
{
    private string $originalBasePath;

    private string $temporaryBasePath;

    protected function setUp(): void
    {
        parent::setUp();
        $this->originalBasePath = $this->app->basePath();
        $this->temporaryBasePath = sys_get_temp_dir() . '/warden-upgrades-' . bin2hex(random_bytes(8));
        mkdir($this->temporaryBasePath, 0777, true);
        $this->app->setBasePath($this->temporaryBasePath);
        $this->fixture();
    }

    protected function tearDown(): void
    {
        $this->app->setBasePath($this->originalBasePath);
        foreach (glob($this->temporaryBasePath . '/*') ?: [] as $path) {
            unlink($path);
        }

        rmdir($this->temporaryBasePath);
        parent::tearDown();
    }

    public function testOfflineGuidanceIncludesLockedVersionChainAndConstraintsWithoutSubprocesses(): void
    {
        $service = $this->service();
        $result = $service->run(new AuditContext());
        self::assertTrue($result->succeeded());
        self::assertCount(1, $service->commands);
        $finding = $result->findings[0];
        self::assertSame('1.0.0', $finding->metadata['installed_version']);
        self::assertSame('<1.2.0', $finding->metadata['affected_versions']);
        self::assertSame('root requires vendor/bridge (^1.0) -> vendor/package (<1.1)', $finding->metadata['dependency_chains']);
        self::assertStringContainsString('vendor/bridge requires vendor/package <1.1', $finding->metadata['incoming_constraints']);
        self::assertArrayNotHasKey('fixed_versions', $finding->metadata);
        self::assertStringContainsString('No fixed release verified', $finding->remediation);
        foreach ($finding->metadata as $value) {
            self::assertIsScalar($value);
        }

        $console = (new ConsoleReporter())->format(new AuditReport(new AuditContext(), [$result]));
        self::assertStringContainsString('Installed: 1.0.0', $console);
        self::assertStringContainsString('vendor/bridge', $console);
        self::assertStringContainsString('No fixed release verified', $console);
    }

    public function testCandidatesMustBePublishedUpgradesOutsideEveryReportedAffectedRange(): void
    {
        config(['warden.audits.composer.upgrade_guidance' => true]);
        $issues = [$this->issue(), ['advisoryId' => 'SECOND', 'affectedVersions' => '>=1.3 <2.0']];
        $service = $this->service(['1.0.0', '1.1.0', '1.2.1', '1.3.0', '2.0.0-beta1', 'dev-main', '2.0.0', '99.0.0 as 1.2.0'], $issues);
        $result = $service->run(new AuditContext());
        self::assertCount(2, $service->commands);
        self::assertCount(2, $result->findings);
        foreach ($result->findings as $finding) {
            self::assertSame('1.2.1, 2.0.0', $finding->metadata['fixed_versions']);
            self::assertStringContainsString('composer show --all JSON', $finding->metadata['fixed_versions_evidence']);
            self::assertStringContainsString('vendor/bridge require vendor/package <1.1', $finding->metadata['upgrade_blockers']);
            self::assertStringContainsString("composer prohibits --locked --no-plugins --no-scripts -- 'vendor/package' '1.2.1'\n", $finding->remediation);
            self::assertStringContainsString("composer update --dry-run --with-all-dependencies --no-plugins --no-scripts -- 'vendor/package:1.2.1'\n", $finding->remediation);
        }

        self::assertSame(['composer', 'show', '--all', '--format=json', '--no-interaction', '--no-plugins', '--no-scripts', '--', 'vendor/package'], $service->commands[1]);
    }

    public function testRootAndConflictConstraintsIdentifyConcreteCandidateBlockers(): void
    {
        $this->fixture(['require' => ['vendor/package' => '^1.0'], 'conflict' => ['vendor/package' => '1.2.1']]);
        config(['warden.audits.composer.upgrade_guidance' => true]);
        $result = $this->service(['1.2.1', '2.0.0'])->run(new AuditContext());
        $blockers = $result->findings[0]->metadata['upgrade_blockers'];
        self::assertStringContainsString('root conflict vendor/package 1.2.1', $blockers);
        self::assertStringContainsString('root require vendor/package ^1.0', $blockers);
    }

    #[DataProvider('unverifiedLookups')]
    public function testUnavailableOrUnusableRegistryEvidenceDoesNotHideAdvisory(mixed $versions, array $issues, string $raw, int $exit): void
    {
        config(['warden.audits.composer.upgrade_guidance' => true]);
        $service = $this->service($versions, $issues, 'private/package', $raw, $exit);
        $result = $service->run(new AuditContext());
        self::assertTrue($result->succeeded());
        self::assertSame([], $result->errors);
        self::assertNotEmpty($result->findings);
        self::assertArrayNotHasKey('fixed_versions', $result->findings[0]->metadata);
        self::assertStringContainsString('No fixed release verified', $result->findings[0]->remediation);
    }

    public static function unverifiedLookups(): iterable
    {
        $issue = ['advisoryId' => 'TEST', 'affectedVersions' => '<1.2.0'];
        yield 'private or failed registry' => [[], [$issue], '', 1];
        yield 'malformed registry JSON' => [[], [$issue], 'not JSON', 0];
        yield 'wrong package metadata' => [[], [$issue], '{"name":"other/package","versions":["1.2.0"]}', 0];
        yield 'no versions metadata' => [null, [$issue], '', 0];
        yield 'no patched releases' => [['1.0.0', '1.1.0'], [$issue], '', 0];
        yield 'no affected range' => [['2.0.0'], [['advisoryId' => 'TEST']], '', 0];
        yield 'invalid affected range' => [['2.0.0'], [['advisoryId' => 'TEST', 'affectedVersions' => 'invalid range!']], '', 0];
    }

    public function testInvalidPackageNameNeverReachesSubprocessOrExecutableGuidance(): void
    {
        config(['warden.audits.composer.upgrade_guidance' => true]);
        $name = 'vendor/package;$(touch /tmp/warden-should-never-run)';
        $service = $this->service(['1.2.0'], package: $name);
        $result = $service->run(new AuditContext());
        self::assertCount(1, $service->commands);
        self::assertSame($name, $result->findings[0]->package);
        self::assertStringContainsString('no executable guidance generated', $result->findings[0]->remediation);
        self::assertStringNotContainsString('composer show', $result->findings[0]->remediation);
        self::assertArrayNotHasKey('fixed_versions', $result->findings[0]->metadata);
    }

    public function testProductionScopeExcludesDevPathsAndBlockers(): void
    {
        $this->fixture([
            'require' => ['vendor/package' => '^1.0'],
            'require-dev' => ['dev/tool' => '^1.0', 'vendor/package' => '<1.1'],
        ], devPackages: [['name' => 'dev/tool', 'version' => '1.0.0', 'require' => ['vendor/package' => '<1.1']]]);
        config(['warden.audits.composer.upgrade_guidance' => true]);
        $production = $this->service(['1.2.0'])->run(new AuditContext(scope: 'production'))->findings[0];
        self::assertStringNotContainsString('dev/tool', $production->metadata['dependency_chains']);
        self::assertStringNotContainsString('dev/tool', $production->metadata['upgrade_blockers']);
        self::assertStringNotContainsString('root require-dev', $production->metadata['upgrade_blockers']);

        $all = $this->service(['1.2.0'])->run(new AuditContext(scope: 'all'))->findings[0];
        self::assertStringContainsString('dev/tool', $all->metadata['dependency_chains']);
        self::assertStringContainsString('dev/tool require vendor/package <1.1', $all->metadata['upgrade_blockers']);
        self::assertStringContainsString('root require-dev vendor/package <1.1', $all->metadata['upgrade_blockers']);
    }

    public function testAliasAndVirtualResolutionIsLabelledUnknownAndCyclesTerminate(): void
    {
        $this->fixture(['require' => ['virtual/bridge' => '^1.0']], packages: [
            ['name' => 'vendor/bridge', 'version' => '1.0.0', 'provide' => ['virtual/bridge' => 'self.version'], 'require' => ['vendor/package' => '^1.0']],
            ['name' => 'vendor/package', 'version' => '1.0.0', 'require' => ['vendor/bridge' => '^1.0']],
        ], aliases: [['package' => 'vendor/bridge', 'version' => 'dev-main', 'alias' => '1.0.0']]);
        $finding = $this->service()->run(new AuditContext())->findings[0];
        self::assertStringContainsString('unknown', $finding->metadata['dependency_chains']);
        self::assertStringContainsString('resolution is unknown', $finding->metadata['resolution_caveat']);

        $this->fixture(['require' => ['vendor/bridge' => '^1.0']], packages: [
            ['name' => 'vendor/bridge', 'version' => '1.0.0', 'require' => ['vendor/bridge' => '^1.0', 'vendor/package' => '^1.0']],
            ['name' => 'vendor/package', 'version' => '1.0.0'],
        ]);
        $finding = $this->service()->run(new AuditContext())->findings[0];
        self::assertSame('root requires vendor/bridge (^1.0) -> vendor/package (^1.0)', $finding->metadata['dependency_chains']);
    }

    public function testMalformedLocalFilesLeaveAdvisoryVisibleWithUnknownEvidence(): void
    {
        file_put_contents(base_path('composer.lock'), 'invalid');
        file_put_contents(base_path('composer.json'), 'null');
        $result = $this->service()->run(new AuditContext());
        self::assertTrue($result->succeeded());
        self::assertStringContainsString('unknown', $result->findings[0]->metadata['installed_version']);
        self::assertArrayNotHasKey('fixed_versions', $result->findings[0]->metadata);
    }

    public function testDevelopmentBranchesDoNotImplyAnOrderedStableUpgrade(): void
    {
        $this->fixture(packages: [['name' => 'vendor/package', 'version' => 'dev-main']]);
        config(['warden.audits.composer.upgrade_guidance' => true]);
        $finding = $this->service(['1.2.0'])->run(new AuditContext())->findings[0];
        self::assertSame('dev-main', $finding->metadata['installed_version']);
        self::assertArrayNotHasKey('fixed_versions', $finding->metadata);
    }

    private function fixture(?array $manifest = null, ?array $packages = null, array $devPackages = [], array $aliases = []): void
    {
        file_put_contents(base_path('composer.json'), json_encode($manifest ?? ['require' => ['vendor/bridge' => '^1.0']], JSON_THROW_ON_ERROR));
        file_put_contents(base_path('composer.lock'), json_encode([
            'packages' => $packages ?? [
                ['name' => 'vendor/bridge', 'version' => '1.0.0', 'require' => ['vendor/package' => '<1.1']],
                ['name' => 'vendor/package', 'version' => '1.0.0'],
                ['name' => 'private/package', 'version' => '1.0.0'],
            ],
            'packages-dev' => $devPackages,
            'aliases' => $aliases,
        ], JSON_THROW_ON_ERROR));
    }

    private function issue(): array
    {
        return ['advisoryId' => 'TEST', 'title' => 'Test advisory', 'severity' => 'high', 'affectedVersions' => '<1.2.0'];
    }

    private function service(mixed $versions = null, ?array $issues = null, string $package = 'vendor/package', string $raw = '', int $registryExit = 0): ComposerAuditService
    {
        return new class($versions, $issues ?? [$this->issue()], $package, $raw, $registryExit) extends ComposerAuditService {
            public array $commands = [];

            public function __construct(private mixed $versions, private array $issues, private string $package, private string $raw, private int $registryExit) {}

            protected function createProcess(array $command, int $timeout): Process
            {
                $this->commands[] = $command;
                $isAudit = $command[1] === 'audit';
                $json = $isAudit
                    ? json_encode(['advisories' => [$this->package => $this->issues]], JSON_THROW_ON_ERROR)
                    : ($this->raw !== '' ? $this->raw : json_encode(['name' => $this->package, 'versions' => $this->versions], JSON_THROW_ON_ERROR));
                $exit = $isAudit ? 1 : $this->registryExit;
                return new Process([PHP_BINARY, '-r', 'echo ' . var_export($json, true) . '; exit(' . $exit . ');']);
            }
        };
    }
}
