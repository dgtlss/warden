<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Services\Audits;

use Dgtlss\Warden\Services\Audits\NpmAuditService;
use Dgtlss\Warden\Services\Audits\SupplyChainAuditService;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Illuminate\Filesystem\Filesystem;
use PHPUnit\Framework\Attributes\DataProvider;
use Symfony\Component\Process\Process;

final class JavaScriptAuditServiceTest extends TestCase
{
    private string $originalBasePath;

    private string $temporaryBasePath;

    /** @var array<string, string|false> */
    private array $originalConfigurationEnvironment = [];

    protected function setUp(): void
    {
        parent::setUp();
        $this->originalBasePath = $this->app->basePath();
        $this->temporaryBasePath = sys_get_temp_dir() . '/warden-javascript-' . bin2hex(random_bytes(8));
        mkdir($this->temporaryBasePath, 0777, true);
        $this->app->setBasePath($this->temporaryBasePath);
        file_put_contents(base_path('composer.json'), '{}');
        foreach (['HOME', 'XDG_CONFIG_HOME', 'npm_config_userconfig', 'NPM_CONFIG_USERCONFIG', 'npm_config_globalconfig', 'NPM_CONFIG_GLOBALCONFIG'] as $variable) {
            $this->originalConfigurationEnvironment[$variable] = getenv($variable);
            $location = base_path('test-environment/' . $variable);
            if (in_array($variable, ['HOME', 'XDG_CONFIG_HOME'], true)) {
                mkdir($location, 0777, true);
            }
            putenv($variable . '=' . $location);
        }
    }

    protected function tearDown(): void
    {
        foreach ($this->originalConfigurationEnvironment as $variable => $value) {
            putenv($value === false ? $variable : $variable . '=' . $value);
        }
        $this->app->setBasePath($this->originalBasePath);
        (new Filesystem())->deleteDirectory($this->temporaryBasePath);
        parent::tearDown();
    }

    #[DataProvider('scopes')]
    public function testNativeCommandsRespectManagerAndScope(string $manager, string $scope): void
    {
        $this->project($manager);
        $service = $this->scanner($manager === 'npm' ? '{"vulnerabilities":{}}' : ($manager === 'pnpm' ? '{"advisories":{}}' : '{}'));
        $result = $service->run(new AuditContext(scope: $scope, timeout: 17));
        $expected = [$manager, 'audit', '--json'];
        if ($manager === 'npm') {
            $expected[] = '--package-lock-only';
            $expected[] = '--include=prod';
            $expected[] = '--include=optional';
            $expected[] = '--include=peer';
        }

        if ($manager === 'pnpm') {
            $expected[] = '--config.ignore-pnpmfile=true';
            array_push($expected, ...($scope === 'production'
                ? ['--prod', '--dev=false', '--config.only=prod', '--optional']
                : ['--prod=false', '--dev=false', '--config.only=null', '--optional']));
            $expected[] = '--audit-level=low';
        } elseif ($scope === 'production') {
            $expected[] = $manager === 'npm' ? '--omit=dev' : '--prod';
        } elseif ($manager === 'npm') {
            $expected[] = '--include=dev';
        }

        self::assertSame($expected, $service->command);
        self::assertSame(17, $service->timeout);
        self::assertTrue($result->succeeded());
        self::assertSame('npm', $result->audit);
        self::assertSame(0, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    /** @return iterable<string, array{string, string}> */
    public static function scopes(): iterable
    {
        foreach (['npm', 'pnpm', 'bun'] as $manager) {
            foreach (['production', 'all'] as $scope) {
                yield $manager . '-' . $scope => [$manager, $scope];
            }
        }
    }

    #[DataProvider('nativeManagers')]
    public function testNativeAdvisoriesAreNormalizedWithCorrectLockfile(string $manager): void
    {
        $this->project($manager);
        $result = $this->scanner($this->vulnerableOutput($manager), 1)->run(new AuditContext());
        self::assertTrue($result->succeeded());
        self::assertCount(1, $result->findings);
        $finding = $result->findings[0];
        self::assertSame('npm', $finding->source);
        self::assertSame('example', $finding->package);
        self::assertSame('high', $finding->severity->value);
        self::assertSame($manager === 'pnpm' ? 'pnpm-lock.yaml' : 'bun.lock', $finding->path);
        self::assertSame($manager, $finding->metadata['package_manager']);
        self::assertSame('<2.0.0', $finding->metadata['affected_versions']);
        self::assertSame(1, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    #[DataProvider('bunPackageNamesResemblingErrorFields')]
    public function testBunPackageNamesAreNotScannerErrorFields(string $package, int $exit): void
    {
        $this->project('bun');
        foreach (['package.json', 'bun.lock'] as $path) {
            file_put_contents(base_path($path), str_replace('example', $package, file_get_contents(base_path($path))));
        }
        $output = str_replace('example', $package, $this->vulnerableOutput('bun'));
        $result = $this->scanner($output, $exit)->run(new AuditContext());
        self::assertCount(1, $result->findings);
        self::assertSame($package, $result->findings[0]->package);
        self::assertSame($exit !== 2, $result->succeeded());
        self::assertSame($exit === 2 ? 2 : 1, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    /** @return iterable<string, array{string, int}> */
    public static function bunPackageNamesResemblingErrorFields(): iterable
    {
        foreach (['error', 'code'] as $package) {
            foreach ([0, 1, 2] as $exit) {
                yield $package . '-' . $exit => [$package, $exit];
            }
        }
    }

    #[DataProvider('invalidReports')]
    public function testInvalidReportsCannotPassTheGate(string $manager, string $output, int $exit): void
    {
        $this->project($manager);
        $result = $this->scanner($output, $exit)->run(new AuditContext());
        self::assertFalse($result->succeeded());
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    /** @return iterable<string, array{string, string, int}> */
    public static function invalidReports(): iterable
    {
        foreach (['npm', 'pnpm', 'bun'] as $manager) {
            foreach (['', 'not-json', 'null', '[]', '{"error":{"summary":"registry unavailable"}}'] as $output) {
                yield $manager . '-' . $output => [$manager, $output, 0];
            }
        }

        yield 'npm missing vulnerabilities' => ['npm', '{}', 0];
        yield 'npm invalid vulnerability' => ['npm', '{"vulnerabilities":{"example":null}}', 0];
        yield 'npm invalid severity' => ['npm', '{"vulnerabilities":{"example":{"severity":"unexpected"}}}', 0];
        yield 'npm invalid advisory' => ['npm', '{"vulnerabilities":{"example":{"severity":"high","via":[42]}}}', 1];
        yield 'pnpm missing advisories' => ['pnpm', '{}', 0];
        yield 'pnpm invalid advisory' => ['pnpm', '{"advisories":{"1":{"title":"missing required fields"}}}', 1];
        yield 'pnpm command error' => ['pnpm', '{"code":"ERR_PNPM_AUDIT_BAD_RESPONSE","message":"registry unavailable"}', 1];
        yield 'bun invalid advisory' => ['bun', '{"example":[{"id":1}]}', 1];
        yield 'bun invalid package list' => ['bun', '{"example":[]}', 0];
        yield 'bun registry payload' => ['bun', '{"message":"registry unavailable"}', 1];
        yield 'bun non vulnerability failure' => ['bun', '{}', 1];
        yield 'pnpm non vulnerability failure' => ['pnpm', '{"advisories":{}}', 2];
    }

    #[DataProvider('nativeManagers')]
    public function testUnexpectedExitRetainsFindingsButMarksAuditIncomplete(string $manager): void
    {
        $this->project($manager);
        $result = $this->scanner($this->vulnerableOutput($manager), 2)->run(new AuditContext());
        self::assertSame('scanner_failed', $result->errors[0]->code);
        self::assertCount(1, $result->findings);
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    public function testMissingNativeExecutableIsAnIncompleteAudit(): void
    {
        $this->project('pnpm');
        $service = new class extends NpmAuditService {
            protected function createProcess(array $command, int $timeout): Process
            {
                return new Process([base_path('nonexistent-pnpm-executable')]);
            }
        };
        $result = $service->run(new AuditContext());
        self::assertFalse($result->succeeded());
        self::assertSame('scanner_unavailable', $result->errors[0]->code);
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    public function testNativeTimeoutIsAnIncompleteAudit(): void
    {
        $this->project('bun');
        $service = new class extends NpmAuditService {
            protected function createProcess(array $command, int $timeout): Process
            {
                return new Process([PHP_BINARY, '-r', 'usleep(1000000);'], timeout: 0.01);
            }
        };
        $result = $service->run(new AuditContext());
        self::assertSame('timeout', $result->errors[0]->code);
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    public function testProcessStartupFailureIsAnIncompleteAudit(): void
    {
        $this->project('pnpm');
        $service = new class extends NpmAuditService {
            protected function createProcess(array $command, int $timeout): Process
            {
                throw new \RuntimeException('Could not start pnpm');
            }
        };
        $result = $service->run(new AuditContext());
        self::assertSame('scanner_failed', $result->errors[0]->code);
    }

    public function testProjectsWithoutJavaScriptAreSkipped(): void
    {
        $service = $this->scanner('{}');
        self::assertTrue($service->run(new AuditContext())->succeeded());
        self::assertSame([], $service->command);
    }

    public function testInvalidManifestCannotSilentlySkipJavaScript(): void
    {
        file_put_contents(base_path('package.json'), '{invalid');
        $service = $this->scanner('{}');
        self::assertFalse($service->run(new AuditContext())->succeeded());
        self::assertSame([], $service->command);
    }

    #[DataProvider('selectionErrors')]
    public function testAmbiguousMismatchedAndUnsupportedProjectsFailBeforeStartingProcess(array $files, ?string $declaration): void
    {
        file_put_contents(base_path('package.json'), json_encode(['packageManager' => $declaration], JSON_THROW_ON_ERROR));
        foreach ($files as $path) {
            file_put_contents(base_path($path), '{}');
        }

        $service = $this->scanner('{}');
        $result = $service->run(new AuditContext());
        self::assertFalse($result->succeeded());
        self::assertSame([], $service->command);
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
        $supplyChain = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertContains('javascript_lock_unverified', array_column($supplyChain->errors, 'code'));
    }

    /** @return iterable<string, array{list<string>, ?string}> */
    public static function selectionErrors(): iterable
    {
        yield 'ambiguous without declaration' => [['package-lock.json', 'pnpm-lock.yaml'], null];
        yield 'ambiguous with declaration' => [['package-lock.json', 'bun.lock'], 'bun@1.3.14'];
        yield 'manager mismatch' => [['package-lock.json'], 'pnpm@10.33.2'];
        yield 'yarn unsupported' => [['yarn.lock'], 'yarn@4.0.0'];
        yield 'binary bun unsupported' => [['bun.lockb'], 'bun@1.3.14'];
        yield 'malformed declaration' => [['bun.lock'], 'bun'];
    }

    #[DataProvider('nativeManagers')]
    public function testManagerIsDetectedFromLockfileWithoutPackageManagerField(string $manager): void
    {
        $this->project($manager);
        $package = json_decode(file_get_contents(base_path('package.json')), true, flags: JSON_THROW_ON_ERROR);
        unset($package['packageManager']);
        file_put_contents(base_path('package.json'), json_encode($package, JSON_THROW_ON_ERROR));
        $service = $this->scanner($manager === 'pnpm' ? '{"advisories":{}}' : '{}');
        self::assertTrue($service->run(new AuditContext())->succeeded());
        self::assertSame($manager, $service->command[0]);
    }

    #[DataProvider('nativeManagers')]
    public function testMissingSelectedLockfileIsIncomplete(string $manager): void
    {
        file_put_contents(base_path('package.json'), json_encode(['packageManager' => $manager . '@1.0.0'], JSON_THROW_ON_ERROR));
        $result = $this->scanner('{}')->run(new AuditContext());
        self::assertSame('missing_lockfile', $result->errors[0]->code);
    }

    #[DataProvider('nativeManagers')]
    public function testNativeRootLockSynchronizationDetectsChangesInEveryDependencySection(string $manager): void
    {
        $this->project($manager);
        $service = new SupplyChainAuditService();
        $result = $service->run(new AuditContext());
        self::assertSame([], $result->errors);
        self::assertNotContains('supply-chain.javascript-lock.stale', array_column($result->findings, 'id'));
        $manifest = file_get_contents(base_path('package.json'));
        foreach (['dependencies', 'devDependencies', 'optionalDependencies'] as $key) {
            $package = json_decode($manifest, true, flags: JSON_THROW_ON_ERROR);
            $name = array_key_first($package[$key]);
            $package[$key][$name] = '^9.0.0';
            file_put_contents(base_path('package.json'), json_encode($package, JSON_THROW_ON_ERROR));
            $result = $service->run(new AuditContext());
            self::assertSame([], $result->errors);
            self::assertContains('supply-chain.javascript-lock.stale', array_column($result->findings, 'id'), $key);
        }
    }

    #[DataProvider('nativeManagers')]
    public function testWorkspaceSynchronizationIsExplicitlyIncomplete(string $manager): void
    {
        $this->project($manager);
        $package = json_decode(file_get_contents(base_path('package.json')), true, flags: JSON_THROW_ON_ERROR);
        $package['workspaces'] = ['packages/*'];
        file_put_contents(base_path('package.json'), json_encode($package, JSON_THROW_ON_ERROR));
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
        self::assertStringContainsString('workspaces', $result->errors[0]->message);
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    public function testPnpmWorkspaceImportersCannotBeMistakenForRootOnlyCoverage(): void
    {
        $this->project('pnpm');
        file_put_contents(base_path('pnpm-lock.yaml'), "lockfileVersion: '9.0'\nimporters:\n  .: {}\n  packages/child: {}\n");
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
        self::assertStringContainsString('workspace', $result->errors[0]->message);
    }

    public function testBunWorkspaceEntriesCannotBeMistakenForRootOnlyCoverage(): void
    {
        $this->project('bun');
        file_put_contents(base_path('bun.lock'), '{"lockfileVersion":1,"workspaces":{"":{},"packages/child":{}},"packages":{}}');
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
        $scanner = $this->scanner('{}');
        $dependencyResult = $scanner->run(new AuditContext());
        self::assertSame('workspace_coverage_unverified', $dependencyResult->errors[0]->code);
        self::assertSame([], $scanner->command);
    }

    #[DataProvider('bunRegistryConfigurations')]
    public function testBunSeparateRegistryCoverageCannotPassAsClean(string $filename, string $contents, string $scope): void
    {
        $this->project('bun');
        file_put_contents(base_path($filename), $contents);
        $scanner = $this->scanner('{}');
        $result = $scanner->run(new AuditContext(scope: $scope));
        self::assertFalse($result->succeeded());
        self::assertStringContainsString('registry', $result->errors[0]->message);
        self::assertSame([], $scanner->command);
        self::assertSame(2, (new AuditReport(new AuditContext(), [$result]))->exitCode());
    }

    /** @return iterable<string, array{string, string, string}> */
    public static function bunRegistryConfigurations(): iterable
    {
        foreach (['production', 'all'] as $scope) {
            yield 'npmrc-' . $scope => ['.npmrc', "@company:registry=https://private.example/\n", $scope];
            yield 'quoted npmrc-' . $scope => ['.npmrc', "'@company:registry'=https://private.example/\n", $scope];
            yield 'redirected npmrc-' . $scope => ['.npmrc', "userconfig=/unverified/npmrc\n", $scope];
            yield 'bunfig-' . $scope => ['bunfig.toml', "[install.scopes]\ncompany = 'https://private.example/'\n", $scope];
            yield 'inline bunfig-' . $scope => ['bunfig.toml', 'install = { scopes = { company = "https://private.example/" } }', $scope];
        }
    }

    public function testBunAncestorRegistryConfigurationIsChecked(): void
    {
        $this->project('bun');
        $child = base_path('child');
        mkdir($child);
        copy(base_path('package.json'), $child . '/package.json');
        copy(base_path('bun.lock'), $child . '/bun.lock');
        file_put_contents(base_path('.npmrc'), "@company:registry=https://private.example/\n");
        $this->app->setBasePath($child);
        $scanner = $this->scanner('{}');
        $result = $scanner->run(new AuditContext());
        self::assertFalse($result->succeeded());
        self::assertStringContainsString('registry', $result->errors[0]->message);
        self::assertSame([], $scanner->command);
    }

    public function testBunUserConfigurationIsCheckedWithoutProjectRegistryConfiguration(): void
    {
        $this->project('bun');
        $configDirectory = base_path('user-config');
        mkdir($configDirectory);
        $previous = getenv('XDG_CONFIG_HOME');
        putenv('XDG_CONFIG_HOME=' . $configDirectory);
        try {
            foreach (['.npmrc' => "@company:registry=https://private.example/\n", '.bunfig.toml' => "[install.scopes]\ncompany = 'https://private.example/'\n"] as $filename => $contents) {
                file_put_contents($configDirectory . '/' . $filename, $contents);
                $scanner = $this->scanner('{}');
                $result = $scanner->run(new AuditContext());
                self::assertFalse($result->succeeded());
                self::assertStringContainsString('registry', $result->errors[0]->message);
                self::assertSame([], $scanner->command);
                unlink($configDirectory . '/' . $filename);
            }
        } finally {
            putenv($previous === false ? 'XDG_CONFIG_HOME' : 'XDG_CONFIG_HOME=' . $previous);
        }
    }

    public function testBunExplicitLockRegistryAndNonRegistryDependenciesAreIncomplete(): void
    {
        $this->project('bun');
        foreach ([['example@1.0.0', 'https://private.example/example.tgz', [], 'sha512-AAAA'], ['example@file:../example', []]] as $package) {
            file_put_contents(base_path('bun.lock'), json_encode(['lockfileVersion' => 1, 'workspaces' => ['' => []], 'packages' => ['example' => $package]], JSON_THROW_ON_ERROR));
            $scanner = $this->scanner('{}');
            $result = $scanner->run(new AuditContext());
            self::assertFalse($result->succeeded());
            self::assertStringContainsString('registry coverage', $result->errors[0]->message);
            self::assertSame([], $scanner->command);
        }
    }

    #[DataProvider('bunDuplicateLayouts')]
    public function testBunDuplicateNamesCannotMisreportProductionVersionsOrSkipDescendants(string $secondParentSection, string $name): void
    {
        $this->project('bun');
        $root = ['dependencies' => ['first' => '1.0.0']];
        $root[$secondParentSection]['second'] = '1.0.0';
        file_put_contents(base_path('bun.lock'), json_encode([
            'lockfileVersion' => 1,
            'workspaces' => ['' => $root],
            'packages' => [
                'first' => ['first@1.0.0', '', ['dependencies' => [$name => '1.0.0']], 'sha512-AAAA'],
                'second' => ['second@1.0.0', '', ['dependencies' => [$name => '2.0.0']], 'sha512-AAAA'],
                $name => [$name . '@1.0.0', '', [], 'sha512-AAAA'],
                'second/' . $name => [$name . '@2.0.0', '', ['dependencies' => ['shadowed' => '1.0.0']], 'sha512-AAAA'],
                'shadowed' => ['shadowed@1.0.0', '', [], 'sha512-AAAA'],
            ],
        ], JSON_THROW_ON_ERROR));
        $scanner = $this->scanner('{}');
        $result = $scanner->run(new AuditContext(scope: 'production'));
        self::assertFalse($result->succeeded());
        self::assertStringContainsString('duplicate locked package names', $result->errors[0]->message);
        self::assertSame([], $scanner->command);
        self::assertTrue($scanner->run(new AuditContext(scope: 'all'))->succeeded());
    }

    /** @return iterable<string, array{string, string}> */
    public static function bunDuplicateLayouts(): iterable
    {
        yield 'production and development versions' => ['devDependencies', 'shared'];
        yield 'two production versions with shadowed descendants' => ['dependencies', 'shared'];
        yield 'scoped duplicate versions' => ['dependencies', '@company/shared'];
    }

    public function testBunScopedPackagesAtDefaultRegistryRemainAuditable(): void
    {
        $this->project('bun');
        file_put_contents(base_path('bun.lock'), '{"lockfileVersion":1,"workspaces":{"":{"dependencies":{"@company/shared":"1.0.0"}}},"packages":{"@company/shared":["@company/shared@1.0.0","",{},"sha512-AAAA"]}}');
        foreach (['production', 'all'] as $scope) {
            self::assertTrue($this->scanner('{}')->run(new AuditContext(scope: $scope))->succeeded());
        }
    }

    public function testPnpmWorkspaceFileCannotBeMistakenForRootOnlyCoverage(): void
    {
        $this->project('pnpm');
        file_put_contents(base_path('pnpm-workspace.yaml'), "packages:\n  - 'packages/*'\n");
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
    }

    public function testPnpmRootPeersAreExplicitlyUnverified(): void
    {
        $this->project('pnpm');
        $package = json_decode(file_get_contents(base_path('package.json')), true, flags: JSON_THROW_ON_ERROR);
        $package['peerDependencies'] = ['peer' => '^1'];
        file_put_contents(base_path('package.json'), json_encode($package, JSON_THROW_ON_ERROR));
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
        self::assertStringContainsString('peer dependency', $result->errors[0]->message);
    }

    #[DataProvider('nativeManagers')]
    public function testResolverOverridesAreExplicitlyUnverified(string $manager): void
    {
        $this->project($manager);
        $package = json_decode(file_get_contents(base_path('package.json')), true, flags: JSON_THROW_ON_ERROR);
        $package['overrides'] = ['example' => '^2'];
        file_put_contents(base_path('package.json'), json_encode($package, JSON_THROW_ON_ERROR));
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
        self::assertStringContainsString('overrides', $result->errors[0]->message);
    }

    #[DataProvider('nativeManagers')]
    public function testMalformedNativeLockfilesAreExplicitlyUnverified(string $manager): void
    {
        $this->project($manager);
        file_put_contents(base_path($manager === 'pnpm' ? 'pnpm-lock.yaml' : 'bun.lock'), $manager === 'pnpm' ? 'lockfileVersion: [invalid' : '{broken,}');
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
    }

    public function testModernBunLockTakesPrecedenceOverLegacyBinaryLock(): void
    {
        $this->project('bun');
        file_put_contents(base_path('bun.lockb'), 'binary');
        self::assertTrue($this->scanner('{}')->run(new AuditContext())->succeeded());
        self::assertSame([], (new SupplyChainAuditService())->run(new AuditContext())->errors);
    }

    public function testDependencyMapOrderDoesNotMakeNpmLockStale(): void
    {
        file_put_contents(base_path('package.json'), '{"dependencies":{"a":"^1","b":"^2"}}');
        file_put_contents(base_path('package-lock.json'), '{"lockfileVersion":3,"packages":{"":{"dependencies":{"b":"^2","a":"^1"}}}}');
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame([], $result->errors);
        self::assertNotContains('supply-chain.javascript-lock.stale', array_column($result->findings, 'id'));
    }

    public function testBunJsoncParserPreservesCommentLikeContentInStrings(): void
    {
        file_put_contents(base_path('package.json'), '{"dependencies":{"example":"https://example.com/a//b.tgz"}}');
        file_put_contents(base_path('bun.lock'), '{/* comment */"lockfileVersion":1,"workspaces":{"":{"dependencies":{"example":"https://example.com/a//b.tgz",},},},"packages":{},}');
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame([], $result->errors);
        self::assertNotContains('supply-chain.javascript-lock.stale', array_column($result->findings, 'id'));
    }

    #[DataProvider('nativeManagers')]
    public function testUnknownLockfileVersionsCannotClaimSynchronization(string $manager): void
    {
        $this->project($manager);
        $path = $manager === 'pnpm' ? 'pnpm-lock.yaml' : 'bun.lock';
        file_put_contents(base_path($path), $manager === 'pnpm' ? "lockfileVersion: '999.0'\nimporters:\n  .: {}\n" : '{"lockfileVersion":999,"workspaces":{"":{}}}');
        $result = (new SupplyChainAuditService())->run(new AuditContext());
        self::assertSame('javascript_lock_unverified', $result->errors[0]->code);
    }

    /** @return iterable<string, array{string}> */
    public static function nativeManagers(): iterable
    {
        yield 'pnpm' => ['pnpm'];
        yield 'bun' => ['bun'];
    }

    private function project(string $manager): void
    {
        file_put_contents(base_path('package.json'), json_encode([
            'name' => 'warden-fixture',
            'packageManager' => $manager . '@1.0.0',
            'dependencies' => ['example' => '^1.0.0'],
            'devDependencies' => ['development' => '^2.0.0'],
            'optionalDependencies' => ['optional' => '^3.0.0'],
        ], JSON_THROW_ON_ERROR));
        if ($manager === 'npm') {
            file_put_contents(base_path('package-lock.json'), '{}');
        } else {
            $path = $manager === 'pnpm' ? 'pnpm-lock.yaml' : 'bun.lock';
            copy(__DIR__ . '/../../Fixtures/javascript/' . $path, base_path($path));
        }
    }

    private function vulnerableOutput(string $manager): string
    {
        $entry = [
            'id' => 1106913,
            'url' => 'https://github.com/advisories/GHSA-test-test-test',
            'title' => 'Dependency command injection',
            'severity' => 'high',
            'vulnerable_versions' => '<2.0.0',
        ];
        return json_encode($manager === 'pnpm'
            ? ['advisories' => ['1106913' => ['module_name' => 'example', ...$entry]]]
            : ['example' => [$entry]], JSON_THROW_ON_ERROR);
    }

    private function scanner(string $output, int $exit = 0): NpmAuditService
    {
        return new class($output, $exit) extends NpmAuditService {
            /** @var list<string> */
            public array $command = [];

            public int $timeout = 0;

            public function __construct(private readonly string $output, private readonly int $exit)
            {
            }

            protected function createProcess(array $command, int $timeout): Process
            {
                $this->command = $command;
                $this->timeout = $timeout;
                return new Process([PHP_BINARY, '-r', 'echo ' . var_export($this->output, true) . '; exit(' . $this->exit . ');']);
            }
        };
    }
}
