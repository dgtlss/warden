<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Commands;

use Dgtlss\Warden\Commands\WardenAuditCommand;
use Dgtlss\Warden\Contracts\SourceRule;
use Dgtlss\Warden\Services\AuditExecutor;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Services\NotificationDispatcher;
use Dgtlss\Warden\Services\ReportFormatterFactory;
use Dgtlss\Warden\Services\RulePolicy;
use Dgtlss\Warden\Services\SuppressionService;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\Services\RuleCatalogue;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\RuleDefinition;
use Dgtlss\Warden\ValueObjects\SourceContext;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Artisan;
use PhpParser\Node;
use Symfony\Component\Process\Process;

final class DeveloperWorkflowTest extends TestCase
{
    private string $directory;

    private string $original;

    protected function setUp(): void
    {
        parent::setUp();
        $this->original = base_path();
        $this->directory = sys_get_temp_dir().'/warden-workflow-'.bin2hex(random_bytes(8));
        (new Filesystem())->copyDirectory(__DIR__.'/../Fixtures/application', $this->directory);
        $this->app->setBasePath($this->directory);
    }

    protected function tearDown(): void
    {
        $this->app->setBasePath($this->original);
        (new Filesystem())->deleteDirectory($this->directory);
        parent::tearDown();
    }

    public function testFixtureApplicationReportPreservesFingerprintsAndCoverage(): void
    {
        self::assertSame(0, Artisan::call('warden:audit --only=source,authorization --format=json-v2.1'));
        $data = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        $data['warden_version'] = '@version';
        $data['run']['scanned_at'] = '@timestamp';
        foreach ($data['audits'] as $index => $audit) {
            $data['audits'][$index]['duration_ms'] = 0;
        }
        self::assertSame(json_decode(file_get_contents(__DIR__ . '/../Fixtures/application-report.json'), true, flags: JSON_THROW_ON_ERROR), $data);
    }

    public function testPresetsAreScopedToOneRunAndExplicitOverridesWin(): void
    {
        $command = 'warden:audit --only=source,authorization --format=json-v2.1';
        foreach (['strict' => 2, 'standard' => 0, 'api' => 1, 'legacy' => 0] as $preset => $expected) {
            self::assertSame($expected > 0 ? 1 : 0, Artisan::call("$command --preset=$preset"));
            $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
            self::assertSame($expected, $report['summary']['blocking']);
            self::assertSame(2, $report['summary']['total']);
            self::assertSame($preset === 'legacy' ? 'high' : 'low', $report['gate']['fail_on']);
        }
        config(['warden.preset' => 'strict']);
        self::assertSame(1, Artisan::call($command));
        self::assertSame(0, Artisan::call("$command --preset=standard"));
        self::assertSame(1, Artisan::call($command));
        config(['warden.rule_overrides' => ['laravel.api.throttle' => 'advisory', 'source.php.debug-call' => 'off']]);
        self::assertSame(0, Artisan::call($command));
        self::assertSame(1, json_decode(Artisan::output(), true)['summary']['total']);
        config(['warden.rule_overrides' => ['laravel.api.throttle' => 'enforced']]);
        self::assertSame(0, Artisan::call("$command --preset=legacy"));
        self::assertSame(1, Artisan::call("$command --preset=legacy --fail-on=low"));
        self::assertSame(2, Artisan::call("$command --preset=unknown"));
        config(['warden.preset' => false]);
        self::assertSame(2, Artisan::call($command));
    }

    public function testPresetIntrospectionAndChangeSummaryMatchTheAudit(): void
    {
        self::assertSame(0, Artisan::call('warden:rules --preset=api --markdown --enforced'));
        $rules = Artisan::output();
        self::assertStringContainsString('laravel.api.throttle', $rules);
        self::assertStringNotContainsString('source.php.debug-call', $rules);
        self::assertSame(0, Artisan::call('warden:explain source.php.debug-call --preset=strict'));
        self::assertStringContainsString('enforced', Artisan::output());
        $audit = 'warden:audit --only=source,authorization';
        self::assertSame(0, Artisan::call("$audit --format=json --output-file=before.json"));
        self::assertSame(1, Artisan::call("$audit --format=markdown --preset=api --compare-to=before.json --comparison-version=2 --only-new --redact"));
        $summary = Artisan::output();
        self::assertStringContainsString('1 escalated', $summary);
        self::assertStringContainsString('| 0 | 0 | 0 | 1 |', $summary);
        self::assertStringContainsString('Gate failed', $summary);
        self::assertSame(0, Artisan::call("$audit --format=markdown"));
        self::assertStringContainsString('No base comparison', Artisan::output());
        self::assertSame(0, Artisan::call("$audit --redact --format=json --output-file=share.json"));
        self::assertSame(2, Artisan::call("$audit --compare-to=share.json --format=markdown"));
        self::assertStringContainsString('Scan incomplete', Artisan::output());
    }

    public function testInvalidTimeoutIsReportedConsistentlyAcrossCommands(): void
    {
        config(['warden.audits.timeout' => 'invalid']);
        foreach (['warden:doctor', 'warden:routes', 'warden:syntax', 'warden:audit', 'warden:baseline --status'] as $command) {
            self::assertSame(2, Artisan::call($command), $command);
        }
    }

    public function testRegenerationDoesNotSilentlyRetainOrRenewExpiredExceptions(): void
    {
        $command = 'warden:baseline --only=source --reason=review --expires=2099-01-01';
        self::assertSame(0, Artisan::call($command));
        $path = base_path('warden-baseline.json');
        $expired = str_replace('2099-01-01', '2001-01-01', file_get_contents($path));
        file_put_contents($path, $expired);
        self::assertSame(2, Artisan::call($command));
        self::assertSame($expired, file_get_contents($path));
        self::assertSame(2, Artisan::call('warden:baseline --only=source --status'));
        self::assertStringContainsString('1 expired', Artisan::output());
    }

    public function testDocumentedCatalogueMatchesTheBuiltInRules(): void
    {
        self::assertSame(0, Artisan::call('warden:rules --markdown'));
        self::assertStringContainsString(trim(Artisan::output()), file_get_contents(__DIR__ . '/../../docs/rules.md'));
    }

    public function testCatalogueAndCustomSourceRulesShareEffectivePolicy(): void
    {
        config(['warden.source_rules' => [ControllerRule::class], 'warden.rule_overrides' => ['custom.controller' => 'enforced']]);
        $this->artisan('warden:rules --audit=source --enforced')->expectsOutputToContain('custom.controller')->assertSuccessful();
        $this->artisan('warden:explain custom.controller')->expectsOutputToContain('enforced')->assertSuccessful();
        self::assertSame(1, Artisan::call('warden:audit', ['--only' => 'source', '--format' => 'json']));
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        self::assertContains('custom.controller', array_column($report['findings'], 'id'));
        config(['warden.rule_overrides' => ['custom.controller' => 'off']]);
        self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
        self::assertStringNotContainsString('custom.controller', Artisan::output());
    }

    public function testDoctorRejectsDuplicateRuleRegistrations(): void
    {
        config(['warden.source_rules' => [ControllerRule::class, ControllerRule::class]]);
        $this->artisan('warden:doctor')->expectsOutputToContain('unique')->assertExitCode(2);
    }

    public function testStaticRouteInventoryUsesMiddlewareAndPublicExceptions(): void
    {
        config(['warden.audits.authorization.public_routes' => ['about']]);
        self::assertSame(0, Artisan::call('warden:routes --format=json'));
        $rows = array_column(json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR)['routes'], null, 'uri');
        self::assertSame('public', $rows['about']['status']);
        self::assertTrue($rows['orders']['authorization']);
        self::assertTrue($rows['orders']['authentication']);
        self::assertSame(0, Artisan::call('warden:routes --format=json --unprotected'));
        self::assertSame(['api/summary'], array_column(json_decode(Artisan::output(), true)['routes'], 'uri'));
        self::assertSame(0, Artisan::call('warden:audit --only=source,authorization --format=json-v2.1'));
        self::assertContains('laravel.api.throttle', array_column(json_decode(Artisan::output(), true)['findings'], 'id'));
    }

    public function testPublicAndAuthenticatedRoutesStillShowMissingRequiredMiddleware(): void
    {
        config([
            'warden.audits.authorization.public_routes' => ['about'],
            'warden.audits.authorization.routes' => ['orders' => ['auth', 'verified'], 'about' => ['auth']],
        ]);
        self::assertSame(0, Artisan::call('warden:routes --unprotected --format=json'));
        $rows = array_column(json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR)['routes'], null, 'uri');
        self::assertSame('review', $rows['orders']['status']);
        self::assertSame(['auth', 'can'], $rows['orders']['middleware']);
        self::assertSame(['verified'], $rows['orders']['missing']);
        self::assertSame(['auth'], $rows['about']['missing']);
        self::assertSame(1, Artisan::call('warden:audit --only=authorization --format=json'));
    }

    public function testSourcePathsAcceptEitherSeparatorAndRejectTraversal(): void
    {
        config(['warden.audits.source.php_paths' => ['app\\Http\\Controllers']]);
        self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('app/Http/Controllers/OrdersController.php', $report['findings'][0]['location']['path']);
        foreach (['..\\external', 'app\\..\\external', 'C:\\app', '\\\\host\\share'] as $path) {
            config(['warden.audits.source.php_paths' => [$path]]);
            self::assertSame(2, Artisan::call('warden:audit --only=source --format=json'));
        }
    }

    public function testSharedLogContextWarnsOnRequestValuesWithoutPrintingThem(): void
    {
        file_put_contents(base_path('app/Log.php'), <<<'EXAMPLE'
<?php
use Illuminate\Support\Facades\Log;
Log::withContext(['payload' => request()->all()]);
Log::shareContext(['token' => $value]);
Log::withContext(['status' => 'ready']);
EXAMPLE);
        self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        $logs = array_filter($report['findings'], static fn ($f): bool => $f['id'] === 'source.php.sensitive-log');
        self::assertCount(2, $logs);
        self::assertStringNotContainsString('payload', json_encode($logs));
    }

    public function testPrunePreservesReviewMetadataAndRejectsMismatchedCoverage(): void
    {
        $path = base_path('warden-baseline.json');
        $this->artisan('warden:baseline --only=source --reason=review --expires=2099-01-01 --ticket=OPS-1 --owner=Dev')->assertSuccessful();
        $baseline = json_decode(file_get_contents($path), true);
        self::assertSame('OPS-1', $baseline['findings'][0]['ticket']);
        self::assertSame('Dev', $baseline['findings'][0]['owner']);
        $this->artisan('warden:baseline --only=source --reason=updated --expires=2099-02-01')->assertSuccessful();
        self::assertSame($baseline['findings'], json_decode(file_get_contents($path), true)['findings']);
        unlink(base_path('app/Http/Controllers/OrdersController.php'));
        $before = file_get_contents($path);
        $this->artisan('warden:baseline --only=authorization --prune')->assertExitCode(2);
        $this->artisan('warden:baseline --only=source --prune --dry-run')->expectsOutputToContain('1 resolved')->assertSuccessful();
        $this->artisan('warden:baseline --only=source --check')->assertExitCode(1);
        self::assertSame($before, file_get_contents($path));
        $this->artisan('warden:baseline --only=source --prune')->assertSuccessful();
        self::assertSame([], json_decode(file_get_contents($path), true)['findings']);
    }

    public function testIncrementalScansAndPartialStaging(): void
    {
        $git = static fn (array $args): \Symfony\Component\Process\Process => (new Process(['git', ...$args], base_path()))->mustRun();
        $git(['init', '-q']);
        $git(['add', '.']);
        $git(['-c', 'user.name=Warden', '-c', 'user.email=test@example.test', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'fixture']);
        $path = base_path('app/Added file.php');
        file_put_contents($path, '<?php dd("added");');
        foreach (['--changed', '--since=HEAD'] as $mode) {
            self::assertSame(0, Artisan::call("warden:audit $mode --format=json-v2.1"));
            $report = json_decode(Artisan::output(), true);
            self::assertSame('warden.partial.v1', $report['schema_version']);
            self::assertSame(1, $report['summary']['total']);
            self::assertSame('app/Added file.php', $report['findings'][0]['location']['path']);
        }
        $git(['add', '.']);
        self::assertSame(1, Artisan::call('warden:audit --staged --format=markdown --preset=strict --redact'));
        self::assertStringContainsString('Partial source scan', Artisan::output());
        self::assertSame(0, Artisan::call('warden:audit --staged --format=json'));
        file_put_contents($path, '<?php return 1;');
        self::assertSame(2, Artisan::call('warden:audit --staged --format=json'));
        self::assertSame(2, Artisan::call('warden:audit --staged --changed --format=json'));
    }

    public function testHistoryShowsChangesAndDeclinesPartialReports(): void
    {
        mkdir(base_path('storage/warden/history'), 0755, true);
        $this->artisan('warden:audit --only=source --format=json-v2.1 --output-file=storage/warden/history/a.json')->assertSuccessful();
        unlink(base_path('app/Http/Controllers/OrdersController.php'));
        $this->artisan('warden:audit --only=source --format=json-v2.1 --output-file=storage/warden/history/b.json')->assertSuccessful();
        self::assertSame(0, Artisan::call('warden:history --format=json'));
        self::assertCount(2, json_decode(Artisan::output(), true));
        self::assertSame(0, Artisan::call('warden:trends --format=json'));
        $rows = json_decode(Artisan::output(), true);
        self::assertSame(1, $rows[1]['resolved']);
        self::assertSame(0, $rows[1]['audits']['source']);
        file_put_contents(base_path('storage/warden/history/c.json'), '{"schema_version":"warden.partial.v1"}');
        self::assertSame(2, Artisan::call('warden:history --format=json'));
    }

    public function testVersion23ConstructorsRemainUsableWithNamedArguments(): void
    {
        $runner = new AuditRunner(container: $this->app, auditExecutor: new AuditExecutor(), rulePolicy: new RulePolicy());
        $command = new WardenAuditCommand(
            auditRunner: $runner,
            suppressionService: new SuppressionService(),
            reportFormatterFactory: new ReportFormatterFactory(),
            notificationDispatcher: new NotificationDispatcher(),
        );
        self::assertSame('warden:audit', $command->getName());
        self::assertContains('source', $runner->availableAuditIds());
    }

    public function testVersion23FilteredBaselineMigratesSymlinkedSourceWithoutRenewingExceptions(): void
    {
        $alias = $this->directory.'-legacy-alias';
        if (!@symlink($this->directory, $alias)) {
            self::markTestSkipped('Directory symlinks are unavailable.');
        }
        try {
            $this->app->setBasePath($alias);
            $runner = $this->app->make(AuditRunner::class);
            $finding = $runner->run(new AuditContext(only: ['source']))->findings()[0];
            $oldPath = ltrim(realpath(base_path($finding->path)), DIRECTORY_SEPARATOR);
            $hash = hash('sha256', implode('|', [$finding->id, '', '', $oldPath, $finding->identity]));
            self::assertNotSame($finding->fingerprint(), $hash);
            $entry = ['id' => $finding->id, 'fingerprint' => $hash, 'reason' => 'Original', 'expires_at' => '2099-01-01'];
            $baseline = ['schema_version' => '1.0.0', 'profile' => 'ci', 'scope' => 'production', 'findings' => [$entry]];
            $file = base_path('warden-baseline.json');
            file_put_contents($file, json_encode($baseline, JSON_THROW_ON_ERROR));
            self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
            self::assertSame(1, json_decode(Artisan::output(), true)['summary']['ignored']);
            $args = '--reason=New --expires=2099-12-31';
            self::assertSame(2, Artisan::call("warden:baseline --only=authorization $args"));
            self::assertSame(2, Artisan::call('warden:baseline --only=source --prune'));
            self::assertSame($baseline, json_decode(file_get_contents($file), true));
            self::assertSame(0, Artisan::call("warden:baseline --only=source $args"));
            $written = json_decode(file_get_contents($file), true);
            self::assertSame(['source'], $written['audits']);
            self::assertSame([[...$entry, 'fingerprint' => $finding->fingerprint()]], $written['findings']);
        } finally {
            unlink($alias);
        }
    }

    public function testSymlinkedRootPreservesFingerprints(): void
    {
        $alias = $this->directory.'-alias';
        self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
        $before = json_decode(Artisan::output(), true)['findings'];
        self::assertNotEmpty($before);
        symlink($this->directory, $alias);
        try {
            $this->app->setBasePath($alias);
            self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
            self::assertSame($before, json_decode(Artisan::output(), true)['findings']);
        } finally {
            unlink($alias);
        }
    }

    public function testLaravelSpecificSourceReviewsAreAdvisory(): void
    {
        file_put_contents(base_path('app/Examples.php'), <<<'EXAMPLE'
<?php
class Example extends \Livewire\Component { public $token; public function save() {} }
class Panel extends \Filament\PanelProvider { public function panel() {} }
class Queued implements \Illuminate\Contracts\Queue\ShouldQueue { private $password; }
EXAMPLE);
        self::assertSame(0, Artisan::call('warden:audit --only=source --format=json'));
        $ids = array_column(json_decode(Artisan::output(), true)['findings'], 'id');
        foreach (['laravel.livewire.property', 'laravel.livewire.action', 'laravel.filament.panel', 'laravel.queue.payload'] as $id) {
            self::assertContains($id, $ids);
            self::assertArrayHasKey($id, RuleCatalogue::builtIn());
        }
    }
}

final class ControllerRule implements SourceRule
{
    public function definition(): RuleDefinition
    {
        return new RuleDefinition('custom.controller', 'source', 'Controller declaration', 'Check controller conventions.');
    }

    public function inspect(Node $node, SourceContext $context): iterable
    {
        if ($node instanceof Node\Stmt\Class_) {
            yield $this->definition()->finding($context->path, $node->getStartLine());
        }
    }
}
