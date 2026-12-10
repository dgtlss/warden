<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Services\Audits;

use Dgtlss\Warden\Services\Audits\AuthorizationAuditService;
use Dgtlss\Warden\Services\Source\AuthorizationSourceAnalyzer;
use Dgtlss\Warden\Services\Source\SourceFileDiscovery;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Illuminate\Filesystem\Filesystem;

final class AuthorizationAuditServiceTest extends TestCase
{
    private string $originalBasePath;

    private string $temporaryBasePath;

    public function testPluralNestedAndVariadicResourceFormsCannotSkipProtectionChecks(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/UsersController.php', '<?php class UsersController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::apiResources(['admin/users' => UsersController::class]);
Route::apiResource('admin.members', UsersController::class)->only('index', 'destroy');
Route::apiResource('admin.projects', UsersController::class)->except('index', 'show', 'store', 'update');
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(8, $result->findings);
        self::assertSame(['source.laravel.authorization.route-middleware'], array_values(array_unique(array_column($result->findings, 'id'))));
        foreach ($result->findings as $finding) {
            self::assertTrue($finding->blocking);
        }
    }

    public function testCanRouteShorthandEstablishesAuthorizationMiddleware(): void
    {
        config(['warden.audits.authorization.routes' => [
            'admin/users' => ['auth', 'can:manage-users'],
            'admin/users/{user}' => ['auth', 'can:update,user'],
            'admin/models' => ['auth', 'can:create,App\\Models\\User'],
        ]]);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
use App\Models\User;
Route::get('admin/users', fn () => 'ok')->middleware('auth')->can('manage-users');
Route::put('admin/users/{user}', fn () => 'ok')->middleware('auth')->can('update', ['user']);
Route::post('admin/models', fn () => 'ok')->middleware('auth')->can('create', User::class);
PHP);
        self::assertSame([], $this->runAudit()->findings);
    }

    public function testResourceOptionsSupplyEffectiveMiddlewareAndActionRestrictions(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('app/UsersController.php', '<?php class UsersController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::apiResources(['admin/users' => UsersController::class], ['only' => ['index'], 'middleware' => ['auth']]);
Route::resource('admin/groups', UsersController::class, ['only' => ['index'], 'middleware' => 'auth']);
PHP);
        self::assertSame([], $this->runAudit()->findings);
    }

    public function testRemovedControllerMiddlewareCannotAuthorizeSensitiveAction(): void
    {
        $this->write('app/UsersController.php', <<<'PHP'
<?php
class UsersController {
    public function __construct() { $this->middleware('can:manage-users'); $this->authorizeResource(User::class, 'user'); }
    public function destroy() {}
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::delete('users/{user}', [UsersController::class, 'destroy'])->withoutMiddleware(['can:manage-users', 'can:delete,user']);
PHP);
        $result = $this->runAudit();
        self::assertCount(1, $result->findings);
        self::assertSame('source.laravel.authorization.sensitive-action', $result->findings[0]->id);
    }

    protected function setUp(): void
    {
        parent::setUp();
        $this->originalBasePath = $this->app->basePath();
        $this->temporaryBasePath = sys_get_temp_dir() . '/warden-authorization-' . bin2hex(random_bytes(8));
        mkdir($this->temporaryBasePath . '/app', 0777, true);
        $this->app->setBasePath($this->temporaryBasePath);
        config(['warden.audits.authorization.routes' => [], 'warden.audits.authorization.sensitive_actions' => ['store', 'update', 'destroy'], 'warden.audits.authorization.sensitive_controllers' => ['*Controller']]);
    }

    protected function tearDown(): void
    {
        $this->app->setBasePath($this->originalBasePath);
        (new Filesystem())->deleteDirectory($this->temporaryBasePath);
        parent::tearDown();
    }

    public function testProtectedRoutesAreOptInAndRouteFilesAreNeverExecuted(): void
    {
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
throw new RuntimeException('Target route files must never execute');
Route::get('/admin/users', function () {});
PHP);
        self::assertSame([], $this->runAudit()->findings);
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth', 'can:manage-users']]]);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(1, $result->findings);
        self::assertTrue($result->findings[0]->blocking);
        self::assertSame('source.laravel.authorization.route-middleware', $result->findings[0]->id);
    }

    public function testNestedGroupsClosuresRemovedMiddlewareAndResourceRoutes(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth', 'can:manage-users']]]);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route as Routes;
use App\Http\Controllers\UserController;
Routes::prefix('admin')->middleware('auth:sanctum')->group(function () {
    Routes::group(['middleware' => 'can:manage-users'], function () {
        Routes::get('safe', fn () => 'ok');
        Routes::resource('users', UserController::class)->only(['store', 'update']);
        Routes::get('removed', fn () => 'no')->withoutMiddleware('can:manage-users');
    });
});
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(1, $result->findings);
        self::assertSame(8, $result->findings[0]->line);
        self::assertTrue($result->findings[0]->blocking);
    }

    public function testDynamicRouteMiddlewareAndUrisAreAdvisory(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::get('admin/users', fn () => 'ok')->middleware($configuredMiddleware);
Route::get($dynamicUri, fn () => 'ok');
Route::group($dynamicRoutes);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(3, $result->findings);
        foreach ($result->findings as $finding) {
            self::assertFalse($finding->blocking);
        }
    }

    public function testSensitiveActionsRespectPolicyGateFormRequestsAndInheritedMiddleware(): void
    {
        $this->write('app/Http/Controllers/Controllers.php', <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Support\Facades\Gate as Permissions;
use Illuminate\Foundation\Http\FormRequest;
class PolicyRequest extends FormRequest {
    public function authorize(): bool { return $this->user()->can('update', $this->route('user')); }
}
class OpenRequest extends FormRequest {
    public function authorize(): bool { return true; }
}
class BaseController {
    public function __construct() { $this->middleware('can:manage-users'); }
}
class InheritedController extends BaseController {
    public function destroy() { return 'ok'; }
}
class PolicyController {
    public function update() { $this->authorize('update', $user); }
    public function destroy() { Permissions::authorize('delete', $user); }
    public function store(PolicyRequest $request) { return 'ok'; }
}
class UnsafeController {
    public function __construct() { $this->middleware('auth'); }
    public function update(OpenRequest $request) { return 'ok'; }
    public function destroy() { Permissions::allows('delete', $user); return 'ok'; }
    public function unrelated() { return 'ok'; }
    protected function store() { return 'internal'; }
}
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(2, $result->findings);
        self::assertSame(['source.laravel.authorization.sensitive-action', 'source.laravel.authorization.sensitive-action'], array_column($result->findings, 'id'));
        self::assertSame([24, 25], array_column($result->findings, 'line'));
        self::assertFalse($result->findings[0]->blocking);
    }

    public function testControllerMiddlewareOnlyAndExceptAndRouteAuthorization(): void
    {
        $this->write('app/Http/Controllers/UserController.php', <<<'PHP'
<?php
namespace App\Http\Controllers;
use Illuminate\Routing\Controllers\Middleware;
class UserController {
    public static function middleware(): array { return [new Middleware('can:manage-users', only: ['store'])]; }
    public function store() {}
    public function update() {}
    public function destroy() {}
}
class LegacyController {
    public function __construct() { $this->middleware('can:manage-users')->except('destroy'); }
    public function store() {}
    public function destroy() {}
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
use App\Http\Controllers\UserController;
Route::put('users/{user}', [UserController::class, 'update'])->middleware('can:update,user');
Route::delete('users/{user}', [UserController::class, 'destroy'])->middleware('auth');
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([8, 13], array_column($result->findings, 'line'));
    }

    public function testAnyUnprotectedRegistrationRetainsSensitiveActionHint(): void
    {
        $this->write('app/UserController.php', '<?php class UserController { public function destroy() {} }');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::delete('safe', [UserController::class, 'destroy'])->middleware('can:delete');
Route::delete('unsafe', [UserController::class, 'destroy'])->middleware('auth');
PHP);
        self::assertCount(1, $this->runAudit()->findings);
    }

    public function testRawRequestsAndBroadTokensAreAdvisoryWithoutReportingValues(): void
    {
        $this->write('app/Writes.php', <<<'PHP'
<?php
use Illuminate\Http\Request as Incoming;
use Illuminate\Support\Facades\DB;
function unsafe(Incoming $incoming) {
    User::create($incoming->all());
    $data = request()->input();
    $user->update($data);
    $user->fill(Request::all());
    $unknown->create($incoming->input());
    $user->createToken('never-print-this-secret');
    $user->createToken(abilities: ['*'], name: 'also-secret');
}
function safe(Incoming $incoming) {
    User::create($incoming->validated());
    User::create($incoming->only(['name']));
    User::create(['name' => $incoming->input('name')]);
    DB::table('users')->update($incoming->all());
    $user->createToken('limited', ['users:read']);
    $user->createToken('empty', []);
    $user->createToken(...$arguments);
}
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(6, $result->findings);
        self::assertSame([5, 7, 8, 9, 10, 11], array_column($result->findings, 'line'));
        foreach ($result->findings as $finding) {
            self::assertFalse($finding->blocking);
            self::assertNotNull($finding->remediation);
            self::assertArrayHasKey('evidence', $finding->metadata);
            self::assertStringNotContainsString('secret', json_encode($finding, JSON_THROW_ON_ERROR));
        }
    }

    public function testSourceFailuresSizeLimitsExclusionsAndTimeoutAreIncomplete(): void
    {
        $this->write('app/Broken.php', '<?php $secret = "do-not-print"; function broken( {');
        $this->write('app/Excluded.php', '<?php User::create(request()->all());');
        $this->write('app/Large.php', '<?php /*' . str_repeat('x', 2048) . '*/');
        config(['warden.audits.source.max_file_size_kb' => 1, 'warden.audits.source.exclude' => ['Excluded.php']]);
        $result = $this->runAudit();
        self::assertFalse($result->succeeded());
        self::assertEqualsCanonicalizing(['file_too_large', 'parse_error'], array_column($result->errors, 'code'));
        self::assertSame([], $result->findings);
        self::assertStringNotContainsString('do-not-print', json_encode($result, JSON_THROW_ON_ERROR));
        self::assertSame(['scanned' => 0, 'skipped' => 2, 'errors' => 2], $result->coverage);
        $service = new class($this->app->make(SourceFileDiscovery::class), $this->app->make(AuthorizationSourceAnalyzer::class)) extends AuthorizationAuditService {
            protected function timedOut(float $startedAt, int $timeout): bool { return true; }
        };
        $result = $service->run(new AuditContext());
        self::assertContains('timeout', array_column($result->errors, 'code'));
        self::assertFalse($result->succeeded());
    }

    public function testInvalidConfigurationFailsAndSensitiveSelectionIsExplicit(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => 'auth']]);
        self::assertSame('invalid_configuration', $this->runAudit()->errors[0]->code);
        config(['warden.audits.authorization.routes' => [], 'warden.audits.authorization.sensitive_actions' => ['export'], 'warden.audits.authorization.sensitive_controllers' => ['App\\Admin\\*']]);
        $this->write('app/Controllers.php', '<?php namespace App\\Admin; class ReportController { public function export() {} public function destroy() {} }');
        self::assertCount(1, $this->runAudit()->findings);
    }

    public function testFingerprintsSurviveLineMovementAndDistinctCallsRemainDistinct(): void
    {
        $source = '<?php $user->createToken("token"); $user->createToken("token");';
        $this->write('app/Tokens.php', $source);
        $first = $this->runAudit()->findings;
        self::assertNotSame($first[0]->fingerprint(), $first[1]->fingerprint());
        $this->write('app/Tokens.php', str_replace('<?php ', "<?php\n\n", $source));
        $second = $this->runAudit()->findings;
        self::assertSame(array_map(fn ($finding) => $finding->fingerprint(), $first), array_map(fn ($finding) => $finding->fingerprint(), $second));
    }

    public function testUnreadableSelectedSourceCannotProduceAnAllClear(): void
    {
        $this->write('app/Unreadable.php', '<?php User::create(request()->all());');
        $path = $this->temporaryBasePath . '/app/Unreadable.php';
        chmod($path, 0000);
        try {
            if (is_readable($path)) {
                self::markTestSkipped('Permission test requires an unprivileged user.');
            }
            $result = $this->runAudit();
            self::assertFalse($result->succeeded());
            self::assertSame('unreadable_file', $result->errors[0]->code);
            self::assertSame('authorization', $result->errors[0]->audit);
        } finally {
            chmod($path, 0644);
        }
    }

    public function testOverriddenConstructorsDoNotInheritMiddlewareUnlessTheyCallParent(): void
    {
        $this->write('app/Controllers.php', <<<'PHP'
<?php
class BaseController {
    public function __construct() { $this->middleware('can:manage'); }
}
class OverriddenController extends BaseController {
    public function __construct() {}
    public function destroy() {}
}
class CallsParentController extends BaseController {
    public function __construct() { parent::__construct(); }
    public function destroy() {}
}
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(1, $result->findings);
        self::assertSame(7, $result->findings[0]->line);
    }

    public function testUnknownControllerMiddlewareAndDynamicPrefixesStayAdvisoryAfterPolicy(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('app/UsersController.php', <<<'PHP'
<?php
class UsersController {
    public function __construct() { $this->middleware(config('app.middleware')); }
    public function index() {}
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::get('admin/users', [UsersController::class, 'index']);
Route::prefix(config('admin.path'))->group(function () {
    Route::get('users', fn () => 'ok');
});
PHP);
        $result = (new \Dgtlss\Warden\Services\RulePolicy())->apply([$this->runAudit()])[0];
        self::assertSame([], $result->errors);
        self::assertCount(2, $result->findings);
        foreach ($result->findings as $finding) {
            self::assertSame('source.laravel.authorization.route-middleware-unresolved', $finding->id);
            self::assertFalse($finding->blocking);
        }
    }

    public function testResourceMemberPathUsesLaravelSingularParameter(): void
    {
        config(['warden.audits.authorization.routes' => ['users/{user}' => ['auth']]]);
        $this->write('app/UserController.php', '<?php class UserController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::apiResource('users', UserController::class)->only('destroy');
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(1, $result->findings);
        self::assertTrue($result->findings[0]->blocking);
    }

    public function testFirstClassCallablesAreNotExecutedCallsAndInputNullIsRaw(): void
    {
        $this->write('app/Callables.php', <<<'PHP'
<?php
$tokenFactory = $user->createToken(...);
$create = User::create(...);
$all = $request->all(...);
User::create(request()->input(null));
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(1, $result->findings);
        self::assertSame('source.laravel.authorization.request-mass-assignment', $result->findings[0]->id);
    }

    public function testDeadlineDuringAnalysisReportsIncompleteCoverage(): void
    {
        $this->write('app/UserController.php', '<?php class UserController { public function destroy() {} }');
        $service = new class($this->app->make(SourceFileDiscovery::class), $this->app->make(AuthorizationSourceAnalyzer::class)) extends AuthorizationAuditService {
            private int $checks = 0;

            protected function timedOut(float $startedAt, int $timeout): bool { return ++$this->checks > 2; }
        };
        $result = $service->run(new AuditContext());
        self::assertSame('timeout', $result->errors[0]->code);
        self::assertSame(['scanned' => 0, 'skipped' => 1, 'errors' => 1], $result->coverage);
    }

    public function testResourceAuthorizationOnlySuppressesActionsItActuallyCovers(): void
    {
        config(['warden.audits.authorization.sensitive_actions' => ['store', 'destroy', 'export']]);
        $this->write('app/ResourceController.php', <<<'PHP'
<?php
class ResourceController {
    public function __construct() { $this->authorizeResource(User::class, 'user', ['only' => ['store']]); }
    public function store() {}
    public function destroy() {}
    public function export() {}
}
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(2, $result->findings);
        self::assertSame([5, 6], array_column($result->findings, 'line'));
    }

    private function runAudit(): AuditResult
    {
        return $this->app->make(AuthorizationAuditService::class)->run(new AuditContext());
    }

    private function write(string $relative, string $contents): void
    {
        $path = $this->temporaryBasePath . '/' . $relative;
        if (!is_dir(dirname($path))) {
            mkdir(dirname($path), 0777, true);
        }
        file_put_contents($path, $contents);
    }
}
