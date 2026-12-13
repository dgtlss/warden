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

    public function testUnrelatedLargeJsonDoesNotFailAuthorization(): void
    {
        $this->write('app/Example.php', '<?php class Example {}');
        $this->write('app/data.json', str_repeat(' ', 1024 * 1024 + 1));
        self::assertSame(['scanned' => 1, 'skipped' => 0, 'errors' => 0], $this->runAudit()->coverage);
    }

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

    public function testPartialAuditConfigurationRetainsSourceDiscoveryDefaults(): void
    {
        config(['warden.audits' => ['authorization' => ['routes' => ['admin/*' => ['auth']]]]]);
        $this->write('routes/web.php', "<?php Route::get('admin/users', fn () => 'ok');");
        $this->write('app/Dangerous.php', "<?php Http::withoutVerifying();");
        $this->write('resources/views/unsafe.blade.php', '{!! $untrusted !!}');
        $this->write('vendor/invalid.php', '<?php invalid syntax');
        $this->write('node_modules/invalid.php', '<?php invalid syntax');

        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertCount(1, $result->findings);
        self::assertTrue($result->findings[0]->blocking);
        self::assertSame(2, $result->coverage['scanned']);

        $source = $this->app->make(\Dgtlss\Warden\Services\Audits\SourceAuditService::class)->run(new AuditContext());
        self::assertSame([], $source->errors);
        self::assertContains('source.php.tls-verification-disabled', array_column($source->findings, 'id'));
        self::assertContains('source.blade.unescaped-output', array_column($source->findings, 'id'));

        config(['warden.audits.source.php_paths' => []]);
        $empty = $this->runAudit();
        self::assertSame([], $empty->errors);
        self::assertSame(0, $empty->coverage['scanned']);
        self::assertSame([], $empty->findings);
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
class UserController implements \Illuminate\Routing\Controllers\HasMiddleware {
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
    public function __construct() { $this->authorizeResource(User::class, 'user', ['except' => ['destroy']]); }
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

    public function testAssignedRouteRegistrationsAreAnalyzedOnceAndLaterMutationsStayAdvisory(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
$missing = Route::get('admin/missing', fn () => 'ok');
$safe = Route::get('admin/safe', fn () => 'ok')->middleware('auth');
$matched = Route::match(['GET', 'POST'], 'admin/matched', fn () => 'ok');
$later = Route::get('admin/later', fn () => 'ok');
$later->middleware('auth');
$removed = Route::get('admin/removed', fn () => 'ok')->middleware('auth');
$removed->withoutMiddleware('auth');
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([3, 5, 6, 8], array_column($result->findings, 'line'));
        self::assertSame([true, true, false, false], array_column($result->findings, 'blocking'));
        self::assertSame('source.laravel.authorization.route-middleware-unresolved', $result->findings[2]->id);
    }

    public function testFluentResourceFiltersOverrideRegistrationOptionsInCallOrder(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('app/UsersController.php', '<?php class UsersController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
$users = Route::resource('admin/users', UsersController::class, ['only' => ['index']])->only('index', 'destroy');
Route::resource('admin/groups', UsersController::class, ['only' => ['index', 'destroy'], 'except' => ['destroy']])->except('index');
Route::resource('admin/members', UsersController::class)->only('index')->only('destroy');
Route::apiResource('admin/items', UsersController::class)->only('create');
Route::apiResource('admin/options', UsersController::class, ['except' => ['show', 'store', 'update', 'destroy']])->except([]);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([3, 3, 4, 5, 6, 7], array_column($result->findings, 'line'));
        self::assertSame([true, true, true, true, true, true], array_column($result->findings, 'blocking'));
    }

    public function testResourceMiddlewareForAndWithoutMiddlewareForApplyOnlyToSelectedActions(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('app/UsersController.php', '<?php class UsersController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::resource('admin/users', UsersController::class)->only('index', 'destroy')->middlewareFor('index', 'auth');
Route::resource('admin/groups', UsersController::class)->only('index', 'destroy')->middleware('auth')->withoutMiddlewareFor(['destroy'], 'auth');
Route::resource('admin/safe', UsersController::class)->only('index', 'destroy')->middlewareFor('index', 'auth')->middlewareFor('destroy', 'auth');
Route::resource('admin/overridden', UsersController::class)->only('index')->middlewareFor('index', 'auth')->middlewareFor('index', 'can:manage');
Route::resource('admin/merged', UsersController::class)->only('index', 'destroy')->middlewareFor('index', 'auth')->middleware('can:manage');
Route::resource('admin/replaced', UsersController::class, ['only' => ['index'], 'middleware' => 'auth'])->middleware('can:manage');
Route::resource('admin/options', UsersController::class, ['only' => ['index', 'destroy'], 'middleware' => 'auth', 'middleware_for' => ['index' => []]]);
Route::resource('admin/excluded', UsersController::class, ['only' => ['index', 'destroy'], 'middleware' => 'auth', 'excluded_middleware_for' => ['destroy' => ['auth']]]);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([3, 4, 6, 7, 8, 9, 10], array_column($result->findings, 'line'));
        self::assertSame([true, true, true, true, true, true, true], array_column($result->findings, 'blocking'));
    }

    public function testDynamicExclusionsCannotLeaveDeclaredProtectionVerified(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('app/UsersController.php', '<?php class UsersController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::get('admin/users', fn () => 'ok')->middleware('auth')->withoutMiddleware($excluded);
Route::middleware('auth')->withoutMiddleware(config('excluded'))->group(function () {
    Route::get('admin/groups', fn () => 'ok');
});
Route::resource('admin/members', UsersController::class)->only('index', 'destroy')->middleware('auth')->withoutMiddlewareFor('destroy', $excluded);
Route::resource('admin/items', UsersController::class, ['only' => ['index'], 'middleware' => 'auth', 'excluded_middleware' => $excluded]);
Route::get('admin/safe', fn () => 'ok')->middleware('auth')->middleware(config('additional'));
PHP);
        $result = (new \Dgtlss\Warden\Services\RulePolicy())->apply([$this->runAudit()])[0];
        self::assertSame([], $result->errors);
        self::assertSame([3, 5, 7, 8], array_column($result->findings, 'line'));
        foreach ($result->findings as $finding) {
            self::assertSame('source.laravel.authorization.route-middleware-unresolved', $finding->id);
            self::assertFalse($finding->blocking);
        }
    }

    public function testStaticControllerMiddlewareRequiresAnInheritedOrDirectHasMiddlewareContract(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/Controllers.php', <<<'PHP'
<?php
use Illuminate\Routing\Controllers\HasMiddleware;
interface AppMiddleware extends HasMiddleware {}
interface InheritedMiddleware extends AppMiddleware {}
class BareController {
    public static function middleware(): array { return ['auth']; }
}
class ContractController implements InheritedMiddleware {
    public static function middleware(): array { return ['auth']; }
}
class ChildController extends ContractController {}
class LegacyBaseController {
    public function __construct() { $this->middleware('auth'); }
}
class StaticController extends LegacyBaseController implements HasMiddleware {
    public static function middleware(): array { return []; }
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::get('admin/bare', [BareController::class, 'index']);
Route::get('admin/contract', [ContractController::class, 'index']);
Route::get('admin/inherited', [ChildController::class, 'index']);
Route::get('admin/static', [StaticController::class, 'index']);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([3, 6], array_column($result->findings, 'line'));
        self::assertSame([true, true], array_column($result->findings, 'blocking'));
    }

    public function testComputedStaticControllerEntriesAndFiltersRemainAdvisoryPerAction(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/Controllers.php', <<<'PHP'
<?php
use Illuminate\Routing\Controllers\HasMiddleware;
use Illuminate\Routing\Controllers\Middleware;
class ComputedController implements HasMiddleware {
    public static function middleware(): array { return [config('auth.middleware')]; }
}
class MixedController implements HasMiddleware {
    public static function middleware(): array { return ['throttle:60', ...config('auth.middleware')]; }
}
class FilteredController implements HasMiddleware {
    public static function middleware(): array { return [new Middleware('auth', only: config('actions'))]; }
}
class ExceptController implements HasMiddleware {
    public static function middleware(): array { return [new Middleware('auth', except: config('actions'))]; }
}
class KnownController implements HasMiddleware {
    public static function middleware(): array { return [new Middleware('auth', only: ['index'])]; }
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::get('admin/computed', [ComputedController::class, 'index']);
Route::get('admin/mixed', [MixedController::class, 'index']);
Route::get('admin/filtered', [FilteredController::class, 'index']);
Route::get('admin/except', [ExceptController::class, 'index']);
Route::get('admin/known', [KnownController::class, 'show']);
Route::get('admin/safe', [KnownController::class, 'index']);
PHP);
        $result = (new \Dgtlss\Warden\Services\RulePolicy())->apply([$this->runAudit()])[0];
        self::assertSame([], $result->errors);
        self::assertSame([3, 4, 5, 6, 7], array_column($result->findings, 'line'));
        self::assertSame([false, false, false, false, true], array_column($result->findings, 'blocking'));
        foreach (array_slice($result->findings, 0, 4) as $finding) {
            self::assertSame('source.laravel.authorization.route-middleware-unresolved', $finding->id);
        }
    }

    public function testAuthorizeResourceSuppliesEffectiveMiddlewareAndLaravelOptions(): void
    {
        config(['warden.audits.authorization.routes' => [
            'users' => ['can:viewAny,App\\Models\\User'],
            'users/{user}' => ['can:view,user'],
            'users/{user}/edit' => ['can:update,user'],
            'create' => ['can:create,App\\Models\\User'],
            'delete' => ['can:delete,user'],
            'except' => ['can:delete,user'],
            'only' => ['can:delete,user'],
        ], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/Controllers.php', <<<'PHP'
<?php
use App\Models\User;
use Illuminate\Foundation\Auth\Access\AuthorizesRequests;
class UsersController extends \Illuminate\Routing\Controller {
    use AuthorizesRequests;
    public function __construct() { $this->authorizeResource(User::class, 'user'); }
}
class ExceptController extends \Illuminate\Routing\Controller {
    use AuthorizesRequests;
    public function __construct() { $this->authorizeResource(User::class, 'user', ['except' => ['destroy']]); }
}
class OnlyController extends \Illuminate\Routing\Controller {
    use AuthorizesRequests;
    public function __construct() { $this->authorizeResource(User::class, 'user', ['only' => ['store']]); }
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::resource('users', UsersController::class)->only('index', 'show', 'edit');
Route::post('create', [UsersController::class, 'store']);
Route::delete('delete', [UsersController::class, 'destroy'])->withoutMiddleware('can:delete,user');
Route::delete('except', [ExceptController::class, 'destroy']);
Route::delete('only', [OnlyController::class, 'destroy']);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([5, 6], array_column($result->findings, 'line'));
        self::assertSame([true, true], array_column($result->findings, 'blocking'));
    }

    public function testAuthorizeResourceRespectsInheritedLiteralOverridesAndFlagsDynamicOverrides(): void
    {
        config(['warden.audits.authorization.routes' => [
            'custom' => ['can:remove,App\\Models\\User'],
            'default' => ['can:delete,user'],
            'dynamic' => ['can:delete,user'],
            'methods' => ['can:delete,user'],
        ], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/Controllers.php', <<<'PHP'
<?php
use App\Models\User;
use Illuminate\Foundation\Auth\Access\AuthorizesRequests;
class BaseController extends \Illuminate\Routing\Controller {
    use AuthorizesRequests;
    public function __construct() { $this->authorizeResource(User::class); }
}
class OverrideController extends BaseController {
    protected function resourceAbilityMap() { return ['destroy' => 'remove']; }
    protected function resourceMethodsWithoutModels() { return ['destroy']; }
}
class InheritedController extends OverrideController {}
class DynamicController extends BaseController {
    protected function resourceAbilityMap() { return config('abilities'); }
}
class MethodsController extends BaseController {
    protected function resourceMethodsWithoutModels() { return config('methods'); }
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
use Illuminate\Support\Facades\Route;
Route::delete('custom', [InheritedController::class, 'destroy']);
Route::delete('default', [OverrideController::class, 'destroy']);
Route::delete('dynamic', [DynamicController::class, 'destroy']);
Route::delete('methods', [MethodsController::class, 'destroy']);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([4, 5, 6], array_column($result->findings, 'line'));
        self::assertSame([true, false, false], array_column($result->findings, 'blocking'));
    }

    public function testLaterMutationsFollowRegistrationBindingsAndClosureCaptures(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('routes/web.php', <<<'PHP'
<?php
$route = Route::get('admin/first', fn () => 'ok');
$route = Route::get('public/second', fn () => 'ok');
$route->middleware('auth');
$original = Route::get('admin/aliased', fn () => 'ok')->middleware('auth');
$alias = $original;
$original = Route::get('public/third', fn () => 'ok');
$alias->withoutMiddleware('auth');
$scoped = Route::get('admin/scoped', fn () => 'ok');
$callback = function ($scoped) { $scoped->middleware('auth'); };
$captured = Route::get('admin/captured', fn () => 'ok');
$callback = function () use ($captured) { $captured->middleware('auth'); };
$branch = Route::get('admin/branch', fn () => 'ok');
if (config('replace')) { $branch = Route::get('public/branch', fn () => 'ok'); }
$branch->middleware('auth');
$fluent = Route::get('admin/fluent', fn () => 'ok')->middleware('auth');
$fluentAlias = $fluent->name('fluent');
$fluentAlias->withoutMiddleware('auth');
$arrow = Route::get('admin/arrow', fn () => 'ok');
$callback = fn () => $arrow->middleware('auth');
$shadowed = Route::get('admin/shadowed', fn () => 'ok');
$callback = fn ($shadowed) => $shadowed->middleware('auth');
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([2, 5, 9, 11, 13, 16, 19, 21], array_column($result->findings, 'line'));
        self::assertSame([true, false, true, false, false, false, false, true], array_column($result->findings, 'blocking'));
    }

    public function testResourceUnknownAdditionsPreserveKnownMiddlewareButDynamicActionReplacementDoesNot(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']]]);
        $this->write('app/UsersController.php', '<?php class UsersController {}');
        $this->write('routes/web.php', <<<'PHP'
<?php
Route::resource('admin/merged', UsersController::class)->only('destroy')->middlewareFor('destroy', 'auth')->middleware(config('additional'));
Route::resource('admin/replaced', UsersController::class)->only('destroy')->middlewareFor('destroy', 'auth')->middlewareFor($actions, 'throttle:60,1');
Route::middleware('auth')->group(function () {
    Route::resource('admin/grouped', UsersController::class)->only('destroy')->middlewareFor('destroy', 'auth')->middlewareFor($actions, 'throttle:60,1');
});
Route::resource('admin/shared', UsersController::class)->only('destroy')->middleware('auth')->middlewareFor('destroy', 'auth')->middlewareFor($actions, 'throttle:60,1');
Route::resource('admin/literal', UsersController::class)->only('destroy')->middlewareFor('destroy', 'auth')->middlewareFor('index', 'throttle:60,1');
Route::resource('admin/restored', UsersController::class)->only('destroy')->middlewareFor('destroy', 'auth')->middlewareFor($actions, 'throttle:60,1')->middlewareFor('destroy', 'auth');
Route::resource('admin/computed', UsersController::class)->only('destroy')->middleware('auth')->middlewareFor('destroy', config('additional'));
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([3], array_column($result->findings, 'line'));
        self::assertSame('source.laravel.authorization.route-middleware-unresolved', $result->findings[0]->id);
        self::assertFalse($result->findings[0]->blocking);
    }

    public function testStaticMiddlewareControlFlowCannotUnionMutuallyExclusiveReturnsOrNestedReturns(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/Controllers.php', <<<'PHP'
<?php
use Illuminate\Routing\Controllers\HasMiddleware;
class ConditionalController implements HasMiddleware {
    public static function middleware(): array {
        if (config('protect')) { return ['auth']; }
        return [];
    }
}
class NestedController implements HasMiddleware {
    public static function middleware(): array {
        $callback = function () { return ['auth']; };
        return [];
    }
}
class NestedFunctionController implements HasMiddleware {
    public static function middleware(): array {
        function nestedMiddleware() { return ['auth']; }
        return [];
    }
}
class SimpleController implements HasMiddleware {
    public static function middleware(): array { return ['auth']; }
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
Route::get('admin/conditional', [ConditionalController::class, 'index']);
Route::get('admin/nested', [NestedController::class, 'index']);
Route::get('admin/function', [NestedFunctionController::class, 'index']);
Route::get('admin/simple', [SimpleController::class, 'index']);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([2, 3, 4], array_column($result->findings, 'line'));
        self::assertSame([false, false, false], array_column($result->findings, 'blocking'));
        self::assertSame(['source.laravel.authorization.route-middleware-unresolved'], array_values(array_unique(array_column($result->findings, 'id'))));
    }

    public function testAssignedConstructorMiddlewareRegistersAndLaterOptionsMutationsRemainUnresolved(): void
    {
        config(['warden.audits.authorization.routes' => ['admin/*' => ['auth']], 'warden.audits.authorization.sensitive_actions' => []]);
        $this->write('app/Controllers.php', <<<'PHP'
<?php
class ComputedController {
    public function __construct() { $options = $this->middleware(config('protection')); }
}
class SimpleController {
    public function __construct() { $options = $this->middleware('auth'); }
}
class MutatedController {
    public function __construct() { $options = $this->middleware('auth'); $alias = $options; $alias->except('index'); }
}
class IndependentController {
    public function __construct() { $this->middleware('auth'); $options = $this->middleware('throttle:60'); $options->except('index'); }
}
PHP);
        $this->write('routes/web.php', <<<'PHP'
<?php
Route::get('admin/computed', [ComputedController::class, 'index']);
Route::get('admin/simple', [SimpleController::class, 'index']);
Route::get('admin/mutated', [MutatedController::class, 'index']);
Route::get('admin/independent', [IndependentController::class, 'index']);
PHP);
        $result = $this->runAudit();
        self::assertSame([], $result->errors);
        self::assertSame([2, 4], array_column($result->findings, 'line'));
        self::assertSame([false, false], array_column($result->findings, 'blocking'));
        self::assertSame(['source.laravel.authorization.route-middleware-unresolved'], array_values(array_unique(array_column($result->findings, 'id'))));
    }

    public function testAssignedRouteMutationIndexVisitsEachStatementABoundedNumberOfTimesAndHonorsDeadline(): void
    {
        $source = '<?php ';
        for ($index = 0; $index < 300; $index++) {
            $source .= '$route' . $index . ' = Route::get("public/' . $index . '", fn () => "ok");';
        }
        $nodes = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion()->parse($source) ?? [];
        $visits = (object) ['count' => 0];
        foreach ($nodes as $index => $node) {
            self::assertInstanceOf(\PhpParser\Node\Stmt\Expression::class, $node);
            $nodes[$index] = new class($node->expr, $visits) extends \PhpParser\Node\Stmt\Expression {
                public function __construct(\PhpParser\Node\Expr $expr, private readonly object $visits) { parent::__construct($expr); }

                public function getSubNodeNames(): array { $this->visits->count++; return parent::getSubNodeNames(); }
            };
        }
        $analyzer = $this->app->make(AuthorizationSourceAnalyzer::class);
        $result = $analyzer->analyze(['routes/web.php' => $nodes], [], [], [], static fn (): bool => false);
        self::assertFalse($result['timed_out']);
        self::assertSame([], $result['findings']);
        self::assertLessThanOrEqual(300 * 10, $visits->count);

        $checks = 0;
        $result = $analyzer->analyze(['routes/web.php' => $nodes], [], [], [], static function () use (&$checks): bool { return ++$checks >= 80; });
        self::assertTrue($result['timed_out']);
        self::assertLessThanOrEqual(85, $checks);
    }

    public function testSharedInterfaceAncestorsAreVisitedOncePerContractCheck(): void
    {
        $source = '<?php interface Left0 {} interface Right0 {} ';
        for ($level = 1; $level <= 14; $level++) {
            $previous = $level - 1;
            $source .= "interface Left{$level} extends Left{$previous}, Right{$previous} {} interface Right{$level} extends Left{$previous}, Right{$previous} {} ";
        }
        $source .= 'class GraphController implements Left14 { public static function middleware(): array { return ["auth"]; } } Route::get("admin/graph", [GraphController::class, "index"]);';
        $nodes = (new \PhpParser\ParserFactory())->createForNewestSupportedVersion()->parse($source) ?? [];
        $nodes = (new \PhpParser\NodeTraverser(new \PhpParser\NodeVisitor\NameResolver()))->traverse($nodes);

        $visits = (object) ['count' => 0];
        foreach ($nodes as $node) {
            if (!$node instanceof \PhpParser\Node\Stmt\Interface_) {
                continue;
            }
            foreach ($node->extends as $index => $parent) {
                $counted = new class($parent->toString()) extends \PhpParser\Node\Name {
                    public object $visits;

                    public function toString(): string { $this->visits->count++; return parent::toString(); }
                };
                $counted->visits = $visits;
                $node->extends[$index] = $counted;
            }
        }
        $result = $this->app->make(AuthorizationSourceAnalyzer::class)->analyze(['routes/web.php' => $nodes], ['admin/*' => ['auth']], [], [], static fn (): bool => false);
        self::assertFalse($result['timed_out']);
        self::assertCount(1, $result['findings']);
        self::assertTrue($result['findings'][0]->blocking);
        self::assertLessThanOrEqual(56, $visits->count);

        $visits->count = 0;
        $result = $this->app->make(AuthorizationSourceAnalyzer::class)->analyze(['routes/web.php' => $nodes], ['admin/*' => ['auth']], [], [], static fn (): bool => $visits->count >= 5);
        self::assertTrue($result['timed_out']);
        self::assertLessThanOrEqual(6, $visits->count);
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
