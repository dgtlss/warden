<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Services\Audits;

use Dgtlss\Warden\Services\Audits\NpmAuditService;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Illuminate\Filesystem\Filesystem;
use Symfony\Component\Process\ExecutableFinder;
use Symfony\Component\Process\Process;

final class PnpmHookIsolationTest extends TestCase
{
    public function testConfigurationDependenciesAreRejectedBeforeStartingPnpm(): void
    {
        $original = $this->app->basePath();
        $directory = sys_get_temp_dir() . '/warden-pnpm-config-' . bin2hex(random_bytes(8));
        mkdir($directory);
        $this->app->setBasePath($directory);
        file_put_contents($directory . '/package.json', '{"packageManager":"pnpm@10.33.2"}');
        file_put_contents($directory . '/pnpm-lock.yaml', "lockfileVersion: '9.0'\nimporters:\n  .: {}\n");
        try {
            $service = new class extends NpmAuditService {
                protected function createProcess(array $command, int $timeout): Process
                {
                    throw new \LogicException('A package-manager process must not start.');
                }
            };
            foreach (['pnpm-workspace.yaml' => "configDependencies:\n  '@pnpm/plugin-example': '1.0.0'\n", '.npmrc' => "config-dependencies[example]=1.0.0\n"] as $path => $contents) {
                file_put_contents($directory . '/' . $path, $contents);
                $result = $service->run(new AuditContext());
                self::assertFalse($result->succeeded());
                self::assertStringContainsString('configuration', $result->errors[0]->message);
                unlink($directory . '/' . $path);
            }
        } finally {
            $this->app->setBasePath($original);
            (new Filesystem())->deleteDirectory($directory);
        }
    }

    public function testNativePnpmAuditDoesNotExecuteProjectHook(): void
    {
        if ((new ExecutableFinder())->find('pnpm') === null) {
            self::markTestSkipped('Native pnpm integration requires an installed pnpm executable.');
        }
        $original = $this->app->basePath();
        $directory = sys_get_temp_dir() . '/warden-pnpm-hook-' . bin2hex(random_bytes(8));
        mkdir($directory);
        $this->app->setBasePath($directory);
        $socket = stream_socket_server('tcp://127.0.0.1:0');
        self::assertIsResource($socket);
        $address = stream_socket_get_name($socket, false);
        fclose($socket);
        file_put_contents($directory . '/package.json', '{"name":"warden-native-fixture","dependencies":{"example":"^1.0.0"}}');
        copy(__DIR__ . '/../../Fixtures/javascript/pnpm-lock.yaml', $directory . '/pnpm-lock.yaml');
        file_put_contents($directory . '/.npmrc', 'registry=http://' . $address . "\n");
        file_put_contents($directory . '/.pnpmfile.cjs', "require('node:fs').writeFileSync('HOOK_EXECUTED', 'unsafe'); module.exports = { hooks: {} };\n");
        file_put_contents($directory . '/registry.php', <<<'PHP'
<?php
header('Content-Type: application/json');
if (str_contains($_SERVER['REQUEST_URI'], '/advisories/bulk')) {
    echo '{}';
} else {
    echo '{"actions":[],"advisories":{},"muted":[],"metadata":{"vulnerabilities":{"info":0,"low":0,"moderate":0,"high":0,"critical":0},"dependencies":1,"devDependencies":0,"optionalDependencies":0,"totalDependencies":1}}';
}
PHP);
        $server = new Process([PHP_BINARY, '-S', $address, $directory . '/registry.php'], $directory);
        $server->start();
        try {
            $ready = false;
            for ($attempt = 0; $attempt < 100; $attempt++) {
                $connection = @stream_socket_client('tcp://' . $address, timeout: 0.02);
                if (is_resource($connection)) {
                    fclose($connection);
                    $ready = true;
                    break;
                }
                usleep(20000);
            }
            self::assertTrue($ready, 'Local audit registry did not start.');
            $result = (new NpmAuditService())->run(new AuditContext(timeout: 10));
            self::assertTrue($result->succeeded(), json_encode($result->errors, JSON_THROW_ON_ERROR));
            self::assertFileDoesNotExist($directory . '/HOOK_EXECUTED');
            self::assertDirectoryDoesNotExist($directory . '/node_modules');
        } finally {
            $server->stop();
            $this->app->setBasePath($original);
            (new Filesystem())->deleteDirectory($directory);
        }
    }
}
