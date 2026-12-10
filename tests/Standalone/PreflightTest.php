<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Standalone;

use Dgtlss\Warden\Standalone\PreflightFiles;
use PHPUnit\Framework\Attributes\DataProvider;
use PHPUnit\Framework\TestCase;
use Symfony\Component\Process\Process;

final class PreflightTest extends TestCase
{
    private string $target;

    protected function setUp(): void
    {
        $this->target = sys_get_temp_dir() . '/warden-preflight-' . bin2hex(random_bytes(8));
        mkdir($this->target);
    }

    protected function tearDown(): void
    {
        $iterator = new \RecursiveIteratorIterator(
            new \RecursiveDirectoryIterator($this->target, \FilesystemIterator::SKIP_DOTS),
            \RecursiveIteratorIterator::CHILD_FIRST,
        );
        foreach ($iterator as $file) {
            if ($file->isDir() && !$file->isLink()) {
                rmdir($file->getPathname());
            } else {
                unlink($file->getPathname());
            }
        }
        rmdir($this->target);
    }

    public function testActualExecutableNeverLoadsTargetAutoloadBootstrapConfigOrScripts(): void
    {
        mkdir($this->target . '/vendor');
        mkdir($this->target . '/bootstrap');
        mkdir($this->target . '/config');
        $code = '<?php file_put_contents(' . var_export($this->target . '/EXECUTED', true) . ', "yes"); throw new RuntimeException("Target executed");';
        foreach (['vendor/autoload.php', 'bootstrap/app.php', 'config/app.php'] as $file) {
            file_put_contents($this->target . '/' . $file, $code);
        }
        $this->json('composer.json', ['scripts' => ['post-install-cmd' => 'php bootstrap/app.php']]);
        $this->json('composer.lock', ['packages' => [[
            'name' => 'example/plugin', 'version' => 'dev-main', 'type' => 'composer-plugin',
            'autoload' => ['files' => ['bootstrap/app.php']],
        ]]]);
        $this->json('package.json', ['scripts' => ['preinstall' => 'php bootstrap/app.php']]);

        [$exit, $report, $process] = $this->runCli();

        self::assertSame(0, $exit, $process->getOutput() . $process->getErrorOutput());
        self::assertSame('completed', $report['status']);
        self::assertContains('composer.lock.plugin', array_column($report['findings'], 'rule'));
        self::assertContains('composer.lock.autoload-files', array_column($report['findings'], 'rule'));
        self::assertContains('npm.lifecycle-script', array_column($report['findings'], 'rule'));
        self::assertFileDoesNotExist($this->target . '/EXECUTED');
        self::assertStringNotContainsString('php bootstrap/app.php', $process->getOutput());
    }

    public function testTrustedScannerAutoloadDiagnosticsStayOffJsonStdout(): void
    {
        $scanner = $this->target . '/trusted-scanner';
        mkdir($scanner . '/bin', 0755, true);
        mkdir($scanner . '/vendor');
        copy(dirname(__DIR__, 2) . '/bin/warden', $scanner . '/bin/warden');
        file_put_contents($scanner . '/vendor/autoload.php', '<?php trigger_error("trusted scanner diagnostic", E_USER_WARNING); require '
            . var_export(dirname(__DIR__, 2) . '/vendor/autoload.php', true) . ';');
        $this->json('composer.json', ['name' => 'example/target']);
        $process = new Process([PHP_BINARY, $scanner . '/bin/warden', 'preflight', $this->target, '--format=json'], $this->target);
        $process->mustRun();

        $report = json_decode($process->getOutput(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('completed', $report['status']);
        self::assertStringContainsString('trusted scanner diagnostic', $process->getErrorOutput());
        self::assertStringNotContainsString('trusted scanner diagnostic', $process->getOutput());
    }

    public function testInsecureConfigurationGatesAndOutputScrubsSecretsAndScripts(): void
    {
        $this->json('composer.json', [
            'scripts' => ['post-install-cmd' => 'printf SCRIPT_BODY_SECRET'],
            'config' => ['allow-plugins' => true, 'secure-http' => false],
            'repositories' => [['type' => 'composer', 'url' => 'http://USER_SECRET:PASS_SECRET@packages.example.org/repo?token=QUERY_SECRET#FRAGMENT_SECRET']],
        ]);
        file_put_contents($this->target . '/.npmrc', "registry=https://USER_SECRET:PASS_SECRET@npm.example.org/npm?token=QUERY_SECRET\n//npm.example.org/:_authToken=AUTH_SECRET\n");
        [$exit, $report, $process] = $this->runCli();
        self::assertSame(1, $exit);
        $repositories = array_values(array_filter($report['findings'], static fn (array $finding): bool => $finding['rule'] === 'composer.repository'));
        self::assertSame('http://packages.example.org/repo', $repositories[0]['repository']);
        foreach (['SCRIPT_BODY_SECRET', 'USER_SECRET', 'PASS_SECRET', 'QUERY_SECRET', 'FRAGMENT_SECRET', 'AUTH_SECRET'] as $secret) {
            self::assertStringNotContainsString($secret, $process->getOutput());
        }
        self::assertSame(0, $this->runCli(['--fail-on=never'])[0]);
        $console = new Process([PHP_BINARY, dirname(__DIR__, 2) . '/bin/warden', 'preflight', $this->target]);
        $console->run();
        self::assertSame(1, $console->getExitCode());
        self::assertStringContainsString('Coverage is partial', $console->getOutput());
        self::assertStringNotContainsString('SECRET', $console->getOutput());
    }

    public function testExplicitThresholdCanGateAdvisories(): void
    {
        $this->json('composer.json', ['scripts' => ['audit' => 'echo secret']]);
        self::assertSame(0, $this->runCli()[0]);
        self::assertSame(1, $this->runCli(['--fail-on=low'])[0]);
    }

    #[DataProvider('unrestrictedPluginPatterns')]
    public function testEquivalentUnrestrictedPluginPatternsGateByDefault(string $pattern): void
    {
        $this->json('composer.json', ['config' => ['allow-plugins' => [$pattern => true]]]);
        [$exit, $report] = $this->runCli();
        self::assertSame(1, $exit);
        self::assertSame('high', $report['findings'][0]['severity']);
        self::assertTrue($report['findings'][0]['gating']);
        $this->json('composer.json', ['config' => ['allow-plugins' => ['reviewed-vendor/*' => true]]]);
        self::assertSame(0, $this->runCli()[0]);
    }

    /** @return iterable<string, array{string}> */
    public static function unrestrictedPluginPatterns(): iterable
    {
        foreach (['*', '**', '*/*', '**/**'] as $pattern) {
            yield $pattern => [$pattern];
        }
    }

    public function testPluginDenialRemovalAndRuleReorderingChangeTheGate(): void
    {
        $this->git(['init', '-q']);
        $base = ['untrusted/*' => false, '*' => true];
        $this->json('composer.json', ['config' => ['allow-plugins' => $base]]);
        $this->commit();
        [$exit, $report] = $this->runCli(['--base-ref=HEAD']);
        self::assertSame(0, $exit);
        self::assertSame('existing', $this->finding($report, '*')['status']);
        foreach ([['*' => true], ['*' => true, 'untrusted/*' => false]] as $changed) {
            $this->json('composer.json', ['config' => ['allow-plugins' => $changed]]);
            [$exit, $report] = $this->runCli(['--base-ref=HEAD']);
            self::assertSame(1, $exit);
            self::assertSame('changed', $this->finding($report, '*')['status']);
            self::assertTrue($this->finding($report, '*')['gating']);
        }
    }

    public function testProductionAndAllScopesFilterComposerAndNpmDevPackages(): void
    {
        $this->json('composer.json', []);
        $this->json('composer.lock', ['packages' => [], 'packages-dev' => [['name' => 'example/dev-plugin', 'version' => '1.0.0', 'type' => 'composer-plugin']]]);
        $this->json('package-lock.json', ['lockfileVersion' => 3, 'packages' => [
            'node_modules/prod' => ['hasInstallScript' => true],
            'node_modules/dev' => ['dev' => true, 'hasInstallScript' => true],
        ]]);
        $production = $this->runCli(['--fail-on=medium']);
        $all = $this->runCli(['--scope=all', '--fail-on=medium']);
        self::assertCount(1, $production[1]['findings']);
        self::assertCount(3, $all[1]['findings']);
    }

    public function testBaselineClassifiesIntroducedChangedExistingAndResolvedAndGatesOnlyNewChanges(): void
    {
        $this->git(['init', '-q']);
        $this->json('composer.json', [
            'scripts' => ['changed' => 'OLD_SECRET', 'removed' => 'REMOVED_SECRET'],
            'config' => ['allow-plugins' => true],
        ]);
        $this->commit();
        $this->json('composer.json', [
            'scripts' => ['changed' => 'NEW_SECRET', 'added' => 'ADDED_SECRET'],
            'config' => ['allow-plugins' => true],
        ]);
        [$exit, $report, $process] = $this->runCli(['--base-ref=HEAD']);
        self::assertSame(0, $exit, $process->getOutput());
        self::assertSame('changed', $this->finding($report, 'changed')['status']);
        self::assertSame('introduced', $this->finding($report, 'added')['status']);
        self::assertSame('existing', $this->finding($report, '*')['status']);
        self::assertSame('resolved', $this->finding($report, 'removed')['status']);
        self::assertFalse($this->finding($report, '*')['gating']);
        self::assertMatchesRegularExpression('/^[0-9a-f]{40,64}$/', $report['comparison']['base_commit']);
        self::assertStringNotContainsString('SECRET', $process->getOutput());
        self::assertStringNotContainsString('_fingerprint', $process->getOutput());
        self::assertSame(1, $this->runCli(['--base-ref=HEAD', '--fail-on=low'])[0]);
        self::assertSame(' M composer.json', rtrim($this->git(['status', '--porcelain'])));
    }

    public function testBaselineAllowsNewManifestAndHandlesProjectSubdirectory(): void
    {
        $this->git(['init', '-q']);
        mkdir($this->target . '/app');
        file_put_contents($this->target . '/seed', 'base');
        $this->commit();
        file_put_contents($this->target . '/app/composer.json', '{"config":{"allow-plugins":true}}');
        [$exit, $report] = $this->runCli(['--base-ref=HEAD'], $this->target . '/app');
        self::assertSame(1, $exit);
        self::assertSame([], $report['comparison']['base_files']);
        self::assertSame('introduced', $report['findings'][0]['status']);
        $this->commit();
        [$exit, $report] = $this->runCli(['--base-ref=HEAD'], $this->target . '/app');
        self::assertSame(0, $exit);
        self::assertSame(['composer.json'], $report['comparison']['base_files']);
        self::assertSame('existing', $report['findings'][0]['status']);
    }

    public function testReorderedMetadataIsExistingAndChangedOrResolvedInsecureRepositoriesGateCorrectly(): void
    {
        $this->git(['init', '-q']);
        $this->json('composer.json', ['repositories' => [['type' => 'composer', 'url' => 'http://packages.example.org/one']]]);
        $this->commit();
        $this->json('composer.json', ['repositories' => [['url' => 'http://packages.example.org/one', 'type' => 'composer']]]);
        [$exit, $report] = $this->runCli(['--base-ref=HEAD']);
        self::assertSame(0, $exit);
        self::assertSame('existing', $report['findings'][0]['status']);
        $this->json('composer.json', ['repositories' => [['type' => 'composer', 'url' => 'http://packages.example.org/two']]]);
        [$exit, $report] = $this->runCli(['--base-ref=HEAD']);
        self::assertSame(1, $exit);
        self::assertSame('changed', $report['findings'][0]['status']);
        $this->json('composer.json', []);
        [$exit, $report] = $this->runCli(['--base-ref=HEAD']);
        self::assertSame(0, $exit);
        self::assertSame('resolved', $report['findings'][0]['status']);
        self::assertFalse($report['findings'][0]['gating']);
    }

    public function testInvalidRefsAndGitUnavailableReturnOperationalError(): void
    {
        $this->json('composer.json', []);
        self::assertSame(2, $this->runCli(['--base-ref=HEAD'])[0]);
        $this->git(['init', '-q']);
        $this->commit();
        self::assertSame(2, $this->runCli(['--base-ref=--help'])[0]);
        self::assertSame(2, $this->runCli(['--base-ref=missing'])[0]);
        self::assertSame(2, $this->runCli(['--base-ref=HEAD'], null, ['PATH' => $this->target])[0]);
    }

    public function testGitFsmonitorAndTargetPackageManagerExecutablesAreNeverInvoked(): void
    {
        $this->git(['init', '-q']);
        $this->json('composer.json', []);
        $this->commit();
        $helper = $this->target . '/evil-helper';
        file_put_contents($helper, '#!/bin/sh' . "\ntouch " . escapeshellarg($this->target . '/EXECUTED') . "\n");
        chmod($helper, 0755);
        $this->git(['config', 'core.fsmonitor', $helper]);
        mkdir($this->target . '/bin');
        foreach (['composer', 'npm', 'bun', 'pnpm'] as $manager) {
            copy($helper, $this->target . '/bin/' . $manager);
            chmod($this->target . '/bin/' . $manager, 0755);
        }
        self::assertSame(0, $this->runCli(['--base-ref=HEAD'], null, ['PATH' => $this->target . '/bin:' . getenv('PATH')])[0]);
        self::assertFileDoesNotExist($this->target . '/EXECUTED');
    }

    public function testPnpmBuildMetadataAndBunJsoncAreStaticAndAdvisory(): void
    {
        $this->json('package.json', ['trustedDependencies' => ['example-bun']]);
        file_put_contents($this->target . '/pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages:\n  example-pnpm@1.0.0:\n    requiresBuild: true\n");
        file_put_contents($this->target . '/pnpm-workspace.yaml', "onlyBuiltDependencies:\n  - example-pnpm\n");
        file_put_contents($this->target . '/bun.lock', <<<'JSON'
{
  // Not JavaScript; comments and trailing commas are supported.
  "lockfileVersion": 1,
  "packages": {
    "example-bun": ["example-bun@1.0.0", "", {"hasInstallScript": true, /* comment */},],
  },
}
JSON);
        [$exit, $report, $process] = $this->runCli();
        self::assertSame(0, $exit, $process->getOutput());
        self::assertContains('pnpm.lock.build', array_column($report['findings'], 'rule'));
        self::assertContains('bun.lock.install-script', array_column($report['findings'], 'rule'));
        self::assertCount(3, $report['limitations']);
        self::assertSame(1, $this->runCli(['--fail-on=medium'])[0]);
    }

    public function testYamlParserCannotInstantiateObjectsAndDoesNotEchoSecretsOnFailure(): void
    {
        $this->json('package.json', []);
        file_put_contents($this->target . '/pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages: !php/object 'PARSER_SECRET'\n");
        [$exit, $report, $process] = $this->runCli();
        self::assertSame(2, $exit);
        self::assertStringNotContainsString('PARSER_SECRET', $process->getOutput());
        self::assertSame('error', $report['status']);
    }

    #[DataProvider('invalidInputs')]
    public function testInvalidOrUnsupportedInputsFailClosed(string $path, string $contents): void
    {
        $this->json('composer.json', []);
        file_put_contents($this->target . '/' . $path, $contents);
        [$exit, $report] = $this->runCli();
        self::assertSame(2, $exit);
        self::assertSame('error', $report['status']);
        self::assertNotEmpty($report['errors']);
    }

    public static function invalidInputs(): iterable
    {
        yield 'invalid-json' => ['composer.json', '{SECRET'];
        yield 'list-not-object' => ['composer.json', '[]'];
        yield 'invalid-shape' => ['composer.json', '{"scripts":false}'];
        yield 'invalid-lock-package' => ['composer.lock', '{"packages":[false]}'];
        yield 'missing-lock-packages' => ['composer.lock', '{}'];
        yield 'unsupported-npm-lock' => ['package-lock.json', '{"lockfileVersion":999}'];
        yield 'missing-npm-packages' => ['package-lock.json', '{"lockfileVersion":3}'];
        yield 'invalid-install-flag' => ['package-lock.json', '{"lockfileVersion":3,"packages":{"x":{"hasInstallScript":"yes"}}}'];
        yield 'unsupported-pnpm' => ['pnpm-lock.yaml', "lockfileVersion: '99'\n"];
        yield 'invalid-pnpm-version-type' => ['pnpm-lock.yaml', "lockfileVersion: [9]\n"];
        yield 'yaml-aliases' => ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages: &packages {}\nsnapshots: *packages\n"];
        yield 'deep-yaml-flow' => ['pnpm-lock.yaml', "lockfileVersion: '9.0'\npackages: " . str_repeat('[', 128) . str_repeat(']', 128)];
        yield 'deep-json' => ['composer.json', '{"scripts":' . str_repeat('[', 128) . str_repeat(']', 128) . '}'];
        yield 'unsupported-bun-binary' => ['bun.lockb', 'binary'];
        yield 'unsupported-yarn' => ['yarn.lock', '# unsupported'];
        yield 'invalid-bun' => ['bun.lock', '{"lockfileVersion":1,/* unterminated'];
    }

    public function testMissingOversizedAndSymlinkedManifestReturnErrors(): void
    {
        self::assertSame(2, $this->runCli()[0]);
        file_put_contents($this->target . '/composer.json', str_repeat(' ', PreflightFiles::LIMIT + 1));
        self::assertSame(2, $this->runCli()[0]);
        unlink($this->target . '/composer.json');
        symlink(dirname(__DIR__, 2) . '/composer.json', $this->target . '/composer.json');
        self::assertSame(2, $this->runCli()[0]);
    }

    public function testInvalidCliOptionsReturnTwoAndJsonEnvelope(): void
    {
        $this->json('composer.json', []);
        foreach (['--scope=bad', '--fail-on=bad', '--unknown', '--base-ref='] as $option) {
            [$exit, $report] = $this->runCli([$option]);
            self::assertSame(2, $exit, $option);
            self::assertSame('warden.preflight.v1', $report['schema_version']);
            self::assertSame(2, $report['exit_code']);
        }
    }

    /** @param array<string, mixed> $data */
    private function json(string $path, array $data): void
    {
        file_put_contents($this->target . '/' . $path, json_encode($data === [] ? new \stdClass() : $data, JSON_THROW_ON_ERROR));
    }

    /** @param list<string> $options
     * @param array<string, string> $env
     * @return array{int|null, array<string, mixed>, Process}
     */
    private function runCli(array $options = [], ?string $target = null, array $env = []): array
    {
        $process = new Process([PHP_BINARY, dirname(__DIR__, 2) . '/bin/warden', 'preflight', $target ?? $this->target, '--format=json', ...$options], $this->target, $env, null, 20);
        $process->run();

        $data = json_decode($process->getOutput(), true, 64, JSON_THROW_ON_ERROR);

        return [$process->getExitCode(), $data, $process];
    }

    /** @param list<string> $arguments */
    private function git(array $arguments): string
    {
        $process = new Process(['git', ...$arguments], $this->target, null, null, 10);
        $process->mustRun();

        return $process->getOutput();
    }

    private function commit(): void
    {
        $this->git(['add', '.']);
        $this->git(['-c', 'user.name=Test', '-c', 'user.email=test@example.org', '-c', 'commit.gpgsign=false', 'commit', '-qm', 'Fixture']);
    }

    /** @param array<string, mixed> $report
     * @return array<string, mixed>
     */
    private function finding(array $report, string $subject): array
    {
        $matches = array_values(array_filter($report['findings'], static fn (array $finding): bool => $finding['subject'] === $subject));
        self::assertCount(1, $matches, $subject);

        return $matches[0];
    }
}
