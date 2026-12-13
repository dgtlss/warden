<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Commands;

use Dgtlss\Warden\Enums\ReportFormat;
use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Reporters\JsonReporter;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Services\ReportRedactor;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Filesystem\Filesystem;
use Illuminate\Support\Facades\Artisan;

final class ReportSharingTest extends TestCase
{
    private string $directory;

    protected function setUp(): void
    {
        parent::setUp();
        $this->directory = sys_get_temp_dir() . '/warden-share-' . bin2hex(random_bytes(8));
        mkdir($this->directory);
    }

    protected function tearDown(): void
    {
        (new Filesystem())->deleteDirectory($this->directory);
        parent::tearDown();
    }

    public function testEveryDestinationWithholdsEvidenceAndErrorsWithoutChangingTheGate(): void
    {
        $secret = 'private-project-canary';
        $finding = new Finding("custom.$secret", $secret, $secret, Severity::High, $secret, $secret, $secret,
            "https://example.org/$secret", "app/$secret.php", 37, metadata: ['note' => $secret], identity: $secret);
        $ignored = new Finding('source.php.debug-call', 'source', $secret, Severity::Low, $secret, path: "$secret.php");
        $audit = new AuditResult($secret, [$finding, $ignored], [new AuditError($secret, $secret, $secret)]);
        $report = new AuditReport(new AuditContext(), [$audit], configurationErrors: [new AuditError($secret, $secret, $secret)]);
        config(['warden.ignore_findings' => [['id' => $ignored->id, 'reason' => 'Review', 'expires_at' => '2099-01-01']]]);
        $this->mock(AuditRunner::class)->shouldReceive('run')->once()->andReturn($report);
        $reports = [];
        foreach (ReportFormat::cases() as $format) {
            $reports[] = $format->value . ':' . $this->directory . '/' . $format->value;
        }
        self::assertSame(2, Artisan::call('warden:audit', ['--redact' => true, '--report' => $reports]));
        self::assertStringNotContainsString($secret, Artisan::output());
        foreach (ReportFormat::cases() as $format) {
            $contents = file_get_contents($this->directory . '/' . $format->value);
            self::assertNotEmpty($contents);
            self::assertStringNotContainsString($secret, $contents, $format->value);
            self::assertStringNotContainsString($finding->fingerprint(), $contents);
            self::assertStringNotContainsString($ignored->fingerprint(), $contents);
        }
        $json = json_decode(file_get_contents($this->directory . '/json'), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('warden.redacted.v1', $json['schema_version']);
        self::assertSame(1, $json['summary']['ignored']);
        self::assertSame(2, $json['summary']['errors']);
        self::assertSame(2, $json['gate']['exit_code']);
        self::assertArrayNotHasKey('fingerprint', $json['findings'][0]);
        self::assertStringNotContainsString('data-hash=', file_get_contents($this->directory . '/html'));
        self::assertStringContainsString('Scan incomplete', file_get_contents($this->directory . '/markdown'));
        self::assertSame($secret, $report->findings()[0]->title);
    }

    public function testMarkdownAndRedactedComparisonCountChangesSeparatelyFromGateFailures(): void
    {
        $old = new Finding('custom.old', 'test', 'Private', Severity::High, 'Private');
        $existing = new Finding('custom.keep', 'test', 'Private', Severity::High, 'Private');
        $new = new Finding('custom.new', 'test', '@private-team', Severity::High, 'Private');
        $advice = new Finding('custom.tip', 'test', 'Private', Severity::Low, 'Private', blocking: false);
        $base = new AuditReport(new AuditContext(), [AuditResult::complete('test', [$old, $existing])]);
        $head = new AuditReport(new AuditContext(), [AuditResult::complete('test', [$existing, $new, $advice])]);
        $baseFile = $this->directory . '/base.json';
        $delta = $this->directory . '/comparison.json';
        file_put_contents($baseFile, (new JsonReporter())->format($base));
        $this->mock(AuditRunner::class)->shouldReceive('run')->times(3)->andReturn($head);
        $options = ['--format' => 'markdown', '--compare-to' => $baseFile, '--only-new' => true, '--comparison-version' => '2'];
        self::assertSame(1, Artisan::call('warden:audit', $options));
        $summary = Artisan::output();
        self::assertStringContainsString('| 1 | 1 | 1 | 1 |', $summary);
        self::assertStringContainsString('1 finding meets the gate criteria', $summary);
        self::assertStringNotContainsString('@private-team', $summary);
        self::assertSame(1, Artisan::call('warden:audit', $options + [
            '--redact' => true, '--comparison-output' => $delta, '--report' => ['html:' . $this->directory . '/share.html'],
        ]));
        self::assertSame($summary, Artisan::output());
        self::assertSame(1, substr_count(file_get_contents($this->directory . '/share.html'), 'data-fails="1"'));
        $contents = file_get_contents($delta);
        self::assertStringNotContainsString('custom.', $contents);
        self::assertStringNotContainsString('Private', $contents);
        self::assertSame(1, json_decode($contents, true)['summary']['resolved']);
        self::assertSame(0, Artisan::call('warden:audit', $options + ['--fail-on' => 'critical']));
        $passed = Artisan::output();
        self::assertStringContainsString('Gate passed', $passed);
        self::assertStringContainsString('0 findings meet the gate criteria', $passed);
    }

    public function testDirectSerializationAndComparisonExtensionsStayRedacted(): void
    {
        $finding = new Finding('custom.private', 'test', 'Private', Severity::High, 'Private');
        $report = new AuditReport(new AuditContext(), [AuditResult::complete('test', [$finding])]);
        $redactor = new ReportRedactor();
        $safe = $redactor->report($report);
        $data = json_decode(json_encode($safe, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('warden.redacted.v1', $data['schema_version']);
        self::assertArrayNotHasKey('fingerprint', $data['findings'][0]);
        $comparison = $redactor->comparison([
            'status' => 'completed',
            'introduced' => [$finding->jsonSerialize()],
            'existing' => [],
            'resolved' => [],
            'summary' => ['project' => 'Private'],
            'gate' => ['details' => 'Private'],
        ], $safe);
        self::assertSame(['introduced' => 1, 'existing' => 0, 'resolved' => 0], $comparison['summary']);
        self::assertSame(1, $comparison['gate']['exit_code']);
        self::assertStringNotContainsString('Private', json_encode($comparison, JSON_THROW_ON_ERROR));
    }

    public function testInvalidInputsAreRedactedBeforeScanningOrSendingNotifications(): void
    {
        $this->mock(AuditRunner::class)->shouldNotReceive('run');
        self::assertSame(2, Artisan::call('warden:audit --redact --format=json --profile=private-project'));
        self::assertStringNotContainsString('private-project', Artisan::output());
        self::assertSame(2, Artisan::call('warden:audit --redact --notify'));
        self::assertSame(2, Artisan::call('warden:audit --redact --notify-on-finding'));
    }
}
