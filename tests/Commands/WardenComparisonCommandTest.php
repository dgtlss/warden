<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Commands;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Reporters\JsonReporter;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Support\Facades\Artisan;
use Mockery\MockInterface;

final class WardenComparisonCommandTest extends TestCase
{
    private string $baseReport;

    private string $comparison;

    protected function setUp(): void
    {
        parent::setUp();
        $this->baseReport = tempnam(sys_get_temp_dir(), 'warden-base-');
        $this->comparison = tempnam(sys_get_temp_dir(), 'warden-delta-');
    }

    protected function tearDown(): void
    {
        foreach ([$this->baseReport, $this->comparison] as $file) {
            if (is_file($file)) {
                unlink($file);
            }
        }

        parent::tearDown();
    }

    public function testNewOnlyGateKeepsExistingFindingsInFullReport(): void
    {
        $finding = new Finding('test.high', 'test', 'Existing finding', Severity::High, 'Description');
        $auditReport = new AuditReport(new AuditContext(), [AuditResult::complete('test', [$finding])]);
        file_put_contents($this->baseReport, (new JsonReporter())->format($auditReport));
        $this->bindReport($auditReport);

        $exit = Artisan::call('warden:audit', $this->comparisonOptions());

        self::assertSame(0, $exit);
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame(1, $report['summary']['total']);
        self::assertTrue($report['findings'][0]['blocking']);
        self::assertSame(0, $report['gate']['exit_code']);
        $comparison = json_decode(file_get_contents($this->comparison), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame(['introduced' => 0, 'existing' => 1, 'resolved' => 0], $comparison['summary']);
    }

    public function testIntroducedFindingFailsAndResolvedFindingRemainsInComparison(): void
    {
        $old = new Finding('test.old', 'test', 'Resolved finding', Severity::High, 'Description');
        $new = new Finding('test.new', 'test', 'Introduced finding', Severity::High, 'Description');
        file_put_contents($this->baseReport, (new JsonReporter())->format(new AuditReport(new AuditContext(), [AuditResult::complete('test', [$old])])));
        $this->bindReport(new AuditReport(new AuditContext(), [AuditResult::complete('test', [$new])]));

        self::assertSame(1, Artisan::call('warden:audit', $this->comparisonOptions()));
        $comparison = json_decode(file_get_contents($this->comparison), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('test.old', $comparison['resolved'][0]['id']);
        self::assertSame('test.new', $comparison['introduced'][0]['id']);
    }

    public function testIncompleteBaseIsRejectedBeforeScanning(): void
    {
        file_put_contents($this->baseReport, (new JsonReporter())->format(new AuditReport(new AuditContext(), [AuditResult::failed('test', 'offline', 'Unavailable')])));
        $this->mock(AuditRunner::class, static function (MockInterface $mock): void {
            $mock->shouldNotReceive('run');
        });

        self::assertSame(2, Artisan::call('warden:audit', $this->comparisonOptions()));
        self::assertStringContainsString('Incomplete audit reports', Artisan::output());
    }

    public function testIncompleteCurrentReportCannotHideErrors(): void
    {
        file_put_contents($this->baseReport, (new JsonReporter())->format(new AuditReport(new AuditContext(), [AuditResult::complete('test')])));
        $this->bindReport(new AuditReport(new AuditContext(), [AuditResult::failed('test', 'offline', 'Unavailable')]));

        self::assertSame(2, Artisan::call('warden:audit', [...$this->comparisonOptions(), '--fail-on' => 'never']));
        $report = json_decode(Artisan::output(), true, flags: JSON_THROW_ON_ERROR);
        self::assertSame('failed', $report['run']['status']);
        self::assertContains('comparison_failed', array_column($report['errors'], 'code'));
        self::assertSame('failed', json_decode(file_get_contents($this->comparison), true, flags: JSON_THROW_ON_ERROR)['status']);
    }

    public function testComparisonCannotOverwriteItsInput(): void
    {
        file_put_contents($this->baseReport, 'sentinel');
        $this->mock(AuditRunner::class, static function (MockInterface $mock): void {
            $mock->shouldNotReceive('run');
        });

        self::assertSame(2, Artisan::call('warden:audit', [...$this->comparisonOptions(), '--comparison-output' => $this->baseReport]));
        self::assertSame('sentinel', file_get_contents($this->baseReport));
    }

    public function testOnlyNewRequiresAComparison(): void
    {
        $this->mock(AuditRunner::class, static function (MockInterface $mock): void {
            $mock->shouldNotReceive('run');
        });

        self::assertSame(2, Artisan::call('warden:audit', ['--only-new' => true, '--format' => 'json']));
        self::assertStringContainsString('require --compare-to', Artisan::output());
    }

    /** @return array<string, string|bool> */
    private function comparisonOptions(): array
    {
        return ['--format' => 'json-v2.1', '--compare-to' => $this->baseReport, '--only-new' => true, '--comparison-output' => $this->comparison];
    }

    private function bindReport(AuditReport $report): void
    {
        $this->mock(AuditRunner::class, static function (MockInterface $mock) use ($report): void {
            $mock->shouldReceive('run')->once()->andReturn($report);
        });
    }
}
