<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Services;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Reporters\JsonReporter;
use Dgtlss\Warden\Services\ReportComparisonService;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use InvalidArgumentException;
use PHPUnit\Framework\TestCase;

final class ReportComparisonServiceTest extends TestCase
{
    public function testSuppressedFindingsAreNotResolvedAndV2PreservesGateDecisions(): void
    {
        $service = new ReportComparisonService();
        $ignored = $this->finding('ignored');
        $active = $this->finding('active');
        $before = $this->data(new AuditReport(new AuditContext(), [
            AuditResult::complete('test', [$active, $this->finding('same', Severity::Low)]),
        ], [$ignored]));
        $after = new AuditReport(new AuditContext(), [
            AuditResult::complete('test', [$ignored, $this->finding('same', Severity::High)]),
        ], [$active]);
        $legacy = $service->compare($before, $after);
        self::assertSame(0, $legacy['summary']['resolved']);
        self::assertSame(2, $legacy['summary']['introduced']);
        $result = $service->compare($before, $after, true);
        self::assertSame(['introduced' => 0, 'existing' => 0, 'resolved' => 0, 'suppressed' => 1, 'reactivated' => 1, 'escalated' => 1], $result['summary']);
        $gated = $service->applyGate($after, $result);
        self::assertCount(2, $gated->introducedFindings);
        self::assertSame(1, $gated->exitCode());
        $schema = json_decode(file_get_contents(dirname(__DIR__, 2).'/resources/schemas/warden-comparison-2.0.0.json'));
        self::assertTrue((new \Opis\JsonSchema\Validator())->validate(json_decode(json_encode($result)), $schema)->isValid());
    }

    public function testContinuingIgnoredOccurrenceDoesNotMaskAResolutionOrNewFinding(): void
    {
        $service = new ReportComparisonService();
        $finding = $this->finding('duplicate');
        $both = new AuditReport(new AuditContext(), [AuditResult::complete('test', [$finding])], [$finding]);
        $ignored = new AuditReport(new AuditContext(), [AuditResult::complete('test')], [$finding]);
        $removed = $service->compare($this->data($both), $ignored, true);
        self::assertSame(1, $removed['summary']['resolved']);
        self::assertSame(0, $removed['summary']['suppressed']);
        $added = $service->compare($this->data($ignored), $both, true);
        self::assertSame(1, $added['summary']['introduced']);
        self::assertSame(0, $added['summary']['reactivated']);
    }

    public function testTrendsAgreeWithComparisonsAndRestartAgeOnReactivation(): void
    {
        $service = new ReportComparisonService();
        $item = $this->finding('example', Severity::Low);
        $snapshots = [
            [[$item], []], [[$item], []], [[], [$item]], [[$item], []],
            [[$this->finding('example', Severity::High)], []],
        ];
        $reports = [];
        foreach ($snapshots as $index => [$active, $ignored]) {
            $report = new AuditReport(new AuditContext(), [AuditResult::complete('test', $active)], $ignored);
            $reports[] = [...$this->data($report), 'time' => \Carbon\CarbonImmutable::parse('2026-01-01')->addDays($index)];
        }
        $rows = (new \Dgtlss\Warden\Services\ReportHistory($service))->trends($reports);
        self::assertSame([0, 1, 0, 0, 1], array_column($rows, 'oldest_days'));
        self::assertSame(1, $rows[1]['age_days'][$item->fingerprint()]);
        self::assertSame(1, $rows[2]['suppressed']);
        self::assertSame(0, $rows[2]['resolved']);
        self::assertSame(1, $rows[3]['reactivated']);
        self::assertSame(-1, $rows[3]['ignored_delta']);
        self::assertSame(0, $rows[3]['new']);
        self::assertSame(1, $rows[4]['escalated']);
    }

    public function testComparisonRetainsIntroducedExistingAndResolvedFindings(): void
    {
        $existing = $this->finding('existing');
        $resolved = $this->finding('resolved');
        $introduced = $this->finding('introduced');
        $base = $this->data($this->report([$existing, $resolved]));
        $current = $this->report([$existing, $introduced]);

        $comparison = (new ReportComparisonService())->compare($base, $current);

        self::assertSame(['introduced' => 1, 'existing' => 1, 'resolved' => 1], $comparison['summary']);
        self::assertSame('introduced', $comparison['introduced'][0]['id']);
        self::assertSame('resolved', $comparison['resolved'][0]['id']);
        $schema = json_decode(file_get_contents(dirname(__DIR__, 2) . '/resources/schemas/warden-comparison-1.0.0.json'), false, flags: JSON_THROW_ON_ERROR);
        self::assertTrue((new \Opis\JsonSchema\Validator())->validate(json_decode(json_encode($comparison, JSON_THROW_ON_ERROR)), $schema)->isValid());
        $gated = (new ReportComparisonService())->applyGate($current, $comparison);
        self::assertFalse($gated->failsGate($existing));
        self::assertTrue($gated->failsGate($introduced));
        self::assertCount(2, $gated->findings());
        self::assertSame(1, $gated->exitCode());
        self::assertSame(0, $this->report([$existing])->withIntroducedFindings([])->exitCode());
    }

    public function testSeverityAndDispositionEscalationsAreIntroduced(): void
    {
        $base = $this->data($this->report([
            $this->finding('severity', Severity::Low),
            $this->finding('blocking')->withBlocking(false),
        ]));

        $comparison = (new ReportComparisonService())->compare($base, $this->report([
            $this->finding('severity', Severity::Critical),
            $this->finding('blocking'),
        ]));

        self::assertSame(2, $comparison['summary']['introduced']);
        self::assertSame(0, $comparison['summary']['resolved']);
    }

    public function testRepeatedFingerprintsAreComparedAsOccurrences(): void
    {
        $finding = $this->finding('repeat');
        $comparison = (new ReportComparisonService())->compare($this->data($this->report([$finding])), $this->report([$finding, $finding]));
        self::assertSame(['introduced' => 1, 'existing' => 1, 'resolved' => 0], $comparison['summary']);
    }

    public function testNewAdvisoryCannotReactivateExistingBlockerWithSameFingerprint(): void
    {
        $blocking = $this->finding('same');
        $advisory = $blocking->withBlocking(false);
        $service = new ReportComparisonService();
        foreach ([[$blocking, $advisory], [$advisory, $blocking]] as $findings) {
            $current = $this->report($findings);
            $comparison = $service->compare($this->data($this->report([$blocking])), $current);
            $gated = $service->applyGate($current, $comparison);
            self::assertSame(0, $gated->exitCode());
            self::assertFalse($gated->failsGate($blocking));
            self::assertFalse($comparison['introduced'][0]['blocking']);
            self::assertSame(['introduced' => 1, 'existing' => 1, 'resolved' => 0], $comparison['summary']);
        }
    }

    public function testNewBlockerStillGatesWhenBaselineContainsOnlyAdvisory(): void
    {
        $blocking = $this->finding('same');
        $advisory = $blocking->withBlocking(false);
        $service = new ReportComparisonService();
        foreach ([[$blocking, $advisory], [$advisory, $blocking]] as $findings) {
            $current = $this->report($findings);
            $comparison = $service->compare($this->data($this->report([$advisory])), $current);
            self::assertSame(1, $service->applyGate($current, $comparison)->exitCode());
            self::assertTrue($comparison['introduced'][0]['blocking']);
        }
    }

    public function testGateKeepsTheIntroducedOccurrenceWithItsOwnEvidence(): void
    {
        $old = $this->finding('same');
        $new = new Finding('same', 'test', 'Another occurrence', Severity::High, 'Different evidence', path: 'app/Test.php', line: 10);
        $current = $this->report([$old, $new]);
        $service = new ReportComparisonService();
        $gated = $service->applyGate($current, $service->compare($this->data($this->report([$old])), $current));
        self::assertFalse($gated->failsGate($old));
        self::assertTrue($gated->failsGate($new));
    }

    public function testIncompleteCurrentReportCannotClaimResolvedFindings(): void
    {
        $this->expectException(InvalidArgumentException::class);
        (new ReportComparisonService())->compare($this->data($this->report([$this->finding('existing')])),
            new AuditReport(new AuditContext(), [AuditResult::failed('test', 'offline', 'Registry unavailable')]));
    }

    public function testDifferentScopesAreRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        (new ReportComparisonService())->compare($this->data($this->report([])),
            new AuditReport(new AuditContext(scope: 'all'), [AuditResult::complete('test')]));
    }

    public function testDifferentAuditCoverageIsRejected(): void
    {
        $this->expectException(InvalidArgumentException::class);
        (new ReportComparisonService())->compare($this->data($this->report([])),
            new AuditReport(new AuditContext(), [AuditResult::complete('source')]));
    }

    public function testDifferentScannerVersionsAreRejected(): void
    {
        $base = $this->data($this->report([]));
        $base['warden_version'] = 'older';
        $this->expectException(InvalidArgumentException::class);
        (new ReportComparisonService())->compare($base, $this->report([]));
    }

    public function testBothPublishedReportSchemasCanBeRead(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'warden-compare-');
        try {
            foreach ([false, true] as $extended) {
                file_put_contents($file, (new JsonReporter($extended))->format($this->report([$this->finding('test')])));
                self::assertCount(1, (new ReportComparisonService())->read($file)['findings']);
            }
        } finally {
            unlink($file);
        }
    }

    public function testMalformedAndIncompleteReportsAreRejected(): void
    {
        $file = tempnam(sys_get_temp_dir(), 'warden-compare-');
        try {
            file_put_contents($file, '{"schema_version":"2.1.0","findings":[]}');
            $this->expectException(InvalidArgumentException::class);
            (new ReportComparisonService())->read($file);
        } finally {
            unlink($file);
        }
    }

    public function testNewOnlyGateCannotHideScanErrorsEvenWithNeverThreshold(): void
    {
        $report = new AuditReport(new AuditContext(), [AuditResult::failed('test', 'offline', 'Unavailable')]);
        self::assertSame(2, $report->withIntroducedFindings([])->withGate('never')->exitCode());
    }

    /** @param list<Finding> $findings */
    private function report(array $findings): AuditReport
    {
        return new AuditReport(new AuditContext(), [AuditResult::complete('test', $findings)]);
    }

    private function finding(string $id, Severity $severity = Severity::High): Finding
    {
        return new Finding($id, 'test', 'Synthetic finding', $severity, 'Description', path: 'app/Test.php', line: 10);
    }

    /** @return array<string, mixed> */
    private function data(AuditReport $report): array
    {
        return json_decode(json_encode($report, JSON_THROW_ON_ERROR), true, flags: JSON_THROW_ON_ERROR);
    }
}
