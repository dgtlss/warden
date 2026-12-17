<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Tests\Notifications;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Notifications\Channels\SlackChannel;
use Dgtlss\Warden\Tests\TestCase;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Support\Facades\Http;
use PHPUnit\Framework\Attributes\DataProvider;

final class SlackChannelTest extends TestCase
{
    protected function setUp(): void
    {
        parent::setUp();
        Http::fake();
        config(['warden.notifications.slack.webhook_url' => 'https://example.com/slack', 'warden.app_name' => 'MyApp']);
    }

    public function testCompletedReportsPreserveLocationsDispositionAndReferences(): void
    {
        $report = $this->report([
            new Finding('source.rule', 'source', 'Review output', Severity::High, 'Description', path: 'app/First.php', line: 12),
            new Finding('source.rule', 'source', 'Review output', Severity::High, 'Description', path: 'app/Second.php', blocking: false),
            new Finding('composer.advisory', 'composer', 'Vulnerable dependency', Severity::Medium, 'Description', package: 'vendor/package', reference: 'https://github.com/advisories/GHSA-example'),
        ]);

        (new SlackChannel())->sendReport($report);

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertSame('🚨 [MyApp] Warden Security Audit Report', $payload['blocks'][0]['text']['text']);
        self::assertStringContainsString('2 blocking findings, 1 advisory findings, 0 scan errors', $payload['blocks'][1]['text']['text']);
        self::assertStringContainsString('Profile: ci; scope: production.', $payload['blocks'][1]['text']['text']);
        $blocks = json_encode($payload['blocks'], JSON_THROW_ON_ERROR | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        self::assertStringContainsString('High (blocking)', $blocks);
        self::assertStringContainsString('High (advisory)', $blocks);
        self::assertStringContainsString('app/First.php:12', $blocks);
        self::assertStringContainsString('`app/Second.php`', $blocks);
        self::assertStringContainsString('*Rule:* `source.rule`', $blocks);
        self::assertStringContainsString('*Package:* `application`', $blocks);
        self::assertStringContainsString('*Package:* `vendor/package`', $blocks);
        self::assertSame('*Reference:* <https://github.com/advisories/GHSA-example|https://github.com/advisories/GHSA-example>', $payload['blocks'][6]['elements'][0]['text']);
        self::assertStringContainsString('HIGH advisory [source.rule]', $payload['text']);
        self::assertStringContainsString('app/First.php:12', $payload['text']);
    }

    #[DataProvider('payloadLimits')]
    public function testReportsRespectSlackBlockLimits(int $count, ?string $reference, string $title, string $appName, bool $formatted): void
    {
        config(['warden.app_name' => $appName]);
        $finding = new Finding('test.rule', 'test', $title, Severity::High, 'Description', reference: $reference);

        (new SlackChannel())->sendReport($this->report(array_fill(0, $count, $finding)));

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertSame($formatted, isset($payload['blocks']));
        self::assertStringContainsString($count . ' blocking findings, 0 advisory findings, 0 scan errors', $payload['text']);
        if ($formatted) {
            self::assertLessThanOrEqual(50, count($payload['blocks']));
        }
    }

    /** @return iterable<string, array{int, ?string, string, string, bool}> */
    public static function payloadLimits(): iterable
    {
        yield 'exactly 50 blocks' => [47, null, 'Finding', 'MyApp', true];
        yield 'over 50 blocks' => [48, null, 'Finding', 'MyApp', true];
        yield 'references within limit' => [23, 'CVE-2026-00001', 'Finding', 'MyApp', true];
        yield 'references exceed limit' => [24, 'CVE-2026-00001', 'Finding', 'MyApp', true];
        yield 'long section' => [1, null, str_repeat('🔒', 3000), 'MyApp', false];
        yield 'long reference context' => [1, str_repeat('R', 3000), 'Finding', 'MyApp', false];
        yield 'long header' => [1, null, 'Finding', str_repeat('🛡', 150), false];
    }

    public function testOversizedFallbackIsTruncatedAndRemainsValidUnicode(): void
    {
        $finding = new Finding('test.rule', 'test', str_repeat('🔒', 3000), Severity::High, 'Description');

        (new SlackChannel())->sendReport($this->report(array_fill(0, 100, $finding)));

        $payload = Http::recorded()[0][0]->data();
        self::assertArrayNotHasKey('blocks', $payload);
        self::assertLessThanOrEqual(40000, mb_strlen($payload['text'], 'UTF-8'));
        self::assertTrue(mb_check_encoding($payload['text'], 'UTF-8'));
        self::assertStringContainsString('100 blocking findings, 0 advisory findings, 0 scan errors', $payload['text']);
        self::assertStringEndsWith('[Report truncated. See full audit output for remaining details.]', $payload['text']);
    }

    public function testReportsOverTheBlockLimitShowTheMostSevereFindingsAndCountTheRest(): void
    {
        $medium = new Finding('composer.advisory', 'composer', 'Medium finding', Severity::Medium, 'Description', reference: 'CVE-2026-00002');
        $critical = new Finding('composer.advisory', 'composer', 'Critical finding', Severity::Critical, 'Description', reference: 'CVE-2026-00001');

        (new SlackChannel())->sendReport($this->report([...array_fill(0, 30, $medium), $critical]));

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertCount(50, $payload['blocks']);
        self::assertStringContainsString('31 blocking findings, 0 advisory findings, 0 scan errors', $payload['blocks'][1]['text']['text']);
        self::assertStringContainsString('Critical finding', $payload['blocks'][3]['text']['text']);
        self::assertSame('_And 8 more findings. See the full audit output for the remaining details._', $payload['blocks'][49]['text']['text']);
        self::assertStringContainsString('Medium finding', $payload['text']);
    }

    public function testIncompleteReportsRetainErrorsAndFindingsInText(): void
    {
        $finding = new Finding('test.rule', 'test', 'Finding', Severity::High, 'Description');
        $auditReport = new AuditReport(new AuditContext(), [
            AuditResult::complete('test', [$finding]),
            AuditResult::failed('source', 'parse_error', 'Invalid PHP syntax'),
        ]);

        (new SlackChannel())->sendReport($auditReport);

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertArrayNotHasKey('blocks', $payload);
        self::assertStringContainsString('Incomplete scan', $payload['text']);
        self::assertStringContainsString('Scan incomplete: no all-clear result is available.', $payload['text']);
        self::assertStringContainsString('ERROR [source/parse_error] Invalid PHP syntax', $payload['text']);
        self::assertStringContainsString('HIGH blocking [test.rule] Finding', $payload['text']);
    }

    public function testEmptyCompletedReportRetainsCompletedState(): void
    {
        (new SlackChannel())->sendReport($this->report([]));

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertArrayNotHasKey('blocks', $payload);
        self::assertStringContainsString('Completed scan', $payload['text']);
        self::assertStringContainsString('No active findings in the completed scan.', $payload['text']);
    }

    public function testUnconfiguredChannelDoesNotSend(): void
    {
        config(['warden.notifications.slack.webhook_url' => null]);

        (new SlackChannel())->sendReport($this->report([]));

        Http::assertNothingSent();
    }

    public function testLegacySendRetainsItsFormatting(): void
    {
        (new SlackChannel())->send([
            ['source' => 'composer', 'package' => 'vendor/package', 'title' => 'Finding', 'severity' => 'high', 'cve' => 'CVE-2026-00001'],
        ]);

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertSame('🚨 [MyApp] Warden Security Audit: 1 vulnerabilities found', $payload['text']);
        self::assertSame('*1 vulnerabilities found*', $payload['blocks'][1]['text']['text']);
        self::assertSame("🟠 *High* - Finding\n*Package:* `vendor/package`\n*Source:* composer", $payload['blocks'][3]['text']['text']);
        self::assertSame('*Reference:* <https://www.cve.org/CVERecord?id=CVE-2026-00001|CVE-2026-00001>', $payload['blocks'][4]['elements'][0]['text']);
    }

    public function testAbandonedPackagesOverTheBlockLimitCountTheRest(): void
    {
        $packages = array_map(static fn (int $number): array => ['package' => 'vendor/package-' . $number, 'replacement' => null], range(1, 60));

        (new SlackChannel())->sendAbandonedPackages($packages);

        Http::assertSentCount(1);
        $payload = Http::recorded()[0][0]->data();
        self::assertCount(50, $payload['blocks']);
        self::assertSame('• `vendor/package-1`', $payload['blocks'][3]['text']['text']);
        self::assertSame('_And 14 more abandoned packages. See the full audit output for the remaining details._', $payload['blocks'][49]['text']['text']);
    }

    /** @param list<Finding> $findings */
    private function report(array $findings): AuditReport
    {
        return new AuditReport(new AuditContext(), [AuditResult::complete('test', $findings)]);
    }
}
