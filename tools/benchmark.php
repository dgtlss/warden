<?php

declare(strict_types=1);

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Reporters\JunitReporter;
use Dgtlss\Warden\Services\AuditRunner;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\AuditResult;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Config\Repository;
use Illuminate\Foundation\Application;

require dirname(__DIR__) . '/vendor/autoload.php';

$app = new Application(dirname(__DIR__) . '/tests/Fixtures/application');
$app->instance('config', new Repository());
$start = hrtime(true);
for ($index = 0; $index < 20; $index++) {
    $report = $app->make(AuditRunner::class)->run(new AuditContext(only: ['source', 'authorization']));
    if ($report->errors() !== [] || count($report->findings()) < 2) {
        throw new RuntimeException('Fixture scan incomplete.');
    }
}
printf("Fixture scan mean %.2f ms\n", (hrtime(true) - $start) / 20e6);
$findings = [];
for ($line = 1; $line <= 5000; $line++) {
    $findings[] = new Finding('example', 'test', 'Example', Severity::High, 'Example', path: 'app/Example.php', line: $line);
}
$start = hrtime(true);
$report = new AuditReport(new AuditContext(), [AuditResult::complete('test', $findings)]);
$sorted = hrtime(true);
(new JunitReporter())->format($report);
printf("5,000 findings · report %.2f ms · JUnit %.2f ms · peak %.1f MiB\n",
    ($sorted - $start) / 1e6, (hrtime(true) - $sorted) / 1e6, memory_get_peak_usage(true) / 1048576);
