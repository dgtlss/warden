<?php

declare(strict_types=1);

use Symfony\Component\Process\Process;

$root = dirname(__DIR__);
require $root . '/vendor/autoload.php';

// Load each mutant in a fresh test process, never editing the working tree.
$source = file_get_contents($root . '/src/ValueObjects/AuditReport.php');
$changes = [
    'error exit' => ['return 2;', 'return 0;'],
    'threshold' => ['>= Severity::from', '> Severity::from'],
    'disposition' => ['&& $finding->blocking', '&& true'],
    'ordering' => ['$right->severity->weight() <=> $left', '$left->severity->weight() <=> $right'],
];
$bootstrap = tempnam(sys_get_temp_dir(), 'warden-mutation-');
try {
    foreach ($changes as $name => [$from, $to]) {
        $changed = str_replace($from, $to, $source, $count);
        if ($count !== 1) {
            throw new RuntimeException("Update the mutation for $name.");
        }
        file_put_contents($bootstrap, $changed);
        $test = new Process([PHP_BINARY, 'vendor/bin/phpunit', '--colors=never', '--do-not-cache-result',
            '--bootstrap', $bootstrap, 'tests/ValueObjects/AuditReportTest.php'], $root);
        if ($test->run() !== 1 || !str_contains($test->getOutput(), 'FAILURES!')) {
            throw new RuntimeException("Mutant survived or test execution failed for $name.\n" . $test->getOutput() . $test->getErrorOutput());
        }
        echo "Detected mutation — $name\n";
    }
} finally {
    unlink($bootstrap);
}
