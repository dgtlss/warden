<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Services\Audits\AuthorizationAuditService;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Illuminate\Console\Command;
use Symfony\Component\Console\Output\OutputInterface;

final class WardenRoutesCommand extends Command
{
    protected $signature = 'warden:routes {--unprotected : Show review and unresolved routes} {--format=console}';

    protected $description = 'Review middleware identified statically on route registrations';

    public function handle(AuthorizationAuditService $service): int
    {
        if (!in_array($this->option('format'), ['console', 'json'], true)) {
            return 2;
        }
        try {
            $timeout = AuditSelection::timeout();
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());
            return 2;
        }
        $result = $service->run(new AuditContext(timeout: $timeout));
        $rows = array_values(array_filter($service->routesReviewed(), fn (array $route): bool =>
            !$this->option('unprotected') || in_array($route['status'], ['review', 'unresolved'], true)));
        if ($this->option('format') === 'json') {
            $this->output->writeln(json_encode(['mode' => 'static', 'routes' => $rows, 'errors' => $result->errors, 'coverage' => $result->coverage], JSON_THROW_ON_ERROR | JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES), OutputInterface::OUTPUT_RAW);
        } else {
            $this->line('Static middleware evidence only. Verify runtime groups and provider middleware separately.');
            $this->table(['Verb', 'URI', 'Auth', 'Policy', 'Throttle', 'Status', 'Missing', 'Source'], array_map(static fn (array $row): array => [
                $row['method'], $row['uri'] ?? '(dynamic)', $row['authentication'] ? 'yes' : '-', $row['authorization'] ? 'yes' : '-',
                $row['throttled'] ? 'yes' : '-', $row['status'], implode(', ', $row['missing']) ?: '-', $row['path'] . ':' . $row['line'],
            ], $rows));
            foreach ($result->errors as $error) {
                $this->error($error->message);
            }
        }
        return $result->succeeded() ? 0 : 2;
    }
}
