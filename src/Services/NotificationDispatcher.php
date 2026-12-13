<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Contracts\ReportNotificationChannel;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Throwable;

final class NotificationDispatcher
{
    /** @param iterable<callable(): ReportNotificationChannel>|null $factories */
    public function __construct(private readonly ?iterable $factories = null) {}

    /** @return list<string> Non-gating delivery warnings. */
    public function send(AuditReport $auditReport, bool $onlyOnFindings = false): array
    {
        $findings = $auditReport->findings();
        $incomplete = $auditReport->errors() !== [];
        $onErrors = config('warden.notifications.on_errors');
        if ($incomplete && $onErrors === false) {
            return [];
        }

        // Only an explicit true opts into error alerts beyond the finding-only filter.
        $errorOptIn = $incomplete && $onErrors === true;
        if (!$errorOptIn && ($onlyOnFindings || config('warden.notifications.only_on_findings', false) === true) && $findings === []) {
            return [];
        }

        try {
            return $this->dispatch($auditReport);
        } catch (Throwable $throwable) {
            return ['Notification setup failed: ' . $throwable->getMessage()];
        }
    }

    /** @return list<string> */
    private function dispatch(AuditReport $auditReport): array
    {
        $warnings = [];
        foreach ($this->factories ?? app()->tagged('warden.notification-factories') as $factory) {
            $name = 'Channel';
            try {
                $channel = $factory();
                if (!$channel instanceof ReportNotificationChannel) {
                    throw new \UnexpectedValueException('Invalid notification channel.');
                }
                $name = $channel->getName();
                if ($channel->isConfigured()) {
                    $channel->sendReport($auditReport);
                }
            } catch (Throwable $throwable) {
                $warnings[] = sprintf('%s notification failed: %s', $name, $throwable->getMessage());
            }
        }
        return $warnings;
    }
}
