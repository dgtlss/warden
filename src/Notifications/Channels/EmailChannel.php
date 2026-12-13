<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Notifications\Channels;

use Carbon\Carbon;
use Dgtlss\Warden\Contracts\ReportNotificationChannel;
use Dgtlss\Warden\Notifications\ReportMessage;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Illuminate\Support\Facades\Mail;

class EmailChannel implements ReportNotificationChannel
{
    use \Dgtlss\Warden\Notifications\Concerns\HasSeverityHelpers;

    protected ?string $recipients;

    protected ?string $fromAddress;

    protected ?string $fromName;

    public function __construct()
    {
        $this->recipients = config('warden.notifications.email.recipients');
        $this->fromAddress = config('warden.notifications.email.from_address');
        $this->fromName = config('warden.notifications.email.from_name', 'Warden Security');
    }

    public function sendReport(AuditReport $auditReport): void
    {
        if (!$this->isConfigured()) {
            return;
        }

        if ($auditReport->errors() === []) {
            // Preserve the existing view (including published overrides) for completed scans.
            $this->send(array_map(static fn (\Dgtlss\Warden\ValueObjects\Finding $finding): array => [
                'id' => $finding->id,
                'fingerprint' => $finding->fingerprint(),
                'source' => $finding->source,
                'package' => $finding->package ?? 'application',
                'title' => $finding->title,
                'severity' => $finding->severity->value,
                'description' => $finding->description,
                'remediation' => $finding->remediation,
                'cve' => $finding->reference,
                'affected_versions' => $finding->metadata['affected_versions'] ?? null,
            ], $auditReport->findings()));
            return;
        }

        // Findings-only templates cannot safely represent an incomplete scan.
        $title = ReportMessage::title($auditReport);
        $body = ReportMessage::body($auditReport);
        Mail::raw($body, function ($message) use ($title): void {
            $message->to($this->parseRecipients((string) $this->recipients))
                ->subject($title)->from($this->fromAddress, $this->fromName);
        });
    }

    /** @param array<array<string, mixed>> $findings */
    public function send(array $findings): void
    {
        if (!$this->isConfigured()) {
            return;
        }

        $recipients = $this->parseRecipients((string) $this->recipients);
        $emailData = $this->prepareEmailData($findings);

        Mail::send('warden::mail.enhanced-report', $emailData, function ($message) use ($recipients, $findings): void {
            $message->to($recipients)
                    ->subject($this->generateSubject($findings))
                    ->from($this->fromAddress, $this->fromName);
        });
    }

    /** @param array<array<string, mixed>> $abandonedPackages */
    public function sendAbandonedPackages(array $abandonedPackages): void
    {
        if (!$this->isConfigured()) {
            return;
        }

        $recipients = $this->parseRecipients((string) $this->recipients);
        $emailData = $this->prepareAbandonedPackagesData($abandonedPackages);

        Mail::send('warden::mail.abandoned-packages', $emailData, function ($message) use ($recipients, $abandonedPackages): void {
            $message->to($recipients)
                    ->subject($this->generateAbandonedPackagesSubject($abandonedPackages))
                    ->from($this->fromAddress, $this->fromName);
        });
    }

    public function isConfigured(): bool
    {
        return !in_array($this->recipients, [null, '', '0'], true) && !in_array($this->fromAddress, [null, '', '0'], true);
    }

    public function getName(): string
    {
        return 'Email';
    }

    /**
     * @return array<string>
     */
    protected function parseRecipients(string $recipients): array
    {
        return array_map('trim', explode(',', $recipients));
    }

    /**
     * @param array<array<string, mixed>> $findings
     * @return array<string, mixed>
     */
    protected function prepareEmailData(array $findings): array
    {
        $appName = config('warden.app_name', 'Application');
        $severityCounts = $this->getSeverityCounts($findings);
        $findingsBySource = $this->groupFindingsBySource($findings);

        return [
            'appName' => $appName,
            'scanDate' => Carbon::now(),
            'totalFindings' => count($findings),
            'severityCounts' => $severityCounts,
            'findingsBySource' => $findingsBySource,
            'findings' => $findings,
            'highestSeverity' => $this->getHighestSeverity($findings),
            'summary' => $this->generateSummary($findings, $severityCounts),
        ];
    }

    /**
     * @param array<array<string, mixed>> $abandonedPackages
     * @return array<string, mixed>
     */
    protected function prepareAbandonedPackagesData(array $abandonedPackages): array
    {
        $appName = config('warden.app_name', 'Application');

        return [
            'appName' => $appName,
            'scanDate' => Carbon::now(),
            'totalPackages' => count($abandonedPackages),
            'abandonedPackages' => $abandonedPackages,
            'packagesWithReplacements' => array_filter($abandonedPackages, fn($pkg): bool => !empty($pkg['replacement'])),
        ];
    }

    /**
     * @param array<array<string, mixed>> $findings
     * @param array{critical: int, high: int, medium: int, low: int} $severityCounts
     */
    protected function generateSummary(array $findings, array $severityCounts): string
    {
        $totalFindings = count($findings);

        if ($totalFindings === 0) {
            return 'No security vulnerabilities detected.';
        }

        $criticalAndHigh = $severityCounts['critical'] + $severityCounts['high'];

        if ($criticalAndHigh > 0) {
            return sprintf('⚠️ %s critical/high severity vulnerabilities require immediate attention.', $criticalAndHigh);
        }

        if ($severityCounts['medium'] > 0) {
            return sprintf('⚠️ %s medium severity vulnerabilities should be reviewed.', $severityCounts['medium']);
        }

        return $severityCounts['low'] . ' low severity vulnerabilities detected.';
    }

    /** @param array<array<string, mixed>> $findings */
    protected function generateSubject(array $findings): string
    {
        $appName = config('warden.app_name', 'Application');
        $count = count($findings);
        $highestSeverity = $this->getHighestSeverity($findings);

        if ($count === 0) {
            return sprintf('✅ [%s] Warden Security Audit: No Issues Found', $appName);
        }

        $emoji = match($highestSeverity) {
            'critical' => '🔴',
            'high' => '🟠',
            'medium' => '🟡',
            'low' => '🟢',
            default => '⚪'
        };

        return sprintf('%s [%s] Warden Security Alert: %d ', $emoji, $appName, $count) .
               ($count === 1 ? 'vulnerability' : 'vulnerabilities') .
               sprintf(' found (%s severity)', $highestSeverity);
    }

    /** @param array<array<string, mixed>> $abandonedPackages */
    protected function generateAbandonedPackagesSubject(array $abandonedPackages): string
    {
        $appName = config('warden.app_name', 'Application');
        $count = count($abandonedPackages);
        return sprintf('⚠️ [%s] Warden Alert: %d abandoned ', $appName, $count) .
               ($count === 1 ? 'package' : 'packages') . ' detected';
    }
}
