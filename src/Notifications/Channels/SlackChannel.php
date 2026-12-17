<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Notifications\Channels;

use Dgtlss\Warden\Contracts\ReportNotificationChannel;
use Dgtlss\Warden\Notifications\ReportMessage;
use Dgtlss\Warden\ValueObjects\AuditReport;
use Dgtlss\Warden\ValueObjects\Finding;
use Illuminate\Support\Facades\Http;

class SlackChannel implements ReportNotificationChannel
{
    private const MAX_BLOCKS = 50;

    protected ?string $webhookUrl;

    public function __construct()
    {
        $this->webhookUrl = config('warden.notifications.slack.webhook_url');
    }

    public function sendReport(AuditReport $auditReport): void
    {
        if (!$this->isConfigured() || $this->webhookUrl === null) {
            return;
        }

        $body = ReportMessage::body($auditReport);
        $text = ReportMessage::title($auditReport, 100) . PHP_EOL . $body;
        if (mb_strlen($text, 'UTF-8') > 40000) {
            $text = mb_substr($text, 0, 39000, 'UTF-8') . "\n[Report truncated. See full audit output for remaining details.]";
        }

        $payload = ['text' => $text];
        if ($auditReport->errors() === [] && $auditReport->findings() !== []) {
            $findings = array_map(
                static fn (Finding $finding): array => [
                    'source' => $finding->source,
                    'package' => $finding->package ?? 'application',
                    'title' => $finding->title,
                    'severity' => $finding->severity->value,
                    'cve' => $finding->reference,
                    'id' => $finding->id,
                    'path' => $finding->path,
                    'line' => $finding->line,
                    'blocking' => $finding->blocking,
                ],
                $auditReport->findings(),
            );
            $blocks = $this->buildFindingsBlocks($findings);
            $blocks[1]['text']['text'] = explode("\n", $body)[0];
            $payload['blocks'] = $blocks;
            foreach ($blocks as $block) {
                $blockText = $block['text']['text'] ?? $block['elements'][0]['text'] ?? '';
                $limit = $block['type'] === 'header' ? 150 : 3000;
                if (mb_strlen($blockText, 'UTF-8') > $limit) {
                    unset($payload['blocks']);
                    break;
                }
            }
        }

        Http::post($this->webhookUrl, $payload)->throw();
    }

    /** @param array<array<string, mixed>> $findings */
    public function send(array $findings): void
    {
        if (!$this->isConfigured()) {
            return;
        }

        $blocks = $this->buildFindingsBlocks($findings);

        $appName = config('warden.app_name', 'Application');

        if ($this->webhookUrl === null) {
            return;
        }

        Http::post($this->webhookUrl, [
            'blocks' => $blocks,
            'text' => sprintf('🚨 [%s] Warden Security Audit: %d vulnerabilities found', $appName, count($findings))
        ])->throw();
    }

    /** @param array<array<string, mixed>> $abandonedPackages */
    public function sendAbandonedPackages(array $abandonedPackages): void
    {
        if (!$this->isConfigured()) {
            return;
        }

        $blocks = $this->buildAbandonedPackagesBlocks($abandonedPackages);

        $appName = config('warden.app_name', 'Application');

        if ($this->webhookUrl === null) {
            return;
        }

        Http::post($this->webhookUrl, [
            'blocks' => $blocks,
            'text' => sprintf('⚠️ [%s] Warden Audit: %d abandoned packages found', $appName, count($abandonedPackages))
        ])->throw();
    }

    public function isConfigured(): bool
    {
        return !in_array($this->webhookUrl, [null, '', '0'], true);
    }

    public function getName(): string
    {
        return 'Slack';
    }

    /**
     * @param array<array<string, mixed>> $findings
     * @return array<array<string, mixed>>
     */
    protected function buildFindingsBlocks(array $findings): array
    {
        $appName = config('warden.app_name', 'Application');

        $blocks = [
            [
                'type' => 'header',
                'text' => [
                    'type' => 'plain_text',
                    'text' => sprintf('🚨 [%s] Warden Security Audit Report', $appName),
                    'emoji' => true
                ]
            ],
            [
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => sprintf('*%d vulnerabilities found*', count($findings))
                ]
            ],
            [
                'type' => 'divider'
            ]
        ];

        $findingBlocks = [];
        foreach ($findings as $finding) {
            $severityEmoji = match($finding['severity']) {
                'critical' => '🔴',
                'high' => '🟠',
                'medium' => '🟡',
                'low' => '🟢',
                default => '⚪'
            };

            $severity = ucfirst($finding['severity']);
            if (isset($finding['blocking'])) {
                $severity .= $finding['blocking'] ? ' (blocking)' : ' (advisory)';
            }

            $text = sprintf(
                "%s *%s* - %s\n*Package:* `%s`\n*Source:* %s",
                $severityEmoji,
                $severity,
                $finding['title'],
                $finding['package'] ?? 'application',
                $finding['source'] ?? 'unknown'
            );
            if (isset($finding['id'])) {
                $text .= sprintf("\n*Rule:* `%s`", $finding['id']);
            }

            if (isset($finding['path'])) {
                $location = $finding['path'];
                if (isset($finding['line'])) {
                    $location .= ':' . $finding['line'];
                }

                $text .= sprintf("\n*Location:* `%s`", $location);
            }

            $blocksOfFinding = [[
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => $text
                ]
            ]];

            if (!empty($finding['cve'])) {
                $reference = (string) $finding['cve'];
                $referenceUrl = filter_var($reference, FILTER_VALIDATE_URL)
                    ? $reference
                    : 'https://www.cve.org/CVERecord?id=' . rawurlencode($reference);
                $blocksOfFinding[] = [
                    'type' => 'context',
                    'elements' => [
                        [
                            'type' => 'mrkdwn',
                            'text' => sprintf(
                                '*Reference:* <%s|%s>',
                                $referenceUrl,
                                $reference
                            )
                        ]
                    ]
                ];
            }

            $findingBlocks[] = $blocksOfFinding;
        }

        return $this->limitBlocks($blocks, $findingBlocks, 'findings');
    }

    /**
     * @param array<array<string, mixed>> $abandonedPackages
     * @return array<array<string, mixed>>
     */
    protected function buildAbandonedPackagesBlocks(array $abandonedPackages): array
    {
        $appName = config('warden.app_name', 'Application');

        $blocks = [
            [
                'type' => 'header',
                'text' => [
                    'type' => 'plain_text',
                    'text' => sprintf('⚠️ [%s] Abandoned Packages Found', $appName),
                    'emoji' => true
                ]
            ],
            [
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => sprintf('*%d abandoned packages detected*', count($abandonedPackages))
                ]
            ],
            [
                'type' => 'divider'
            ]
        ];

        $packageBlocks = [];
        foreach ($abandonedPackages as $abandonedPackage) {
            $text = sprintf('• `%s`', $abandonedPackage['package']);
            if (!empty($abandonedPackage['replacement'])) {
                $text .= sprintf(' → Recommended: `%s`', $abandonedPackage['replacement']);
            }

            $packageBlocks[] = [[
                'type' => 'section',
                'text' => [
                    'type' => 'mrkdwn',
                    'text' => $text
                ]
            ]];
        }

        return $this->limitBlocks($blocks, $packageBlocks, 'abandoned packages');
    }

    /**
     * @param array<array<string, mixed>> $blocks
     * @param array<array<array<string, mixed>>> $itemBlocks
     * @return array<array<string, mixed>>
     */
    private function limitBlocks(array $blocks, array $itemBlocks, string $itemName): array
    {
        if (count($blocks) + count(array_merge(...$itemBlocks)) <= self::MAX_BLOCKS) {
            return array_merge($blocks, ...$itemBlocks);
        }

        $shown = 0;
        foreach ($itemBlocks as $blocksOfItem) {
            if (count($blocks) + count($blocksOfItem) >= self::MAX_BLOCKS) {
                break;
            }

            array_push($blocks, ...$blocksOfItem);
            ++$shown;
        }

        $blocks[] = [
            'type' => 'section',
            'text' => [
                'type' => 'mrkdwn',
                'text' => sprintf('_And %d more %s. See the full audit output for the remaining details._', count($itemBlocks) - $shown, $itemName)
            ]
        ];

        return $blocks;
    }
}
