<?php

declare(strict_types=1);

namespace Dgtlss\Warden\ValueObjects;

use Carbon\CarbonImmutable;
use Composer\InstalledVersions;
use Dgtlss\Warden\Enums\Severity;
use JsonSerializable;

final readonly class AuditReport implements JsonSerializable
{
    /** @var list<Finding> */
    private array $ordered;

    /**
     * @param list<AuditResult> $audits
     * @param list<Finding> $ignoredFindings
     * @param list<AuditError> $configurationErrors
     * @param list<Finding>|null $introducedFindings
     */
    public function __construct(
        public AuditContext $context,
        public array $audits,
        public array $ignoredFindings = [],
        public array $configurationErrors = [],
        public ?CarbonImmutable $scannedAt = null,
        public string $failOn = 'low',
        public ?array $introducedFindings = null,
        public bool $redacted = false,
    ) {
        $findings = [];
        foreach ($this->audits as $audit) {
            array_push($findings, ...$audit->findings);
        }

        usort($findings, static function (Finding $left, Finding $right): int {
            $severity = $right->severity->weight() <=> $left->severity->weight();
            if ($severity !== 0) {
                return $severity;
            }

            return [$left->source, $left->id, $left->fingerprint()]
                <=> [$right->source, $right->id, $right->fingerprint()];
        });

        $this->ordered = $findings;
    }

    /** @return list<Finding> */
    public function findings(): array
    {
        return $this->ordered;
    }

    /** @return list<AuditError> */
    public function errors(): array
    {
        $errors = $this->configurationErrors;
        foreach ($this->audits as $audit) {
            array_push($errors, ...$audit->errors);
        }

        return $errors;
    }

    public function exitCode(?string $failOn = null): int
    {
        $gate = $failOn === null ? $this : $this->withGate($failOn);

        if ($this->errors() !== []) {
            return 2;
        }

        foreach ($this->findings() as $finding) {
            if ($gate->failsGate($finding)) {
                return 1;
            }
        }

        return 0;
    }

    /**
     * @param list<AuditResult> $audits
     * @param list<Finding> $ignoredFindings
     * @param list<AuditError> $configurationErrors
     */
    public function withFilteredFindings(array $audits, array $ignoredFindings, array $configurationErrors): self
    {
        return new self($this->context, $audits, $ignoredFindings, $configurationErrors, $this->scannedAt, $this->failOn, $this->introducedFindings, $this->redacted);
    }

    public function withGate(string $failOn): self
    {
        return new self($this->context, $this->audits, $this->ignoredFindings, $this->configurationErrors, $this->scannedAt, $failOn, $this->introducedFindings, $this->redacted);
    }

    /** @param list<Finding> $findings */
    public function withIntroducedFindings(array $findings): self
    {
        return new self($this->context, $this->audits, $this->ignoredFindings, $this->configurationErrors, $this->scannedAt, $this->failOn, $findings, $this->redacted);
    }

    public function failsGate(Finding $finding): bool
    {
        return $this->failOn !== 'never' && $finding->blocking
            && ($this->introducedFindings === null || in_array($finding, $this->introducedFindings, true))
            && $finding->severity->weight() >= Severity::from($this->failOn)->weight();
    }

    /** @return array<string, mixed> */
    public function jsonSerialize(): array
    {
        $findings = $this->findings();
        $errors = $this->errors();
        $counts = ['critical' => 0, 'high' => 0, 'medium' => 0, 'low' => 0];
        $blocking = 0;
        foreach ($findings as $finding) {
            $counts[$finding->severity->value]++;
            $blocking += $finding->blocking ? 1 : 0;
        }

        $data = [
            'schema_version' => $this->context->files === null ? '2.0.0' : 'warden.partial.v1',
            'warden_version' => $this->wardenVersion(),
            'run' => [
                'status' => $errors === [] ? 'completed' : 'failed',
                'profile' => $this->context->profile,
                'scope' => $this->context->scope,
                'scanned_at' => ($this->scannedAt ?? CarbonImmutable::now())->toISOString(),
            ],
            'summary' => [
                'total' => count($findings),
                'blocking' => $blocking,
                'advisory' => count($findings) - $blocking,
                'ignored' => count($this->ignoredFindings),
                'errors' => count($errors),
                'severity' => $counts,
            ],
            'audits' => $this->audits,
            'findings' => $findings,
            'ignored_findings' => $this->ignoredFindings,
            'errors' => $errors,
        ];

        if ($this->redacted) {
            $data['schema_version'] = 'warden.redacted.v1';
            $data['run']['partial'] = $this->context->files !== null;
            $data['run']['preset'] = $this->context->preset->value;
            $data['gate'] = ['fail_on' => $this->failOn, 'exit_code' => $this->exitCode()];
            $withoutFingerprint = static function (Finding $finding): array {
                $row = $finding->jsonSerialize();
                unset($row['fingerprint']);
                return $row;
            };
            $data['findings'] = array_map($withoutFingerprint, $findings);
            $data['ignored_findings'] = array_map($withoutFingerprint, $this->ignoredFindings);
        }

        return $data;
    }

    public function wardenVersion(): string
    {
        if ($this->redacted) {
            return 'redacted';
        }

        if (InstalledVersions::isInstalled('dgtlss/warden')) {
            return InstalledVersions::getPrettyVersion('dgtlss/warden') ?? 'unknown';
        }

        return $this->prettyVersion(InstalledVersions::getRootPackage());
    }

    /** @param array<string, mixed> $package */
    private function prettyVersion(array $package): string
    {
        $prettyVersion = $package['pretty_version'] ?? null;

        return is_string($prettyVersion) && $prettyVersion !== '' ? $prettyVersion : 'unknown';
    }
}
