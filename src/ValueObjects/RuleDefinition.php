<?php

declare(strict_types=1);

namespace Dgtlss\Warden\ValueObjects;

use Dgtlss\Warden\Enums\RuleDisposition;
use Dgtlss\Warden\Enums\Severity;

final readonly class RuleDefinition
{
    public function __construct(
        public string $id,
        public string $audit,
        public string $description,
        public string $remediation,
        public Severity $severity = Severity::Medium,
        public RuleDisposition $default = RuleDisposition::Advisory,
        public bool $configurable = true,
    ) {}

    public function finding(string $path, ?int $line = null, ?string $identity = null): Finding
    {
        return new Finding($this->id, $this->audit, $this->description, $this->severity,
            $this->description, $this->remediation, path: $path, line: $line,
            blocking: $this->default === RuleDisposition::Enforced, identity: $identity);
    }
}
