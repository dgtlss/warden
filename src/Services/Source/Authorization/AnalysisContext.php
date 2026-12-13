<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Authorization;

use Dgtlss\Warden\ValueObjects\Finding;

/** @internal Per-scan indexes, released together after authorization analysis. */
final class AnalysisContext
{
    public readonly ClassIndex $index;

    /** @var list<Finding> */
    public array $findings = [];

    /** @var array<string, list<list<string>>> */
    public array $actionMiddleware = [];

    /** @var array<string, bool> */
    public array $actionAuthorizationRemoved = [];

    /** @var array<string, int> */
    public array $identities = [];

    /** @var array<int, true> */
    public array $mutatedExpressions = [];

    /** @var \Closure(): bool */
    public \Closure $deadline;

    /** @var list<array<string, mixed>> */
    public array $routes = [];

    public function __construct(callable $expired)
    {
        $this->deadline = \Closure::fromCallable($expired);
        $this->index = new ClassIndex($this->deadline);
    }
}
