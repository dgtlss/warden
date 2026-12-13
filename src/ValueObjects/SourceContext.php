<?php

declare(strict_types=1);

namespace Dgtlss\Warden\ValueObjects;

final readonly class SourceContext
{
    public function __construct(public string $path) {}
}
