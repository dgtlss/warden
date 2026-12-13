<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Contracts;

use Dgtlss\Warden\ValueObjects\Finding;
use Dgtlss\Warden\ValueObjects\RuleDefinition;
use Dgtlss\Warden\ValueObjects\SourceContext;
use PhpParser\Node;

interface SourceRule
{
    public function definition(): RuleDefinition;

    /** @return iterable<Finding> */
    public function inspect(Node $node, SourceContext $context): iterable;
}
