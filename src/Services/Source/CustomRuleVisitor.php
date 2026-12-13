<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Contracts\SourceRule;
use Dgtlss\Warden\ValueObjects\Finding;
use Dgtlss\Warden\ValueObjects\SourceContext;
use PhpParser\Node;
use PhpParser\NodeVisitorAbstract;
use UnexpectedValueException;

final class CustomRuleVisitor extends NodeVisitorAbstract
{
    /** @var list<Finding> */
    public array $findings = [];

    /** @param array<string, SourceRule> $rules */
    public function __construct(private readonly array $rules, private readonly SourceContext $context) {}

    public function enterNode(Node $node): null
    {
        foreach ($this->rules as $id => $rule) {
            foreach ($rule->inspect($node, $this->context) as $finding) {
                if ($finding->id !== $id || $finding->source !== 'source') {
                    throw new UnexpectedValueException("Mismatched finding from $id.");
                }
                $this->findings[] = $finding;
            }
        }
        return null;
    }
}
