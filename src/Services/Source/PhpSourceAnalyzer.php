<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Services\RulePolicy;
use Dgtlss\Warden\Support\Paths;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\Finding;
use PhpParser\Error;
use PhpParser\NodeTraverser;
use PhpParser\Parser;
use PhpParser\ParserFactory;
use Symfony\Component\Finder\SplFileInfo;

final class PhpSourceAnalyzer
{
    private readonly Parser $parser;

    public function __construct(private readonly RulePolicy $rulePolicy)
    {
        $this->parser = (new ParserFactory())->createForNewestSupportedVersion();
    }

    /** @return array{findings: list<Finding>, errors: list<AuditError>} */
    public function analyze(SplFileInfo $file, ?SourceWorkspace $workspace = null): array
    {
        $path = Paths::source($file);

        $workspace ??= new SourceWorkspace();
        try {
            $nodes = $workspace->parseForSource($this->parser, $path, $file->getContents());
        } catch (Error) {
            return [
                'findings' => [],
                'errors' => [new AuditError('source', 'parse_error', sprintf('Unable to parse %s.', $path))],
            ];
        }

        if ($nodes === []) {
            return ['findings' => [], 'errors' => []];
        }

        // Resolve a cloned tree so fingerprints retain the original source names.
        $nodes = (new NodeTraverser(new \PhpParser\NodeVisitor\CloningVisitor()))->traverse($nodes);
        $resolver = new NodeTraverser(new \PhpParser\NodeVisitor\NameResolver());
        $nodes = $resolver->traverse($nodes);

        $securityNodeVisitor = new SecurityNodeVisitor($path, $this->rulePolicy);
        $nodeTraverser = new NodeTraverser();
        $nodeTraverser->addVisitor($securityNodeVisitor);

        $custom = new CustomRuleVisitor($this->rulePolicy->sourceRules(), new \Dgtlss\Warden\ValueObjects\SourceContext($path));
        $nodeTraverser->addVisitor($custom);
        $nodeTraverser->traverse($nodes);

        return ['findings' => [...$securityNodeVisitor->findings(), ...$custom->findings], 'errors' => []];
    }
}
