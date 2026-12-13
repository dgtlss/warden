<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source;

use Dgtlss\Warden\Enums\Severity;
use Dgtlss\Warden\Services\RulePolicy;
use Dgtlss\Warden\ValueObjects\Finding;
use PhpParser\Node;
use PhpParser\NodeVisitorAbstract;
use PhpParser\PrettyPrinter\Standard;

/** @internal */
final class SecurityNodeVisitor extends NodeVisitorAbstract
{
    use Php\TracksTaint;
    use Php\ChecksFunctions;
    use Php\ChecksMethodCalls;

    /** @var list<Finding> */
    private array $findings = [];

    /** @var list<array<string, array<string, true>>> */
    private array $taintScopes = [[]];

    /** @var list<array<string, true>> */
    private array $requestScopes = [[]];

    private readonly Standard $standard;

    public function __construct(private readonly string $path, private readonly RulePolicy $rulePolicy)
    {
        $this->standard = new Standard();
    }

    /** @return list<Finding> */
    public function findings(): array
    {
        return $this->findings;
    }

    public function enterNode(Node $node): ?int
    {
        if ($node instanceof Node\Stmt\Class_) {
            array_push($this->findings, ...(new LaravelClassReview())->inspect($node, $this->path));
        }
        if ($node instanceof Node\FunctionLike) {
            $this->taintScopes[] = [];
            $requests = [];
            foreach ($node->getParams() as $param) {
                $type = $param->type instanceof Node\NullableType ? $param->type->type : $param->type;
                if ($type instanceof Node\Name && in_array(strtolower($type->toString()), ['illuminate\\http\\request', 'illuminate\\foundation\\http\\formrequest'], true)
                    && $param->var instanceof Node\Expr\Variable && is_string($param->var->name)) {
                    $requests[$param->var->name] = true;
                }
            }

            $this->requestScopes[] = $requests;
        }

        if ($node instanceof Node\Expr\Assign && $node->var instanceof Node\Expr\Variable && is_string($node->var->name)) {
            $taint = [];
            foreach (['*', 'source.php.xss-tainted-output', 'source.php.command-tainted-input'] as $context) {
                if ($this->isTainted($node->expr, $context)) {
                    $taint[$context] = true;
                }
            }

            $this->taintScopes[$this->scopeIndex()][$node->var->name] = $taint;

            if ($node->expr instanceof Node\Expr\FuncCall
                && in_array($this->name($node->expr->name), ['rand', 'mt_rand', 'uniqid'], true)
                && preg_match('/token|secret|reset|csrf|nonce|salt|password|otp|key/i', $node->var->name) === 1) {
                $this->add('source.php.insecure-rng-context', 'Non-cryptographic randomness appears in a security context', Severity::Medium, 'A secret-named value is generated with a predictable randomness function.', 'Use random_bytes(), random_int(), or Str::random().', $node, false);
            }
        }

        if ($node instanceof Node\Expr\FuncCall) {
            $this->inspectFunctionCall($node);
        } elseif ($node instanceof Node\Expr\StaticCall) {
            $this->inspectStaticCall($node);
        } elseif ($node instanceof Node\Expr\MethodCall) {
            $this->inspectMethodCall($node);
        } elseif ($node instanceof Node\Expr\New_) {
            $this->inspectNew($node);
        } elseif ($node instanceof Node\Stmt\Echo_) {
            $this->inspectEcho($node);
        } elseif ($node instanceof Node\Expr\Print_) {
            $this->addTaintedFinding('source.php.xss-tainted-output', $node->expr, $node, 'User-controlled input is emitted without escaping', Severity::High, 'Escape output with e()/htmlspecialchars() or return a framework response that encodes data safely.');
        } elseif ($node instanceof Node\Expr\Include_) {
            $this->addTaintedFinding('source.php.path-traversal', $node->expr, $node, 'User-controlled path reaches include/require', Severity::High, 'Resolve the path against an allowlisted directory and verify containment before loading it.');
        } elseif ($node instanceof Node\Stmt\Property) {
            $this->inspectProperty($node);
        }

        return null;
    }

    public function leaveNode(Node $node): null
    {
        if ($node instanceof Node\FunctionLike) {
            array_pop($this->taintScopes);
            array_pop($this->requestScopes);
        }

        return null;
    }

    private function inspectNew(Node\Expr\New_ $new): void
    {
        if (!$new->class instanceof Node\Name || !$this->endsWith(strtolower($new->class->toString()), 'client')) {
            return;
        }

        $first = $this->argument($new, 0);
        if ($first instanceof Node\Expr\Array_ && $this->arrayBoolean($first, 'verify') === false) {
            $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'An HTTP client is constructed with verify=false.', 'Remove the override and configure the correct CA certificate.', $new);
        }
    }

    private function inspectEcho(Node\Stmt\Echo_ $echo): void
    {
        foreach ($echo->exprs as $expr) {
            $this->addTaintedFinding('source.php.xss-tainted-output', $expr, $echo, 'User-controlled input is emitted without escaping', Severity::High, 'Escape output with e()/htmlspecialchars() or return a framework response that encodes data safely.');
        }
    }

    private function inspectProperty(Node\Stmt\Property $property): void
    {
        foreach ($property->props as $prop) {
            if ($prop->name->toString() === 'guarded' && $prop->default instanceof Node\Expr\Array_ && $prop->default->items === []) {
                $this->add('source.laravel.mass-assignment-disabled', 'Model permits every attribute to be mass assigned', Severity::Medium, '$guarded = [] disables Laravel mass-assignment protection for the model.', 'Use explicit fillable attributes or guard sensitive columns.', $property, false);
            }
        }
    }

    private function addTaintedFinding(string $id, Node\Expr $expr, Node $location, string $title, Severity $severity, string $remediation): void
    {
        if ($this->isTainted($expr, $id)) {
            $this->add($id, $title, $severity, 'Request-controlled data reaches a security-sensitive operation without a recognized validation boundary.', $remediation, $location);
        }
    }

    private function add(string $id, string $title, Severity $severity, string $description, string $remediation, Node $node, bool $blocking = true): void
    {
        if (!$this->rulePolicy->enabled($id)) {
            return;
        }

        $this->findings[] = new Finding(
            id: $id,
            source: 'source',
            title: $title,
            severity: $severity,
            description: $description,
            remediation: $remediation,
            path: $this->path,
            line: max(1, $node->getStartLine()),
            blocking: $blocking,
            identity: hash('sha256', $this->normalized($node->getAttribute('origNode') instanceof Node ? $node->getAttribute('origNode') : $node)),
        );
    }

    private function isDynamicString(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Scalar\InterpolatedString
            || ($expr instanceof Node\Expr\BinaryOp\Concat && ($this->containsVariable($expr->left) || $this->containsVariable($expr->right)))
            || ($expr instanceof Node\Expr\FuncCall && $this->name($expr->name) === 'sprintf' && $this->containsVariable($expr));
    }

    private function containsVariable(Node $node): bool
    {
        if ($node instanceof Node\Expr\Variable || $node instanceof Node\Expr\PropertyFetch || $node instanceof Node\Expr\ArrayDimFetch) {
            return true;
        }

        foreach ($node->getSubNodeNames() as $name) {
            $child = $node->$name;
            if ($child instanceof Node && $this->containsVariable($child)) {
                return true;
            }

            if (is_array($child)) {
                foreach ($child as $item) {
                    if ($item instanceof Node && $this->containsVariable($item)) {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    private function hasSafeAllowedClasses(Node\Expr\FuncCall $funcCall): bool
    {
        $options = $this->argument($funcCall, 1);
        return $options instanceof Node\Expr\Array_ && $this->arrayBoolean($options, 'allowed_classes') === false;
    }

    private function arrayBoolean(Node\Expr\Array_ $array, string $key): ?bool
    {
        foreach ($array->items as $item) {
            if ($this->stringValue($item->key) !== $key) {
                continue;
            }

            if ($item->value instanceof Node\Expr\ConstFetch) {
                return match (strtolower($item->value->name->toString())) {
                    'true' => true,
                    'false' => false,
                    default => null,
                };
            }
        }

        return null;
    }

    /** @param list<string> $keys */
    private function arrayContainsBoolean(Node\Expr\Array_ $array, array $keys, bool $expected): bool
    {
        foreach ($array->items as $item) {
            $key = $this->stringValue($item->key);
            if ($key !== null && in_array($key, $keys, true) && $this->arrayItemBoolean($item->value) === $expected) {
                return true;
            }

            if ($item->value instanceof Node\Expr\Array_ && $this->arrayContainsBoolean($item->value, $keys, $expected)) {
                return true;
            }
        }

        return false;
    }

    private function arrayItemBoolean(Node\Expr $expr): ?bool
    {
        if (!$expr instanceof Node\Expr\ConstFetch) {
            return null;
        }

        return match (strtolower($expr->name->toString())) {
            'true' => true,
            'false' => false,
            default => null,
        };
    }

    private function isFalseLike(Node\Expr $expr): bool
    {
        return ($expr instanceof Node\Expr\ConstFetch && strtolower($expr->name->toString()) === 'false')
            || ($expr instanceof Node\Scalar\Int_ && $expr->value === 0);
    }

    private function hasSecurityContext(Node $node): bool
    {
        return preg_match('/password|secret|token|signature|hmac|api_?key|auth|nonce|salt|otp|csrf|reset/i', $this->normalized($node)) === 1;
    }

    private function normalized(Node $node): string
    {
        $printed = $node instanceof Node\Expr ? $this->standard->prettyPrintExpr($node) : $this->standard->prettyPrint([$node]);
        return trim((string) preg_replace('/\s+/', ' ', $printed));
    }

    private function stringValue(?Node $node): ?string
    {
        return $node instanceof Node\Scalar\String_ ? $node->value : null;
    }

    private function name(Node|string|null $node): string
    {
        if (is_string($node)) {
            return $node;
        }

        if ($node instanceof Node\Name || $node instanceof Node\Identifier) {
            return $node->toString();
        }

        if ($node instanceof Node\Expr\ClassConstFetch) {
            return $this->name($node->class) . '::' . $this->name($node->name);
        }

        if ($node instanceof Node\Expr\ConstFetch) {
            return $node->name->toString();
        }

        return '';
    }

    private function endsWith(string $value, string $suffix): bool
    {
        return $value === $suffix || str_ends_with($value, '\\' . $suffix);
    }

    private function scopeIndex(): int
    {
        return count($this->taintScopes) - 1;
    }

    private function argument(Node\Expr\CallLike $callLike, int $index): ?Node\Expr
    {
        $name = strtolower($this->name($callLike instanceof Node\Expr\New_ ? $callLike->class : (($callLike instanceof Node\Expr\FuncCall || $callLike instanceof Node\Expr\StaticCall || $callLike instanceof Node\Expr\MethodCall) ? $callLike->name : null)));
        $parameters = match ($name) {
            'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen' => ['command'],
            'unserialize' => ['data', 'options'],
            'file_get_contents', 'fopen', 'readfile', 'file_put_contents' => ['filename'],
            'redirect', 'to' => ['path'],
            'away' => ['path'],
            'header' => ['header'],
            'curl_setopt' => ['handle', 'option', 'value'],
            'openssl_encrypt', 'openssl_decrypt' => ['data', 'cipher_algo'],
            'stream_context_create', 'withoptions' => ['options'],
            'request' => ['method', 'uri'],
            'send' => ['method', 'url'],
            'select', 'insert', 'update', 'delete', 'statement' => ['query'],
            'raw' => ['value'],
            'whereraw', 'orderbyraw', 'havingraw', 'groupbyraw' => ['sql'],
            'selectraw', 'fromraw' => ['expression'],
            'withoutmiddleware' => ['middleware'],
            default => ['url'],
        };
        if ($callLike instanceof Node\Expr\New_) {
            $parameters = ['config'];
        } elseif ($callLike instanceof Node\Expr\StaticCall && $this->endsWith(strtolower($this->name($callLike->class)), 'storage')) {
            $parameters = ['path'];
        } elseif ($callLike instanceof Node\Expr\StaticCall && $this->endsWith(strtolower($this->name($callLike->class)), 'http') && $name !== 'send' && $name !== 'withoptions') {
            $parameters = ['url'];
        }

        foreach ($callLike->getRawArgs() as $position => $argument) {
            if ($argument instanceof Node\Arg && ($argument->name instanceof \PhpParser\Node\Identifier
                ? $argument->name->toString() === ($parameters[$index] ?? null)
                : $position === $index)) {
                return $argument->value;
            }
        }

        return null;
    }
}
