<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Php;

use PhpParser\Node;

/** @internal */
trait TracksTaint
{
    private function isTainted(Node\Expr $expr, string $context = '*'): bool
    {
        if ($expr instanceof Node\Expr\Variable && is_string($expr->name)) {
            return in_array($expr->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'], true)
                || isset($this->taintScopes[$this->scopeIndex()][$expr->name][in_array($context, ['source.php.xss-tainted-output', 'source.php.command-tainted-input'], true) ? $context : '*']);
        }

        if ($expr instanceof Node\Expr\ArrayDimFetch && $expr->var instanceof Node\Expr\Variable && is_string($expr->var->name)) {
            return in_array($expr->var->name, ['_GET', '_POST', '_REQUEST', '_COOKIE', '_FILES'], true) || $this->isTainted($expr->var, $context);
        }

        if ($expr instanceof Node\Expr\PropertyFetch && $expr->var instanceof Node\Expr\Variable && $this->isRequestVariable($expr->var)) {
            return true;
        }

        if ($expr instanceof Node\Expr\MethodCall) {
            $method = strtolower($this->name($expr->name));
            if (in_array($method, ['input', 'get', 'post', 'query', 'cookie', 'file', 'all', 'only', 'except'], true)
                && (($expr->var instanceof Node\Expr\Variable && $this->isRequestVariable($expr->var)) || $this->isRequestHelper($expr->var))) {
                return true;
            }

            return $this->isTainted($expr->var, $context);
        }

        if ($expr instanceof Node\Expr\FuncCall) {
            $name = $this->name($expr->name);
            if (in_array($name, ['request', 'input'], true)) {
                return true;
            }

            if (($context === 'source.php.xss-tainted-output' && in_array($name, ['e', 'htmlspecialchars', 'htmlentities'], true))
                || ($context === 'source.php.command-tainted-input' && $name === 'escapeshellarg')) {
                return false;
            }

            foreach ($expr->args as $arg) {
                if ($arg instanceof Node\Arg && $this->isTainted($arg->value, $context)) {
                    return true;
                }
            }
        }

        if ($expr instanceof Node\Expr\BinaryOp) {
            return $this->isTainted($expr->left, $context) || $this->isTainted($expr->right, $context);
        }

        if ($expr instanceof Node\Expr\Ternary) {
            return ($expr->if instanceof \PhpParser\Node\Expr && $this->isTainted($expr->if, $context)) || $this->isTainted($expr->else, $context) || $this->isTainted($expr->cond, $context);
        }

        if ($expr instanceof Node\Scalar\InterpolatedString) {
            foreach ($expr->parts as $part) {
                if ($part instanceof Node\Expr && $this->isTainted($part, $context)) {
                    return true;
                }
            }
        }

        return false;
    }

    private function isRequestVariable(Node\Expr\Variable $variable): bool
    {
        return $variable->name === 'request'
            || (is_string($variable->name) && isset($this->requestScopes[$this->scopeIndex()][$variable->name]));
    }

    private function isRequestHelper(Node\Expr $expr): bool
    {
        return $expr instanceof Node\Expr\FuncCall && $this->name($expr->name) === 'request';
    }
}
