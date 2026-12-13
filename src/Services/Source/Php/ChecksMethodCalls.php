<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Php;

use Dgtlss\Warden\Enums\Severity;
use PhpParser\Node;

/** @internal */
trait ChecksMethodCalls
{
    private function inspectStaticCall(Node\Expr\StaticCall $staticCall): void
    {
        $class = strtolower($this->name($staticCall->class));
        $method = strtolower($this->name($staticCall->name));
        $first = $this->argument($staticCall, $this->endsWith($class, 'http') && $method === 'send' ? 1 : 0);

        if ($this->endsWith($class, 'db') && in_array($method, ['select', 'insert', 'update', 'delete', 'statement', 'raw'], true) && $first instanceof Node\Expr && $this->isDynamicString($first)) {
            $this->add('source.php.sql-dynamic-raw', 'Dynamic data is interpolated into raw SQL', Severity::High, 'Raw SQL contains interpolation or concatenation instead of parameter bindings.', 'Use query builder methods or positional/named bindings.', $staticCall);
        }

        if ($this->endsWith($class, 'http') && in_array($method, ['get', 'post', 'put', 'patch', 'delete', 'head', 'send'], true) && $first instanceof Node\Expr) {
            $this->addTaintedFinding('source.php.ssrf-tainted-url', $first, $staticCall, 'User-controlled input determines an outbound URL', Severity::High, 'Validate scheme, host, port, DNS result, and redirects against an allowlist.');
        }

        if ($this->endsWith($class, 'storage') && in_array($method, ['get', 'put', 'move', 'copy', 'delete', 'download', 'readstream', 'writestream'], true) && $first instanceof Node\Expr) {
            $this->addTaintedFinding('source.php.path-traversal', $first, $staticCall, 'User-controlled path reaches Laravel storage', Severity::High, 'Map external identifiers to server-owned paths instead of accepting a path from the request.');
        }

        if (($this->endsWith($class, 'redirect') || $this->endsWith($class, 'redirector')) && in_array($method, ['away', 'to'], true) && $first instanceof Node\Expr) {
            $this->addTaintedFinding('source.php.open-redirect', $first, $staticCall, 'User-controlled input determines a redirect target', Severity::Medium, 'Use named internal routes or an explicit destination allowlist.');
        }

        if ($this->endsWith($class, 'model') && $method === 'unguard') {
            $this->add('source.laravel.mass-assignment-disabled', 'Global mass-assignment protection is disabled', Severity::Medium, 'Model::unguard() permits unrestricted mass assignment for every model.', 'Scope unguarding narrowly to trusted seed/import code or use explicit fillable attributes.', $staticCall, false);
        }

        if ($this->endsWith($class, 'log') && in_array($method, ['debug', 'info', 'notice', 'warning', 'error', 'critical', 'alert', 'emergency', 'log', 'withcontext', 'sharecontext'], true)
            && ($this->hasSecurityContext($staticCall) || $this->logsRequestData($staticCall))) {
            $this->add('source.php.sensitive-log', 'Sensitive value may be written to logs', Severity::Medium, 'A log statement references request or secret-named data.', 'Log an opaque identifier and redact credentials, tokens, and personal data.', $staticCall, false);
        }

        if ($this->endsWith($class, 'http') && $method === 'withoutverifying') {
            $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'Http::withoutVerifying() permits man-in-the-middle attacks.', 'Remove withoutVerifying() and configure the correct CA certificate.', $staticCall);
        }

        if ($this->endsWith($class, 'http') && $method === 'withoptions' && $first instanceof Node\Expr\Array_ && $this->arrayBoolean($first, 'verify') === false) {
            $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'The Laravel HTTP client is configured with verify=false.', 'Remove the override and configure the correct CA certificate.', $staticCall);
        }
    }

    private function logsRequestData(Node\Expr\StaticCall $call): bool
    {
        foreach ($call->getArgs() as $argument) {
            $value = $argument->value;
            if ($value instanceof Node\Expr\Array_) {
                foreach ($value->items as $item) {
                    if ($this->isTainted($item->value)) {
                        return true;
                    }
                }
            } elseif ($this->isTainted($value)) {
                return true;
            }
        }
        return false;
    }

    private function inspectMethodCall(Node\Expr\MethodCall $methodCall): void
    {
        $method = strtolower($this->name($methodCall->name));
        $first = $this->argument($methodCall, 0);

        if (in_array($method, ['whereraw', 'selectraw', 'orderbyraw', 'havingraw', 'groupbyraw', 'fromraw'], true) && $first instanceof Node\Expr && $this->isDynamicString($first)) {
            $this->add('source.php.sql-dynamic-raw', 'Dynamic data is interpolated into raw SQL', Severity::High, 'A raw query-builder expression contains interpolation or concatenation.', 'Use the method binding argument or a structured query-builder API.', $methodCall);
        }

        if (in_array($method, ['away', 'to'], true) && $first instanceof Node\Expr && ($method === 'away' || str_contains(strtolower($this->normalized($methodCall->var)), 'redirect'))) {
            $this->addTaintedFinding('source.php.open-redirect', $first, $methodCall, 'User-controlled input determines a redirect target', Severity::Medium, 'Use a named route or validate an external destination against an allowlist.');
        }

        if (in_array($method, ['request', 'get', 'post', 'put', 'patch', 'delete', 'head'], true)
            && preg_match('/client|guzzle|http/i', $this->normalized($methodCall->var)) === 1) {
            $url = $method === 'request' ? $this->argument($methodCall, 1) : $first;
            if ($url instanceof Node\Expr) {
                $this->addTaintedFinding('source.php.ssrf-tainted-url', $url, $methodCall, 'User-controlled input determines an outbound URL', Severity::High, 'Validate scheme, host, port, DNS result, and redirects against an allowlist.');
            }
        }

        if ($method === 'withoutverifying') {
            $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'withoutVerifying() permits man-in-the-middle attacks.', 'Remove the override and configure the correct CA certificate.', $methodCall);
        }

        if ($method === 'withoptions' && $first instanceof Node\Expr\Array_ && $this->arrayBoolean($first, 'verify') === false) {
            $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'An HTTP client is configured with verify=false.', 'Remove the override and configure the correct CA certificate.', $methodCall);
        }

        if ($method === 'withoutmiddleware' && $first instanceof Node\Expr && preg_match('/(?:VerifyCsrfToken|ValidateCsrfToken|PreventRequestForgery)/i', $this->normalized($first)) === 1) {
            $this->add('source.laravel.csrf-disabled', 'Laravel request-forgery middleware is explicitly disabled', Severity::Critical, 'Application code removes Laravel CSRF/request-forgery protection.', 'Remove the exclusion or scope it to a narrowly reviewed webhook route with alternative verification.', $methodCall);
        }
    }
}
