<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Source\Php;

use Dgtlss\Warden\Enums\Severity;
use PhpParser\Node;

/** @internal */
trait ChecksFunctions
{
    private function inspectFunctionCall(Node\Expr\FuncCall $funcCall): void
    {
        $name = $this->name($funcCall->name);
        $first = $this->argument($funcCall, 0);

        if (in_array($name, ['exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'popen'], true) && $first instanceof Node\Expr) {
            $this->addTaintedFinding('source.php.command-tainted-input', $first, $funcCall, 'User-controlled input reaches a shell command', Severity::Critical, 'Use Symfony Process argument arrays and never concatenate request data into a shell command.');
        }

        if ($name === 'unserialize' && $first instanceof Node\Expr && !$this->hasSafeAllowedClasses($funcCall)) {
            $this->addTaintedFinding('source.php.unsafe-deserialization', $first, $funcCall, 'User-controlled input reaches unserialize()', Severity::High, 'Use JSON or pass allowed_classes => false after validating the payload.');
        }

        if (in_array($name, ['file_get_contents', 'fopen', 'readfile', 'file_put_contents'], true) && $first instanceof Node\Expr) {
            $this->addTaintedFinding('source.php.path-traversal', $first, $funcCall, 'User-controlled path reaches a filesystem operation', Severity::High, 'Resolve the path beneath an allowlisted root and reject traversal before accessing it.');
        }

        if ($name === 'redirect' && $first instanceof Node\Expr) {
            $this->addTaintedFinding('source.php.open-redirect', $first, $funcCall, 'User-controlled input determines a redirect target', Severity::Medium, 'Redirect to named internal routes or validate the target against an explicit host allowlist.');
        }

        if ($name === 'header' && $first instanceof Node\Expr && str_contains(strtolower($this->normalized($first)), 'location:')) {
            $this->addTaintedFinding('source.php.open-redirect', $first, $funcCall, 'User-controlled input determines a Location header', Severity::Medium, 'Use a named internal route or validate an external destination against an allowlist.');
        }

        if ($name === 'stream_context_create' && $first instanceof Node\Expr\Array_
            && ($this->arrayContainsBoolean($first, ['verify_peer', 'verify_peer_name'], false)
                || $this->arrayContainsBoolean($first, ['allow_self_signed'], true))) {
            $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'The stream context disables peer verification or permits self-signed certificates.', 'Enable peer and peer-name verification and use a trusted certificate authority.', $funcCall);
        }

        $second = $this->argument($funcCall, 1);
        $third = $this->argument($funcCall, 2);
        if ($name === 'curl_setopt' && $second instanceof \PhpParser\Node\Expr && $third instanceof \PhpParser\Node\Expr) {
            $option = strtoupper($this->name($second));
            if (in_array($option, ['CURLOPT_SSL_VERIFYPEER', 'CURLOPT_SSL_VERIFYHOST'], true) && $this->isFalseLike($third)) {
                $this->add('source.php.tls-verification-disabled', 'TLS certificate verification is disabled', Severity::High, 'Disabling TLS verification permits man-in-the-middle attacks.', 'Remove the override and trust the correct certificate authority.', $funcCall);
            }

            if ($option === 'CURLOPT_URL') {
                $this->addTaintedFinding('source.php.ssrf-tainted-url', $third, $funcCall, 'User-controlled input determines an outbound URL', Severity::High, 'Validate scheme, host, port, DNS result, and redirect destinations against an allowlist.');
            }
        }

        if (str_starts_with($name, 'mcrypt_')) {
            $this->add('source.php.weak-cipher', 'Deprecated mcrypt cipher is used', Severity::High, 'mcrypt is obsolete and does not provide modern authenticated encryption.', 'Use Laravel encryption or libsodium.', $funcCall);
        }

        if (in_array($name, ['openssl_encrypt', 'openssl_decrypt'], true) && $second instanceof \PhpParser\Node\Expr) {
            $cipher = strtolower($this->stringValue($second) ?? '');
            if ($cipher !== '' && preg_match('/(?:^|[-_])(des|3des|rc2|rc4|ecb)(?:$|[-_])/', $cipher) === 1) {
                $this->add('source.php.weak-cipher', 'Weak or unauthenticated cipher is used', Severity::High, sprintf('The configured cipher "%s" is unsuitable for protecting sensitive data.', $cipher), 'Use Laravel encryption or an authenticated AES-GCM/libsodium construction.', $funcCall);
            }
        }

        if (in_array($name, ['dd', 'dump', 'var_dump', 'phpinfo'], true)) {
            $this->add('source.php.debug-call', 'Debug function remains in application source', Severity::Low, sprintf('%s() may disclose application data when executed.', $name), 'Remove the call or ensure it cannot execute outside local development.', $funcCall, false);
        }

        if (in_array($name, ['md5', 'sha1'], true) && $this->hasSecurityContext($funcCall)) {
            $this->add('source.php.weak-hash-context', 'Weak hash appears in a security context', Severity::Medium, sprintf('%s() is not suitable for passwords, signatures, or security tokens.', $name), 'Use password_hash, hash_hmac with SHA-256+, or a framework security primitive.', $funcCall, false);
        }

        if (in_array($name, ['rand', 'mt_rand', 'uniqid'], true) && $this->hasSecurityContext($funcCall)) {
            $this->add('source.php.insecure-rng-context', 'Non-cryptographic randomness appears in a security context', Severity::Medium, sprintf('%s() must not generate secrets or tokens.', $name), 'Use random_bytes(), random_int(), or Str::random().', $funcCall, false);
        }
    }
}
