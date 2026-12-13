<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use Dgtlss\Warden\Contracts\AuditServiceInterface;
use Dgtlss\Warden\Services\Source\AuthorizationSourceAnalyzer;
use Dgtlss\Warden\Services\Source\SourceFileDiscovery;
use Dgtlss\Warden\Services\Source\SourceWorkspace;
use Dgtlss\Warden\Support\Paths;
use Dgtlss\Warden\ValueObjects\AuditContext;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditResult;
use PhpParser\Error;
use PhpParser\NodeTraverser;
use PhpParser\NodeVisitor\NameResolver;
use PhpParser\ParserFactory;
use Throwable;

class AuthorizationAuditService implements AuditServiceInterface
{
    public function __construct(
        private readonly SourceFileDiscovery $discovery,
        private readonly AuthorizationSourceAnalyzer $analyzer,
        private readonly ?SourceWorkspace $workspace = null,
    ) {
    }

    /** @return list<array<string, mixed>> */
    public function routesReviewed(): array
    {
        return $this->analyzer->routesReviewed();
    }

    public function getName(): string
    {
        return 'authorization';
    }

    public function run(AuditContext $auditContext): AuditResult
    {
        $workspace = $this->workspace ?? new SourceWorkspace($auditContext->files);
        $startedAt = microtime(true);
        $routes = config('warden.audits.authorization.routes', []);
        $actions = config('warden.audits.authorization.sensitive_actions', ['store', 'update', 'destroy']);
        $controllers = config('warden.audits.authorization.sensitive_controllers', ['*Controller']);
        if (!is_array($routes) || !is_array($actions) || !is_array($controllers)
            || !$this->stringList($actions) || !$this->stringList($controllers)) {
            return AuditResult::failed($this->getName(), 'invalid_configuration', 'Authorization routes must map path patterns to middleware lists; sensitive_actions and sensitive_controllers must be lists of non-empty strings.');
        }
        foreach (['public_routes', 'api_patterns'] as $key) {
            $patterns = config('warden.audits.authorization.' . $key, []);
            if (!is_array($patterns) || !$this->stringList($patterns)) {
                return AuditResult::failed($this->getName(), 'invalid_configuration', $key . ' must be a list of route patterns.');
            }
        }
        foreach ($routes as $pattern => $middleware) {
            if (!is_string($pattern) || trim($pattern) === '' || !is_array($middleware) || !$this->stringList($middleware) || $middleware === []) {
                return AuditResult::failed($this->getName(), 'invalid_configuration', 'Each protected route pattern requires a non-empty list of middleware names.');
            }
        }

        $files = $this->discovery->discover($workspace, true);
        $errors = array_map(fn (AuditError $error): AuditError => new AuditError($this->getName(), $error->code, $error->message), $files['errors']);
        $sources = [];
        $scanned = 0;
        $parser = (new ParserFactory())->createForNewestSupportedVersion();
        foreach ($files['php'] as $file) {
            if ($this->timedOut($startedAt, $auditContext->timeout)) {
                $errors[] = new AuditError($this->getName(), 'timeout', 'Authorization source analysis exceeded the configured timeout.');
                break;
            }
            $path = Paths::source($file);
            try {
                $nodes = $workspace->parse($parser, $path, $file->getContents(), last: true);
                $sources[$path] = (new NodeTraverser(new NameResolver()))->traverse($nodes);
                $scanned++;
            } catch (Error) {
                // Parser messages may contain source literals, including credentials.
                $errors[] = new AuditError($this->getName(), 'parse_error', sprintf('Unable to parse %s for authorization analysis.', $path));
            } catch (Throwable) {
                $errors[] = new AuditError($this->getName(), 'unreadable_file', sprintf('Unable to read %s for authorization analysis.', $path));
            }
        }

        $result = $this->analyzer->analyze($sources, $routes, $actions, $controllers, fn (): bool => $this->timedOut($startedAt, $auditContext->timeout));
        if ($result['timed_out'] && !in_array('timeout', array_column($errors, 'code'), true)) {
            $errors[] = new AuditError($this->getName(), 'timeout', 'Authorization source analysis exceeded the configured timeout.');
        }
        if ($result['timed_out']) {
            $scanned = 0;
        }

        return new AuditResult($this->getName(), $result['findings'], $errors, coverage: [
            'scanned' => $scanned,
            'skipped' => $files['skipped'] + count($files['php']) - $scanned,
            'errors' => count($errors),
        ]);
    }

    /** @param array<mixed> $values
     *  @phpstan-assert-if-true list<string> $values
     */
    private function stringList(array $values): bool
    {
        if (!array_is_list($values)) {
            return false;
        }
        foreach ($values as $value) {
            if (!is_string($value) || trim($value) === '') {
                return false;
            }
        }
        return true;
    }

    /** @phpstan-impure */
    protected function timedOut(float $startedAt, int $timeout): bool
    {
        return microtime(true) - $startedAt >= $timeout;
    }
}
