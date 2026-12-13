<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Contracts\ReportFormatter;
use Dgtlss\Warden\Reporters\ConsoleReporter;
use Dgtlss\Warden\Reporters\GitHubReporter;
use Dgtlss\Warden\Reporters\GitLabReporter;
use Dgtlss\Warden\Reporters\HtmlReporter;
use Dgtlss\Warden\Reporters\JsonReporter;
use Dgtlss\Warden\Reporters\JunitReporter;
use Dgtlss\Warden\Reporters\MarkdownReporter;
use Dgtlss\Warden\Reporters\SarifReporter;
use InvalidArgumentException;

final class ReportFormatterFactory
{
    /** @param array<string, mixed>|null $comparison */
    public function make(string $format, bool $decorated = false, ?array $comparison = null): ReportFormatter
    {
        return match ($format) {
            'markdown' => new MarkdownReporter($comparison),
            'html' => new HtmlReporter($comparison),
            'console' => new ConsoleReporter($decorated),
            'json' => new JsonReporter(),
            'json-v2.1' => new JsonReporter(extended: true),
            'github' => new GitHubReporter(),
            'gitlab' => new GitLabReporter(),
            'sarif' => new SarifReporter(),
            'junit' => new JunitReporter(),
            default => throw new InvalidArgumentException(sprintf('Unsupported report format "%s".', $format)),
        };
    }
}
