<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Enums\PolicyPreset;
use Dgtlss\Warden\Services\RulePolicy;
use Illuminate\Console\Command;

final class WardenRulesCommand extends Command
{
    protected $signature = 'warden:rules {--audit=} {--enforced} {--markdown : Render the rule catalogue as Markdown} {--preset= : Policy preset (standard|strict|api|legacy)}';

    protected $description = 'List registered rules and their effective dispositions';

    public function handle(RulePolicy $policy): int
    {
        try {
            $preset = PolicyPreset::resolve($this->option('preset'));
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());
            return 2;
        }
        foreach ($policy->errors() as $error) {
            $this->error($error->message);
            return 2;
        }
        $rows = [];
        foreach ($policy->definitions() as $rule) {
            $effective = $policy->disposition($rule->id, $preset) ?? $rule->default;
            if (($this->option('audit') && $this->option('audit') !== $rule->audit) || ($this->option('enforced') && $effective->value !== 'enforced')) {
                continue;
            }
            $rows[] = [$rule->id, $rule->audit, $rule->severity->value, $rule->default->value, $effective->value, $rule->configurable ? 'yes' : 'no', $rule->description];
        }
        $headers = ['Rule', 'Audit', 'Severity', 'Default', 'Effective', 'Configurable', 'Purpose'];
        if ($this->option('markdown')) {
            foreach ([$headers, array_fill(0, count($headers), '---'), ...$rows] as $row) {
                $this->output->writeln('| ' . implode(' | ', str_replace('|', '\|', $row)) . ' |', \Symfony\Component\Console\Output\OutputInterface::OUTPUT_RAW);
            }
        } else {
            $this->table($headers, $rows);
        }
        return $rows === [] ? 2 : 0;
    }
}
