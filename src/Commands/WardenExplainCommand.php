<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Commands;

use Dgtlss\Warden\Enums\PolicyPreset;
use Dgtlss\Warden\Services\RulePolicy;
use Illuminate\Console\Command;

final class WardenExplainCommand extends Command
{
    protected $signature = 'warden:explain {rule} {--preset= : Policy preset (standard|strict|api|legacy)}';

    protected $description = 'Explain a rule and how to address it';

    public function handle(RulePolicy $policy): int
    {
        try {
            $preset = PolicyPreset::resolve($this->option('preset'));
        } catch (\InvalidArgumentException $invalidArgumentException) {
            $this->error($invalidArgumentException->getMessage());
            return 2;
        }
        $id = (string) $this->argument('rule');
        if ($policy->errors() !== [] || !isset($policy->definitions()[$id])) {
            $this->error('Unknown rule or invalid rule configuration. Run warden:rules.');
            return 2;
        }
        $rule = $policy->definitions()[$id];
        $this->info($id);
        $this->line($rule->description);
        $this->table(['Audit', 'Severity', 'Default', 'Effective'], [
            [$rule->audit, $rule->severity->value, $rule->default->value, ($policy->disposition($id, $preset) ?? $rule->default)->value],
        ]);
        $this->line($rule->remediation);
        $this->line($rule->configurable ? "Configure warden.rule_overrides['$id']." : 'This rule has a fixed disposition.');
        $this->line('https://github.com/dgtlss/warden/blob/main/docs/rules.md');
        return 0;
    }
}
