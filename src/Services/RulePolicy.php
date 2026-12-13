<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services;

use Dgtlss\Warden\Enums\PolicyPreset;
use Dgtlss\Warden\Enums\RuleDisposition;
use Dgtlss\Warden\ValueObjects\AuditError;
use Dgtlss\Warden\ValueObjects\AuditResult;

final class RulePolicy
{
    /** @var array<string, \Dgtlss\Warden\Contracts\SourceRule> */
    private array $custom = [];

    /** @var array<string, \Dgtlss\Warden\ValueObjects\RuleDefinition> */
    private array $definitions = [];

    /** @return array<string, \Dgtlss\Warden\ValueObjects\RuleDefinition> */
    public function definitions(): array
    {
        if ($this->definitions !== []) {
            return $this->definitions;
        }
        $rules = RuleCatalogue::builtIn();
        $custom = config('warden.source_rules', []);
        if (!is_array($custom) || !array_is_list($custom)) {
            throw new \InvalidArgumentException('warden.source_rules must be a list of source rule classes.');
        }
        $instances = [];
        foreach ($custom as $class) {
            if (!is_string($class) || !is_a($class, \Dgtlss\Warden\Contracts\SourceRule::class, true)) {
                throw new \InvalidArgumentException('Source rules must implement SourceRule.');
            }
            $rule = app($class);
            $definition = $rule->definition();
            $id = $definition->id;
            if ($definition->audit !== 'source' || preg_match('/^custom\.[a-z0-9][a-z0-9_.-]*$/D', $id) !== 1 || isset($rules[$id]) || !$definition->configurable) {
                throw new \InvalidArgumentException('Expected a unique configurable custom.* source rule.');
            }
            $instances[$id] = $rule;
            $rules[$id] = $definition;
        }
        $this->custom = $instances;
        return $this->definitions = $rules;
    }

    /** @return array<string, \Dgtlss\Warden\Contracts\SourceRule> */
    public function sourceRules(): array
    {
        $this->definitions();
        return array_filter($this->custom, fn (string $id): bool => $this->enabled($id), ARRAY_FILTER_USE_KEY);
    }

    /** @return list<AuditError> */
    public function errors(): array
    {
        $this->definitions = [];
        try {
            $this->definitions();
        } catch (\Throwable $throwable) {
            return [new AuditError('configuration', 'invalid_source_rule', $throwable->getMessage())];
        }
        $overrides = config('warden.rule_overrides', []);
        if (!is_array($overrides)) {
            return [new AuditError('configuration', 'invalid_rule_overrides', 'warden.rule_overrides must be an array.')];
        }

        $errors = [];
        foreach ($overrides as $id => $value) {
            if (!is_string($id) || !($this->definitions[$id]->configurable ?? false)) {
                $errors[] = new AuditError('configuration', 'unknown_rule', sprintf('Unknown rule override "%s".', (string) $id));
                continue;
            }

            if (!is_string($value) || RuleDisposition::tryFrom($value) === null) {
                $errors[] = new AuditError('configuration', 'invalid_rule_disposition', sprintf('Rule "%s" must be enforced, advisory, or off.', $id));
            }
        }

        return $errors;
    }

    public function disposition(string $id, PolicyPreset $preset = PolicyPreset::Standard): ?RuleDisposition
    {
        $definition = $this->definitions()[$id] ?? null;
        if (!$definition?->configurable) {
            return null;
        }

        $overrides = config('warden.rule_overrides', []);
        $override = is_array($overrides) ? ($overrides[$id] ?? null) : null;

        $default = $preset->disposition($definition);
        return is_string($override) ? (RuleDisposition::tryFrom($override) ?? $default) : $default;
    }

    public function enabled(string $id): bool
    {
        return $this->disposition($id) !== RuleDisposition::Off;
    }

    /**
     * @param list<AuditResult> $results
     * @return list<AuditResult>
     */
    public function apply(array $results, PolicyPreset $preset = PolicyPreset::Standard): array
    {
        $updated = [];
        foreach ($results as $result) {
            $findings = [];
            foreach ($result->findings as $finding) {
                $disposition = $this->disposition($finding->id, $preset);
                if ($disposition === RuleDisposition::Off) {
                    continue;
                }

                $findings[] = $disposition instanceof RuleDisposition
                    ? $finding->withBlocking($disposition === RuleDisposition::Enforced)
                    : $finding;
            }

            $updated[] = $result->withFindings($findings);
        }

        return $updated;
    }

    /** @return list<string> */
    public function ruleIds(): array
    {
        return array_keys(array_filter($this->definitions(), static fn ($rule): bool => $rule->configurable));
    }
}
