<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Services\Audits;

use Composer\InstalledVersions;
use Dgtlss\Warden\Services\RuleCatalogue;
use Dgtlss\Warden\ValueObjects\Finding;

/** Production hints. A gate or policy may be registered outside config files. */
final class LaravelReview
{
    /** @return list<Finding> */
    public function findings(): array
    {
        $rules = RuleCatalogue::builtIn();
        $findings = [];
        $disk = config('filesystems.default');
        $channel = config('logging.default');
        $domains = config('sanctum.stateful', []);
        $conditions = [
            'sanctum.expiration' => config('sanctum') !== null && !config('sanctum.expiration'),
            'sanctum.stateful' => is_array($domains) && array_filter($domains, static fn ($domain): bool => is_string($domain) && str_contains($domain, '*')) !== [],
            'passport.lifetime' => InstalledVersions::isInstalled('laravel/passport') || config('passport') !== null,
            'horizon.access' => config('horizon') !== null && !in_array('auth', (array) config('horizon.middleware'), true),
            'pulse.access' => config('pulse') !== null && config('pulse.enabled', true) && !in_array('auth', (array) config('pulse.middleware'), true),
            'telescope.access' => config('telescope.enabled') === true,
            'filesystem.public' => is_string($disk) && ($disk === 'public' || config("filesystems.disks.$disk.visibility") === 'public'),
            'logging.debug' => is_string($channel) && $this->logsDebug($channel),
        ];
        foreach ($conditions as $name => $applies) {
            if ($applies) {
                $file = $name === 'filesystem.public' ? 'filesystems' : explode('.', $name)[0];
                $findings[] = $rules['laravel.' . $name]->finding('config/' . $file . '.php');
            }
        }
        foreach ((array) config('auth.passwords', []) as $broker => $values) {
            if (!is_array($values) || ($values['expire'] ?? 0) <= 0 || $values['expire'] > 60 || ($values['throttle'] ?? 0) <= 0) {
                $findings[] = $rules['laravel.password.reset']->finding('config/auth.php', identity: 'broker:' . $broker);
            }
        }
        return $findings;
    }

    private function logsDebug(string $channel): bool
    {
        $channels = config('logging.channels', []);
        if (!is_array($channels)) {
            return false;
        }

        $pending = [$channel];
        $visited = [];
        while ($pending !== []) {
            $name = array_pop($pending);
            $settings = $channels[$name] ?? null;
            if (isset($visited[$name]) || !is_array($settings)) {
                continue;
            }
            $visited[$name] = true;
            if (($settings['driver'] ?? null) === 'stack') {
                foreach ((array) ($settings['channels'] ?? []) as $member) {
                    if (is_string($member)) {
                        $pending[] = $member;
                    }
                }
            } elseif (is_string($settings['level'] ?? null) && strtolower($settings['level']) === 'debug') {
                return true;
            }
        }
        return false;
    }
}
