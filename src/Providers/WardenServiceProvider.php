<?php

declare(strict_types=1);

namespace Dgtlss\Warden\Providers;

use Dgtlss\Warden\Commands\WardenAuditCommand;
use Dgtlss\Warden\Commands\WardenBaselineCommand;
use Dgtlss\Warden\Commands\WardenDoctorCommand;
use Dgtlss\Warden\Commands\WardenExplainCommand;
use Dgtlss\Warden\Commands\WardenHistoryCommand;
use Dgtlss\Warden\Commands\WardenInitCommand;
use Dgtlss\Warden\Commands\WardenRoutesCommand;
use Dgtlss\Warden\Commands\WardenRulesCommand;
use Dgtlss\Warden\Commands\WardenSyntaxCommand;
use Dgtlss\Warden\Commands\WardenTrendsCommand;
use Dgtlss\Warden\Notifications\Channels\DiscordChannel;
use Dgtlss\Warden\Notifications\Channels\EmailChannel;
use Dgtlss\Warden\Notifications\Channels\SlackChannel;
use Dgtlss\Warden\Notifications\Channels\TeamsChannel;
use Dgtlss\Warden\Services\NotificationDispatcher;
use Illuminate\Support\ServiceProvider;

final class WardenServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        // Resolve each channel inside its own error boundary, including configuration.
        foreach ([SlackChannel::class, DiscordChannel::class, TeamsChannel::class, EmailChannel::class] as $class) {
            $id = 'warden.channel.' . $class;
            if ($this->app->bound($id)) {
                continue;
            }
            $this->app->bind($id, fn (): \Closure => fn () => $this->app->make($class));
            $this->app->tag($id, 'warden.notification-factories');
        }
        $this->app->bind(NotificationDispatcher::class, fn (): NotificationDispatcher =>
            new NotificationDispatcher($this->app->tagged('warden.notification-factories')));
        $this->mergeConfigFrom(__DIR__ . '/../config/warden.php', 'warden');
    }

    public function boot(): void
    {
        $this->publishes([
            __DIR__ . '/../config/warden.php' => config_path('warden.php'),
        ], 'warden-config');

        if ($this->app->runningInConsole()) {
            $this->commands([
                WardenDoctorCommand::class,
                WardenRulesCommand::class,
                WardenExplainCommand::class,
                WardenRoutesCommand::class,
                WardenTrendsCommand::class,
                WardenHistoryCommand::class,
                WardenAuditCommand::class,
                WardenBaselineCommand::class,
                WardenInitCommand::class,
                WardenSyntaxCommand::class,
            ]);
        }

        $this->loadViewsFrom(__DIR__ . '/../views', 'warden');
    }
}
