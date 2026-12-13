<svg class="shield" viewBox="0 0 120 120" fill="none" aria-hidden="true">
    <defs>
        <linearGradient id="enamel" x1="0" x2=".85" y1="0" y2="1">
            <stop stop-color="currentColor" stop-opacity=".43"/>
            <stop offset=".64" stop-color="currentColor" stop-opacity=".06"/>
            <stop offset="1" stop-color="currentColor" stop-opacity=".26"/>
        </linearGradient>
        <linearGradient id="rim" x1=".25" x2=".7" y1="0" y2="1">
            <stop stop-color="currentColor"/>
            <stop offset=".55" stop-color="currentColor" stop-opacity=".56"/>
            <stop offset="1" stop-color="currentColor"/>
        </linearGradient>
        <path id="plate" d="M60 14C70 20 84 24 97 27V55C97 77 84 95 60 106 36 95 23 77 23 55V27C36 24 50 20 60 14Z"/>
    </defs>
    <g stroke="currentColor" stroke-width=".75">
        <?php for ($i = 1; $i <= 11; $i++): ?>
        <use href="#plate" transform="translate(60 60) scale(<?= 1 + $i * 0.17 ?>) translate(-60 -60)" stroke-opacity="<?= round(.24 * (1 - $i / 12) ** 2, 3) ?>"/>
        <?php endfor ?>
    </g>
    <use href="#plate" stroke="url(#rim)" stroke-width="2.2" fill="url(#enamel)" stroke-linejoin="round"/>
    <use href="#plate" stroke="currentColor" stroke-opacity=".45" stroke-width="1" transform="translate(8.4 8.4) scale(.86)"/>
    <path d="M60 21v77C39 87 28 73 28 55V31Q46 27 60 21Z" fill="currentColor" opacity=".09"/>
    <path d="<?= ['m43 59 11 11 23-26', 'm48 44 24 24m0-24L48 68', 'M60 38v23m0 13v1'][$gate] ?>" stroke="currentColor" stroke-width="6" stroke-linecap="round" stroke-linejoin="round"/>
</svg>
