<?php if (!$auditReport->redacted): ?>
<button type="button" class="copy interactive" data-hash="<?= $finding->fingerprint() ?>">
    <?= $icon('copy') ?><?= $icon('check') ?><span aria-live="polite">Copy fingerprint</span>
</button>
<noscript><code><?= $finding->fingerprint() ?></code></noscript>
<?php endif ?>
