<?php
$first = $group['findings'][0];
$fails = $auditReport->failsGate($first);
$count = count($group['findings']);
$impact = $impactLabel($first, $fails);
?>
<details open class="finding <?= $group['severity'] ?>"
         data-source="<?= $escape($first->source) ?>" data-fails="<?= (int) $fails ?>">
    <summary>
        <span class="badge">
            <svg class="icon" viewBox="0 0 24 24" aria-hidden="true">
                <path d="M4 19v-3"/><path d="M9 19v-7"/><path d="M14 19V8"/><path d="M19 19V4"/>
            </svg>
            <?= ucfirst($group['severity']) ?>
        </span>
        <span class="identity">
            <strong><?= $escape($first->title) ?></strong>
            <span class="location">
                <?php if ($count > 1): ?>
                <span class="instances"><?= $icon('layers') ?><span><?= $count ?> occurrences</span></span>
                <?php elseif ($first->path !== null || $first->package !== null): ?>
                <code><?= $icon($first->path ? 'file' : 'scope') ?><?= $escape(($first->path ?? $first->package) . ($first->line ? ':' . $first->line : '')) ?></code>
                <?php endif ?>
                <span><?= $escape($label($first->source)) ?></span>
            </span>
        </span>
        <span class="impact <?= $fails ? 'failure' : '' ?>"><?= $icon($fails ? 'block' : 'info') ?><?= $impact ?></span>
        <?= $icon('chevron') ?>
    </summary>
    <div class="evidence">
        <?php if ($first->remediation): ?>
        <div class="fix"><?= $icon('fix') ?><div><b>Recommended fix</b><p><?= $escape($first->remediation) ?></p></div></div>
        <?php endif ?>
        <?php if ($auditReport->redacted): ?>
        <div class="occurrence" data-count="<?= $count ?>"><code class="rule"><?= $escape($first->id) ?></code></div>
        <?php else: ?>
            <?php if ($count > 1): ?><code class="rule"><?= $escape($first->id) ?></code><?php endif ?>
            <?php foreach ($group['findings'] as $finding): ?>
            <div class="occurrence">
                <?php if ($finding->description !== $finding->title): ?><p><?= $escape($finding->description) ?></p><?php endif ?>
                <?php if ($finding->reference): ?><code><?= $escape($finding->reference) ?></code><?php endif ?>
                <?php if ($finding->package && $finding->path): ?><code><?= $escape($finding->package) ?></code><?php endif ?>
                <div class="tools">
                    <?php if ($count > 1): ?>
                    <code><?= $icon($finding->path ? 'file' : 'scope') ?><?= $escape(($finding->path ?? $finding->package ?? $finding->source) . ($finding->line ? ':' . $finding->line : '')) ?></code>
                    <?php else: ?>
                    <code class="rule"><?= $icon('code') ?><?= $escape($first->id) ?></code>
                    <?php endif ?>
                    <?php require __DIR__ . '/copy.php'; ?>
                </div>
            </div>
            <?php endforeach ?>
        <?php endif ?>
    </div>
</details>
