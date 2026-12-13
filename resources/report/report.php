<!doctype html>
<html lang="en">
<head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width,initial-scale=1">
    <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'sha256-<?= $styleHash ?>'; script-src 'sha256-<?= $scriptHash ?>'; base-uri 'none'; form-action 'none'">
    <title><?= $status ?> · Warden security audit</title>
    <style><?= $style ?></style>
</head>
<body id="top">
<header>
    <div class="wrap topbar">
        <div class="brand"><?= $logo ?></div>
        <h1><?= $partial ? 'Partial source scan' : 'Security audit' ?></h1>
        <time datetime="<?= $escape($data['run']['scanned_at']) ?>"><?= $icon('calendar') ?><?= $date->format('j M Y, H:i') ?> UTC</time>
        <button type="button" id="theme" class="interactive" aria-label="Switch to light theme" title="Switch theme"><?= $icon('sun') ?><?= $icon('moon') ?></button>
        <button type="button" id="print" class="interactive" aria-label="Print report"><?= $icon('print') ?><span>Print report</span></button>
    </div>
</header>
<main class="wrap">
    <section class="overview gate-<?= $gate ?>" aria-label="Scan summary">
        <div class="outcome">
            <div class="verdict">
                <?php require __DIR__ . '/shield.php'; ?>
                <div class="decision">
                    <h2><?= $status ?></h2>
                    <p><?= $reason ?></p>
                    <?php if ($summary['total'] > 0): ?>
                    <div class="dispositions">
                        <span><?= $icon('block') ?><?= $summary['blocking'] ?> enforced</span>
                        <span><?= $icon('info') ?><?= $summary['advisory'] ?> advisory</span>
                    </div>
                    <?php endif ?>
                </div>
            </div>
            <div class="breakdown">
                <div class="ring">
                    <svg viewBox="0 0 120 120" aria-hidden="true">
                        <circle cx="60" cy="60" r="53" class="track"/>
                        <?php foreach ($segments as $level => $arc): ?>
                        <circle cx="60" cy="60" r="53" pathLength="100" class="<?= $level ?>" stroke-dasharray="<?= $arc['length'] ?> 100" stroke-dashoffset="<?= $arc['offset'] ?>"/>
                        <?php endforeach ?>
                    </svg>
                    <b class="<?= $summary['total'] >= 1000 ? 'large-count' : '' ?>"><?= number_format($summary['total']) ?></b><span><?= $summary['total'] === 1 ? 'Finding' : 'Findings' ?></span>
                </div>
                <div class="legend" role="group" aria-label="Findings by severity">
                    <?php foreach ($summary['severity'] as $level => $count): ?>
                    <button type="button" class="<?= $level ?>" data-level="<?= $level ?>" data-count="<?= $count ?>" disabled>
                        <span><?= ucfirst($level) ?></span><b><?= number_format($count) ?></b>
                    </button>
                    <?php endforeach ?>
                </div>
            </div>
        </div>
        <dl class="facts">
            <?php foreach ([
                ['terminal', 'Profile', $auditReport->context->profile === 'ci' ? 'CI' : ucfirst($auditReport->context->profile)],
                ['scope', 'Scope', ucfirst($auditReport->context->scope)],
                ['threshold', 'Fail on', ucfirst($auditReport->failOn)],
                ['clock', 'Duration', $elapsed($duration)],
                ['exit', 'Exit code', (string) $gate],
            ] as [$glyph, $key, $value]): ?>
            <div><dt><?= $icon($glyph) ?><?= $key ?></dt><dd><?= $escape($value) ?></dd></div>
            <?php endforeach ?>
        </dl>
    </section>
    <?php if ($auditReport->redacted || $auditReport->context->preset !== \Dgtlss\Warden\Enums\PolicyPreset::Standard): ?>
    <div class="delta">
        <b><?= ucfirst($auditReport->context->preset->value) ?> policy</b>
        <?php if ($auditReport->redacted): ?><span>Redacted report · Project details and fingerprints withheld</span><?php endif ?>
    </div>
    <?php endif ?>
    <?php if (isset($comparison['summary'])): ?>
    <section class="delta" aria-label="Comparison">
        <b><?= ($comparison['gate']['mode'] ?? 'all') === 'introduced' ? 'Gate on new findings' : 'Gate on all findings' ?></b>
        <?php foreach ($comparison['summary'] as $key => $count): ?><span><?= (int) $count ?> <?= $escape($key) ?></span><?php endforeach ?>
    </section>
    <?php endif ?>
    <div class="sections">
        <nav aria-label="Report sections">
            <?php foreach ($tabs as $key => [$name, $count, $glyph]): ?>
            <a href="#<?= $key ?>" id="tab-<?= $key ?>"><?= $icon($glyph) ?><?= $name ?><span><?= number_format($count) ?></span></a>
            <?php endforeach ?>
        </nav>
        <?php if (count($groups) > 1): ?>
        <button id="expand" class="interactive" type="button" aria-controls="findings"><?= $icon('expand') ?><?= $icon('collapse') ?><span>Expand all</span></button>
        <?php endif ?>
    </div>
    <section id="findings" class="panel" aria-labelledby="tab-findings">
        <h2>Active findings</h2>
        <?php if ($groups === []): ?>
        <p class="empty"><?= $gate === 2 ? 'No findings recorded before the scan stopped.' : 'No active findings in this scan.' ?></p>
        <?php else: ?>
        <div class="filters interactive">
            <label class="search"><?= $icon('search') ?><input type="search" aria-label="Search findings" placeholder="<?= $auditReport->redacted ? 'Search findings or rules' : 'Search findings, rules or files' ?>" aria-keyshortcuts="/"><kbd>/</kbd></label>
            <label><?= $icon('bars') ?><select aria-label="Severity" id="severity">
                <option value="">All severities</option>
                <?php foreach ($summary['severity'] as $level => $count): ?><option value="<?= $level ?>"><?= ucfirst($level) ?> (<?= $count ?>)</option><?php endforeach ?>
            </select><?= $icon('chevron') ?></label>
            <label><?= $icon('layers') ?><select aria-label="Audit" id="audit">
                <option value="">All audits</option>
                <?php foreach (array_unique(array_column($auditReport->findings(), 'source')) as $source): ?>
                <option value="<?= $escape($source) ?>"><?= $escape($label($source)) ?></option>
                <?php endforeach ?>
            </select><?= $icon('chevron') ?></label>
            <?php if ($failureCount > 0): ?>
            <button id="gateOnly" type="button" aria-pressed="false"><span aria-hidden="true"></span>Fails gate</button>
            <?php endif ?>
        </div>
        <div class="results" hidden><span role="status"></span><button type="button" id="reset">Clear filters</button></div>
        <div class="findings-list">
        <?php foreach ($groups as $group): ?>
            <?php require __DIR__ . '/finding.php'; ?>
        <?php endforeach ?>
        </div>
        <?php endif ?>
    </section>
    <section id="coverage" class="panel" aria-labelledby="tab-coverage">
        <h2>Audit coverage</h2>
        <div class="table-scroll">
            <table>
                <thead><tr><th>Audit</th><th>Result</th><th>Findings</th><th>Scanned</th><th>Skipped</th><th>Errors</th><th>Duration</th></tr></thead>
                <tbody>
                <?php foreach ($auditReport->audits as $audit): ?>
                <tr><th><?= $escape($label($audit->audit)) ?></th>
                    <td data-label="Result" class="<?= $audit->succeeded() ? 'success' : 'failure' ?>"><?= $audit->succeeded() ? 'Complete' : 'Failed' ?></td>
                    <td data-label="Findings"><?= count($audit->findings) ?></td>
                    <td data-label="Scanned"><?= $escape((string) ($audit->coverage['scanned'] ?? '—')) ?></td>
                    <td data-label="Skipped"><?= $escape((string) ($audit->coverage['skipped'] ?? '—')) ?></td>
                    <td data-label="Errors"><?= count($audit->errors) ?></td>
                    <td data-label="Duration"><?= $elapsed($audit->durationMs) ?></td></tr>
                <?php endforeach ?>
                </tbody>
            </table>
        </div>
        <p class="note">A dash means the audit did not supply a file count.</p>
    </section>
    <section id="ignored" class="panel" aria-labelledby="tab-ignored">
        <h2>Ignored findings</h2>
        <?php if (!$auditReport->ignoredFindings): ?><p class="empty">No findings were ignored by the baseline or configured exceptions.</p><?php endif ?>
        <?php foreach ($auditReport->ignoredFindings as $finding): ?>
        <article class="record">
            <h3><?= $escape($finding->title) ?></h3>
            <p><?= $escape(($finding->path ?? $finding->package ?? $finding->source) . ($finding->line ? ':' . $finding->line : '')) ?></p>
            <div class="tools"><code><?= $escape($finding->id) ?></code><?php require __DIR__ . '/copy.php'; ?></div>
        </article>
        <?php endforeach ?>
    </section>
    <section id="errors" class="panel" aria-labelledby="tab-errors">
        <h2>Scan errors</h2>
        <?php if (!$auditReport->errors()): ?><p class="empty">All selected audits completed without errors.</p><?php endif ?>
        <?php foreach ($auditReport->errors() as $error): ?>
        <article class="record"><h3><?= $icon('alert') ?><?= $escape($label($error->audit)) ?></h3>
            <code><?= $escape($error->code) ?></code><p><?= $escape($error->message) ?></p></article>
        <?php endforeach ?>
    </section>
</main>
<footer class="wrap"><span>Generated by Warden<?= $auditReport->redacted ? '' : ' ' . $escape($data['warden_version']) ?></span><a href="#top">Back to top <?= $icon('up') ?></a></footer>
<script><?= $script ?></script>
</body>
</html>
