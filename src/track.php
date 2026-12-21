<?php
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/includes/db.php';
require_once __DIR__ . '/includes/command_injection_setting.php';
require_once __DIR__ . '/includes/shipment_tracking.php';

$conn = getDB();
ensureCommandInjectionSetting($conn);
$mode = getDifficulty('cmd_injection');
$requested = array_key_exists('tracking', $_GET);
$input = $requested ? $_GET['tracking'] : '';
$result = $requested ? shipmentTracking($input, $mode) : null;
$inputValue = is_string($input) && strlen($input) <= 96 && preg_match('/[\x00-\x1F\x7F]/', $input) !== 1 ? $input : '';
if ($result !== null) {
    http_response_code($result['http_status']);
}
$shipment = $result['shipment'] ?? null;
$execution = $result['execution'] ?? null;
$pageTitle = 'Track Shipment';

function ciEscape(mixed $value): string {
    return htmlspecialchars(is_scalar($value) ? (string)$value : '', ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

include __DIR__ . '/includes/header.php';
?>
<style>
.tracking-layout { display:grid; grid-template-columns:minmax(0, 2fr) minmax(250px, 1fr); gap:20px; }
.tracking-card { background:var(--card-bg); border-radius:var(--radius); box-shadow:var(--shadow); padding:20px; margin-bottom:20px; }
.tracking-form { display:flex; gap:10px; align-items:end; flex-wrap:wrap; }
.tracking-field { flex:1; min-width:220px; }
.tracking-field label { display:block; margin-bottom:6px; font-weight:600; }
.tracking-field input { width:100%; padding:12px; border:1px solid #ccc; border-radius:6px; font:inherit; }
.tracking-summary { display:grid; grid-template-columns:repeat(2,minmax(0,1fr)); gap:12px; margin:16px 0; }
.tracking-summary div { background:#f7f7f7; border-radius:6px; padding:12px; }
.tracking-summary dt { font-size:12px; color:#666; }
.tracking-summary dd { margin:4px 0 0; font-weight:600; }
.tracking-timeline { padding-left:22px; }
.tracking-timeline li { margin:10px 0; }
.tracking-timeline p, .tracking-caption { color:#666; font-size:12px; margin:4px 0; }
.tracking-output { white-space:pre-wrap; overflow-wrap:anywhere; background:#161616; color:#d6ffd6; padding:14px; border-radius:6px; }
@media (max-width:760px) { .tracking-layout { grid-template-columns:1fr; } }
</style>

<div class="page-header">
    <h1>Track your shipment</h1>
    <p>Enter a tracking number to see the latest delivery update.</p>
    <?php if (showHints()): ?><div class="vuln-info"><span>Public shipment tracking &nbsp;|&nbsp; Training difficulty:</span> <?= difficultyBadge($mode) ?></div><?php endif; ?>
</div>

<?php if (showHints() && $mode === 'low'): ?>
<div class="alert alert-warning" style="font-size:12px;">
    🔴 <strong>Command injection:</strong> the tracking value is passed into a shell command inside the isolated worker, so shell metacharacters run extra commands. Output is shown below the result.
</div>
<?php elseif (showHints() && $mode === 'medium'): ?>
<div class="alert alert-warning" style="font-size:12px;">
    🟠 <strong>MEDIUM:</strong> common separators (<code>; &amp; |</code>) are rejected, but other shell syntax still reaches the command. This level is <strong>blind</strong> — injected output is not reflected, so confirm execution with a time delay.
</div>
<?php elseif (showHints() && $mode === 'hard'): ?>
<div class="alert alert-warning" style="font-size:12px;">
    🟢 <strong>HARD:</strong> the tracking code is validated against a strict format and looked up directly — no shell, no injection.
</div>
<?php endif; ?>

<div class="tracking-layout">
    <div>
        <section class="tracking-card">
            <h2>Find your package</h2>
            <form action="/track.php" method="get" class="tracking-form">
                <div class="tracking-field">
                    <label for="tracking-number">Tracking number</label>
                    <input id="tracking-number" name="tracking" type="text" maxlength="96"
                           placeholder="Enter tracking number" value="<?= ciEscape($inputValue) ?>" required>
                </div>
                <button type="submit" class="btn btn-primary">Track shipment</button>
            </form>
        </section>

        <?php if ($result !== null): ?>
            <?php if ($shipment !== null): ?>
            <section class="tracking-card">
                <p class="tracking-caption">Sample shipment <?= ciEscape($shipment['tracking']) ?></p>
                <h2><?= ciEscape($shipment['status']) ?></h2>
                <dl class="tracking-summary">
                    <div><dt>Carrier</dt><dd><?= ciEscape($shipment['carrier']) ?></dd></div>
                    <div><dt>Estimated delivery</dt><dd><?= ciEscape($shipment['estimated_delivery']) ?></dd></div>
                </dl>
                <h3>Shipment updates</h3>
                <ol class="tracking-timeline">
                    <?php foreach ($shipment['events'] as $event): ?>
                    <li><strong><?= ciEscape($event['label']) ?></strong><p><?= ciEscape($event['detail']) ?></p></li>
                    <?php endforeach; ?>
                </ol>
                <p class="tracking-caption">Fictional training record. No customer or carrier data.</p>
            </section>
            <?php else: ?>
            <div class="alert <?= $result['outcome'] === 'blocked' ? 'alert-warning' : 'alert-error' ?>" role="status">
                <strong><?= ciEscape(ucfirst(str_replace('_', ' ', $result['outcome']))) ?></strong>
                <p><?= ciEscape($result['message']) ?></p>
            </div>
            <?php endif; ?>

            <?php if ($execution !== null): ?>
            <section class="tracking-card">
                <p class="tracking-caption">Isolated training worker · <?= ciEscape(ucfirst($result['difficulty'])) ?> mode</p>
                <h2>Shipment check output</h2>
                <p><?= ciEscape($result['message']) ?></p>
                <p><strong>Actual process output</strong></p>
                <pre class="tracking-output"><?= ciEscape($execution['stdout']) ?></pre>
                <p class="tracking-caption">Exit code: <?= ciEscape($execution['exit_code']) ?></p>
            </section>
            <?php endif; ?>
            <p><a href="/track.php">Track another shipment</a></p>
        <?php endif; ?>
    </div>

    <aside class="tracking-card">
        <h2>Try a sample shipment</h2>
        <p>This training store uses fictional shipment records. Tracking is available without signing in.</p>
        <p><a href="/track.php?tracking=VM-DEMO-1001">VM-DEMO-1001</a></p>
    </aside>
</div>

<?php include __DIR__ . '/includes/footer.php'; ?>
