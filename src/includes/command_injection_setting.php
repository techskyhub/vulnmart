<?php
/** Ensure the training-only setting rows exist on older databases that were
 *  created before these labs were added. Fresh installs already seed them in
 *  db/init.sql; INSERT IGNORE makes this a no-op when the row is present, so
 *  existing difficulty selections and all other data are preserved. */
function ensureCommandInjectionSetting(mysqli $conn): void {
    $conn->query("INSERT IGNORE INTO settings (page, difficulty, description, show_hints, show_query_log)
                  VALUES ('cmd_injection', 'low', 'Public shipment tracking \u2014 OS command injection training lab', 1, 0)");
}

function ensureAccessControlSetting(mysqli $conn): void {
    $conn->query("INSERT IGNORE INTO settings (page, difficulty, description, show_hints, show_query_log)
                  VALUES ('bac', 'low', 'order ?id= + /admin/users.php \u2014 IDOR & Forced Browsing (Broken Access Control)', 1, 1)");
}

function ensureTrainingSettings(mysqli $conn): void {
    ensureCommandInjectionSetting($conn);
    ensureAccessControlSetting($conn);
}
