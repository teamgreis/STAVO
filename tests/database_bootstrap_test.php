<?php
declare(strict_types=1);

require dirname(__DIR__) . '/db_config.php';
require dirname(__DIR__) . '/timetable.php';

function expectDatabaseBootstrap(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

ensureStavoSchema();
$db = stavoDb();
$requiredTables = [
    'stavo_meta',
    'stavo_users',
    'stavo_events',
    'stavo_blocks',
    'stavo_data_change_state',
    'stavo_hub_files',
    'stavo_student_timetable_overrides',
];
$tableStmt = $db->prepare(
    "SELECT COUNT(*) FROM information_schema.tables
     WHERE table_schema = DATABASE() AND table_name = :table_name"
);
foreach ($requiredTables as $tableName) {
    $tableStmt->execute([':table_name' => $tableName]);
    expectDatabaseBootstrap(
        (int) $tableStmt->fetchColumn() === 1,
        'Ersteinrichtung hat Tabelle nicht angelegt: ' . $tableName
    );
}

$audienceColumnStmt = $db->prepare(
    "SELECT COUNT(*) FROM information_schema.columns
     WHERE table_schema = DATABASE()
       AND table_name = 'stavo_hub_files'
       AND column_name = 'audience'"
);
$audienceColumnStmt->execute();
expectDatabaseBootstrap(
    (int) $audienceColumnStmt->fetchColumn() === 1,
    'Die Dateizielgruppe wurde durch die Datenbankmigration nicht angelegt.'
);
$messageAttachmentColumnsStmt = $db->prepare(
    "SELECT COUNT(*) FROM information_schema.columns
     WHERE table_schema = DATABASE()
       AND table_name = 'stavo_messages'
       AND column_name IN ('attachment_name', 'attachment_mime', 'attachment_size', 'attachment_data')"
);
$messageAttachmentColumnsStmt->execute();
expectDatabaseBootstrap(
    (int) $messageAttachmentColumnsStmt->fetchColumn() === 4,
    'Die Nachrichtenanhänge wurden durch die Datenbankmigration nicht vollständig angelegt.'
);

expectDatabaseBootstrap(
    date_default_timezone_get() === 'Europe/Berlin',
    'Die initiale Schulzeitzone wurde nach dem Schemaaufbau nicht angewendet.'
);
expectDatabaseBootstrap(
    stavoGetSchemaVersion($db) === STAVO_LATEST_SCHEMA_VERSION,
    'Die Datenbankmigrationen wurden nicht vollständig ausgeführt.'
);
$timetableTestId = 'tt_' . bin2hex(random_bytes(8));
$timetableClass = 'test_' . bin2hex(random_bytes(8));
$db->beginTransaction();
try {
    $db->prepare(
        "INSERT INTO `stavo_students` (`id`, `display_name`, `class_label`, `support_note`)
         VALUES (:id, 'Stundenplan-Test', :class_name, '')"
    )->execute([':id' => $timetableTestId, ':class_name' => $timetableClass]);
    $db->prepare(
        "INSERT INTO `stavo_timetable_entries`
         (`id`, `class_name`, `weekday`, `period_number`, `period_count`, `subject`)
         VALUES (:id, :class_name, 1, 1, 2, 'Mathematik')"
    )->execute([':id' => bin2hex(random_bytes(16)), ':class_name' => $timetableClass]);
    $db->prepare(
        "INSERT INTO `stavo_student_timetable_overrides`
         (`student_id`, `weekday`, `period_number`, `kind`, `subject`)
         VALUES (:student_id, 1, 2, 'individual', 'Informatik')"
    )->execute([':student_id' => $timetableTestId]);
    $personalPlan = stavoLoadStudentTimetable($db, $timetableTestId, $timetableClass);
    expectDatabaseBootstrap(
        $personalPlan[1][1]['subject'] === 'Mathematik' && $personalPlan[1][2]['subject'] === 'Informatik',
        'Die individuelle Stunde muss einen Teil der gespeicherten Doppelstunde ersetzen.'
    );
    $db->prepare("DELETE FROM `stavo_student_timetable_overrides` WHERE `student_id` = :id")
        ->execute([':id' => $timetableTestId]);
    $restoredPlan = stavoLoadStudentTimetable($db, $timetableTestId, $timetableClass);
    expectDatabaseBootstrap(
        $restoredPlan[1][2]['subject'] === 'Mathematik',
        'Nach dem Zurücksetzen muss wieder der Klassenplan gelten.'
    );
    $db->prepare(
        "INSERT INTO `stavo_student_timetable_overrides`
         (`student_id`, `weekday`, `period_number`, `kind`)
         VALUES (:student_id, 1, 2, 'free')"
    )->execute([':student_id' => $timetableTestId]);
    $db->prepare("DELETE FROM `stavo_students` WHERE `id` = :id")->execute([':id' => $timetableTestId]);
    $remainingOverrides = $db->prepare(
        "SELECT COUNT(*) FROM `stavo_student_timetable_overrides` WHERE `student_id` = :id"
    );
    $remainingOverrides->execute([':id' => $timetableTestId]);
    expectDatabaseBootstrap((int) $remainingOverrides->fetchColumn() === 0, 'Beim Löschen des Schülerprofils müssen seine individuellen Stunden entfernt werden.');
} finally {
    $db->rollBack();
}
expectDatabaseBootstrap(
    !stavoSystemStarted($db),
    'Eine Neuinstallation muss bis zur expliziten Admin-Aktion abgeschaltet bleiben.'
);

$stateTestUser = 'system-state-test-' . bin2hex(random_bytes(5));
$previousScriptName = $_SERVER['SCRIPT_NAME'] ?? null;
$previousRequestMethod = $_SERVER['REQUEST_METHOD'] ?? null;
$previousPost = $_POST ?? null;
$previousSession = $_SESSION ?? null;
$_SESSION = is_array($previousSession) ? $previousSession : [];
$insertStateTestUser = $db->prepare(
    "INSERT INTO `stavo_users` (`username`, `password_hash`, `role`, `active`)
     VALUES (:username, :password_hash, 'admin', 1)"
);
$insertStateTestUser->execute([
    ':username' => $stateTestUser,
    ':password_hash' => password_hash(bin2hex(random_bytes(16)), PASSWORD_DEFAULT),
]);
$stateTestUserId = (int) $db->lastInsertId();
$oldOnboardingProgress = $db->prepare(
    "INSERT INTO `stavo_user_onboarding` (`user_id`, `completed_version`, `current_step`)
     VALUES (:user_id, '1.0', 4)"
);
$oldOnboardingProgress->execute([':user_id' => $stateTestUserId]);

try {
    $guidedProgress = stavoGetOnboardingProgress($db, $stateTestUserId);
    expectDatabaseBootstrap(
        (int) $guidedProgress['current_step'] === 0
        && (string) $guidedProgress['completed_version'] === 'in_progress:' . STAVO_ONBOARDING_VERSION,
        'Eine neue Tutorial-Version muss alte Einführungen am Anfang neu starten.'
    );
    $db->prepare(
        "UPDATE `stavo_user_onboarding` SET `current_step` = 2 WHERE `user_id` = :user_id"
    )->execute([':user_id' => $stateTestUserId]);
    $guidedProgress = stavoGetOnboardingProgress($db, $stateTestUserId);
    expectDatabaseBootstrap(
        (int) $guidedProgress['current_step'] === 2,
        'Der Fortschritt der aktuellen Einführung muss über erneute Aufrufe hinweg erhalten bleiben.'
    );

    stavoSetSchemaVersion($db, 30);
    $db->exec("DELETE FROM `stavo_meta` WHERE `meta_key` = 'system_started'");
    $db->exec(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('emergency_lockdown', '0')
         ON DUPLICATE KEY UPDATE `meta_value` = '0'"
    );
    runStavoMigrations($db);
    expectDatabaseBootstrap(
        stavoSystemStarted($db),
        'Eine bestehende Installation mit Konten muss nach der Systemsteuerungs-Migration weiterlaufen.'
    );

    stavoSetSchemaVersion($db, 30);
    $db->exec("DELETE FROM `stavo_meta` WHERE `meta_key` = 'system_started'");
    $db->exec(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('emergency_lockdown', '1')
         ON DUPLICATE KEY UPDATE `meta_value` = '1'"
    );
    runStavoMigrations($db);
    expectDatabaseBootstrap(
        !stavoSystemStarted($db),
        'Eine bisher notgesperrte Installation darf durch die Migration nicht ungewollt starten.'
    );
    $_SERVER['SCRIPT_NAME'] = '/index.php';
    expectDatabaseBootstrap(
        !stavoSystemControlRequestAllowed($db),
        'Ein nicht privilegierter Aufruf darf während der Abschaltung nicht freigegeben werden.'
    );
    $_SERVER['SCRIPT_NAME'] = '/admin.php';
    $_SERVER['REQUEST_METHOD'] = 'GET';
    expectDatabaseBootstrap(
        stavoSystemControlRequestAllowed($db),
        'Die Admin-Anmeldeseite muss während der Abschaltung erreichbar bleiben.'
    );
    $_SERVER['REQUEST_METHOD'] = 'POST';
    $_POST = ['action' => 'system_power'];
    expectDatabaseBootstrap(
        !stavoSystemControlRequestAllowed($db),
        'Ein nicht authentifizierter POST darf die Systemsteuerung nicht erreichen.'
    );
    $_POST = [];
    $_SESSION['stavo_db_user'] = $stateTestUser;
    expectDatabaseBootstrap(
        stavoSystemControlRequestAllowed($db),
        'Ein aktiver Admin muss die Admin-Steuerungsseite während der Abschaltung erreichen können.'
    );
} finally {
    if (is_array($previousSession)) {
        $_SESSION = $previousSession;
    } else {
        unset($_SESSION);
    }
    $db->prepare("DELETE FROM `stavo_user_onboarding` WHERE `user_id` = :user_id")
        ->execute([':user_id' => $stateTestUserId]);
    $db->prepare("DELETE FROM `stavo_users` WHERE `username` = :username")->execute([':username' => $stateTestUser]);
    $db->exec("DELETE FROM `stavo_meta` WHERE `meta_key` = 'emergency_lockdown'");
    $db->prepare(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('system_started', '0')
         ON DUPLICATE KEY UPDATE `meta_value` = '0'"
    )->execute();
    stavoSetSchemaVersion($db, STAVO_LATEST_SCHEMA_VERSION);
    if (is_string($previousScriptName)) {
        $_SERVER['SCRIPT_NAME'] = $previousScriptName;
    } else {
        unset($_SERVER['SCRIPT_NAME']);
    }
    if (is_string($previousRequestMethod)) {
        $_SERVER['REQUEST_METHOD'] = $previousRequestMethod;
    } else {
        unset($_SERVER['REQUEST_METHOD']);
    }
    if (is_array($previousPost)) {
        $_POST = $previousPost;
    } else {
        unset($_POST);
    }
}

$initialFingerprint = stavoGetDataFingerprint($db);
$testMetaKey = 'bootstrap_test_' . bin2hex(random_bytes(6));
$insertMeta = $db->prepare(
    "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES (:meta_key, 'test')"
);
$insertMeta->execute([':meta_key' => $testMetaKey]);
expectDatabaseBootstrap(
    stavoGetDataFingerprint($db) !== $initialFingerprint,
    'Eine direkte Metadatenänderung hat den Sync-Fingerprint nicht aktualisiert.'
);
$deleteMeta = $db->prepare("DELETE FROM `stavo_meta` WHERE `meta_key` = :meta_key");
$deleteMeta->execute([':meta_key' => $testMetaKey]);

$initialFingerprint = stavoGetDataFingerprint($db);
$testEventId = 'bootstrap_test_' . bin2hex(random_bytes(6));
$insertEvent = $db->prepare(
    "INSERT INTO `stavo_events` (`id`, `title`, `event_date`, `description`)
     VALUES (:id, 'Bootstrap test', '2026-01-01', 'Temporary database bootstrap test row')"
);
$insertEvent->execute([':id' => $testEventId]);
expectDatabaseBootstrap(
    stavoGetDataFingerprint($db) !== $initialFingerprint,
    'Eine direkte Änderung an einer Fachdaten-Tabelle hat den Sync-Fingerprint nicht aktualisiert.'
);
$deleteEvent = $db->prepare("DELETE FROM `stavo_events` WHERE `id` = :id");
$deleteEvent->execute([':id' => $testEventId]);

$initialFingerprint = stavoGetDataFingerprint($db);
$testFileId = bin2hex(random_bytes(16));
$insertFile = $db->prepare(
    "INSERT INTO `stavo_hub_files`
     (`id`, `uploader_user`, `original_name`, `mime_type`, `audience`, `file_size`, `content`)
     VALUES (:id, 'bootstrap-test', 'bootstrap.txt', 'text/plain', 'staff', 1, 'x')"
);
$insertFile->execute([':id' => $testFileId]);
expectDatabaseBootstrap(
    stavoGetDataFingerprint($db) !== $initialFingerprint,
    'Eine Dateiänderung hat den Sync-Fingerprint nicht aktualisiert.'
);
$db->prepare("DELETE FROM `stavo_hub_files` WHERE `id` = :id")->execute([':id' => $testFileId]);

$initialPublicDisplayFingerprint = stavoGetPublicDisplayFingerprint($db);
$privateSlideId = 'bootstrap_private_' . bin2hex(random_bytes(5));
$insertPrivateSlide = $db->prepare(
    "INSERT INTO `stavo_slides`
     (`id`, `sort_order`, `title`, `badge`, `body`, `image_url`, `duration_sec`, `audience`, `visible`)
     VALUES (:id, 999, 'Private test slide', 'Test', 'No public content', '', 12, 'teachers', 1)"
);
$insertPrivateSlide->execute([':id' => $privateSlideId]);
expectDatabaseBootstrap(
    stavoGetPublicDisplayFingerprint($db) === $initialPublicDisplayFingerprint,
    'Private Monitor-Board-Folien dürfen den anonymen Sync-Fingerprint nicht beeinflussen.'
);
$db->prepare("DELETE FROM `stavo_slides` WHERE `id` = :id")->execute([':id' => $privateSlideId]);

$publicSlideId = 'bootstrap_public_' . bin2hex(random_bytes(5));
$insertPublicSlide = $db->prepare(
    "INSERT INTO `stavo_slides`
     (`id`, `sort_order`, `title`, `badge`, `body`, `image_url`, `duration_sec`, `audience`, `visible`)
     VALUES (:id, 999, 'Public test slide', 'Test', 'Public content', '', 12, 'public', 1)"
);
$insertPublicSlide->execute([':id' => $publicSlideId]);
expectDatabaseBootstrap(
    stavoGetPublicDisplayFingerprint($db) !== $initialPublicDisplayFingerprint,
    'Öffentliche Monitor-Board-Änderungen müssen den anonymen Sync-Fingerprint ändern.'
);
$db->prepare("DELETE FROM `stavo_slides` WHERE `id` = :id")->execute([':id' => $publicSlideId]);

echo "Database bootstrap checks passed.\n";
