<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
stavoStartSession();

if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

function h(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function csrfToken(): string
{
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCsrf(): bool
{
    $token = $_POST['csrf_token'] ?? '';
    return is_string($token) && hash_equals(csrfToken(), $token);
}

function getMeta(string $key, array $fallback): array
{
    $stmt = stavoDb()->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = :k LIMIT 1");
    $stmt->execute([':k' => $key]);
    $raw = $stmt->fetchColumn();
    if (!is_string($raw) || $raw === '') {
        return $fallback;
    }
    $decoded = json_decode($raw, true);
    return is_array($decoded) ? array_merge($fallback, $decoded) : $fallback;
}

function setMeta(string $key, array $value): void
{
    $json = json_encode($value, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE);
    $stmt = stavoDb()->prepare(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES (:k, :v)
         ON DUPLICATE KEY UPDATE `meta_value` = VALUES(`meta_value`)"
    );
    $stmt->execute([':k' => $key, ':v' => $json !== false ? $json : '{}']);
}

function parseLinesToItems(string $raw): array
{
    $lines = preg_split('/\r\n|\r|\n/', trim($raw)) ?: [];
    $items = [];
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '') {
            continue;
        }
        $parts = explode('|', $line, 3);
        $items[] = [
            'title' => trim($parts[0] ?? ''),
            'meta' => trim($parts[1] ?? ''),
            'text' => trim($parts[2] ?? ''),
        ];
    }
    return $items;
}

function isValidIsoDate(string $d): bool
{
    if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $d)) {
        return false;
    }
    [$y, $m, $day] = array_map('intval', explode('-', $d));
    return checkdate($m, $day, $y);
}

function isValidId(string $id): bool
{
    return (bool) preg_match('/^[a-zA-Z0-9_-]{1,40}$/', $id);
}

$db = stavoDb();
$savedAppVersion = stavoSyncAppVersion($db, STAVO_APP_VERSION);
$notices = [];
$errors = [];
$disambiguationPrompt = null;
if (($_GET['status'] ?? '') === 'school_reset') {
    $notices[] = 'Schuldaten wurden zurückgesetzt. Der angemeldete Account bleibt als Admin erhalten.';
}

if (isset($_GET['logout'])) {
    if (!empty($_SESSION['stavo_db_user'])) {
        stavoWriteAuditLog($db, (string) $_SESSION['stavo_db_user'], 'auth.logout', 'session', '', 'Admin-Logout');
    }
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $params = session_get_cookie_params();
        setcookie(
            session_name(),
            '',
            time() - 42000,
            $params['path'],
            $params['domain'],
            (bool) $params['secure'],
            (bool) $params['httponly']
        );
    }
    session_destroy();
    header('Location: admin.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'login') {
    if (!verifyCsrf()) {
        $errors[] = 'Sicherheitstoken ungültig. Bitte Seite neu laden.';
    } else {
        $u = strtolower(trim((string) ($_POST['username'] ?? '')));
        $p = (string) ($_POST['password'] ?? '');
        if (!verifyDbCredentials($u, $p)) {
            $errors[] = stavoConsumeRateLimitNotice()
                ? stavoLoginRateLimitMessage($db, $u)
                : 'Benutzername oder Passwort ungültig (oder Account inaktiv).';
        } else {
            if (stavoUserRequiresMfa($db, $u)) {
                stavoBeginMfaChallenge($u, 'admin');
                header('Location: mfa.php');
                exit;
            }
            session_regenerate_id(true);
            $_SESSION['stavo_db_user'] = $u;
            stavoMarkAuthenticatedSession();
            stavoSyncSessionPasswordGeneration($db, $u);
            stavoWriteAuditLog($db, $u, 'auth.login', 'session', $u, 'Admin-Login');
            header('Location: admin.php');
            exit;
        }
    }
}

$currentUser = isset($_SESSION['stavo_db_user']) && is_string($_SESSION['stavo_db_user']) && $_SESSION['stavo_db_user'] !== ''
    ? strtolower(trim($_SESSION['stavo_db_user']))
    : null;
$currentUserId = null;
$currentUserRole = '';

if ($currentUser !== null) {
    $uChk = $db->prepare("SELECT `id`, `role`, `active` FROM `stavo_users` WHERE LOWER(`username`) = :u LIMIT 1");
    $uChk->execute([':u' => $currentUser]);
    $currentUserRow = $uChk->fetch();
    if (!$currentUserRow || (int) $currentUserRow['active'] !== 1) {
        unset($_SESSION['stavo_db_user']);
        $currentUser = null;
    } else {
        $currentUserId = (int) $currentUserRow['id'];
        $currentUserRole = strtolower((string) $currentUserRow['role']);
    }
}

$canManageSystem = $currentUser !== null && stavoHasPermission($db, $currentUser, 'system.manage');
$moduleSettings = stavoGetModuleSettings($db);
$systemStarted = stavoSystemStarted($db);
$canManageTeam = $currentUser !== null && stavoHasPermission($db, $currentUser, 'team.manage');
$canManageTimetable = $currentUser !== null
    && (stavoHasPermission($db, $currentUser, 'timetable.manage') || $canManageSystem);
$canManageEmergency = $currentUser !== null
    && (stavoHasPermission($db, $currentUser, 'emergency.manage') || $canManageSystem);
$canViewEmergency = $currentUser !== null && stavoHasPermission($db, $currentUser, 'emergency.view');
$canViewDashboard = $currentUser !== null
    && (stavoHasPermission($db, $currentUser, 'dashboard.view') || $canManageSystem);
$canViewCalendar = $currentUser !== null
    && (stavoHasPermission($db, $currentUser, 'calendar.view') || $canManageSystem);
$canViewStudents = $currentUser !== null
    && (stavoHasPermission($db, $currentUser, 'students.view') || $canManageSystem);
$canViewClassbookAdmin = $currentUser !== null
    && (
        stavoHasPermission($db, $currentUser, 'classbook.view_all')
        || stavoHasPermission($db, $currentUser, 'classbook.edit')
        || $canManageSystem
    );
$isAdministrator = $currentUserRole === 'admin';

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'system_power') {
    if (!verifyCsrf()) {
        $errors[] = 'Sicherheitstoken abgelaufen. Bitte lade die Seite neu.';
    } elseif (!$isAdministrator || $currentUser === null) {
        $errors[] = 'Nur ein aktiver Admin darf STAVO starten oder not-abschalten.';
    } else {
        $powerAction = $_POST['power_action'] ?? '';
        $confirmation = $_POST['power_confirmation'] ?? '';
        $expectedConfirmation = $powerAction === 'start'
            ? 'STAVO STARTEN'
            : ($powerAction === 'stop' ? 'STAVO NOTABSCHALTEN' : '');
        if (
            !in_array($powerAction, ['start', 'stop'], true)
            || $confirmation !== $expectedConfirmation
            || ($powerAction === 'start' && $systemStarted)
            || ($powerAction === 'stop' && !$systemStarted)
        ) {
            $errors[] = 'Sicherheitsbestätigung ungültig oder der Systemstatus hat sich bereits geändert.';
        } else {
            $nextState = $powerAction === 'start' ? '1' : '0';
            $expectedState = $powerAction === 'start' ? '0' : '1';
            $db->beginTransaction();
            $transitionSucceeded = false;
            try {
                $stateStmt = $db->prepare(
                    "UPDATE `stavo_meta` SET `meta_value` = :next_state
                     WHERE `meta_key` = 'system_started' AND `meta_value` = :expected_state"
                );
                $stateStmt->execute([
                    ':next_state' => $nextState,
                    ':expected_state' => $expectedState,
                ]);
                if ($stateStmt->rowCount() !== 1) {
                    $db->rollBack();
                    $errors[] = 'Der Systemstatus hat sich bereits geändert. Bitte lade die Seite neu.';
                } else {
                    stavoWriteAuditLog(
                        $db,
                        $currentUser,
                        $powerAction === 'start' ? 'system.start' : 'system.emergency_shutdown',
                        'system',
                        'system_started',
                        $powerAction === 'start' ? 'System gestartet' : 'System not-abgeschaltet'
                    );
                    $db->commit();
                    $transitionSucceeded = true;
                }
            } catch (Throwable $exception) {
                if ($db->inTransaction()) {
                    $db->rollBack();
                }
                throw $exception;
            }

            if ($transitionSucceeded) {
                header('Location: ' . ($powerAction === 'start' ? 'index.php' : 'admin.php'), true, 303);
                exit;
            }
        }
    }
}

if (!$systemStarted && $isAdministrator) {
    http_response_code(200);
    $escPowerError = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    ?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO – Systemstart</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    .power-start-button { display:block; width:100%; min-height:68px; padding:12px 18px; border:1px solid #a91f30; border-radius:14px; background:linear-gradient(135deg,#c83242,#a91f30); color:#fff; font-family:inherit; font-size:clamp(1.05rem,3vw,1.22rem); font-weight:750; letter-spacing:.01em; cursor:pointer; box-shadow:0 7px 18px rgba(169,31,48,.22); animation:stavo-start-pulse 1.8s ease-in-out infinite; transition:filter .15s ease, box-shadow .15s ease; }
    .power-start-button:hover { filter:brightness(.96); box-shadow:0 9px 22px rgba(169,31,48,.28); }
    .power-start-button:focus-visible { outline:3px solid rgba(180,35,47,.35); outline-offset:3px; }
    @keyframes stavo-start-pulse { 50% { box-shadow:0 7px 18px rgba(169,31,48,.22),0 0 0 9px rgba(180,35,47,.12); } }
    @media (prefers-reduced-motion: reduce) { .power-start-button { animation:none; } }
  </style>
</head>
<body>
<main class="container" style="max-width:560px;margin:48px auto;">
  <section class="surface">
    <span class="tag">System abgeschaltet</span>
    <h1 style="margin:10px 0 6px;color:var(--stavo-plum);">STAVO wurde not-abgeschaltet.</h1>
    <p style="color:var(--stavo-muted);">Nur ein aktiver Admin kann das System wieder starten.</p>
    <div class="surface" style="box-shadow:none;border:1px solid var(--stavo-line);">
      <h2 style="margin:0 0 8px;font-size:1.05rem;color:var(--stavo-plum);">Ersteinrichtung: nächster Schritt</h2>
      <ol style="padding-left:22px;margin:0;color:var(--stavo-muted);">
        <li>Prüfe, dass Land, Region und Zeitzone bei der Ersteinrichtung richtig gewählt wurden.</li>
        <li>Wenn du MFA verwenden möchtest, richte sie freiwillig im Profil ein und bewahre die Wiederherstellungscodes sicher auf.</li>
        <li>Nach dem Start führt dich die verpflichtende, rollenbezogene STAVO-Einführung weiter. Danach kannst du Schulangaben, Konten, Gruppen, Module und Inhalte im Team-Studio konfigurieren.</li>
      </ol>
    </div>
    <?php foreach ($errors as $error): ?>
      <div class="notice notice--err"><?= $escPowerError($error) ?></div>
    <?php endforeach; ?>
    <form method="post">
      <input type="hidden" name="csrf_token" value="<?= $escPowerError(csrfToken()) ?>">
      <input type="hidden" name="action" value="system_power">
      <input type="hidden" name="power_action" value="start">
      <div class="field">
        <label for="power_confirmation">Zum Bestätigen exakt „STAVO STARTEN“ eingeben</label>
        <input id="power_confirmation" name="power_confirmation" required autocomplete="off">
      </div>
      <button class="power-start-button" type="submit">STAVO starten</button>
    </form>
  </section>
</main>
</body>
</html>
    <?php
    exit;
}

$tabAccess = [
    'overview' => $canViewDashboard,
    'calendar' => $currentUser !== null && (
        $canViewCalendar
        || stavoHasPermission($db, $currentUser, 'calendar.create')
        || stavoHasPermission($db, $currentUser, 'calendar.edit')
        || stavoHasPermission($db, $currentUser, 'calendar.delete')
    ),
    'teachers' => $canManageTimetable,
    'students' => $currentUser !== null && (
        $canViewStudents
        || stavoHasPermission($db, $currentUser, 'students.create')
        || stavoHasPermission($db, $currentUser, 'students.edit')
    ),
    'classbook' => $currentUser !== null && (
        $canViewClassbookAdmin
        || stavoHasPermission($db, $currentUser, 'classbook.create')
        || stavoHasPermission($db, $currentUser, 'classbook.export')
    ),
    'monitors' => $canManageSystem,
    'announcement' => $canManageSystem,
    'builder' => $canManageSystem,
    'settings' => $canManageSystem,
    'team' => $canManageTeam,
    'system' => $canManageSystem,
];
$availableTabs = array_values(array_filter(
    array_keys(array_filter($tabAccess)),
    static function (string $tab) use ($moduleSettings): bool {
        $moduleKey = stavoModuleForAdminTab($tab);
        return $moduleKey === null || !empty($moduleSettings[$moduleKey]);
    }
));
if ($currentUser !== null && $availableTabs === []) {
    http_response_code(403);
    exit('Für die Verwaltung ist keine Berechtigung vergeben.');
}

if (
    $currentUser !== null
    && $_SERVER['REQUEST_METHOD'] === 'POST'
    && ($_POST['action'] ?? '') === 'export_json'
) {
    if (!verifyCsrf()) {
        http_response_code(400);
        $errors[] = 'Sicherheitstoken ungültig. Bitte Seite neu laden.';
    } elseif (!$canManageSystem) {
        http_response_code(403);
        $errors[] = 'Keine Berechtigung für den JSON-Export (system.manage erforderlich).';
    } elseif (
        !is_string($_POST['backup_password'] ?? null)
        || !is_string($_POST['backup_password_confirm'] ?? null)
        || mb_strlen((string) $_POST['backup_password'], 'UTF-8') < 14
        || !hash_equals((string) $_POST['backup_password'], (string) $_POST['backup_password_confirm'])
    ) {
        http_response_code(400);
        $errors[] = 'Gib ein identisches, mindestens 14 Zeichen langes Backup-Passwort ein.';
    } else {
        $backupPassword = (string) $_POST['backup_password'];
        $exportTables = [
            'meta' => "SELECT `meta_key`, `meta_value` FROM `stavo_meta`",
            'events' => "SELECT * FROM `stavo_events`",
            'blocks' => "SELECT * FROM `stavo_blocks`",
            'break_duty' => "SELECT * FROM `stavo_break_duty`",
            'slides' => "SELECT * FROM `stavo_slides`",
            'classes' => "SELECT * FROM `stavo_classes`",
            'class_teachers' => "SELECT * FROM `stavo_class_teachers` ORDER BY `class_id`, `sort_order`",
            'students' => "SELECT * FROM `stavo_students`",
            'parent_students' => "SELECT * FROM `stavo_parent_students`",
            'classbook_entries' => "SELECT * FROM `stavo_classbook_entries`",
            'homework' => "SELECT * FROM `stavo_homework`",
            'homework_submissions' => "SELECT `id`, `homework_id`, `student_id`, `submitted_by`, `photo_mime`,
                                               TO_BASE64(`photo_data`) AS `photo_data_base64`, `photo_sha256`, `submitted_at`
                                        FROM `stavo_homework_submissions`",
            'homework_reviews' => "SELECT * FROM `stavo_homework_reviews`",
            'assessments' => "SELECT * FROM `stavo_assessments`",
            'student_grades' => "SELECT * FROM `stavo_student_grades`",
            'attendance' => "SELECT * FROM `stavo_attendance`",
            'excuses' => "SELECT * FROM `stavo_excuses`",
            'user_profiles' => "SELECT `username`, `school_email`, `phone`, `first_name`, `last_name`, `birth_date`,
                                       `photo_mime`, TO_BASE64(`photo_data`) AS `photo_data_base64`, `photo_sha256`, `updated_at`
                                FROM `stavo_user_profiles`",
            'identity_cards' => "SELECT * FROM `stavo_identity_cards`",
            'school_documents' => "SELECT * FROM `stavo_school_documents`",
            'messages' => "SELECT `id`, `sender_user`, `recipient_user`, `subject`, `body`, `read_at`, `created_at`,
                                  `attachment_name`, `attachment_mime`, `attachment_size`,
                                  TO_BASE64(`attachment_data`) AS `attachment_data_base64`
                           FROM `stavo_messages`",
            'tasks' => "SELECT * FROM `stavo_tasks`",
            'resources' => "SELECT * FROM `stavo_resources`",
            'rooms' => "SELECT * FROM `stavo_rooms`",
            'room_bookings' => "SELECT * FROM `stavo_room_bookings`",
            'period_times' => "SELECT * FROM `stavo_period_times`",
            'timetable_entries' => "SELECT * FROM `stavo_timetable_entries`",
            'student_timetable_overrides' => "SELECT * FROM `stavo_student_timetable_overrides`",
            'substitutions' => "SELECT * FROM `stavo_substitutions`",
            'teacher_absences' => "SELECT * FROM `stavo_teacher_absences`",
            'accounts' => "SELECT `id`, `username`, `role`, `active`, `created_at` FROM `stavo_users`",
            'user_permissions' => "SELECT * FROM `stavo_user_permissions`",
            'access_groups' => "SELECT * FROM `stavo_access_groups`",
            'group_members' => "SELECT * FROM `stavo_group_members`",
            'group_permissions' => "SELECT * FROM `stavo_group_permissions`",
            'group_workspace_items' => "SELECT * FROM `stavo_group_workspace_items`",
            'emergency_incidents' => "SELECT * FROM `stavo_emergency_incidents`",
            'emergency_plans' => "SELECT * FROM `stavo_emergency_plans`",
            'emergency_updates' => "SELECT * FROM `stavo_emergency_updates`",
        ];
        $snapshot = [
            'exported_at' => date('c'),
            'app_version' => stavoSyncAppVersion($db, STAVO_APP_VERSION),
            'schema_version' => stavoGetSchemaVersion($db),
        ];
        foreach ($exportTables as $key => $sql) {
            $snapshot[$key] = $db->query($sql)->fetchAll();
        }
        $snapshotJson = json_encode($snapshot, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR);
        $encryptedBackup = stavoEncryptBackup($snapshotJson, $backupPassword);
        stavoWriteAuditLog($db, $currentUser, 'system.export_json', 'snapshot', '', 'Verschlüsseltes JSON-Backup exportiert');
        header('Content-Type: application/vnd.stavo.encrypted-backup+json; charset=utf-8');
        header('Cache-Control: private, no-store, max-age=0');
        header('Pragma: no-cache');
        header('Content-Disposition: attachment; filename="stavo-backup-' . date('Y-m-d-His') . '.stavo"');
        echo $encryptedBackup;
        exit;
    }
}

$activeTab = $_GET['tab'] ?? 'overview';
$validTabs = [
    'overview',
    'calendar',
    'teachers',
    'students',
    'classbook',
    'monitors',
    'announcement',
    'builder',
    'settings',
    'team',
    'system',
];
if (!in_array($activeTab, $validTabs, true)) {
    $activeTab = 'overview';
}
if ($currentUser !== null && !in_array($activeTab, $availableTabs, true)) {
    $activeTab = $availableTabs[0];
}

if ($currentUser !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = (string) ($_POST['action'] ?? '');
    $activeTab = in_array($_POST['tab'] ?? '', $validTabs, true) ? (string) $_POST['tab'] : $activeTab;
    if (!in_array($activeTab, $availableTabs, true)) {
        $activeTab = $availableTabs[0];
    }

    if (!verifyCsrf()) {
        $errors[] = 'Sicherheitstoken abgelaufen.';
    } elseif (
        ($requiredModule = stavoModuleForAdminAction($action)) !== null
        && empty($moduleSettings[$requiredModule])
    ) {
        $errors[] = 'Diese Funktion ist in der Modulverwaltung deaktiviert.';
    } else {
        try {
            if ($action === 'system_power') {
                // Bereits vor der normalen Admin-Aktionsverarbeitung validiert.
            } elseif ($action === 'save_modules') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Verwalten der Module.';
                } elseif (!is_array($_POST['module_enabled'] ?? null)) {
                    $errors[] = 'Ungültige Moduleinstellungen.';
                } else {
                    $moduleSettings = stavoSaveModuleSettings($db, $_POST['module_enabled']);
                    stavoWriteAuditLog($db, $currentUser, 'system.modules.save', 'module_settings', '', 'Modulstatus geändert');
                    $notices[] = 'Moduleinstellungen gespeichert.';
                }
            } elseif ($action === 'save_display_config') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Ändern der Monitor-Board-Einstellungen.';
                } else {
                    $dLayout = in_array($_POST['disp_layout'] ?? 'split', ['split', 'grid'], true) ? (string) $_POST['disp_layout'] : 'split';
                    $dAudience = in_array($_POST['disp_audience'] ?? 'all', ['all', 'public', 'teachers'], true) ? (string) $_POST['disp_audience'] : 'all';
                    $dSpeed = max(6, min(120, (int) ($_POST['disp_ticker_speed'] ?? 24)));
                    setMeta('display_config', [
                        'layout' => $dLayout,
                        'audience' => $dAudience,
                        'auto_rotate' => !empty($_POST['disp_auto_rotate']),
                        'ticker_enabled' => !empty($_POST['disp_ticker_enabled']),
                        'ticker_speed' => $dSpeed,
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'display_config.save', 'meta', 'display_config', 'Monitor-Einstellungen gespeichert');
                    $notices[] = 'Monitor-Board-Einstellungen gespeichert (werden auf display.php automatisch übernommen).';
                }
            } elseif ($action === 'save_announcement') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Ändern der Sonderankündigung.';
                } else {
                    $announcementIds = is_array($_POST['ann_id'] ?? null) ? $_POST['ann_id'] : [];
                    $announcementEnabled = is_array($_POST['ann_enabled'] ?? null) ? $_POST['ann_enabled'] : [];
                    $announcementLevels = is_array($_POST['ann_level'] ?? null) ? $_POST['ann_level'] : [];
                    $announcementTitles = is_array($_POST['ann_title'] ?? null) ? $_POST['ann_title'] : [];
                    $announcementTexts = is_array($_POST['ann_text'] ?? null) ? $_POST['ann_text'] : [];
                    $announcementCtaLabels = is_array($_POST['ann_cta_label'] ?? null) ? $_POST['ann_cta_label'] : [];
                    $announcementCtaUrls = is_array($_POST['ann_cta_url'] ?? null) ? $_POST['ann_cta_url'] : [];
                    $announcements = [];
                    $count = max(count($announcementIds), count($announcementLevels), count($announcementTitles), count($announcementTexts), count($announcementCtaLabels), count($announcementCtaUrls));
                    for ($i = 0; $i < $count; $i++) {
                        $announcements[] = [
                            'enabled' => !empty($announcementEnabled[$i]),
                            'level' => in_array((string) ($announcementLevels[$i] ?? 'info'), ['info', 'warning', 'urgent'], true) ? (string) $announcementLevels[$i] : 'info',
                            'title' => trim((string) ($announcementTitles[$i] ?? '')),
                            'text' => trim((string) ($announcementTexts[$i] ?? '')),
                            'cta_label' => trim((string) ($announcementCtaLabels[$i] ?? '')),
                            'cta_url' => trim((string) ($announcementCtaUrls[$i] ?? '')),
                        ];
                    }
                    $legacy = $announcements[0] ?? [
                        'enabled' => false,
                        'level' => 'info',
                        'title' => '',
                        'text' => '',
                        'cta_label' => '',
                        'cta_url' => '',
                    ];
                    setMeta('announcement', array_merge($legacy, ['announcements' => $announcements]));
                    stavoWriteAuditLog($db, $currentUser, 'announcement.save', 'meta', 'announcement', 'Sonderankündigung gespeichert');
                    $notices[] = 'Sonderankündigungen gespeichert.';
                }
            } elseif ($action === 'delete_announcement') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Löschen der Sonderankündigung.';
                } else {
                    setMeta('announcement', [
                        'enabled' => false,
                        'level' => 'info',
                        'title' => '',
                        'text' => '',
                        'cta_label' => '',
                        'cta_url' => '',
                        'announcements' => [],
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'announcement.delete', 'meta', 'announcement', 'Sonderankündigung gelöscht');
                    $notices[] = 'Sonderankündigung gelöscht.';
                }
            } elseif ($action === 'save_event') {
                $id = trim((string) ($_POST['event_id'] ?? ''));
                $title = trim((string) ($_POST['ev_title'] ?? ''));
                $date = trim((string) ($_POST['ev_date'] ?? ''));
                $isUpdate = ($id !== '');

                if ($isUpdate && !stavoHasPermission($db, $currentUser, 'calendar.edit')) {
                    $errors[] = 'Keine Berechtigung zum Bearbeiten von Terminen.';
                } elseif (!$isUpdate && !stavoHasPermission($db, $currentUser, 'calendar.create')) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Terminen.';
                } elseif ($title === '' || !isValidIsoDate($date)) {
                    $errors[] = 'Bitte einen gültigen Titel und ein gültiges Datum (JJJJ-MM-TT) angeben.';
                } elseif ($isUpdate && !isValidId($id)) {
                    $errors[] = 'Ungültige Termin-ID.';
                } else {
                    $eventId = $isUpdate ? $id : 'ev_' . bin2hex(random_bytes(5));
                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_events` (`id`, `title`, `event_date`, `start_time`, `end_time`, `location`, `category`, `description`)
                         VALUES (:id, :title, :ev_date, :st, :et, :loc, :cat, :desc)
                         ON DUPLICATE KEY UPDATE
                           `title` = VALUES(`title`),
                           `event_date` = VALUES(`event_date`),
                           `start_time` = VALUES(`start_time`),
                           `end_time` = VALUES(`end_time`),
                           `location` = VALUES(`location`),
                           `category` = VALUES(`category`),
                           `description` = VALUES(`description`)"
                    );
                    $stmt->execute([
                        ':id' => $eventId,
                        ':title' => $title,
                        ':ev_date' => $date,
                        ':st' => trim((string) ($_POST['ev_start'] ?? '')),
                        ':et' => trim((string) ($_POST['ev_end'] ?? '')),
                        ':loc' => trim((string) ($_POST['ev_location'] ?? '')),
                        ':cat' => trim((string) ($_POST['ev_category'] ?? 'Offener Treff')) ?: 'Offener Treff',
                        ':desc' => trim((string) ($_POST['ev_description'] ?? '')),
                    ]);
                    stavoWriteAuditLog($db, $currentUser, $isUpdate ? 'event.update' : 'event.create', 'event', $eventId, $title);
                    $notices[] = $isUpdate ? 'Termin aktualisiert.' : 'Termin gespeichert.';
                }
            } elseif ($action === 'delete_event') {
                $delId = (string) ($_POST['event_id'] ?? '');
                if (!stavoHasPermission($db, $currentUser, 'calendar.delete')) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Terminen.';
                } elseif (!isValidId($delId)) {
                    $errors[] = 'Ungültige Termin-ID.';
                } else {
                    $stmt = $db->prepare("DELETE FROM `stavo_events` WHERE `id` = :id");
                    $stmt->execute([':id' => $delId]);
                    stavoWriteAuditLog($db, $currentUser, 'event.delete', 'event', $delId, 'Termin gelöscht');
                    $notices[] = 'Termin gelöscht.';
                }
            } elseif ($action === 'add_duty') {
                $person = trim((string) ($_POST['person_name'] ?? ''));
                $dutyDate = trim((string) ($_POST['duty_date'] ?? date('Y-m-d')));
                if (!$canManageTimetable) {
                    $errors[] = 'Keine Berechtigung zum Pflegen des Pausenplans.';
                } elseif ($person === '' || !isValidIsoDate($dutyDate)) {
                    $errors[] = 'Bitte ein gültiges Datum und einen Namen angeben.';
                } else {
                    $did = 'brk_' . bin2hex(random_bytes(5));
                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_break_duty` (`id`, `duty_date`, `break_slot`, `person_name`, `person_role`, `room_or_area`, `notes`)
                         VALUES (:id, :d, :slot, :name, :role, :room, :notes)"
                    );
                    $stmt->execute([
                        ':id' => $did,
                        ':d' => $dutyDate,
                        ':slot' => trim((string) ($_POST['break_slot'] ?? '1. Pause')) ?: '1. Pause',
                        ':name' => $person,
                        ':role' => trim((string) ($_POST['person_role'] ?? 'Lehrkraft')) ?: 'Lehrkraft',
                        ':room' => trim((string) ($_POST['room_or_area'] ?? 'Schulbereich')) ?: 'Schulbereich',
                        ':notes' => trim((string) ($_POST['notes'] ?? '')),
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'duty.create', 'break_duty', $did, $person);
                    $notices[] = 'Pausen-/Lehrer-Eintrag gespeichert.';
                }
            } elseif ($action === 'delete_duty') {
                $dutyId = (string) ($_POST['duty_id'] ?? '');
                if (!$canManageTimetable) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Pausen-Einträgen.';
                } elseif (!isValidId($dutyId)) {
                    $errors[] = 'Ungültige Eintrags-ID.';
                } else {
                    $stmt = $db->prepare("DELETE FROM `stavo_break_duty` WHERE `id` = :id");
                    $stmt->execute([':id' => $dutyId]);
                    stavoWriteAuditLog($db, $currentUser, 'duty.delete', 'break_duty', $dutyId, 'Pausen-Eintrag entfernt');
                    $notices[] = 'Eintrag entfernt.';
                }
            } elseif ($action === 'save_class') {
                if (!stavoHasPermission($db, $currentUser, 'students.edit')) {
                    $errors[] = 'Keine Berechtigung zum Anlegen oder Bearbeiten von Klassen.';
                } else {
                    $className = trim((string) ($_POST['class_name'] ?? ''));
                    $teacherNamesRaw = $_POST['teacher_names'] ?? '';
                    $teacherNames = [];
                    $teacherNamesError = null;
                    try {
                        $teacherNames = stavoNormalizeClassTeacherNames($teacherNamesRaw);
                    } catch (InvalidArgumentException $e) {
                        $teacherNamesError = $e->getMessage();
                    }
                    $gradeLbl = trim((string) ($_POST['grade_label'] ?? ''));
                    $cNotes = trim((string) ($_POST['class_notes'] ?? ''));
                    if ($className === '') {
                        $errors[] = 'Bitte einen Klassennamen (z. B. 9a) angeben.';
                    } elseif ($teacherNamesError !== null) {
                        $errors[] = $teacherNamesError;
                    } else {
                        $cid = 'cls_' . substr(md5(mb_strtolower($className)), 0, 12);
                        $db->beginTransaction();
                        try {
                            $stmt = $db->prepare(
                                "INSERT INTO `stavo_classes` (`id`, `class_name`, `grade_label`, `teacher_1`, `teacher_2`, `notes`, `sort_order`)
                                 VALUES (:id, :cname, :glabel, :t1, :t2, :notes, 0)
                                 ON DUPLICATE KEY UPDATE
                                   `grade_label` = VALUES(`grade_label`),
                                   `teacher_1` = VALUES(`teacher_1`),
                                   `teacher_2` = VALUES(`teacher_2`),
                                   `notes` = VALUES(`notes`)"
                            );
                            $stmt->execute([
                                ':id' => $cid,
                                ':cname' => $className,
                                ':glabel' => $gradeLbl !== '' ? $gradeLbl : (preg_replace('/[^0-9]/', '', $className) ?? ''),
                                ':t1' => $teacherNames[0] ?? '',
                                ':t2' => $teacherNames[1] ?? '',
                                ':notes' => $cNotes,
                            ]);
                            $db->prepare("DELETE FROM `stavo_class_teachers` WHERE `class_id` = :class_id")
                                ->execute([':class_id' => $cid]);
                            $teacherStmt = $db->prepare(
                                "INSERT INTO `stavo_class_teachers` (`class_id`, `teacher_name`, `sort_order`)
                                 VALUES (:class_id, :teacher_name, :sort_order)"
                            );
                            foreach ($teacherNames as $sortOrder => $teacherName) {
                                $teacherStmt->execute([
                                    ':class_id' => $cid,
                                    ':teacher_name' => $teacherName,
                                    ':sort_order' => $sortOrder,
                                ]);
                            }
                            stavoWriteAuditLog(
                                $db,
                                $currentUser,
                                'class.save',
                                'class',
                                $cid,
                                $className . ' (' . implode(', ', $teacherNames) . ')'
                            );
                            $db->commit();
                        } catch (Throwable $e) {
                            if ($db->inTransaction()) {
                                $db->rollBack();
                            }
                            throw $e;
                        }
                        $notices[] = 'Klasse "' . $className . '" mit zuständigen Lehrkräften gespeichert.';
                    }
                }
            } elseif ($action === 'delete_class') {
                $cid = (string) ($_POST['class_id'] ?? '');
                if (!stavoHasPermission($db, $currentUser, 'students.edit')) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Klassen.';
                } elseif (!isValidId($cid)) {
                    $errors[] = 'Ungültige Klassen-ID.';
                } else {
                    $db->beginTransaction();
                    try {
                        $db->prepare("DELETE FROM `stavo_class_teachers` WHERE `class_id` = :id")->execute([':id' => $cid]);
                        $db->prepare("DELETE FROM `stavo_classes` WHERE `id` = :id")->execute([':id' => $cid]);
                        stavoWriteAuditLog($db, $currentUser, 'class.delete', 'class', $cid, 'Klasse entfernt');
                        $db->commit();
                    } catch (Throwable $e) {
                        if ($db->inTransaction()) {
                            $db->rollBack();
                        }
                        throw $e;
                    }
                    $notices[] = 'Klasse entfernt.';
                }
            } elseif ($action === 'add_student') {
                $firstName = trim((string) ($_POST['first_name'] ?? ''));
                $lastName = trim((string) ($_POST['last_name'] ?? ''));
                $classLabel = trim((string) ($_POST['class_label'] ?? ''));
                if (!stavoHasPermission($db, $currentUser, 'students.create')) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Schülerprofilen.';
                } elseif ($firstName === '' || $lastName === '') {
                    $errors[] = 'Bitte Vor- und Nachnamen für den Schülerprofil-Eintrag angeben.';
                } else {
                    $sid = 'stu_' . bin2hex(random_bytes(5));
                    $stuUser = strtolower(trim((string) ($_POST['student_username'] ?? '')));
                    $fullName = trim($firstName . ' ' . $lastName);

                    if ($classLabel !== '') {
                        $cId = 'cls_' . substr(md5(mb_strtolower($classLabel)), 0, 12);
                        $db->prepare(
                            "INSERT IGNORE INTO `stavo_classes` (`id`, `class_name`, `grade_label`, `teacher_1`, `teacher_2`, `notes`, `sort_order`)
                             VALUES (:id, :cname, :glabel, '', '', '', 0)"
                        )->execute([
                            ':id' => $cId,
                            ':cname' => $classLabel,
                            ':glabel' => preg_replace('/[^0-9]/', '', $classLabel) ?? '',
                        ]);
                    }

                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_students` (`id`, `username`, `first_name`, `last_name`, `display_name`, `class_label`, `group_tag`, `support_note`, `share_with_parents`, `active`)
                         VALUES (:id, :u, :fn, :ln, :name, :cls, :grp, :note, :share_p, 1)"
                    );
                    $stmt->execute([
                        ':id' => $sid,
                        ':u' => $stuUser !== '' ? $stuUser : null,
                        ':fn' => $firstName,
                        ':ln' => $lastName,
                        ':name' => $fullName,
                        ':cls' => $classLabel,
                        ':grp' => trim((string) ($_POST['group_tag'] ?? 'Offener Raum')) ?: 'Offener Raum',
                        ':note' => trim((string) ($_POST['support_note'] ?? '')),
                        ':share_p' => !empty($_POST['share_with_parents']) ? 1 : 0,
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'student.create', 'student', $sid, $fullName . ' (' . $classLabel . ')');
                    $notices[] = 'Schülerprofil "' . $fullName . '" gespeichert.';
                }
            } elseif ($action === 'link_parent_student') {
                $parentUser = strtolower(trim((string) ($_POST['parent_username'] ?? '')));
                $studentId = trim((string) ($_POST['student_id'] ?? ''));
                if (!stavoHasPermission($db, $currentUser, 'students.edit')) {
                    $errors[] = 'Keine Berechtigung zum Verknüpfen von Elternprofilen.';
                } elseif ($parentUser === '' || !isValidId($studentId)) {
                    $errors[] = 'Bitte Eltern-Account und gültiges Schülerprofil auswählen.';
                } else {
                    $stmt = $db->prepare(
                        "INSERT IGNORE INTO `stavo_parent_students` (`parent_username`, `student_id`, `relation_label`)
                         VALUES (:pu, :sid, :rel)"
                    );
                    $stmt->execute([
                        ':pu' => $parentUser,
                        ':sid' => $studentId,
                        ':rel' => trim((string) ($_POST['relation_label'] ?? 'Erziehungsberechtigte/r')) ?: 'Erziehungsberechtigte/r',
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'parent_student.link', 'student', $studentId, $parentUser);
                    $notices[] = 'Eltern-Zuordnung gespeichert.';
                }
            } elseif ($action === 'delete_student') {
                $sid = (string) ($_POST['student_id'] ?? '');
                if (!stavoHasPermission($db, $currentUser, 'students.edit')) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Schülerprofilen.';
                } elseif (!isValidId($sid)) {
                    $errors[] = 'Ungültige Schüler-ID.';
                } else {
                    $db->prepare("DELETE FROM `stavo_student_grades` WHERE `student_id` = :id")->execute([':id' => $sid]);
                    $db->prepare("DELETE FROM `stavo_parent_students` WHERE `student_id` = :id")->execute([':id' => $sid]);
                    $db->prepare("DELETE FROM `stavo_students` WHERE `id` = :id")->execute([':id' => $sid]);
                    stavoWriteAuditLog($db, $currentUser, 'student.delete', 'student', $sid, 'Schülerprofil entfernt');
                    $notices[] = 'Schülerprofil entfernt.';
                }
            } elseif ($action === 'add_classbook') {
                $topic = trim((string) ($_POST['topic_summary'] ?? ''));
                $entryDate = trim((string) ($_POST['entry_date'] ?? date('Y-m-d')));
                if (!stavoHasPermission($db, $currentUser, 'classbook.create')) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Klassenbuch-Einträgen.';
                } elseif ($topic === '' || !isValidIsoDate($entryDate)) {
                    $errors[] = 'Bitte ein gültiges Datum und ein Thema für den Klassenbuch-Eintrag angeben.';
                } else {
                    $allStudentsForMatch = $canViewStudents
                        ? $db->query(
                            "SELECT `id`, `first_name`, `last_name`, `display_name`, `class_label`
                             FROM `stavo_students` WHERE `active` = 1"
                        )->fetchAll()
                        : [];
                    $byId = [];
                    foreach ($allStudentsForMatch as $stRow) {
                        $byId[(string) $stRow['id']] = $stRow;
                    }

                    $selectedStudentIds = [];
                    if (!empty($_POST['selected_student_ids']) && is_array($_POST['selected_student_ids'])) {
                        foreach ($_POST['selected_student_ids'] as $rawSid) {
                            $sid = trim((string) $rawSid);
                            if ($sid !== '' && isset($byId[$sid])) {
                                $selectedStudentIds[$sid] = $sid;
                            }
                        }
                    }

                    $selectedClasses = [];
                    if (!empty($_POST['selected_classes']) && is_array($_POST['selected_classes'])) {
                        foreach ($_POST['selected_classes'] as $rawCls) {
                            $cVal = trim((string) $rawCls);
                            if ($cVal !== '') {
                                $selectedClasses[$cVal] = $cVal;
                            }
                        }
                    }

                    $rawTokens = array_values(array_filter(array_map(
                        static fn(string $s): string => trim($s),
                        explode(',', (string) ($_POST['attendees_csv'] ?? ''))
                    ), static fn(string $s): bool => $s !== ''));

                    $resolved = stavoResolveStudentMentions($rawTokens, $allStudentsForMatch);
                    foreach ($resolved['resolved_student_ids'] as $rSid) {
                        if (isset($byId[$rSid])) {
                            $selectedStudentIds[$rSid] = $rSid;
                        }
                    }

                    $forceSaveDespiteAmbiguity = !empty($_POST['force_save_ambiguity']);

                    if (!empty($resolved['ambiguous_groups']) && !$forceSaveDespiteAmbiguity) {
                        $disambiguationPrompt = [
                            'form_data' => [
                                'entry_date' => $entryDate,
                                'slot_label' => trim((string) ($_POST['slot_label'] ?? '1. Pause')) ?: '1. Pause',
                                'group_or_class' => trim((string) ($_POST['group_or_class'] ?? 'Allgemein')) ?: 'Allgemein',
                                'room_label' => trim((string) ($_POST['room_label'] ?? 'Schulbereich')) ?: 'Schulbereich',
                                'mood_tag' => trim((string) ($_POST['mood_tag'] ?? 'Ruhig & offen')) ?: 'Ruhig & offen',
                                'topic_summary' => $topic,
                                'notes' => trim((string) ($_POST['notes'] ?? '')),
                                'follow_up' => trim((string) ($_POST['follow_up'] ?? '')),
                                'attendees_csv' => (string) ($_POST['attendees_csv'] ?? ''),
                                'selected_student_ids' => array_values($selectedStudentIds),
                                'selected_classes' => array_values($selectedClasses),
                                'visible_to_students' => !empty($_POST['visible_to_students']) ? 1 : 0,
                                'visible_to_parents' => !empty($_POST['visible_to_parents']) ? 1 : 0,
                            ],
                            'ambiguous_groups' => $resolved['ambiguous_groups'],
                        ];
                    } else {
                        $attendeeLabels = [];
                        foreach ($selectedClasses as $cLbl) {
                            $attendeeLabels[] = 'Klasse ' . $cLbl;
                        }
                        foreach ($selectedStudentIds as $sid) {
                            $stInfo = $byId[$sid];
                            $clsPart = trim((string) ($stInfo['class_label'] ?? ''));
                            $attendeeLabels[] = (string) $stInfo['display_name'] . ($clsPart !== '' ? ' (' . $clsPart . ')' : '');
                        }
                        foreach ($resolved['matched_labels'] as $mLbl) {
                            if (!in_array($mLbl, $attendeeLabels, true)) {
                                $attendeeLabels[] = $mLbl;
                            }
                        }

                        $groupOrClass = trim((string) ($_POST['group_or_class'] ?? ''));
                        if ($groupOrClass === '' || $groupOrClass === 'Allgemein') {
                            if (!empty($selectedClasses)) {
                                $groupOrClass = implode(', ', array_values($selectedClasses));
                            } elseif (!empty($selectedStudentIds)) {
                                $clsSet = [];
                                foreach ($selectedStudentIds as $sid) {
                                    $cL = trim((string) ($byId[$sid]['class_label'] ?? ''));
                                    if ($cL !== '') {
                                        $clsSet[$cL] = $cL;
                                    }
                                }
                                $groupOrClass = !empty($clsSet) ? implode(', ', array_keys($clsSet)) : 'Allgemein';
                            } else {
                                $groupOrClass = 'Allgemein';
                            }
                        }

                        $cbId = 'cb_' . bin2hex(random_bytes(5));
                        $stmt = $db->prepare(
                            "INSERT INTO `stavo_classbook_entries`
                              (`id`, `entry_date`, `slot_label`, `group_or_class`, `room_label`, `author_user`, `mood_tag`, `topic_summary`, `notes`, `follow_up`, `attendees_json`, `student_ids_json`, `visible_to_students`, `visible_to_parents`)
                             VALUES
                              (:id, :d, :slot, :grp, :room, :auth, :mood, :topic, :notes, :follow, :att, :sids, :vis_s, :vis_p)"
                        );
                        $stmt->execute([
                            ':id' => $cbId,
                            ':d' => $entryDate,
                            ':slot' => trim((string) ($_POST['slot_label'] ?? '1. Pause')) ?: '1. Pause',
                            ':grp' => $groupOrClass,
                            ':room' => trim((string) ($_POST['room_label'] ?? 'Schulbereich')) ?: 'Schulbereich',
                            ':auth' => $currentUser,
                            ':mood' => trim((string) ($_POST['mood_tag'] ?? 'Ruhig & offen')) ?: 'Ruhig & offen',
                            ':topic' => $topic,
                            ':notes' => trim((string) ($_POST['notes'] ?? '')),
                            ':follow' => trim((string) ($_POST['follow_up'] ?? '')),
                            ':att' => json_encode(array_values(array_unique($attendeeLabels)), JSON_UNESCAPED_UNICODE),
                            ':sids' => json_encode(array_values($selectedStudentIds), JSON_UNESCAPED_UNICODE),
                            ':vis_s' => !empty($_POST['visible_to_students']) ? 1 : 0,
                            ':vis_p' => !empty($_POST['visible_to_parents']) ? 1 : 0,
                        ]);
                        stavoWriteAuditLog($db, $currentUser, 'classbook.create', 'classbook', $cbId, $topic);
                        $notices[] = 'Klassenbucheintrag gespeichert und zugeordnet.';
                    }
                }
            } elseif ($action === 'delete_classbook') {
                $cbDel = (string) ($_POST['entry_id'] ?? '');
                if (!stavoHasPermission($db, $currentUser, 'classbook.edit')) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Klassenbuch-Einträgen.';
                } elseif (!isValidId($cbDel)) {
                    $errors[] = 'Ungültige Eintrags-ID.';
                } else {
                    $stmt = $db->prepare("DELETE FROM `stavo_classbook_entries` WHERE `id` = :id");
                    $stmt->execute([':id' => $cbDel]);
                    stavoWriteAuditLog($db, $currentUser, 'classbook.delete', 'classbook', $cbDel, 'Klassenbuch-Eintrag gelöscht');
                    $notices[] = 'Klassenbuch-Eintrag gelöscht.';
                }
            } elseif ($action === 'add_slide') {
                $title = trim((string) ($_POST['slide_title'] ?? ''));
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Verwalten der Monitor-Folien.';
                } elseif ($title === '') {
                    $errors[] = 'Bitte einen Titel für die Monitor-Folie angeben.';
                } else {
                    $maxOrd = (int) $db->query("SELECT COALESCE(MAX(`sort_order`), 0) FROM `stavo_slides`")->fetchColumn();
                    $sldId = 'sld_' . bin2hex(random_bytes(4));
                    $dur = max(4, min(120, (int) ($_POST['slide_duration'] ?? 12)));
                    $aud = in_array($_POST['slide_audience'] ?? 'both', ['both', 'public', 'teachers'], true)
                        ? (string) $_POST['slide_audience']
                        : 'both';
                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_slides` (`id`, `sort_order`, `title`, `badge`, `body`, `image_url`, `duration_sec`, `audience`, `visible`)
                         VALUES (:id, :ord, :title, :badge, :body, :img, :dur, :aud, 1)"
                    );
                    $stmt->execute([
                        ':id' => $sldId,
                        ':ord' => $maxOrd + 1,
                        ':title' => $title,
                        ':badge' => trim((string) ($_POST['slide_badge'] ?? 'Info')) ?: 'Info',
                        ':body' => trim((string) ($_POST['slide_body'] ?? '')),
                        ':img' => trim((string) ($_POST['slide_image'] ?? '')),
                        ':dur' => $dur,
                        ':aud' => $aud,
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'slide.create', 'slide', $sldId, $title);
                    $notices[] = 'Monitor-Folie hinzugefügt.';
                }
            } elseif ($action === 'toggle_slide') {
                $sid = (string) ($_POST['slide_id'] ?? '');
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Umschalten von Monitor-Folien.';
                } elseif (!isValidId($sid)) {
                    $errors[] = 'Ungültige Folien-ID.';
                } else {
                    $stmt = $db->prepare("UPDATE `stavo_slides` SET `visible` = IF(`visible` = 1, 0, 1) WHERE `id` = :id");
                    $stmt->execute([':id' => $sid]);
                    stavoWriteAuditLog($db, $currentUser, 'slide.toggle', 'slide', $sid, 'Folie umgeschaltet');
                    $notices[] = 'Sichtbarkeit der Folie geändert.';
                }
            } elseif ($action === 'delete_slide') {
                $sid = (string) ($_POST['slide_id'] ?? '');
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Monitor-Folien.';
                } elseif (!isValidId($sid)) {
                    $errors[] = 'Ungültige Folien-ID.';
                } else {
                    $stmt = $db->prepare("DELETE FROM `stavo_slides` WHERE `id` = :id");
                    $stmt->execute([':id' => $sid]);
                    stavoWriteAuditLog($db, $currentUser, 'slide.delete', 'slide', $sid, 'Folie gelöscht');
                    $notices[] = 'Monitor-Folie gelöscht.';
                }
            } elseif ($action === 'add_block') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Baukasten-Blöcken.';
                } else {
                    $maxOrd = (int) $db->query("SELECT COALESCE(MAX(`sort_order`), 0) FROM `stavo_blocks`")->fetchColumn();
                    $blkId = 'blk_' . bin2hex(random_bytes(4));
                    $bType = in_array($_POST['block_type'] ?? '', ['text', 'cards', 'faq'], true) ? $_POST['block_type'] : 'text';
                    $items = ($bType !== 'text') ? parseLinesToItems((string) ($_POST['block_items_raw'] ?? '')) : [];
                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_blocks` (`id`, `sort_order`, `block_type`, `title`, `subtitle`, `body`, `items_json`, `visible`)
                         VALUES (:id, :ord, :type, :title, :sub, :body, :items, 1)"
                    );
                    $stmt->execute([
                        ':id' => $blkId,
                        ':ord' => $maxOrd + 1,
                        ':type' => $bType,
                        ':title' => trim((string) ($_POST['block_title'] ?? 'Neuer Abschnitt')) ?: 'Neuer Abschnitt',
                        ':sub' => trim((string) ($_POST['block_subtitle'] ?? '')),
                        ':body' => trim((string) ($_POST['block_body'] ?? '')),
                        ':items' => json_encode($items, JSON_UNESCAPED_UNICODE),
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'block.create', 'block', $blkId, $bType);
                    $notices[] = 'Baukasten-Block hinzugefügt.';
                }
            } elseif ($action === 'update_block') {
                $id = (string) ($_POST['block_id'] ?? '');
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Bearbeiten von Baukasten-Blöcken.';
                } elseif (!isValidId($id)) {
                    $errors[] = 'Ungültige Block-ID.';
                } else {
                    $curStmt = $db->prepare("SELECT `block_type`, `items_json` FROM `stavo_blocks` WHERE `id` = :id LIMIT 1");
                    $curStmt->execute([':id' => $id]);
                    $cur = $curStmt->fetch();
                    if ($cur) {
                        $itemsJson = isset($_POST['blk_items_raw'])
                            ? json_encode(parseLinesToItems((string) $_POST['blk_items_raw']), JSON_UNESCAPED_UNICODE)
                            : (string) $cur['items_json'];

                        $upd = $db->prepare(
                            "UPDATE `stavo_blocks`
                             SET `title` = :title, `subtitle` = :sub, `body` = :body, `items_json` = :items, `visible` = :vis
                             WHERE `id` = :id"
                        );
                        $upd->execute([
                            ':id' => $id,
                            ':title' => trim((string) ($_POST['blk_title'] ?? '')),
                            ':sub' => trim((string) ($_POST['blk_subtitle'] ?? '')),
                            ':body' => trim((string) ($_POST['blk_body'] ?? '')),
                            ':items' => $itemsJson,
                            ':vis' => !empty($_POST['blk_visible']) ? 1 : 0,
                        ]);
                        stavoWriteAuditLog($db, $currentUser, 'block.update', 'block', $id, 'Block aktualisiert');
                        $notices[] = 'Block aktualisiert.';
                    }
                }
            } elseif ($action === 'move_block') {
                $id = (string) ($_POST['block_id'] ?? '');
                $dir = (string) ($_POST['dir'] ?? 'up');
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Sortieren von Blöcken.';
                } elseif (isValidId($id)) {
                    $all = $db->query("SELECT `id`, `sort_order` FROM `stavo_blocks` ORDER BY `sort_order` ASC, `id` ASC")->fetchAll();
                    foreach ($all as $i => $row) {
                        if ((string) $row['id'] === $id) {
                            $swap = $dir === 'up' ? $i - 1 : $i + 1;
                            if (isset($all[$swap])) {
                                $ordA = (int) $all[$i]['sort_order'];
                                $ordB = (int) $all[$swap]['sort_order'];
                                if ($ordA === $ordB) {
                                    $ordA = $i + 1;
                                    $ordB = $swap + 1;
                                }
                                $u = $db->prepare("UPDATE `stavo_blocks` SET `sort_order` = :o WHERE `id` = :id");
                                $u->execute([':o' => $ordB, ':id' => $all[$i]['id']]);
                                $u->execute([':o' => $ordA, ':id' => $all[$swap]['id']]);
                            }
                            break;
                        }
                    }
                    $notices[] = 'Reihenfolge aktualisiert.';
                }
            } elseif ($action === 'delete_block') {
                $blkDel = (string) ($_POST['block_id'] ?? '');
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Löschen von Blöcken.';
                } elseif (!isValidId($blkDel)) {
                    $errors[] = 'Ungültige Block-ID.';
                } else {
                    $stmt = $db->prepare("DELETE FROM `stavo_blocks` WHERE `id` = :id");
                    $stmt->execute([':id' => $blkDel]);
                    stavoWriteAuditLog($db, $currentUser, 'block.delete', 'block', $blkDel, 'Block entfernt');
                    $notices[] = 'Block entfernt.';
                }
            } elseif ($action === 'save_settings') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Ändern der Systemeinstellungen.';
                } else {
                    $schoolRegion = $_POST['school_region'] ?? '';
                    $schoolCountry = (string) ($_POST['school_country'] ?? 'DE');
                    $schoolRegions = stavoSchoolRegionOptions($schoolCountry);
                    $schoolTimezone = (string) ($_POST['school_timezone'] ?? '');
                    if (!array_key_exists($schoolCountry, stavoCountryOptions())) {
                        $errors[] = 'Bitte ein gültiges Land auswählen.';
                    } elseif (!is_string($schoolRegion) || !array_key_exists($schoolRegion, $schoolRegions)) {
                        $errors[] = 'Bitte eine gültige Region für das ausgewählte Land auswählen.';
                    } elseif (!array_key_exists($schoolTimezone, stavoTimezoneOptions())) {
                        $errors[] = 'Bitte eine gültige Zeitzone auswählen.';
                    } else {
                        $curSettings = getMeta('settings', []);
                        $p1 = trim((string) ($_POST['accent_primary'] ?? '#7254c6'));
                        $p2 = trim((string) ($_POST['accent_secondary'] ?? '#4f397f'));
                        $logoMode = in_array($_POST['logo_mode'] ?? 'none', ['both', 'own', 'school', 'none'], true)
                            ? (string) $_POST['logo_mode']
                            : 'none';
                        $principalName = trim((string) ($_POST['principal_name'] ?? ''));
                        $deputyPrincipalName = trim((string) ($_POST['deputy_principal_name'] ?? ''));
                        $secretaryName = trim((string) ($_POST['secretary_name'] ?? ''));
                        $schoolAddress = trim((string) ($_POST['school_address'] ?? ''));
                        if (
                            mb_strlen($principalName, 'UTF-8') > 120
                            || mb_strlen($deputyPrincipalName, 'UTF-8') > 120
                            || mb_strlen($secretaryName, 'UTF-8') > 120
                            || mb_strlen($schoolAddress, 'UTF-8') > 255
                        ) {
                            $errors[] = 'Die Namen dürfen höchstens 120 und die Schulanschrift höchstens 255 Zeichen lang sein.';
                        } else {
                            $curSettings['site_title'] = trim((string) ($_POST['site_title'] ?? 'STAVO'));
                            $curSettings['school_line'] = trim((string) ($_POST['school_line'] ?? ''));
                            $curSettings['school_address'] = $schoolAddress;
                            $curSettings['principal_name'] = $principalName;
                            $curSettings['deputy_principal_name'] = $deputyPrincipalName;
                            $curSettings['secretary_name'] = $secretaryName;
                            $curSettings['school_region'] = $schoolRegion;
                            $curSettings['school_country'] = $schoolCountry;
                            $curSettings['school_timezone'] = $schoolTimezone;
                            $curSettings['school_locale'] = stavoLocaleForCountry($schoolCountry);
                            $curSettings['hero_eyebrow'] = trim((string) ($_POST['hero_eyebrow'] ?? ''));
                            $curSettings['hero_title'] = trim((string) ($_POST['hero_title'] ?? ''));
                            $curSettings['hero_lead'] = trim((string) ($_POST['hero_lead'] ?? ''));
                            $curSettings['accent_primary'] = preg_match('/^#[0-9a-fA-F]{6}$/', $p1) ? $p1 : '#7254c6';
                            $curSettings['accent_secondary'] = preg_match('/^#[0-9a-fA-F]{6}$/', $p2) ? $p2 : '#4f397f';
                            $curSettings['logo_mode'] = $logoMode;
                            $curSettings['own_logo_path'] = trim((string) ($_POST['own_logo_path'] ?? ''));
                            $curSettings['own_logo_label'] = trim((string) ($_POST['own_logo_label'] ?? 'STAVO')) ?: 'STAVO';
                            $curSettings['school_logo_path'] = trim((string) ($_POST['school_logo_path'] ?? ''));
                            $curSettings['school_logo_label'] = trim((string) ($_POST['school_logo_label'] ?? 'Schule')) ?: 'Schule';
                            $curSettings['legal_note'] = trim((string) ($_POST['legal_note'] ?? ''));
                            $curSettings['app_version'] = STAVO_APP_VERSION;
                            setMeta('settings', $curSettings);
                            stavoApplySchoolTimezone($db);
                            stavoSyncAppVersion($db, STAVO_APP_VERSION);
                            stavoWriteAuditLog($db, $currentUser, 'settings.save', 'meta', 'settings', 'Einstellungen & Logos gespeichert');
                            $notices[] = 'Einstellungen & Logo-Auswahl gespeichert (Version ' . STAVO_APP_VERSION . ').';
                        }
                    }
                }
            } elseif ($action === 'add_user') {
                if (!$canManageTeam) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Accounts (team.manage erforderlich).';
                } else {
                    $newUser = strtolower(trim((string) ($_POST['new_username'] ?? '')));
                    $newPass = (string) ($_POST['new_password'] ?? '');
                    $allowedRoles = ['admin', 'editor', 'teacher', 'student', 'parent', 'custom'];
                    $newRole = in_array($_POST['new_role'] ?? '', $allowedRoles, true) ? (string) $_POST['new_role'] : 'editor';
                    if ($newRole === 'admin' && !$isAdministrator) {
                        $errors[] = 'Nur ein aktiver Admin darf Admin-Accounts anlegen.';
                    } elseif (!preg_match('/^[a-z0-9_.-]{2,64}$/', $newUser) || strlen($newPass) < 8) {
                        $errors[] = 'Gültigen Benutzernamen (2–64 Zeichen: a-z, 0-9, _, ., -) und Passwort mit mindestens 8 Zeichen angeben.';
                    } else {
                        $ins = $db->prepare(
                            "INSERT INTO `stavo_users` (`username`, `password_hash`, `role`, `active`)
                             VALUES (:u, :h, :r, 1)"
                        );
                        $ins->execute([
                            ':u' => $newUser,
                            ':h' => password_hash($newPass, PASSWORD_DEFAULT),
                            ':r' => $newRole,
                        ]);
                        $newUserId = (int) $db->lastInsertId();
                        $defaultGroupKeys = [
                            'admin' => 'grp_system_admin',
                            'editor' => 'grp_editorial_team',
                            'teacher' => 'grp_teachers',
                            'student' => 'grp_students',
                            'parent' => 'grp_parents',
                        ];
                        $groupId = $defaultGroupKeys[$newRole] ?? '';
                        if ($groupId !== '') {
                            $db->prepare(
                                "INSERT IGNORE INTO `stavo_group_members` (`group_id`, `user_id`) VALUES (:group_id, :user_id)"
                            )->execute([':group_id' => $groupId, ':user_id' => $newUserId]);
                        }
                        stavoWriteAuditLog($db, $currentUser, 'user.create', 'user', $newUser, 'Rolle: ' . $newRole);
                        $notices[] = 'Account angelegt (' . $newRole . ').';
                    }
                }
            } elseif ($action === 'toggle_user') {
                if (!$canManageTeam) {
                    $errors[] = 'Keine Berechtigung zum Ändern von Accounts (team.manage erforderlich).';
                } else {
                    $uid = (int) ($_POST['user_id'] ?? 0);
                    $uStmt = $db->prepare("SELECT `id`, `username`, `role`, `active` FROM `stavo_users` WHERE `id` = :id LIMIT 1");
                    $uStmt->execute([':id' => $uid]);
                    $uRow = $uStmt->fetch();
                    if ($uRow) {
                        if (strtolower((string) $uRow['role']) === 'admin' && !$isAdministrator) {
                            $errors[] = 'Nur ein aktiver Admin darf Admin-Accounts aktivieren oder deaktivieren.';
                        } elseif (strtolower((string) $uRow['role']) === 'admin' && (int) $uRow['active'] === 1 && $uid === $currentUserId) {
                            $errors[] = 'Du kannst deinen aktuell eingeloggten Admin-Account nicht deaktivieren.';
                        }
                        else {
                            $nextActive = ((int) $uRow['active'] === 1) ? 0 : 1;
                            $upd = $db->prepare("UPDATE `stavo_users` SET `active` = :a WHERE `id` = :id");
                            $upd->execute([':a' => $nextActive, ':id' => $uid]);
                            stavoWriteAuditLog($db, $currentUser, 'user.toggle', 'user', (string) $uRow['username'], 'Aktiv=' . $nextActive);
                            $notices[] = 'Account-Status aktualisiert.';
                        }
                    }
                }
            } elseif ($action === 'reset_user_mfa') {
                if (!$isAdministrator) {
                    $errors[] = 'Nur ein aktiver Admin darf MFA für andere Konten zurücksetzen.';
                } else {
                    $uid = (int) ($_POST['user_id'] ?? 0);
                    $adminPassword = (string) ($_POST['admin_password'] ?? '');
                    $targetStmt = $db->prepare(
                        "SELECT `username`, `mfa_secret_enc` FROM `stavo_users` WHERE `id` = :id LIMIT 1"
                    );
                    $targetStmt->execute([':id' => $uid]);
                    $target = $targetStmt->fetch();
                    if ($uid === $currentUserId) {
                        $errors[] = 'Deine eigene MFA verwaltest du im Profil.';
                    } elseif (!verifyDbCredentials((string) $currentUser, $adminPassword)) {
                        $errors[] = 'Das Admin-Passwort ist ungültig; MFA wurde nicht zurückgesetzt.';
                    } elseif (
                        !is_array($target)
                        || !is_string($target['mfa_secret_enc'] ?? null)
                        || $target['mfa_secret_enc'] === ''
                    ) {
                        $errors[] = 'Für dieses Konto ist keine MFA eingerichtet.';
                    } else {
                        $targetUsername = (string) $target['username'];
                        $resetMfa = $db->prepare(
                            "UPDATE `stavo_users`
                             SET `mfa_secret_enc` = NULL, `mfa_recovery_hashes` = NULL, `mfa_last_counter` = 0
                             WHERE `id` = :id AND `mfa_secret_enc` IS NOT NULL"
                        );
                        $resetMfa->execute([':id' => $uid]);
                        if ($resetMfa->rowCount() !== 1) {
                            $errors[] = 'MFA wurde zwischenzeitlich geändert. Bitte Seite neu laden.';
                        } else {
                            stavoInvalidateUserSessions($db, $targetUsername);
                            stavoWriteAuditLog($db, $currentUser, 'user.mfa_reset', 'user', $targetUsername, 'MFA und Wiederherstellungscodes zurückgesetzt');
                            $notices[] = 'MFA zurückgesetzt. Alle Sitzungen des Kontos wurden beendet; es kann sich erneut mit Passwort anmelden.';
                        }
                    }
                }
            } elseif ($action === 'change_own_password') {
                $oldPassword = (string) ($_POST['old_password'] ?? '');
                $newPassword = (string) ($_POST['new_password'] ?? '');
                $newPasswordConfirm = (string) ($_POST['new_password_confirm'] ?? '');
                if ($currentUser === null) {
                    $errors[] = 'Keine aktive Anmeldung.';
                } elseif (!verifyDbCredentials($currentUser, $oldPassword)) {
                    $errors[] = 'Das alte Passwort ist ungültig.';
                } elseif (strlen($newPassword) < 12 || $newPassword !== $newPasswordConfirm) {
                    $errors[] = 'Das neue Passwort muss mindestens 12 Zeichen lang sein und identisch wiederholt werden.';
                } else {
                    $hash = password_hash($newPassword, PASSWORD_DEFAULT);
                    $upd = $db->prepare("UPDATE `stavo_users` SET `password_hash` = :hash WHERE LOWER(`username`) = :username");
                    $upd->execute([':hash' => $hash, ':username' => $currentUser]);
                    stavoInvalidateUserSessions($db, $currentUser);
                    stavoWriteAuditLog($db, $currentUser, 'user.password_change', 'user', $currentUser, 'Passwort selbst geändert');
                    $_SESSION = [];
                    session_destroy();
                    header('Location: admin.php?password_changed=1');
                    exit;
                }
            } elseif ($action === 'reset_user_password') {
                if (!$isAdministrator) {
                    $errors[] = 'Nur ein aktiver Admin darf Passwörter zurücksetzen.';
                } else {
                    $uid = (int) ($_POST['user_id'] ?? 0);
                    $newPassword = (string) ($_POST['reset_password'] ?? '');
                    $newPasswordConfirm = (string) ($_POST['reset_password_confirm'] ?? '');
                    $uStmt = $db->prepare("SELECT `username` FROM `stavo_users` WHERE `id` = :id LIMIT 1");
                    $uStmt->execute([':id' => $uid]);
                    $target = $uStmt->fetchColumn();
                    if (!is_string($target) || strlen($newPassword) < 12 || $newPassword !== $newPasswordConfirm) {
                        $errors[] = 'Bitte ein gültiges Konto und ein identisches Passwort mit mindestens 12 Zeichen auswählen.';
                    } else {
                        $hash = password_hash($newPassword, PASSWORD_DEFAULT);
                        $upd = $db->prepare("UPDATE `stavo_users` SET `password_hash` = :hash WHERE `id` = :id");
                        $upd->execute([':hash' => $hash, ':id' => $uid]);
                        stavoInvalidateUserSessions($db, (string) $target);
                        stavoWriteAuditLog($db, $currentUser, 'user.password_reset', 'user', (string) $target, 'Passwort durch Admin zurückgesetzt');
                        $notices[] = 'Passwort zurückgesetzt und alle Sitzungen des Kontos beendet.';
                    }
                }
            } elseif ($action === 'run_migrations') {
                if (!$canManageSystem) {
                    $errors[] = 'Keine Berechtigung zum Ausführen von Migrationen (system.manage erforderlich).';
                } else {
                    runStavoMigrations($db);
                    $verAfter = stavoGetSchemaVersion($db);
                    $appVerAfter = stavoSyncAppVersion($db, STAVO_APP_VERSION);
                    stavoWriteAuditLog($db, $currentUser, 'system.migrate', 'schema', (string) $verAfter, 'Migration geprüft · v' . $appVerAfter);
                    $notices[] = 'Migrationen geprüft (Schema-Version ' . $verAfter . ', App-Version v' . $appVerAfter . ').';
                }
            } elseif ($action === 'reset_school_data') {
                if (!$canManageSystem || !$isAdministrator || $currentUserId === null) {
                    $errors[] = 'Nur ein aktiver Admin darf den vollständigen Schuldaten-Reset ausführen.';
                } elseif (
                    ($_POST['confirm_reset'] ?? '') !== '1'
                    || ($_POST['reset_phrase'] ?? '') !== 'STAVO ALLE DATEN LÖSCHEN'
                ) {
                    $errors[] = 'Reset nicht ausgeführt. Bitte bestätigen und den Sicherheits-Text exakt eingeben.';
                } else {
                    $db->beginTransaction();
                    try {
                        $tablesToClear = [
                            'stavo_appointments',
                            'stavo_audit_logs',
                            'stavo_blocks',
                            'stavo_break_duty',
                            'stavo_classbook_entries',
                            'stavo_classes',
                            'stavo_class_teachers',
                            'stavo_event_registrations',
                            'stavo_events',
                            'stavo_emergency_incidents',
                            'stavo_emergency_plans',
                            'stavo_emergency_updates',
                            'stavo_group_members',
                            'stavo_group_permissions',
                            'stavo_group_workspace_items',
                            'stavo_homework',
                            'stavo_assessments',
                            'stavo_student_grades',
                            'stavo_homework_submissions',
                            'stavo_homework_reviews',
                            'stavo_attendance',
                            'stavo_excuses',
                            'stavo_user_profiles',
                            'stavo_identity_cards',
                            'stavo_school_documents',
                            'stavo_messages',
                            'stavo_notifications',
                            'stavo_parent_students',
                            'stavo_period_times',
                            'stavo_resources',
                            'stavo_room_bookings',
                            'stavo_rooms',
                            'stavo_slides',
                            'stavo_student_timetable_overrides',
                            'stavo_students',
                            'stavo_substitutions',
                            'stavo_support_requests',
                            'stavo_task_comments',
                            'stavo_tasks',
                            'stavo_teacher_absences',
                            'stavo_timetable_entries',
                        ];
                        foreach ($tablesToClear as $tableName) {
                            $db->exec('DELETE FROM `' . $tableName . '`');
                        }
                        $periodTimeStmt = $db->prepare(
                            "INSERT INTO `stavo_period_times` (`period_number`, `start_time`, `end_time`)
                             VALUES (:period, '', '')"
                        );
                        for ($period = 1; $period <= 9; $period++) {
                            $periodTimeStmt->execute([':period' => $period]);
                        }

                        $db->exec("DELETE FROM `stavo_access_groups` WHERE `is_system` = 0");
                        $db->exec(
                            "UPDATE `stavo_access_groups`
                             SET `name` = CASE `group_key`
                                 WHEN 'system_admin' THEN 'Systemadministration'
                                 WHEN 'editorial_team' THEN 'Team-Studio-Redaktion'
                                 WHEN 'teachers' THEN 'Lehrkräfte'
                                 WHEN 'students' THEN 'Schüler:innen'
                                 WHEN 'parents' THEN 'Eltern und Erziehungsberechtigte'
                                 WHEN 'school_leadership' THEN 'Schulleitung'
                                 WHEN 'deputy_principals' THEN 'Konrektor:in'
                                 WHEN 'support_association' THEN 'Förderverein'
                                 WHEN 'secretariat' THEN 'Sekretariat'
                                 WHEN 'school_it' THEN 'IT'
                                 ELSE `name`
                             END,
                             `description` = CASE `group_key`
                                 WHEN 'system_admin' THEN 'Technische Administration und Systempflege'
                                 WHEN 'editorial_team' THEN 'Redaktion und schulische Organisation'
                                 WHEN 'teachers' THEN 'Lehrkräfte der Schule'
                                 WHEN 'students' THEN 'Schüler:innen der Schule'
                                 WHEN 'parents' THEN 'Eltern und Erziehungsberechtigte'
                                 WHEN 'school_leadership' THEN 'Schulleiter:in und Schulleitung'
                                 WHEN 'deputy_principals' THEN 'Stellvertretende Schulleitung'
                                 WHEN 'support_association' THEN 'Förderverein der Schule'
                                 WHEN 'secretariat' THEN 'Schulsekretariat'
                                 WHEN 'school_it' THEN 'IT-Verantwortliche der Schule'
                                 ELSE `description`
                             END
                             WHERE `is_system` = 1"
                        );
                        $db->prepare("DELETE FROM `stavo_users` WHERE `id` != :current_user_id")
                            ->execute([':current_user_id' => $currentUserId]);
                        $db->exec("DELETE FROM `stavo_user_permissions`");
                        $db->exec("DELETE FROM `stavo_role_permissions` WHERE `role` NOT IN ('admin', 'editor', 'teacher', 'student', 'parent')");
                        $db->exec("DELETE FROM `stavo_meta` WHERE `meta_key` NOT IN ('schema_version', 'app_version', 'system_started')");
                        $db->prepare("UPDATE `stavo_users` SET `role` = 'admin', `active` = 1 WHERE `id` = :id")
                            ->execute([':id' => $currentUserId]);
                        $db->prepare(
                            "INSERT IGNORE INTO `stavo_group_members` (`group_id`, `user_id`)
                             VALUES ('grp_system_admin', :user_id)"
                        )->execute([':user_id' => $currentUserId]);

                        stavoWriteAuditLog($db, $currentUser, 'system.school_reset', 'database', 'full-reset', 'Schuldaten gelöscht; ausführender Admin und Datenbankverbindung beibehalten');
                        $db->commit();
                        session_regenerate_id(true);
                        header('Location: admin.php?tab=system&status=school_reset');
                        exit;
                    } catch (Throwable $e) {
                        if ($db->inTransaction()) {
                            $db->rollBack();
                        }
                        throw $e;
                    }
                }
            }
        } catch (Throwable $ex) {
            $errors[] = 'Datenbankfehler beim Speichern: ' . $ex->getMessage();
        }
    }
}

$settings = getMeta('settings', [
    'site_title' => 'STAVO',
    'school_line' => 'Schulname im Team-Studio eintragen',
    'school_address' => '',
    'school_region' => '',
    'school_country' => 'DE',
    'school_timezone' => 'Europe/Berlin',
    'school_locale' => 'de-DE',
    'principal_name' => '',
    'deputy_principal_name' => '',
    'secretary_name' => '',
    'hero_eyebrow' => 'STAVO · Information · Organisation',
    'hero_title' => 'STAVO – dein Portal für die Schule',
    'hero_lead' => 'Schulweite Informationen, Termine, Stunden- und Vertretungsplan sowie interne Abläufe an einem Ort.',
    'accent_primary' => '#7254c6',
    'accent_secondary' => '#4f397f',
    'logo_mode' => 'own',
    'own_logo_path' => 'assets/STAVO Logo.png',
    'own_logo_label' => 'STAVO',
    'school_logo_path' => '',
    'school_logo_label' => 'Schule',
    'app_version' => STAVO_APP_VERSION,
    'legal_note' => 'Impressum und Datenschutz bitte für den jeweiligen Schulstandort ergänzen.',
]);

$displayConfig = getMeta('display_config', [
    'layout' => 'split',
    'audience' => 'all',
    'auto_rotate' => true,
    'ticker_enabled' => true,
    'ticker_speed' => 24,
]);

$announcement = getMeta('announcement', [
    'enabled' => false,
    'level' => 'info',
    'title' => '',
    'text' => '',
    'cta_label' => '',
    'cta_url' => '',
]);
$announcements = [];
if (isset($announcement['announcements']) && is_array($announcement['announcements'])) {
    foreach ($announcement['announcements'] as $item) {
        if (is_array($item)) {
            $announcements[] = array_merge([
                'enabled' => false,
                'level' => 'info',
                'title' => '',
                'text' => '',
                'cta_label' => '',
                'cta_url' => '',
            ], $item);
        }
    }
}
if ($announcements === []) {
    $announcements[] = array_merge([
        'enabled' => false,
        'level' => 'info',
        'title' => '',
        'text' => '',
        'cta_label' => '',
        'cta_url' => '',
    ], $announcement);
}

$events = $canViewCalendar
    ? $db->query("SELECT * FROM `stavo_events` ORDER BY `event_date` ASC, `start_time` ASC")->fetchAll()
    : [];
$blocks = $canManageSystem
    ? $db->query("SELECT * FROM `stavo_blocks` ORDER BY `sort_order` ASC, `id` ASC")->fetchAll()
    : [];
$duties = $canManageTimetable
    ? $db->query("SELECT * FROM `stavo_break_duty` ORDER BY `duty_date` DESC, `break_slot` ASC, `person_name` ASC")->fetchAll()
    : [];
$classes = $canViewStudents
    ? $db->query("SELECT * FROM `stavo_classes` ORDER BY `sort_order` ASC, `class_name` ASC")->fetchAll()
    : [];
$classTeachers = [];
if ($canViewStudents) {
    foreach ($db->query(
        "SELECT `class_id`, `teacher_name` FROM `stavo_class_teachers` ORDER BY `class_id`, `sort_order`, `teacher_name`"
    )->fetchAll() as $teacherRow) {
        $classTeachers[(string) $teacherRow['class_id']][] = (string) $teacherRow['teacher_name'];
    }
}
$students = $canViewStudents
    ? $db->query("SELECT * FROM `stavo_students` ORDER BY `class_label` ASC, `last_name` ASC, `first_name` ASC, `display_name` ASC")->fetchAll()
    : [];
$studentsByClass = [];
foreach ($students as $st) {
    $cKey = trim((string) ($st['class_label'] ?? '')) ?: 'Ohne Klasse';
    $studentsByClass[$cKey][] = $st;
}
$parentLinks = $canViewStudents
    ? $db->query(
        "SELECT ps.*, s.display_name, s.class_label
         FROM `stavo_parent_students` ps
         LEFT JOIN `stavo_students` s ON s.id = ps.student_id
         ORDER BY ps.parent_username ASC, s.display_name ASC"
    )->fetchAll()
    : [];
$classbook = $canViewClassbookAdmin
    ? $db->query("SELECT * FROM `stavo_classbook_entries` ORDER BY `entry_date` DESC, `created_at` DESC")->fetchAll()
    : [];
$slides = $canManageSystem
    ? $db->query("SELECT * FROM `stavo_slides` ORDER BY `sort_order` ASC, `id` ASC")->fetchAll()
    : [];
$users = $canManageTeam
    ? $db->query(
        "SELECT `id`, `username`, `role`, `active`, `created_at`,
                CASE WHEN `mfa_secret_enc` IS NOT NULL AND `mfa_secret_enc` <> '' THEN 1 ELSE 0 END AS `mfa_enabled`
         FROM `stavo_users` ORDER BY `username` ASC"
    )->fetchAll()
    : [];
$openTasksCount = $canViewDashboard
    ? (int) $db->query("SELECT COUNT(*) FROM `stavo_tasks` WHERE `status` != 'done'")->fetchColumn()
    : 0;
$openSupportCount = $canViewDashboard
    ? (int) $db->query("SELECT COUNT(*) FROM `stavo_support_requests` WHERE `status` != 'closed'")->fetchColumn()
    : 0;
$schemaVer = stavoGetSchemaVersion($db);

$ym = (string) ($_GET['ym'] ?? date('Y-m'));
if (!preg_match('/^\d{4}-\d{2}$/', $ym)) {
    $ym = date('Y-m');
}
$firstTs = strtotime($ym . '-01') ?: strtotime(date('Y-m-01'));
$year = (int) date('Y', $firstTs);
$month = (int) date('n', $firstTs);
$daysInMonth = (int) date('t', $firstTs);
$startWeekday = (int) date('N', $firstTs);
$prevYm = date('Y-m', strtotime('-1 month', $firstTs));
$nextYm = date('Y-m', strtotime('+1 month', $firstTs));

$eventsByDate = [];
foreach ($events as $ev) {
    $eventsByDate[(string) $ev['event_date']][] = $ev;
}

$editEvent = null;
if (!empty($_GET['edit_event'])) {
    foreach ($events as $ev) {
        if ((string) $ev['id'] === (string) $_GET['edit_event']) {
            $editEvent = $ev;
            break;
        }
    }
}

$cbForm = $disambiguationPrompt['form_data'] ?? [
    'entry_date' => date('Y-m-d'),
    'slot_label' => '1. Pause',
    'group_or_class' => 'Allgemein',
    'room_label' => 'Schulbereich',
    'mood_tag' => 'Ruhig & offen',
    'topic_summary' => '',
    'notes' => '',
    'follow_up' => '',
    'attendees_csv' => '',
    'selected_student_ids' => [],
    'selected_classes' => [],
    'visible_to_students' => 1,
    'visible_to_parents' => 0,
];
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO-Verwaltung (v<?= h($savedAppVersion) ?>)</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    :root {
      --stavo-wine: <?= h((string) $settings['accent_primary']) ?>;
      --stavo-plum: <?= h((string) $settings['accent_secondary']) ?>;
    }
    .studio-bar {
      background: linear-gradient(135deg, var(--stavo-wine), var(--stavo-plum));
      color: #fff;
      padding: 16px 0;
    }
    .studio-header-actions {
      display: flex;
      align-items: center;
      justify-content: flex-end;
      gap: 8px;
      flex-wrap: wrap;
    }
    .studio-user {
      max-width: 180px;
      overflow: hidden;
      padding: 6px 10px;
      border: 1px solid rgba(255, 255, 255, 0.3);
      border-radius: 9px;
      color: #fff;
      font-size: 0.84rem;
      text-overflow: ellipsis;
      white-space: nowrap;
    }
    .studio-portals {
      position: relative;
    }
    .studio-portals > summary {
      cursor: pointer;
      list-style: none;
    }
    .studio-portals > summary::-webkit-details-marker {
      display: none;
    }
    .studio-portals-menu {
      position: absolute;
      top: calc(100% + 10px);
      right: 0;
      z-index: 80;
      display: grid;
      gap: 4px;
      width: min(290px, calc(100vw - 32px));
      padding: 10px;
      border: 1px solid var(--stavo-line);
      border-radius: 14px;
      background: #fff;
      box-shadow: 0 16px 36px rgba(37, 20, 58, 0.18);
    }
    .studio-portals-menu a {
      padding: 9px 10px;
      border-radius: 9px;
      color: var(--stavo-plum);
      font-weight: 600;
      text-decoration: none;
    }
    .studio-portals-menu a:hover,
    .studio-portals-menu a:focus-visible {
      background: #f2edff;
    }
    .studio-navigation {
      position: relative;
      z-index: 40;
      display: flex;
      align-items: center;
      gap: 6px;
      flex-wrap: wrap;
      margin: 14px 0 18px;
      padding: 8px;
      border: 1px solid rgba(115, 82, 171, 0.2);
      border-radius: 14px;
      background: rgba(255, 255, 255, 0.86);
      box-shadow: 0 6px 18px rgba(52, 33, 87, 0.07);
    }
    .studio-page-heading {
      position: absolute;
      width: 1px;
      height: 1px;
      margin: -1px;
      overflow: hidden;
      clip: rect(0, 0, 0, 0);
      white-space: nowrap;
      clip-path: inset(50%);
    }
    .studio-current-context {
      display: flex;
      align-items: center;
      gap: 8px;
      margin: -4px 0 16px;
      color: var(--stavo-muted);
      font-size: 0.9rem;
    }
    .studio-current-context strong { color: var(--stavo-plum); }
    .studio-menu-home,
    .studio-menu-trigger {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 7px;
      min-height: 38px;
      padding: 7px 12px;
      border: 1px solid transparent;
      border-radius: 10px;
      background: transparent;
      color: var(--stavo-muted);
      font: inherit;
      font-size: 0.88rem;
      font-weight: 700;
      text-decoration: none;
      white-space: nowrap;
      cursor: pointer;
    }
    .studio-menu-home:hover,
    .studio-menu-home:focus-visible,
    .studio-menu-trigger:hover,
    .studio-menu-trigger:focus-visible,
    .studio-menu-group[open] > .studio-menu-trigger {
      border-color: rgba(115, 82, 171, 0.22);
      background: #f2edff;
      color: var(--stavo-plum);
    }
    .studio-menu-home.is-active,
    .studio-menu-trigger.is-active {
      background: var(--stavo-wine);
      color: #fff;
    }
    .studio-menu-group {
      position: relative;
    }
    .studio-menu-group > summary {
      list-style: none;
    }
    .studio-menu-group > summary::-webkit-details-marker {
      display: none;
    }
    .studio-menu-group > summary::after {
      content: "▾";
      font-size: 0.72rem;
      opacity: 0.7;
    }
    .studio-nav-links {
      position: absolute;
      top: calc(100% + 6px);
      left: 0;
      z-index: 50;
      display: grid;
      gap: 4px;
      width: min(270px, calc(100vw - 40px));
      padding: 8px;
      border: 1px solid var(--stavo-line);
      border-radius: 12px;
      background: #fff;
      box-shadow: 0 14px 32px rgba(37, 20, 58, 0.16);
    }
    .studio-tab {
      display: flex;
      align-items: center;
      min-height: 38px;
      padding: 8px 10px;
      border: 1px solid transparent;
      border-radius: 9px;
      background: transparent;
      text-decoration: none;
      font-weight: 600;
      color: var(--stavo-muted);
      font-size: 0.9rem;
      transition: background-color 0.15s ease, border-color 0.15s ease, color 0.15s ease;
    }
    .studio-tab:hover,
    .studio-tab:focus-visible {
      border-color: rgba(115, 82, 171, 0.25);
      background: #f2edff;
      color: var(--stavo-plum);
    }
    .studio-tab.is-active {
      background: var(--stavo-wine);
      color: #fff;
    }
    .studio-tab.is-active:hover,
    .studio-tab.is-active:focus-visible {
      background: var(--stavo-plum);
      color: #fff;
    }
    @media (prefers-reduced-motion: reduce) {
      .studio-tab { transition: none; }
    }
    @media (max-width: 640px) {
      .studio-header-actions {
        justify-content: flex-start;
      }
      .studio-portals-menu {
        right: auto;
        left: 0;
      }
      .studio-navigation {
        gap: 4px;
      }
      .studio-menu-home,
      .studio-menu-trigger {
        padding: 7px 9px;
        font-size: 0.82rem;
      }
      .studio-nav-links {
        left: 0;
      }
    }
    .field { margin-bottom: 13px; min-width: 0; }
    .field label { display: block; font-weight: 650; font-size: 0.9rem; margin-bottom: 6px; }
    .notice { padding: 12px 16px; border-radius: 12px; margin-top: 16px; font-weight: 600; overflow-wrap: anywhere; }
    .notice--ok { background: #eaf7ef; color: #165b33; border: 1px solid #b7e4c7; }
    .notice--err { background: #fdecec; color: #8c1c23; border: 1px solid #f5c2c7; }
    .cal-admin-grid { display: grid; grid-template-columns: repeat(7, minmax(0, 1fr)); gap: 6px; margin-top: 10px; }
    .cal-admin-cell { min-height: 76px; min-width: 0; border: 1px solid var(--stavo-line); border-radius: 10px; padding: 6px; background: #fff; font-size: 0.8rem; }
    .cal-admin-cell.has-ev { border-color: var(--stavo-wine); background: #fdf6fa; }
    .cal-chip { display: block; background: var(--stavo-wine); color: #fff; border-radius: 6px; padding: 2px 6px; margin-top: 3px; font-size: 0.72rem; white-space: nowrap; overflow: hidden; text-overflow: ellipsis; }
    .btn-danger { background: #fff1f2; color: #9f1239; border-color: #fecdd3; }
    .user-row { display: flex; justify-content: space-between; align-items: center; gap: 12px; flex-wrap: wrap; padding: 12px 14px; border: 1px solid var(--stavo-line); border-radius: 12px; background: #fff; margin-bottom: 10px; min-width: 0; overflow-wrap: anywhere; }
    .student-directory-filter,
    .account-directory-filter { margin: 0 0 14px; }
    .student-class-group,
    .account-card {
      min-width: 0;
      margin: 0 0 10px;
      padding: 0 12px;
      border: 1px solid var(--stavo-line);
      border-radius: 12px;
      background: #fff;
    }
    .student-class-group > summary,
    .account-card > summary {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 10px;
      min-height: 48px;
      padding: 9px 0;
      color: var(--stavo-plum);
      font-weight: 700;
      cursor: pointer;
      list-style: none;
    }
    .student-class-group > summary::-webkit-details-marker,
    .account-card > summary::-webkit-details-marker { display: none; }
    .student-class-group > summary::after,
    .account-card > summary::after { content: "＋"; flex: 0 0 auto; color: var(--stavo-wine); }
    .student-class-group[open] > summary::after,
    .account-card[open] > summary::after { content: "−"; }
    .student-class-list,
    .account-card-actions { display: grid; gap: 8px; padding: 0 0 12px; }
    .student-class-list .user-row { margin: 0; }
    .student-class-group[hidden],
    .student-directory-row[hidden],
    .account-card[hidden] { display: none; }
    .account-card-actions form { margin: 0; }
    .account-security-details {
      padding: 8px 10px;
      border: 1px solid var(--stavo-line);
      border-radius: 10px;
      background: #fbf9ff;
    }
    .account-security-details > summary { color: var(--stavo-plum); font-weight: 650; cursor: pointer; }
    .account-security-details form { margin-top: 12px; }
    .picker-box {
      border: 1px solid var(--stavo-line);
      border-radius: 12px;
      padding: 12px;
      background: #fcf9fb;
      max-height: 220px;
      overflow-y: auto;
    }
    .picker-item {
      display: flex;
      align-items: center;
      gap: 8px;
      padding: 5px 4px;
      font-size: 0.9rem;
      cursor: pointer;
    }
    .modal-backdrop {
      position: fixed;
      inset: 0;
      z-index: 60;
      background: rgba(24, 10, 28, 0.65);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 16px;
    }
    .modal-card {
      background: #fff;
      color: var(--stavo-ink);
      border-radius: 20px;
      max-width: 580px;
      width: 100%;
      max-height: 88dvh;
      overflow-y: auto;
      padding: 22px;
      box-shadow: 0 24px 60px rgba(0, 0, 0, 0.35);
    }
  </style>
</head>
<body>
<header class="studio-bar">
  <div class="container header-inner" style="min-height:auto;">
    <div style="min-width:0;">
      <strong>STAVO-Verwaltung · v<?= h($savedAppVersion) ?></strong>
      <span class="brand-sub" style="color:rgba(255,255,255,0.85);">Team- &amp; Admin-Bereich · <?= h((string) $settings['school_line']) ?></span>
    </div>
    <div class="studio-header-actions">
      <a class="btn btn-outline-light btn-sm" href="handbook.php">Handbuch</a>
      <a class="btn btn-outline-light btn-sm" href="index.php" target="_blank" rel="noopener">Live-Seite</a>
      <details class="studio-portals">
        <summary class="btn btn-outline-light btn-sm">Weitere Portale</summary>
        <div class="studio-portals-menu">
          <a href="stavo_hub.php?sec=messages">Nachrichten &amp; Hilfe</a>
          <a href="portal_insights.php">Kennzahlen &amp; A11y</a>
          <a href="teachers.php">Lehrer-Portal</a>
          <a href="student_parent.php">Schüler &amp; Eltern</a>
          <a href="display.php">Monitor-Board</a>
          <?php if ($canViewEmergency): ?><a href="emergency_display.php">Mitarbeiter-Lagebild</a><?php endif; ?>
        </div>
      </details>
      <?php if ($currentUser !== null): ?>
        <span class="studio-user"><?= h($currentUser) ?></span>
        <a class="btn btn-outline-light btn-sm" href="profile.php?portal=admin">Mein Profil</a>
        <a class="btn btn-outline-light btn-sm" href="?logout=1">Logout</a>
      <?php endif; ?>
    </div>
  </div>
</header>

<main class="container" style="padding-bottom:64px;">
  <?php foreach ($notices as $n): ?>
    <div class="notice notice--ok"><?= h($n) ?></div>
  <?php endforeach; ?>
  <?php foreach ($errors as $e): ?>
    <div class="notice notice--err"><?= h($e) ?></div>
  <?php endforeach; ?>

  <?php if ($currentUser === null): ?>
    <div class="surface" style="max-width:420px; margin:44px auto;">
      <h1 style="margin:0 0 6px; font-size:1.4rem; color:var(--stavo-plum);">Team-Login · v<?= h($savedAppVersion) ?></h1>
      <p style="margin:0 0 18px; color:var(--stavo-muted); font-size:0.92rem;">Anmeldung mit deinem STAVO-Teamkonto.</p>
      <form method="post">
        <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
        <input type="hidden" name="action" value="login">
        <div class="field">
          <label for="u">Benutzername</label>
          <input id="u" name="username" type="text" required autocomplete="username" autofocus>
        </div>
        <div class="field">
          <label for="p">Passwort</label>
          <input id="p" name="password" type="password" required autocomplete="current-password">
        </div>
        <button class="btn" style="width:100%; justify-content:center; background:var(--stavo-wine); color:#fff;" type="submit">Einloggen</button>
      </form>
    </div>
  <?php else: ?>
    <h1 class="studio-page-heading">STAVO-Verwaltung</h1>
    <nav class="studio-navigation" aria-label="Verwaltungsbereiche">
      <a class="studio-menu-home <?= $activeTab === 'overview' ? 'is-active' : '' ?>" href="?tab=overview" <?= $activeTab === 'overview' ? 'aria-current="page"' : '' ?>>Übersicht</a>
      <?php
      $tabs = [
          'overview' => 'Übersicht',
          'calendar' => 'Kalender',
          'teachers' => 'Pausenplan',
          'students' => 'Klassen & Schüler',
          'classbook' => 'Klassenbuch',
          'monitors' => 'Monitor-Board',
          'announcement' => 'Ankündigungen',
          'builder' => 'Seiten-Baukasten',
          'settings' => 'Design & Texte',
          'team' => 'Konten',
          'system' => 'Backup & System',
      ];
      $studioNavGroups = [
          ['title' => 'Inhalte', 'tabs' => ['calendar', 'monitors', 'announcement', 'builder'], 'links' => []],
          ['title' => 'Schulbetrieb', 'tabs' => ['teachers', 'students', 'classbook'], 'links' => []],
          ['title' => 'Sicherheit', 'tabs' => [], 'links' => []],
          ['title' => 'Verwaltung', 'tabs' => ['settings', 'team', 'system'], 'links' => []],
          ['title' => 'Kommunikation', 'tabs' => [], 'links' => []],
      ];
      if ($canManageTimetable) {
          $studioNavGroups[1]['links'][] = ['label' => 'Stundenplan verwalten', 'href' => 'plan_admin.php'];
      }
      if ($canManageSystem) {
          $studioNavGroups[3]['links'][] = ['label' => 'Gruppen & Zugriffsrechte', 'href' => 'access_admin.php'];
      }
      if ($canManageEmergency) {
          $studioNavGroups[2]['links'][] = ['label' => 'Lageverwaltung', 'href' => 'emergency_admin.php'];
          $studioNavGroups[2]['links'][] = ['label' => 'Notfallpläne', 'href' => 'emergency_plans_admin.php'];
      }
      if ($canViewEmergency) {
          $studioNavGroups[2]['links'][] = ['label' => 'Mitarbeiter-Lagebild', 'href' => 'emergency_display.php'];
      }
      if ($currentUser !== null && (
          stavoHasPermission($db, $currentUser, 'hub.messages.view')
          || stavoHasPermission($db, $currentUser, 'hub.messages.send')
      )) {
          $studioNavGroups[4]['links'][] = ['label' => 'Nachrichten', 'href' => 'stavo_hub.php?sec=messages'];
      }
      if ($currentUser !== null && stavoHasPermission($db, $currentUser, 'hub.resources.view')) {
          $studioNavGroups[4]['links'][] = ['label' => 'Dateien & Materialien', 'href' => 'stavo_hub.php?sec=files'];
      }
      foreach ($studioNavGroups as $group):
          $visibleTabs = array_values(array_filter(
              $group['tabs'],
              static function (string $key) use ($availableTabs): bool {
                  return in_array($key, $availableTabs, true);
              }
          ));
          if ($visibleTabs === [] && $group['links'] === []) {
              continue;
          }
          $groupIsActive = in_array($activeTab, $visibleTabs, true);
      ?>
        <details class="studio-menu-group">
          <summary class="studio-menu-trigger <?= $groupIsActive ? 'is-active' : '' ?>"><?= h($group['title']) ?></summary>
          <div class="studio-nav-links">
            <?php foreach ($visibleTabs as $key): ?>
              <a class="studio-tab <?= $activeTab === $key ? 'is-active' : '' ?>" href="?tab=<?= h($key) ?>" <?= $activeTab === $key ? 'aria-current="page"' : '' ?>><?= h($tabs[$key]) ?></a>
            <?php endforeach; ?>
            <?php foreach ($group['links'] as $link): ?>
              <a class="studio-tab" href="<?= h($link['href']) ?>"><?= h($link['label']) ?></a>
            <?php endforeach; ?>
          </div>
        </details>
      <?php endforeach; ?>
    </nav>
    <p class="studio-current-context" aria-label="Aktueller Verwaltungsbereich">
      <span>Team-Studio</span><span aria-hidden="true">›</span>
      <strong><?= h($tabs[$activeTab] ?? 'Übersicht') ?></strong>
    </p>
    <script nonce="<?= stavoCspNonce() ?>">
      (function () {
        const groups = Array.from(document.querySelectorAll('.studio-menu-group'));
        document.addEventListener('pointerdown', event => {
          const targetGroup = event.target instanceof Element ? event.target.closest('.studio-menu-group') : null;
          groups.forEach(group => {
            if (group !== targetGroup) group.open = false;
          });
        });
        document.addEventListener('focusin', event => {
          const targetGroup = event.target instanceof Element ? event.target.closest('.studio-menu-group') : null;
          groups.forEach(group => {
            if (group !== targetGroup) group.open = false;
          });
        });
        groups.forEach(group => {
          group.addEventListener('toggle', () => {
            if (!group.open) return;
            groups.forEach(other => {
              if (other !== group && other.open) other.open = false;
            });
          });
        });
      })();
    </script>

    <?php if ($activeTab === 'overview'): ?>
      <div class="grid-3">
        <div class="surface">
          <div style="color:var(--stavo-muted); font-size:0.88rem;">Klassen / Schülerprofile</div>
          <div style="font-size:2rem; font-weight:800; color:var(--stavo-wine);"><?= count($classes) ?> / <?= count($students) ?></div>
        </div>
        <div class="surface">
          <div style="color:var(--stavo-muted); font-size:0.88rem;">Offene Aufgaben / Anfragen</div>
          <div style="font-size:2rem; font-weight:800; color:var(--stavo-wine);"><?= $openTasksCount ?> / <?= $openSupportCount ?></div>
        </div>
        <div class="surface">
          <div style="color:var(--stavo-muted); font-size:0.88rem;">App-Version / Schema</div>
          <div style="font-size:1.6rem; font-weight:800; color:var(--stavo-wine);">v<?= h($savedAppVersion) ?> · Schema <?= $schemaVer ?></div>
        </div>
      </div>

      <div class="surface" style="margin-top:18px;">
        <h2 style="margin:0 0 8px; font-size:1.15rem; color:var(--stavo-plum);">Weitere Arbeitsbereiche (Version v<?= h($savedAppVersion) ?>)</h2>
        <p style="margin:0 0 12px; color:var(--stavo-muted); font-size:0.92rem;">
          Nachrichten und Dateien erreichst du direkt unter <strong>Kommunikation</strong>; Aufgaben, Räume und vertrauliche Gesprächsanfragen liegen unter <strong>Kommunikation &amp; Hilfe</strong>.
        </p>
        <div style="display:flex; gap:10px; flex-wrap:wrap;">
          <a class="btn" style="background:var(--stavo-wine); color:#fff;" href="stavo_hub.php?sec=messages">Nachrichten öffnen</a>
          <a class="btn" style="background:var(--stavo-wine); color:#fff;" href="stavo_hub.php?sec=files">Dateien &amp; Materialien</a>
          <a class="btn" style="background:var(--stavo-wine); color:#fff;" href="stavo_hub.php?sec=tasks">Aufgaben öffnen</a>
          <a class="btn" style="background:var(--stavo-wine); color:#fff;" href="stavo_hub.php?sec=support">Gesprächsanfragen</a>
          <a class="btn" style="border:1px solid var(--stavo-line);" href="portal_insights.php">Kennzahlen &amp; Audit-Log</a>
        </div>
      </div>

    <?php elseif ($activeTab === 'monitors'): ?>
      <div class="surface" style="margin-bottom:18px;">
        <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Monitor-Board Einstellungen (nur im Studio sichtbar)</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="monitors">
          <input type="hidden" name="action" value="save_display_config">

          <div class="grid-3">
            <div class="field">
              <label for="disp_layout">Ansichtsmodus auf display.php</label>
              <?php $curDispLayout = (string) ($displayConfig['layout'] ?? 'split'); ?>
              <select id="disp_layout" name="disp_layout">
                <option value="split" <?= $curDispLayout === 'split' ? 'selected' : '' ?>>Rotation + Termine (Split)</option>
                <option value="grid" <?= $curDispLayout === 'grid' ? 'selected' : '' ?>>Alle Folien (Grid)</option>
              </select>
            </div>
            <div class="field">
              <label for="disp_audience">Zielgruppe</label>
              <?php $curDispAud = (string) ($displayConfig['audience'] ?? 'all'); ?>
              <select id="disp_audience" name="disp_audience">
                <option value="all" <?= $curDispAud === 'all' ? 'selected' : '' ?>>Alle</option>
                <option value="public" <?= $curDispAud === 'public' ? 'selected' : '' ?>>Öffentlich</option>
                <option value="teachers" <?= $curDispAud === 'teachers' ? 'selected' : '' ?>>Lehrer</option>
              </select>
            </div>
            <div class="field">
              <label for="disp_ticker_speed">Lauftext-Dauer (Sek. pro Durchlauf)</label>
              <input id="disp_ticker_speed" name="disp_ticker_speed" type="number" min="6" max="120" value="<?= (int) ($displayConfig['ticker_speed'] ?? 24) ?>">
            </div>
          </div>

          <div style="display:flex; gap:18px; flex-wrap:wrap; margin-bottom:14px;">
            <label style="display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:0.92rem;">
              <input type="checkbox" name="disp_auto_rotate" <?= !empty($displayConfig['auto_rotate']) ? 'checked' : '' ?>>
              Auto-Rotation der Folien aktiv
            </label>
            <label style="display:inline-flex; align-items:center; gap:8px; font-weight:600; font-size:0.92rem;">
              <input type="checkbox" name="disp_ticker_enabled" <?= !empty($displayConfig['ticker_enabled']) ? 'checked' : '' ?>>
              Lauftext unten bei Sonderankündigung anzeigen
            </label>
          </div>

          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Monitor-Einstellungen speichern</button>
        </form>
      </div>

      <div class="grid-2">
        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Neue Monitor-Folie anlegen</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="monitors">
            <input type="hidden" name="action" value="add_slide">

            <div class="field">
              <label for="slide_title">Titel *</label>
              <input id="slide_title" name="slide_title" type="text" required>
            </div>
            <div class="grid-3">
              <div class="field">
                <label for="slide_badge">Badge / Label</label>
                <input id="slide_badge" name="slide_badge" type="text" value="Info">
              </div>
              <div class="field">
                <label for="slide_duration">Dauer (Sek.)</label>
                <input id="slide_duration" name="slide_duration" type="number" min="4" max="120" value="12">
              </div>
              <div class="field">
                <label for="slide_audience">Zielgruppe</label>
                <select id="slide_audience" name="slide_audience">
                  <option value="both">Öffentlich &amp; Lehrer</option>
                  <option value="public">Nur Flur / Öffentlich</option>
                  <option value="teachers">Lehrerzimmer</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label for="slide_image">Bildpfad (optional, z. B. assets/STAVO Banner.png)</label>
              <input id="slide_image" name="slide_image" type="text" placeholder="assets/STAVO Banner.png">
            </div>
            <div class="field">
              <label for="slide_body">Text</label>
              <textarea id="slide_body" name="slide_body"></textarea>
            </div>
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Folie anlegen</button>
          </form>
        </div>

        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Monitor-Folien</h2>
          <?php foreach ($slides as $sl): ?>
            <div class="user-row">
              <div>
                <span class="tag"><?= h((string) $sl['badge']) ?></span>
                <strong style="margin-left:6px;"><?= h((string) $sl['title']) ?></strong>
                <div style="font-size:0.82rem; color:var(--stavo-muted);">
                  <?= (int) $sl['duration_sec'] ?>s · <?= h((string) $sl['audience']) ?> · <?= (int) $sl['visible'] === 1 ? 'Aktiv' : 'Ausgeblendet' ?>
                </div>
              </div>
              <div style="display:flex; gap:6px; flex-wrap:wrap;">
                <form method="post">
                  <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                  <input type="hidden" name="tab" value="monitors">
                  <input type="hidden" name="action" value="toggle_slide">
                  <input type="hidden" name="slide_id" value="<?= h((string) $sl['id']) ?>">
                  <button class="btn btn-sm" style="border:1px solid var(--stavo-line);" type="submit">
                    <?= (int) $sl['visible'] === 1 ? 'Ausblenden' : 'Einblenden' ?>
                  </button>
                </form>
                <form method="post" data-confirm="Folie löschen?">
                  <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                  <input type="hidden" name="tab" value="monitors">
                  <input type="hidden" name="action" value="delete_slide">
                  <input type="hidden" name="slide_id" value="<?= h((string) $sl['id']) ?>">
                  <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
                </form>
              </div>
            </div>
          <?php endforeach; ?>
        </div>
      </div>

    <?php elseif ($activeTab === 'students'): ?>
      <div class="grid-2">
        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">1. Klasse anlegen</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="students">
            <input type="hidden" name="action" value="save_class">

            <div class="grid-2">
              <div class="field">
                <label for="class_name">Klassenname *</label>
                <input id="class_name" name="class_name" type="text" required placeholder="z. B. 9a">
              </div>
              <div class="field">
                <label for="grade_label">Jahrgang (optional)</label>
                <input id="grade_label" name="grade_label" type="text" placeholder="z. B. 9">
              </div>
            </div>
            <div class="field">
              <label for="teacher_names">Zuständige Lehrkräfte (eine pro Zeile, bis zu 50)</label>
              <textarea id="teacher_names" name="teacher_names" rows="4" placeholder="z. B. Frau Schneider&#10;Herr Becker&#10;Frau Yilmaz"></textarea>
            </div>
            <div class="field">
              <label for="class_notes">Hinweise zur Klasse (optional)</label>
              <input id="class_notes" name="class_notes" type="text" placeholder="z. B. Klassenraum / Besonderheiten">
            </div>
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Klasse speichern</button>
          </form>

          <hr style="border:none; border-top:1px solid var(--stavo-line); margin:22px 0;">

          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">2. Schüler*in mit Vor- &amp; Nachnamen anlegen</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="students">
            <input type="hidden" name="action" value="add_student">

            <div class="grid-2">
              <div class="field">
                <label for="first_name">Vorname *</label>
                <input id="first_name" name="first_name" type="text" required placeholder="z. B. Felix">
              </div>
              <div class="field">
                <label for="last_name">Nachname *</label>
                <input id="last_name" name="last_name" type="text" required placeholder="z. B. Greis">
              </div>
            </div>
            <div class="grid-2">
              <div class="field">
                <label for="class_label">Klasse *</label>
                <select id="class_label" name="class_label" required>
                  <option value="">Klasse wählen…</option>
                  <?php foreach ($classes as $cl): ?>
                    <option value="<?= h((string) $cl['class_name']) ?>"><?= h((string) $cl['class_name']) ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
              <div class="field">
                <label for="group_tag">Gruppe / Klasse</label>
                <input id="group_tag" name="group_tag" type="text" value="Offener Raum">
              </div>
            </div>
            <div class="field">
              <label for="student_username">Verknüpfter Schüler-Account (optional)</label>
              <input id="student_username" name="student_username" type="text" placeholder="Benutzername aus stavo_users">
            </div>
            <div class="field">
              <label for="support_note">Hinweise / Begleitung</label>
              <textarea id="support_note" name="support_note" rows="2"></textarea>
            </div>
            <div class="field">
              <label style="display:inline-flex; align-items:center; gap:8px;">
                <input type="checkbox" name="share_with_parents">
                Für zugeordnete Eltern freigeben
              </label>
            </div>
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Schülerprofil speichern</button>
          </form>

          <hr style="border:none; border-top:1px solid var(--stavo-line); margin:22px 0;">

          <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Eltern mit Schüler verknüpfen</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="students">
            <input type="hidden" name="action" value="link_parent_student">

            <div class="field">
              <label for="parent_username">Eltern-Benutzername *</label>
              <input id="parent_username" name="parent_username" type="text" required placeholder="z. B. eltern_greis">
            </div>
            <div class="field">
              <label for="student_id">Schülerprofil *</label>
              <select id="student_id" name="student_id" required>
                <option value="">Bitte wählen…</option>
                <?php foreach ($students as $st): ?>
                  <option value="<?= h((string) $st['id']) ?>">
                    <?= h((string) $st['display_name']) ?> <?= (string) $st['class_label'] !== '' ? '(' . h((string) $st['class_label']) . ')' : '' ?>
                  </option>
                <?php endforeach; ?>
              </select>
            </div>
            <div class="field">
              <label for="relation_label">Bezug / Rolle</label>
              <input id="relation_label" name="relation_label" type="text" value="Erziehungsberechtigte/r">
            </div>
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Verknüpfung speichern</button>
          </form>
        </div>

        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Angelegte Klassen (mit 2 Lehrkräften)</h2>
          <?php if (empty($classes)): ?>
            <p style="margin:0 0 16px; color:var(--stavo-muted);">Noch keine Klassen angelegt.</p>
          <?php else: ?>
            <?php foreach ($classes as $cl): ?>
              <div class="user-row">
                <div>
                  <span class="tag">Klasse <?= h((string) $cl['class_name']) ?></span>
                  <strong style="margin-left:6px;">
                    <?php
                    $teacherNames = $classTeachers[(string) $cl['id']] ?? array_values(array_filter([
                        (string) $cl['teacher_1'],
                        (string) $cl['teacher_2'],
                    ], static fn(string $name): bool => $name !== ''));
                    ?>
                    <?= $teacherNames !== [] ? h(implode(' · ', $teacherNames)) : 'Noch keine Lehrkräfte zugeordnet.' ?>
                  </strong>
                  <?php if ((string) $cl['notes'] !== ''): ?>
                    <div style="font-size:0.84rem; color:var(--stavo-muted); margin-top:3px;"><?= h((string) $cl['notes']) ?></div>
                  <?php endif; ?>
                </div>
                <form method="post" data-confirm="Klasse wirklich entfernen?">
                  <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                  <input type="hidden" name="tab" value="students">
                  <input type="hidden" name="action" value="delete_class">
                  <input type="hidden" name="class_id" value="<?= h((string) $cl['id']) ?>">
                  <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
                </form>
              </div>
            <?php endforeach; ?>
          <?php endif; ?>

          <h2 style="margin:20px 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Schüler*innen nach Klassen gruppiert</h2>
          <?php if (empty($studentsByClass)): ?>
            <p style="margin:0 0 16px; color:var(--stavo-muted);">Noch keine Schülerprofile angelegt.</p>
          <?php else: ?>
            <div class="field student-directory-filter">
              <label for="studentDirectorySearch">Schüler*innen suchen</label>
              <input id="studentDirectorySearch" type="search" autocomplete="off" placeholder="Name, Klasse oder Account">
              <small id="studentDirectoryCount" aria-live="polite"><?= count($students) ?> Schülerprofile</small>
            </div>
            <?php foreach ($studentsByClass as $grpClass => $grpStudents): ?>
              <details class="student-class-group" data-student-class>
                <summary>
                  <span>Klasse <?= h($grpClass) ?></span>
                  <span class="tag"><?= count($grpStudents) ?> Schüler*innen</span>
                </summary>
                <div class="student-class-list">
                <?php foreach ($grpStudents as $st): ?>
                  <div class="user-row student-directory-row">
                    <div>
                      <strong><?= h((string) $st['display_name']) ?></strong>
                      <span class="tag" style="margin-left:6px;"><?= h((string) $st['group_tag']) ?></span>
                      <div style="font-size:0.84rem; color:var(--stavo-muted);">
                        Klasse: <?= h((string) $st['class_label']) ?>
                        <?= (string) ($st['username'] ?? '') !== '' ? ' · Account: ' . h((string) $st['username']) : '' ?>
                        · Eltern-Freigabe: <?= (int) $st['share_with_parents'] === 1 ? 'Ja' : 'Nein' ?>
                      </div>
                    </div>
                    <form method="post" data-confirm="Schülerprofil löschen?">
                      <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                      <input type="hidden" name="tab" value="students">
                      <input type="hidden" name="action" value="delete_student">
                      <input type="hidden" name="student_id" value="<?= h((string) $st['id']) ?>">
                      <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
                    </form>
                  </div>
                <?php endforeach; ?>
                </div>
              </details>
            <?php endforeach; ?>
          <?php endif; ?>

          <h3 style="margin:18px 0 10px; font-size:1.05rem; color:var(--stavo-plum);">Aktive Eltern-Zuordnungen</h3>
          <?php if (empty($parentLinks)): ?>
            <p style="margin:0; color:var(--stavo-muted); font-size:0.9rem;">Keine Eltern-Zuordnungen hinterlegt.</p>
          <?php else: ?>
            <?php foreach ($parentLinks as $pl): ?>
              <div class="user-row">
                <div>
                  <strong><?= h((string) $pl['parent_username']) ?></strong>
                  <span style="color:var(--stavo-muted);">→</span>
                  <strong><?= h((string) ($pl['display_name'] ?? $pl['student_id'])) ?></strong>
                  <div style="font-size:0.82rem; color:var(--stavo-muted);">
                    <?= h((string) $pl['relation_label']) ?>
                    <?= (string) ($pl['class_label'] ?? '') !== '' ? ' · Klasse ' . h((string) $pl['class_label']) : '' ?>
                  </div>
                </div>
              </div>
            <?php endforeach; ?>
          <?php endif; ?>
        </div>
      </div>

    <?php elseif ($activeTab === 'classbook'): ?>
      <div class="surface" style="margin-bottom:18px;">
        <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Klassenbuch – Neuer Eintrag &amp; Zuordnung</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="classbook">
          <input type="hidden" name="action" value="add_classbook">

          <div class="grid-3">
            <div class="field">
              <label for="cb_date">Datum *</label>
              <input id="cb_date" name="entry_date" type="date" required value="<?= h((string) $cbForm['entry_date']) ?>">
            </div>
            <div class="field">
              <label for="cb_slot">Pause / Zeitfenster</label>
              <input id="cb_slot" name="slot_label" type="text" value="<?= h((string) $cbForm['slot_label']) ?>">
            </div>
            <div class="field">
              <label for="cb_grp">Gruppe / Klasse</label>
              <input id="cb_grp" name="group_or_class" type="text" value="<?= h((string) $cbForm['group_or_class']) ?>">
            </div>
          </div>

          <div class="grid-2">
            <div class="field">
              <label>Direkte Klassen-Auswahl (optional)</label>
              <div class="picker-box">
                <?php if (empty($classes)): ?>
                  <span style="font-size:0.86rem; color:var(--stavo-muted);">Noch keine Klassen angelegt.</span>
                <?php else: ?>
                  <?php foreach ($classes as $cl):
                      $cName = (string) $cl['class_name'];
                      $checkedC = in_array($cName, $cbForm['selected_classes'] ?? [], true);
                  ?>
                    <label class="picker-item">
                      <input type="checkbox" name="selected_classes[]" value="<?= h($cName) ?>" <?= $checkedC ? 'checked' : '' ?>>
                      <span>Klasse <?= h($cName) ?></span>
                    </label>
                  <?php endforeach; ?>
                <?php endif; ?>
              </div>
            </div>

            <div class="field">
              <label>Direkte Schüler-Auswahl nach Klassen (optional)</label>
              <div class="picker-box">
                <?php if (empty($studentsByClass)): ?>
                  <span style="font-size:0.86rem; color:var(--stavo-muted);">Noch keine Schüler*innen angelegt.</span>
                <?php else: ?>
                  <?php foreach ($studentsByClass as $grpClass => $grpStudents): ?>
                    <div style="font-size:0.78rem; font-weight:700; color:var(--stavo-wine); margin-top:6px;">Klasse <?= h($grpClass) ?></div>
                    <?php foreach ($grpStudents as $st):
                        $sid = (string) $st['id'];
                        $checkedS = in_array($sid, $cbForm['selected_student_ids'] ?? [], true);
                    ?>
                      <label class="picker-item">
                        <input type="checkbox" name="selected_student_ids[]" value="<?= h($sid) ?>" <?= $checkedS ? 'checked' : '' ?>>
                        <span><?= h((string) $st['display_name']) ?></span>
                      </label>
                    <?php endforeach; ?>
                  <?php endforeach; ?>
                <?php endif; ?>
              </div>
            </div>
          </div>

          <div class="grid-3">
            <div class="field">
              <label for="cb_room">Raum</label>
              <input id="cb_room" name="room_label" type="text" value="<?= h((string) $cbForm['room_label']) ?>">
            </div>
            <div class="field">
              <label for="cb_mood">Stimmung / Atmosphäre</label>
              <input id="cb_mood" name="mood_tag" type="text" value="<?= h((string) $cbForm['mood_tag']) ?>">
            </div>
            <div class="field">
              <label for="cb_att">Namen/Kürzel (z. B. felix, felix g, Felix Greis)</label>
              <input id="cb_att" name="attendees_csv" type="text" value="<?= h((string) $cbForm['attendees_csv']) ?>" placeholder="z. B. felix g oder Felix Greis">
            </div>
          </div>

          <div class="field">
            <label for="cb_topic">Thema / Anlass *</label>
            <input id="cb_topic" name="topic_summary" type="text" required value="<?= h((string) $cbForm['topic_summary']) ?>" placeholder="z. B. Offener Austausch &amp; Wünsche">
          </div>
          <div class="grid-2">
            <div class="field">
              <label for="cb_notes">Notizen / Verlauf</label>
              <textarea id="cb_notes" name="notes" rows="2"><?= h((string) $cbForm['notes']) ?></textarea>
            </div>
            <div class="field">
              <label for="cb_follow">Nachfasspunkt</label>
              <textarea id="cb_follow" name="follow_up" rows="2"><?= h((string) $cbForm['follow_up']) ?></textarea>
            </div>
          </div>
          <div style="display:flex; gap:18px; flex-wrap:wrap; margin-bottom:14px;">
            <label style="display:inline-flex; align-items:center; gap:6px; font-weight:600; font-size:0.9rem;">
              <input type="checkbox" name="visible_to_students" <?= !empty($cbForm['visible_to_students']) ? 'checked' : '' ?>>
              Für Schüler sichtbar
            </label>
            <label style="display:inline-flex; align-items:center; gap:6px; font-weight:600; font-size:0.9rem;">
              <input type="checkbox" name="visible_to_parents" <?= !empty($cbForm['visible_to_parents']) ? 'checked' : '' ?>>
              Für Eltern sichtbar
            </label>
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Eintrag speichern &amp; zuordnen</button>
        </form>
      </div>

      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Klassenbuch-Protokolle</h2>
        <?php if (empty($classbook)): ?>
          <p style="margin:0; color:var(--stavo-muted);">Noch keine Klassenbuch-Einträge vorhanden.</p>
        <?php else: ?>
          <?php foreach ($classbook as $cb):
              $attList = json_decode((string) ($cb['attendees_json'] ?? '[]'), true);
          ?>
            <div class="user-row">
              <div>
                <span class="tag"><?= h((string) $cb['entry_date']) ?> · <?= h((string) $cb['slot_label']) ?></span>
                <span class="tag" style="margin-left:4px;"><?= h((string) $cb['mood_tag']) ?></span>
                <strong style="margin-left:6px;"><?= h((string) $cb['topic_summary']) ?></strong>
                <div style="font-size:0.84rem; color:var(--stavo-muted); margin-top:4px;">
                  <?= h((string) $cb['group_or_class']) ?> · <?= h((string) $cb['room_label']) ?> · Autor: <?= h((string) $cb['author_user']) ?>
                  · Schüler: <?= (int) $cb['visible_to_students'] === 1 ? 'Ja' : 'Nein' ?>
                  · Eltern: <?= (int) $cb['visible_to_parents'] === 1 ? 'Ja' : 'Nein' ?>
                </div>
                <?php if (is_array($attList) && !empty($attList)): ?>
                  <div style="font-size:0.85rem; color:var(--stavo-muted); margin-top:4px;">Zugeordnet: <?= h(implode(', ', array_map('strval', $attList))) ?></div>
                <?php endif; ?>
                <?php if ((string) $cb['notes'] !== ''): ?>
                  <div style="font-size:0.9rem; margin-top:6px;"><?= nl2br(h((string) $cb['notes'])) ?></div>
                <?php endif; ?>
                <?php if ((string) $cb['follow_up'] !== ''): ?>
                  <div style="font-size:0.88rem; color:var(--stavo-wine); margin-top:4px;"><strong>Nachfassen:</strong> <?= h((string) $cb['follow_up']) ?></div>
                <?php endif; ?>
              </div>
              <form method="post" data-confirm="Klassenbuch-Eintrag löschen?">
                <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                <input type="hidden" name="tab" value="classbook">
                <input type="hidden" name="action" value="delete_classbook">
                <input type="hidden" name="entry_id" value="<?= h((string) $cb['id']) ?>">
                <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
              </form>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>

    <?php elseif ($activeTab === 'teachers'): ?>
      <div class="grid-2">
        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Wer kommt in welcher Pause?</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="teachers">
            <input type="hidden" name="action" value="add_duty">

            <div class="grid-2">
              <div class="field">
                <label for="duty_date">Datum *</label>
                <input id="duty_date" name="duty_date" type="date" required value="<?= h(date('Y-m-d')) ?>">
              </div>
              <div class="field">
                <label for="break_slot">Pause / Zeitfenster</label>
                <select id="break_slot" name="break_slot">
                  <option value="1. Pause">1. Pause</option>
                  <option value="2. Pause">2. Pause</option>
                  <option value="Mittagspause">Mittagspause</option>
                  <option value="Nachmittag">Nachmittag</option>
                </select>
              </div>
            </div>
            <div class="grid-2">
              <div class="field">
                <label for="person_name">Lehrkraft / Name *</label>
                <input id="person_name" name="person_name" type="text" required placeholder="z. B. Frau Müller">
              </div>
              <div class="field">
                <label for="person_role">Rolle</label>
                <select id="person_role" name="person_role">
                  <option value="Lehrkraft">Lehrkraft</option>
                  <option value="Beratung">Beratung / Schulsozialarbeit</option>
                  <option value="Team">Schulteam</option>
                </select>
              </div>
            </div>
            <div class="field">
              <label for="room_or_area">Ort / Bereich</label>
              <input id="room_or_area" name="room_or_area" type="text" value="Schulbereich">
            </div>
            <div class="field">
              <label for="notes">Hinweise</label>
              <textarea id="notes" name="notes"></textarea>
            </div>
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Eintrag speichern</button>
          </form>
        </div>

        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Pausen-Übersicht</h2>
          <?php if (empty($duties)): ?>
            <p style="margin:0; color:var(--stavo-muted);">Noch keine Pausen-Einträge vorhanden.</p>
          <?php else: ?>
            <?php foreach ($duties as $d): ?>
              <div class="user-row">
                <div>
                  <span class="tag"><?= h((string) $d['break_slot']) ?></span>
                  <strong style="margin-left:6px;"><?= h((string) $d['person_name']) ?></strong>
                  <div style="font-size:0.85rem; color:var(--stavo-muted);">
                    <?= h((string) $d['duty_date']) ?> · <?= h((string) $d['person_role']) ?> · <?= h((string) $d['room_or_area']) ?>
                  </div>
                  <?php if ((string) $d['notes'] !== ''): ?>
                    <div style="font-size:0.88rem; margin-top:4px;"><?= h((string) $d['notes']) ?></div>
                  <?php endif; ?>
                </div>
                <form method="post" data-confirm="Eintrag löschen?">
                  <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                  <input type="hidden" name="tab" value="teachers">
                  <input type="hidden" name="action" value="delete_duty">
                  <input type="hidden" name="duty_id" value="<?= h((string) $d['id']) ?>">
                  <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
                </form>
              </div>
            <?php endforeach; ?>
          <?php endif; ?>
        </div>
      </div>

    <?php elseif ($activeTab === 'system'): ?>
      <div class="surface" style="margin-bottom:18px; border:1px solid #e6b7c0;">
        <h2 style="margin:0 0 8px; font-size:1.2rem; color:#8c1c23;">Systemsteuerung</h2>
        <p style="margin:0 0 12px; color:var(--stavo-muted); font-size:0.92rem;">
          Status: <strong><?= $systemStarted ? 'In Betrieb' : 'Not-abgeschaltet' ?></strong>
        </p>
        <?php if ($isAdministrator): ?>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="system">
            <input type="hidden" name="action" value="system_power">
            <input type="hidden" name="power_action" value="stop">
            <div class="field">
              <label for="power_confirmation">Zum Notabschalten exakt „STAVO NOTABSCHALTEN“ eingeben</label>
              <input id="power_confirmation" name="power_confirmation" required autocomplete="off">
            </div>
            <button class="btn btn-danger" type="submit">STAVO sofort not-abschalten</button>
          </form>
        <?php else: ?>
          <p style="margin:0; color:var(--stavo-muted);">Nur ein aktiver Admin darf das System starten oder not-abschalten.</p>
        <?php endif; ?>
      </div>
      <div class="surface" style="margin-bottom:18px;">
        <h2 style="margin:0 0 8px; font-size:1.2rem; color:var(--stavo-plum);">Module und Funktionen</h2>
        <p style="margin:0 0 14px; color:var(--stavo-muted); font-size:0.92rem;">
          Deaktivierte Module sind auch bei direktem Aufruf ihrer Seiten gesperrt. Startseite und Systemverwaltung bleiben verfügbar.
        </p>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="system">
          <input type="hidden" name="action" value="save_modules">
          <div class="grid-2">
            <?php foreach (stavoModuleCatalog() as $moduleKey => $module): ?>
              <div class="surface" style="margin:0; box-shadow:none;">
                <div class="field" style="margin:0;">
                  <label style="display:inline-flex; align-items:flex-start; gap:9px;">
                    <input type="hidden" name="module_enabled[<?= h($moduleKey) ?>]" value="0">
                    <input type="checkbox" name="module_enabled[<?= h($moduleKey) ?>]" value="1" <?= !empty($moduleSettings[$moduleKey]) ? 'checked' : '' ?>>
                    <span><strong><?= h($module['label']) ?></strong><br><small><?= h($module['description']) ?></small></span>
                  </label>
                </div>
              </div>
            <?php endforeach; ?>
          </div>
          <button class="btn" style="margin-top:14px; background:var(--stavo-wine); color:#fff;" type="submit">Moduleinstellungen speichern</button>
        </form>
      </div>
      <div class="grid-2">
        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">App-Version &amp; Datenbank-Migration</h2>
          <p style="color:var(--stavo-muted); font-size:0.92rem;">
            App-Version: <strong>v<?= h($savedAppVersion) ?></strong> · Schema-Version: <strong><?= $schemaVer ?></strong> (Zielversion: <strong><?= STAVO_LATEST_SCHEMA_VERSION ?></strong>)
          </p>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="system">
            <input type="hidden" name="action" value="run_migrations">
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Version &amp; Migrationen prüfen</button>
          </form>
          <div style="border-top:1px solid var(--stavo-line); margin-top:16px; padding-top:14px;">
            <strong>GitHub-Release prüfen</strong>
            <p style="color:var(--stavo-muted); font-size:0.9rem;">Prüft die neueste stabile Version des STAVO-Repositories. Die Installation erfolgt anschließend manuell über GitHub.</p>
            <button id="checkGithubRelease" class="btn btn-sm" type="button" style="border:1px solid var(--stavo-line);">Nach Updates suchen</button>
            <span id="githubReleaseStatus" role="status" aria-live="polite" style="margin-left:8px; font-size:0.9rem;"></span>
            <div><a id="githubReleaseLink" href="https://github.com/teamgreis/STAVO/releases/latest" target="_blank" rel="noopener noreferrer" hidden>GitHub-Release öffnen</a></div>
          </div>
          <div style="border-top:1px solid var(--stavo-line); margin-top:16px; padding-top:14px;">
            <strong>Datenbank-Änderungsprüfung</strong>
            <p style="color:var(--stavo-muted); font-size:0.9rem;">Die Inhalte dieser STAVO-Datenbank werden regelmäßig verglichen. Änderungen, auch an bestehenden Zeilen über phpMyAdmin, werden erkannt. Startseite und Monitor aktualisieren sich automatisch; das Team-Studio meldet die Änderung.</p>
            <span id="databaseChangeStatus" role="status" aria-live="polite" style="font-size:0.9rem;">Noch keine Änderung seit dem Öffnen dieser Seite erkannt.</span>
          </div>
          <script nonce="<?= stavoCspNonce() ?>">
          (function () {
            const currentVersion = <?= json_encode(STAVO_APP_VERSION) ?>;
            const checkButton = document.getElementById('checkGithubRelease');
            const status = document.getElementById('githubReleaseStatus');
            const releaseLink = document.getElementById('githubReleaseLink');
            const changeStatus = document.getElementById('databaseChangeStatus');

            function versionParts(version) {
              const match = String(version).replace(/^v/i, '').match(/^(\d+)\.(\d+)\.(\d+)$/);
              return match ? match.slice(1).map(Number) : null;
            }

            function compareVersions(left, right) {
              const a = versionParts(left);
              const b = versionParts(right);
              if (!a || !b) return null;
              for (let i = 0; i < a.length; i++) {
                if (a[i] !== b[i]) return a[i] > b[i] ? 1 : -1;
              }
              return 0;
            }

            checkButton.addEventListener('click', async function () {
              checkButton.disabled = true;
              releaseLink.hidden = true;
              status.textContent = 'Prüfe GitHub-Releases …';
              try {
                const response = await fetch('https://api.github.com/repos/teamgreis/STAVO/releases/latest', {
                  headers: { Accept: 'application/vnd.github+json' },
                  cache: 'no-store'
                });
                if (!response.ok) throw new Error('GitHub antwortet mit HTTP ' + response.status);
                const release = await response.json();
                const latestVersion = String(release.tag_name || '');
                const comparison = compareVersions(latestVersion, currentVersion);
                if (comparison === null) throw new Error('Das Release-Tag hat kein unterstütztes Versionsformat.');
                releaseLink.href = 'https://github.com/teamgreis/STAVO/releases/latest';
                releaseLink.hidden = false;
                status.textContent = comparison > 0
                  ? 'Version ' + latestVersion + ' ist verfügbar.'
                  : comparison === 0
                    ? 'Du verwendest bereits die aktuelle Version (' + currentVersion + ').'
                    : 'Installierte Version ist neuer als das neueste GitHub-Release.';
              } catch (error) {
                status.textContent = 'Updateprüfung fehlgeschlagen: ' + error.message;
              } finally {
                checkButton.disabled = false;
              }
            });

            window.addEventListener('stavo:data-updated', function () {
              changeStatus.textContent = 'Datenbankänderung seit dem Öffnen dieser Seite erkannt. Bitte Seite neu laden, um die Änderungen zu sehen.';
              changeStatus.style.color = '#7d152b';
              changeStatus.style.fontWeight = '700';
            });
            window.addEventListener('stavo:sync-error', function () {
              changeStatus.textContent = 'Datenbankprüfung derzeit nicht erreichbar. Verbindung und Datenbankzugriff prüfen.';
              changeStatus.style.color = '#7d152b';
              changeStatus.style.fontWeight = '700';
            });
          })();
          </script>
        </div>

        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Backup &amp; Export</h2>
          <p style="color:var(--stavo-muted); font-size:0.92rem;">
            Der Datenexport kann personenbezogene Schuldaten enthalten und wird verschlüsselt heruntergeladen. Verwende ein eigenes, mindestens 14 Zeichen langes Passwort und bewahre es getrennt von der Datei auf. Dies ist kein vollständiges Datenbank-Backup und ersetzt keinen Restore-Test.
          </p>
          <?php if ($canManageSystem): ?>
            <form method="post">
              <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
              <input type="hidden" name="action" value="export_json">
              <div class="field">
                <label for="backup_password">Backup-Passwort</label>
                <input id="backup_password" name="backup_password" type="password" minlength="14" autocomplete="new-password" required>
              </div>
              <div class="field">
                <label for="backup_password_confirm">Backup-Passwort wiederholen</label>
                <input id="backup_password_confirm" name="backup_password_confirm" type="password" minlength="14" autocomplete="new-password" required>
              </div>
              <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Verschlüsseltes Backup herunterladen</button>
            </form>
          <?php endif; ?>
          <?php if ($canManageTimetable): ?><a class="btn" style="border:1px solid var(--stavo-line); margin-top:8px;" href="plan_admin.php">Stunden- &amp; Vertretungsplan verwalten</a><?php endif; ?>
          <?php if ($canManageEmergency): ?>
            <a class="btn" style="border:1px solid var(--stavo-line); margin-top:8px;" href="emergency_admin.php">Ergänzendes Notfall-Lageboard öffnen</a>
            <a class="btn" style="border:1px solid var(--stavo-line); margin-top:8px;" href="emergency_plans_admin.php">Schulweite Notfallpläne verwalten</a>
          <?php endif; ?>
          <?php if ($canViewEmergency): ?><a class="btn" style="border:1px solid var(--stavo-line); margin-top:8px;" href="emergency_display.php">Mitarbeiter-Lagebild öffnen</a><?php endif; ?>
        </div>
      </div>
      <?php if ($canManageSystem && $isAdministrator): ?>
        <div class="surface" style="margin-top:18px; border:2px solid #a1203d;">
          <h2 style="margin:0 0 8px; color:#7d152b;">Gefahrenbereich: vollständiger Schul-Reset</h2>
          <p style="color:var(--stavo-muted); font-size:0.92rem;">
            Setzt Schul- und Planungsinhalte, Einstellungen und Nutzerkonten außer deinem aktuellen Account zurück. Bisherige Protokolle und individuelle Rechte werden gelöscht; der Reset selbst bleibt aus Sicherheitsgründen protokolliert. Dein Account bleibt aktiv und wird Admin. Datenbankverbindung, Schema und Anwendung bleiben erhalten; Standardinhalte werden neu angelegt. Der JSON-Snapshot enthält Benutzernamen und Rollen, aber keine Passwort-Hashes; Konten müssen nach einem Reset neu angelegt werden.
          </p>
          <form method="post" data-confirm="Wirklich alle Schuldaten zurücksetzen? Dieser Vorgang kann nicht rückgängig gemacht werden.">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="system">
            <input type="hidden" name="action" value="reset_school_data">
            <div class="field">
              <label><input type="checkbox" name="confirm_reset" value="1" required> Ich verstehe, dass dieser Reset dauerhaft ist.</label>
            </div>
            <div class="field">
              <label for="reset_phrase">Zur Bestätigung exakt eingeben: <strong>STAVO ALLE DATEN LÖSCHEN</strong></label>
              <input id="reset_phrase" name="reset_phrase" type="text" autocomplete="off" required>
            </div>
            <button class="btn btn-danger" type="submit">Schuldaten vollständig löschen</button>
          </form>
        </div>
      <?php endif; ?>

    <?php elseif ($activeTab === 'calendar'): ?>
      <div class="grid-2">
        <div class="surface">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:8px; flex-wrap:wrap;">
            <h2 style="margin:0; font-size:1.2rem; color:var(--stavo-plum);"><?= h(stavoFormatMonthYear($firstTs)) ?></h2>
            <div style="display:flex; gap:6px;">
              <a class="btn btn-sm" style="border:1px solid var(--stavo-line);" href="?tab=calendar&amp;ym=<?= h($prevYm) ?>">←</a>
              <a class="btn btn-sm" style="border:1px solid var(--stavo-line);" href="?tab=calendar&amp;ym=<?= h(date('Y-m')) ?>">Heute</a>
              <a class="btn btn-sm" style="border:1px solid var(--stavo-line);" href="?tab=calendar&amp;ym=<?= h($nextYm) ?>">→</a>
            </div>
          </div>

          <div class="cal-admin-grid">
            <?php foreach (['Mo', 'Di', 'Mi', 'Do', 'Fr', 'Sa', 'So'] as $d): ?>
              <div class="mini-cal-dow"><?= h($d) ?></div>
            <?php endforeach; ?>
            <?php for ($i = 1; $i < $startWeekday; $i++): ?>
              <div class="cal-admin-cell mini-cal-day--muted"></div>
            <?php endfor; ?>
            <?php for ($day = 1; $day <= $daysInMonth; $day++):
                $dStr = sprintf('%04d-%02d-%02d', $year, $month, $day);
                $dayEvs = $eventsByDate[$dStr] ?? [];
            ?>
              <div class="cal-admin-cell <?= !empty($dayEvs) ? 'has-ev' : '' ?>">
                <strong><?= $day ?></strong>
                <?php foreach (array_slice($dayEvs, 0, 2) as $dev): ?>
                  <span class="cal-chip"><?= h((string) $dev['title']) ?></span>
                <?php endforeach; ?>
              </div>
            <?php endfor; ?>
          </div>
        </div>

        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);"><?= $editEvent ? 'Termin bearbeiten' : 'Neuer Termin' ?></h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="calendar">
            <input type="hidden" name="action" value="save_event">
            <input type="hidden" name="event_id" value="<?= h((string) ($editEvent['id'] ?? '')) ?>">

            <div class="field">
              <label for="ev_title">Titel *</label>
              <input id="ev_title" name="ev_title" type="text" required value="<?= h((string) ($editEvent['title'] ?? '')) ?>">
            </div>
            <div class="grid-3">
              <div class="field">
                <label for="ev_date">Datum *</label>
                <input id="ev_date" name="ev_date" type="date" required value="<?= h((string) ($editEvent['event_date'] ?? date('Y-m-d'))) ?>">
              </div>
              <div class="field">
                <label for="ev_start">Von</label>
                <input id="ev_start" name="ev_start" type="time" value="<?= h((string) ($editEvent['start_time'] ?? '13:15')) ?>">
              </div>
              <div class="field">
                <label for="ev_end">Bis</label>
                <input id="ev_end" name="ev_end" type="time" value="<?= h((string) ($editEvent['end_time'] ?? '14:00')) ?>">
              </div>
            </div>
            <div class="grid-2">
              <div class="field">
                <label for="ev_location">Ort / Raum</label>
                <input id="ev_location" name="ev_location" type="text" value="<?= h((string) ($editEvent['location'] ?? '')) ?>">
              </div>
              <div class="field">
                <label for="ev_category">Kategorie</label>
                <input id="ev_category" name="ev_category" type="text" value="<?= h((string) ($editEvent['category'] ?? 'Offener Treff')) ?>">
              </div>
            </div>
            <div class="field">
              <label for="ev_description">Beschreibung</label>
              <textarea id="ev_description" name="ev_description"><?= h((string) ($editEvent['description'] ?? '')) ?></textarea>
            </div>
            <div style="display:flex; gap:8px; flex-wrap:wrap;">
              <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit"><?= $editEvent ? 'Änderungen speichern' : 'Termin anlegen' ?></button>
              <?php if ($editEvent): ?>
                <a class="btn" style="border:1px solid var(--stavo-line);" href="?tab=calendar">Abbrechen</a>
              <?php endif; ?>
            </div>
          </form>
        </div>
      </div>

      <div class="surface" style="margin-top:18px;">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Geplante Termine</h2>
        <?php if (empty($events)): ?>
          <p style="margin:0; color:var(--stavo-muted);">Noch keine Termine vorhanden.</p>
        <?php else: ?>
          <?php foreach ($events as $ev): ?>
            <div class="event-card">
              <div class="event-top">
                <div>
                  <span class="tag"><?= h((string) $ev['category']) ?></span>
                  <strong style="margin-left:6px;"><?= h((string) $ev['title']) ?></strong>
                </div>
                <div style="display:flex; gap:6px; flex-wrap:wrap;">
                  <a class="btn btn-sm" style="border:1px solid var(--stavo-line);" href="?tab=calendar&amp;edit_event=<?= urlencode((string) $ev['id']) ?>">Bearbeiten</a>
                  <form method="post" data-confirm="Termin löschen?">
                    <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                    <input type="hidden" name="tab" value="calendar">
                    <input type="hidden" name="action" value="delete_event">
                    <input type="hidden" name="event_id" value="<?= h((string) $ev['id']) ?>">
                    <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
                  </form>
                </div>
              </div>
              <div style="font-size:0.88rem; color:var(--stavo-muted);">
                <?= h((string) $ev['event_date']) ?>
                <?= (string) $ev['start_time'] !== '' ? ' · ' . h((string) $ev['start_time']) : '' ?>
                <?= (string) $ev['end_time'] !== '' ? '–' . h((string) $ev['end_time']) : '' ?>
                <?= (string) $ev['location'] !== '' ? ' · ' . h((string) $ev['location']) : '' ?>
              </div>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>

    <?php elseif ($activeTab === 'announcement'): ?>
      <div class="surface">
        <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-bottom:12px;">
          <h2 style="margin:0; font-size:1.2rem; color:var(--stavo-plum);">Sonderankündigungen</h2>
          <form method="post" data-confirm="Sonderankündigung wirklich löschen und deaktivieren?">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="announcement">
            <input type="hidden" name="action" value="delete_announcement">
            <button class="btn btn-sm btn-danger" type="submit">Alle löschen</button>
          </form>
        </div>
        <form method="post" id="announcementForm">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="announcement">
          <input type="hidden" name="action" value="save_announcement">
          <div id="announcementItems">
            <?php foreach ($announcements as $i => $item): ?>
              <div class="surface announcement-item" style="margin:0 0 14px; box-shadow:none;" data-announcement-index="<?= $i ?>">
                <div style="display:flex; justify-content:space-between; align-items:center; gap:12px;">
                  <strong>Ankündigung <?= $i + 1 ?></strong>
                  <button class="btn btn-sm btn-danger remove-announcement" type="button">Entfernen</button>
                </div>
                <input type="hidden" name="ann_id[]" value="<?= $i ?>">
                <div class="field">
                  <label style="display:inline-flex; align-items:center; gap:8px;">
                    <input type="hidden" name="ann_enabled[<?= $i ?>]" value="0">
                    <input type="checkbox" name="ann_enabled[<?= $i ?>]" value="1" <?= !empty($item['enabled']) ? 'checked' : '' ?>>
                    Ankündigung aktivieren
                  </label>
                </div>
                <div class="grid-2">
                  <div class="field">
                    <label>Titel</label>
                    <input name="ann_title[]" type="text" value="<?= h((string) ($item['title'] ?? '')) ?>">
                  </div>
                  <div class="field">
                    <label>Stil</label>
                    <?php $lvl = (string) ($item['level'] ?? 'info'); ?>
                    <select name="ann_level[]">
                      <option value="info" <?= $lvl === 'info' ? 'selected' : '' ?>>Info</option>
                      <option value="warning" <?= $lvl === 'warning' ? 'selected' : '' ?>>Hinweis</option>
                      <option value="urgent" <?= $lvl === 'urgent' ? 'selected' : '' ?>>Wichtig</option>
                    </select>
                  </div>
                </div>
                <div class="field">
                  <label>Text</label>
                  <textarea name="ann_text[]"><?= h((string) ($item['text'] ?? '')) ?></textarea>
                </div>
                <div class="grid-2">
                  <div class="field">
                    <label>Button-Beschriftung (optional)</label>
                    <input name="ann_cta_label[]" type="text" value="<?= h((string) ($item['cta_label'] ?? '')) ?>">
                  </div>
                  <div class="field">
                    <label>Button-Ziel (optional)</label>
                    <input name="ann_cta_url[]" type="text" value="<?= h((string) ($item['cta_url'] ?? '')) ?>">
                  </div>
                </div>
              </div>
            <?php endforeach; ?>
          </div>
          <button id="addAnnouncement" class="btn" type="button" style="margin-right:8px;">Weitere Ankündigung hinzufügen</button>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Ankündigungen speichern</button>
        </form>
        <template id="announcementTemplate">
          <div class="surface announcement-item" style="margin:0 0 14px; box-shadow:none;">
            <div style="display:flex; justify-content:space-between; align-items:center; gap:12px;">
              <strong class="announcement-number">Ankündigung</strong>
              <button class="btn btn-sm btn-danger remove-announcement" type="button">Entfernen</button>
            </div>
            <input type="hidden" name="ann_id[]" value="">
            <div class="field"><label style="display:inline-flex; align-items:center; gap:8px;"><input type="checkbox" name="ann_enabled[]" value="1" checked> Ankündigung aktivieren</label></div>
            <div class="grid-2">
              <div class="field"><label>Titel</label><input name="ann_title[]" type="text"></div>
              <div class="field"><label>Stil</label><select name="ann_level[]"><option value="info">Info</option><option value="warning">Hinweis</option><option value="urgent">Wichtig</option></select></div>
            </div>
            <div class="field"><label>Text</label><textarea name="ann_text[]"></textarea></div>
            <div class="grid-2">
              <div class="field"><label>Button-Beschriftung (optional)</label><input name="ann_cta_label[]" type="text"></div>
              <div class="field"><label>Button-Ziel (optional)</label><input name="ann_cta_url[]" type="text"></div>
            </div>
          </div>
        </template>
        <script nonce="<?= stavoCspNonce() ?>">
        (function () {
          const items = document.getElementById('announcementItems');
          const template = document.getElementById('announcementTemplate');
          const addButton = document.getElementById('addAnnouncement');
          function renumber() {
            const cards = items.querySelectorAll('.announcement-item');
            cards.forEach(function (card, i) {
              const heading = card.querySelector('strong');
              if (heading) heading.textContent = 'Ankündigung ' + (i + 1);
              const enabled = card.querySelector('[name^="ann_enabled"]');
              if (enabled && enabled.name.indexOf('[') === -1) enabled.name = 'ann_enabled[' + i + ']';
            });
          }
          addButton.addEventListener('click', function () {
            const card = template.content.firstElementChild.cloneNode(true);
            card.querySelector('[name="ann_id[]"]').value = String(items.children.length);
            const enabled = card.querySelector('[name="ann_enabled[]"]');
            enabled.name = 'ann_enabled[' + items.children.length + ']';
            items.appendChild(card);
            renumber();
          });
          items.addEventListener('click', function (event) {
            if (event.target.classList.contains('remove-announcement')) {
              event.target.closest('.announcement-item').remove();
              renumber();
            }
          });
        })();
        </script>
      </div>

    <?php elseif ($activeTab === 'builder'): ?>
      <div class="surface" style="margin-bottom:18px;">
        <h2 style="margin:0 0 6px; font-size:1.2rem; color:var(--stavo-plum);">Neuen Block hinzufügen</h2>
        <p style="margin:0 0 14px; color:var(--stavo-muted); font-size:0.9rem;">Für <strong>Karten</strong> oder <strong>FAQ</strong> pro Zeile schreiben: <code>Titel | Meta | Text</code></p>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="builder">
          <input type="hidden" name="action" value="add_block">

          <div class="grid-2">
            <div class="field">
              <label for="block_type">Typ</label>
              <select id="block_type" name="block_type">
                <option value="text">Textabschnitt</option>
                <option value="cards">Karten-Raster</option>
                <option value="faq">FAQ (Aufklappbar)</option>
              </select>
            </div>
            <div class="field">
              <label for="block_title">Titel *</label>
              <input id="block_title" name="block_title" type="text" required>
            </div>
          </div>
          <div class="field">
            <label for="block_subtitle">Untertitel</label>
            <input id="block_subtitle" name="block_subtitle" type="text">
          </div>
          <div class="field">
            <label for="block_body">Text</label>
            <textarea id="block_body" name="block_body"></textarea>
          </div>
          <div class="field">
            <label for="block_items_raw">Einträge für Karten / FAQ (Titel | Meta | Text)</label>
            <textarea id="block_items_raw" name="block_items_raw"></textarea>
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Block hinzufügen</button>
        </form>
      </div>

      <?php foreach ($blocks as $i => $blk):
          $decodedItems = json_decode((string) ($blk['items_json'] ?? '[]'), true);
          $lines = [];
          if (is_array($decodedItems)) {
              foreach ($decodedItems as $it) {
                  $lines[] = ($it['title'] ?? '') . ' | ' . ($it['meta'] ?? '') . ' | ' . ($it['text'] ?? '');
              }
          }
      ?>
        <div class="surface" style="margin-bottom:14px;">
          <div style="display:flex; justify-content:space-between; align-items:center; gap:10px; flex-wrap:wrap; margin-bottom:12px;">
            <div>
              <span class="tag"><?= h((string) $blk['block_type']) ?></span>
              <strong style="margin-left:6px;"><?= h((string) $blk['title']) ?></strong>
            </div>
            <div style="display:flex; gap:6px; flex-wrap:wrap;">
              <form method="post">
                <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                <input type="hidden" name="tab" value="builder">
                <input type="hidden" name="action" value="move_block">
                <input type="hidden" name="block_id" value="<?= h((string) $blk['id']) ?>">
                <input type="hidden" name="dir" value="up">
                <button class="btn btn-sm" style="border:1px solid var(--stavo-line);" type="submit" <?= $i === 0 ? 'disabled' : '' ?>>↑</button>
              </form>
              <form method="post">
                <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                <input type="hidden" name="tab" value="builder">
                <input type="hidden" name="action" value="move_block">
                <input type="hidden" name="block_id" value="<?= h((string) $blk['id']) ?>">
                <input type="hidden" name="dir" value="down">
                <button class="btn btn-sm" style="border:1px solid var(--stavo-line);" type="submit" <?= $i === count($blocks) - 1 ? 'disabled' : '' ?>>↓</button>
              </form>
              <form method="post" data-confirm="Block entfernen?">
                <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                <input type="hidden" name="tab" value="builder">
                <input type="hidden" name="action" value="delete_block">
                <input type="hidden" name="block_id" value="<?= h((string) $blk['id']) ?>">
                <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
              </form>
            </div>
          </div>

          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="builder">
            <input type="hidden" name="action" value="update_block">
            <input type="hidden" name="block_id" value="<?= h((string) $blk['id']) ?>">

            <div class="field">
              <label style="display:inline-flex; align-items:center; gap:8px;">
                <input type="checkbox" name="blk_visible" <?= !empty($blk['visible']) ? 'checked' : '' ?>>
                Sichtbar auf Startseite
              </label>
            </div>
            <div class="grid-2">
              <div class="field">
                <label>Titel</label>
                <input name="blk_title" type="text" value="<?= h((string) $blk['title']) ?>">
              </div>
              <div class="field">
                <label>Untertitel</label>
                <input name="blk_subtitle" type="text" value="<?= h((string) $blk['subtitle']) ?>">
              </div>
            </div>
            <div class="field">
              <label>Text</label>
              <textarea name="blk_body"><?= h((string) $blk['body']) ?></textarea>
            </div>
            <?php if ((string) $blk['block_type'] !== 'text'): ?>
              <div class="field">
                <label>Einträge (Titel | Meta | Text)</label>
                <textarea name="blk_items_raw"><?= h(implode("\n", $lines)) ?></textarea>
              </div>
            <?php endif; ?>
            <button class="btn btn-sm" style="background:var(--stavo-wine); color:#fff;" type="submit">Block speichern</button>
          </form>
        </div>
      <?php endforeach; ?>

    <?php elseif ($activeTab === 'settings'): ?>
      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Design, Logos &amp; Startseiten-Texte (v<?= h($savedAppVersion) ?>)</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="settings">
          <input type="hidden" name="action" value="save_settings">

          <?php $curLogoMode = (string) ($settings['logo_mode'] ?? 'none'); ?>
          <div class="field">
            <label for="logo_mode">Logo-Anzeige (Eigenes Logo &amp; Schullogo)</label>
            <select id="logo_mode" name="logo_mode">
              <option value="both" <?= $curLogoMode === 'both' ? 'selected' : '' ?>>Beide Logos (Eigenes Logo + Schullogo)</option>
              <option value="own" <?= $curLogoMode === 'own' ? 'selected' : '' ?>>Nur eigenes Logo</option>
              <option value="school" <?= $curLogoMode === 'school' ? 'selected' : '' ?>>Nur Schullogo</option>
              <option value="none" <?= $curLogoMode === 'none' ? 'selected' : '' ?>>Gar kein Logo</option>
            </select>
          </div>

          <div class="grid-2">
            <div class="field">
              <label for="own_logo_path">Eigenes Logo (Bildpfad in assets/)</label>
              <input id="own_logo_path" name="own_logo_path" type="text" value="<?= h((string) ($settings['own_logo_path'] ?? '')) ?>">
            </div>
            <div class="field">
              <label for="own_logo_label">Label eigenes Logo</label>
              <input id="own_logo_label" name="own_logo_label" type="text" value="<?= h((string) ($settings['own_logo_label'] ?? 'STAVO')) ?>">
            </div>
          </div>

          <div class="grid-2">
            <div class="field">
              <label for="school_logo_path">Schullogo (Bildpfad in assets/)</label>
              <input id="school_logo_path" name="school_logo_path" type="text" value="<?= h((string) ($settings['school_logo_path'] ?? '')) ?>">
            </div>
            <div class="field">
              <label for="school_logo_label">Label Schullogo</label>
              <input id="school_logo_label" name="school_logo_label" type="text" value="<?= h((string) ($settings['school_logo_label'] ?? 'Schule')) ?>">
            </div>
          </div>

          <div class="grid-2">
            <div class="field">
              <label for="site_title">Seitentitel</label>
              <input id="site_title" name="site_title" type="text" value="<?= h((string) $settings['site_title']) ?>">
            </div>
            <div class="field">
              <label for="school_line">Schulzeile</label>
              <input id="school_line" name="school_line" type="text" value="<?= h((string) $settings['school_line']) ?>">
            </div>
          </div>
          <div class="field">
            <label for="school_address">Anschrift der Schule</label>
            <textarea id="school_address" name="school_address" rows="2" maxlength="255" placeholder="Straße und Hausnummer, PLZ und Ort"><?= h((string) ($settings['school_address'] ?? '')) ?></textarea>
            <small>Diese Anschrift wird auf neu ausgestellten Schulausweisen abgedruckt.</small>
          </div>
          <div class="grid-3">
            <div class="field">
              <label for="principal_name">Schulleiter:in</label>
              <input id="principal_name" name="principal_name" type="text" maxlength="120" value="<?= h((string) ($settings['principal_name'] ?? '')) ?>">
            </div>
            <div class="field">
              <label for="deputy_principal_name">Stellvertretende Schulleitung</label>
              <input id="deputy_principal_name" name="deputy_principal_name" type="text" maxlength="120" value="<?= h((string) ($settings['deputy_principal_name'] ?? '')) ?>">
            </div>
            <div class="field">
              <label for="secretary_name">Sekretariat</label>
              <input id="secretary_name" name="secretary_name" type="text" maxlength="120" value="<?= h((string) ($settings['secretary_name'] ?? '')) ?>">
            </div>
          </div>
          <div class="grid-2">
            <div class="field">
              <label for="school_country">Land der Schule</label>
              <select id="school_country" name="school_country" required
                      data-region-options="<?= h(stavoSchoolRegionOptionsJson()) ?>">
                <?php foreach (stavoCountryOptions() as $countryCode => $countryLabel): ?>
                  <option value="<?= h($countryCode) ?>" <?= (string) ($settings['school_country'] ?? 'DE') === $countryCode ? 'selected' : '' ?>><?= h($countryLabel) ?></option>
                <?php endforeach; ?>
              </select>
            </div>
            <div class="field">
              <label for="school_timezone">Zeitzone</label>
              <select id="school_timezone" name="school_timezone" required data-user-selected="true">
                <?php foreach (stavoTimezoneOptions() as $timezoneCode => $timezoneLabel): ?>
                  <option value="<?= h($timezoneCode) ?>" <?= (string) ($settings['school_timezone'] ?? 'Europe/Berlin') === $timezoneCode ? 'selected' : '' ?>><?= h($timezoneLabel) ?></option>
                <?php endforeach; ?>
              </select>
            </div>
          </div>
          <div class="field">
            <label for="school_region"><?= h(stavoSchoolRegionFieldLabel((string) ($settings['school_country'] ?? 'DE'))) ?></label>
            <select id="school_region" name="school_region" required>
              <option value="">Bitte auswählen</option>
              <?php foreach (stavoSchoolRegionOptions((string) ($settings['school_country'] ?? 'DE')) as $regionCode => $regionLabel): ?>
                <option value="<?= h($regionCode) ?>" <?= (string) ($settings['school_region'] ?? '') === $regionCode ? 'selected' : '' ?>><?= h($regionLabel) ?></option>
              <?php endforeach; ?>
            </select>
            <small>Regionale Quellen helfen bei der Vorbereitung. Die schulischen Notfallabläufe selbst müssen von der Schule geprüft und freigegeben werden.</small>
          </div>
          <div class="grid-2">
            <div class="field">
              <label for="hero_eyebrow">Hero-Badge</label>
              <input id="hero_eyebrow" name="hero_eyebrow" type="text" value="<?= h((string) $settings['hero_eyebrow']) ?>">
            </div>
            <div class="field">
              <label for="hero_title">Hero-Überschrift</label>
              <input id="hero_title" name="hero_title" type="text" value="<?= h((string) $settings['hero_title']) ?>">
            </div>
          </div>
          <div class="field">
            <label for="hero_lead">Hero-Einleitung</label>
            <textarea id="hero_lead" name="hero_lead"><?= h((string) $settings['hero_lead']) ?></textarea>
          </div>
          <div class="grid-2">
            <div class="field">
              <label for="accent_primary">Primärfarbe</label>
              <input id="accent_primary" name="accent_primary" type="color" value="<?= h((string) $settings['accent_primary']) ?>">
            </div>
            <div class="field">
              <label for="accent_secondary">Sekundärfarbe</label>
              <input id="accent_secondary" name="accent_secondary" type="color" value="<?= h((string) $settings['accent_secondary']) ?>">
            </div>
          </div>
          <div class="field">
            <label for="legal_note">Footer / Rechtlicher Hinweis</label>
            <input id="legal_note" name="legal_note" type="text" value="<?= h((string) $settings['legal_note']) ?>">
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Einstellungen speichern</button>
        </form>
        <?php if ($currentUser !== null && stavoHasPermission($db, $currentUser, 'identity.manage')): ?>
          <p style="margin:14px 0 0;"><a class="btn" href="profile.php?portal=admin&amp;manage=1">Profile, Schulausweise &amp; Bescheinigungen verwalten</a></p>
        <?php endif; ?>
      </div>

    <?php elseif ($activeTab === 'team'): ?>
      <?php if (!$canManageTeam): ?>
        <div class="surface">
          <p style="margin:0; color:var(--stavo-muted);">Für die Account-Verwaltung wird die Berechtigung <code>team.manage</code> benötigt.</p>
        </div>
      <?php else: ?>
        <?php if ($canManageSystem): ?>
          <div class="surface" style="margin-bottom:18px;">
            <h2 style="margin:0 0 8px; font-size:1.15rem; color:var(--stavo-plum);">Gruppen und Zugriffsrechte</h2>
            <p style="margin:0 0 12px; color:var(--stavo-muted);">Lege eigene Gruppen oder Arbeitsgemeinschaften an, verwalte Mitglieder und lege Gruppen- oder Einzelrechte fest.</p>
            <a class="btn" style="background:var(--stavo-wine); color:#fff;" href="access_admin.php">Gruppenrechte verwalten</a>
          </div>
        <?php endif; ?>
        <div class="surface" style="margin-bottom:18px;">
          <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Eigenes Passwort ändern</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
            <input type="hidden" name="tab" value="team">
            <input type="hidden" name="action" value="change_own_password">
            <input type="password" name="old_password" required autocomplete="current-password" placeholder="Altes Passwort">
            <input type="password" name="new_password" minlength="12" required autocomplete="new-password" placeholder="Neues Passwort (mind. 12 Zeichen)">
            <input type="password" name="new_password_confirm" minlength="12" required autocomplete="new-password" placeholder="Passwort bestätigen">
            <button class="btn" type="submit">Passwort ändern</button>
          </form>
        </div>
        <div class="grid-2">
          <div class="surface">
            <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Neuen Account anlegen</h2>
            <form method="post">
              <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
              <input type="hidden" name="tab" value="team">
              <input type="hidden" name="action" value="add_user">

              <div class="field">
                <label for="new_username">Benutzername *</label>
                <input id="new_username" name="new_username" type="text" required>
              </div>
              <div class="field">
                <label for="new_password">Passwort (mind. 8 Zeichen) *</label>
                <input id="new_password" name="new_password" type="password" required minlength="8" autocomplete="new-password">
              </div>
              <div class="field">
                <label for="new_role">Rolle</label>
                <select id="new_role" name="new_role">
                  <option value="editor">Editor (Team-Studio)</option>
                  <?php if ($isAdministrator): ?>
                    <option value="admin">Admin (Team-Studio)</option>
                  <?php endif; ?>
                  <option value="teacher">Lehrkraft (Lehrer-Portal)</option>
                  <option value="student">Schüler*in (Schüler- &amp; Elternbereich)</option>
                  <option value="parent">Eltern (Schüler- &amp; Elternbereich)</option>
                  <option value="custom">Eigene Personalrolle (Rechte über Gruppen)</option>
                </select>
                <small>Für z. B. Hausmeister: zuerst eine eigene Gruppe unter „Gruppen &amp; Zugriffsrechte“ anlegen, dann das Konto dort hinzufügen und nur passende Rechte vergeben.</small>
              </div>
              <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Account anlegen</button>
            </form>
          </div>

          <div class="surface">
            <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Konten verwalten</h2>
            <div class="grid-2 account-directory-filter">
              <div class="field">
                <label for="accountDirectorySearch">Konten suchen</label>
                <input id="accountDirectorySearch" type="search" autocomplete="off" placeholder="Benutzername">
              </div>
              <div class="field">
                <label for="accountDirectoryRole">Rolle filtern</label>
                <select id="accountDirectoryRole">
                  <option value="">Alle Rollen</option>
                  <option value="admin">Admin</option>
                  <option value="editor">Editor</option>
                  <option value="teacher">Lehrkraft</option>
                  <option value="student">Schüler*in</option>
                  <option value="parent">Eltern</option>
                  <option value="custom">Eigene Personalrolle</option>
                </select>
              </div>
              <p id="accountDirectoryCount" aria-live="polite"><?= count($users) ?> Konten</p>
            </div>
            <?php if ($users === []): ?>
              <p>Es wurden noch keine Konten angelegt.</p>
            <?php else: ?>
              <?php foreach ($users as $u): ?>
                <?php
                $accountRole = strtolower((string) $u['role']);
                $accountIsMfaEnabled = (int) ($u['mfa_enabled'] ?? 0) === 1;
                ?>
                <details class="account-card" data-account-card data-account-name="<?= h(strtolower((string) $u['username'])) ?>" data-account-role="<?= h($accountRole) ?>">
                  <summary>
                    <span>
                      <strong><?= h((string) $u['username']) ?></strong>
                      <span class="tag"><?= h($accountRole === 'custom' ? 'Eigene Personalrolle' : $accountRole) ?></span>
                    </span>
                    <span style="font-size:0.84rem; color:var(--stavo-muted);">
                      <?= (int) $u['active'] === 1 ? 'Aktiv' : 'Deaktiviert' ?>
                      · <?= $accountIsMfaEnabled ? 'MFA aktiv' : 'MFA nicht eingerichtet' ?>
                    </span>
                  </summary>
                  <div class="account-card-actions">
                    <form method="post">
                      <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                      <input type="hidden" name="tab" value="team">
                      <input type="hidden" name="action" value="toggle_user">
                      <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                      <button class="btn btn-sm" type="submit">
                        <?= (int) $u['active'] === 1 ? 'Konto deaktivieren' : 'Konto aktivieren' ?>
                      </button>
                    </form>
                    <?php if ($isAdministrator): ?>
                      <details class="account-security-details">
                        <summary>Passwort zurücksetzen</summary>
                        <form method="post">
                          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                          <input type="hidden" name="tab" value="team">
                          <input type="hidden" name="action" value="reset_user_password">
                          <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                          <div class="field">
                            <label for="reset_password_<?= (int) $u['id'] ?>">Neues Passwort (mindestens 12 Zeichen)</label>
                            <input id="reset_password_<?= (int) $u['id'] ?>" type="password" name="reset_password" minlength="12" required autocomplete="new-password">
                          </div>
                          <div class="field">
                            <label for="reset_password_confirm_<?= (int) $u['id'] ?>">Passwort wiederholen</label>
                            <input id="reset_password_confirm_<?= (int) $u['id'] ?>" type="password" name="reset_password_confirm" minlength="12" required autocomplete="new-password">
                          </div>
                          <button class="btn btn-sm" type="submit">Passwort zurücksetzen</button>
                        </form>
                      </details>
                      <?php if ($accountIsMfaEnabled && (int) $u['id'] !== $currentUserId): ?>
                        <details class="account-security-details">
                          <summary>MFA zurücksetzen</summary>
                          <form method="post" data-confirm="MFA, Wiederherstellungscodes und alle Sitzungen dieses Kontos werden zurückgesetzt. Fortfahren?">
                            <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
                            <input type="hidden" name="tab" value="team">
                            <input type="hidden" name="action" value="reset_user_mfa">
                            <input type="hidden" name="user_id" value="<?= (int) $u['id'] ?>">
                            <div class="field">
                              <label for="mfa_admin_password_<?= (int) $u['id'] ?>">Dein Admin-Passwort</label>
                              <input id="mfa_admin_password_<?= (int) $u['id'] ?>" type="password" name="admin_password" required autocomplete="current-password">
                            </div>
                            <button class="btn btn-sm btn-danger" type="submit">MFA zurücksetzen</button>
                          </form>
                        </details>
                      <?php endif; ?>
                    <?php endif; ?>
                  </div>
                </details>
              <?php endforeach; ?>
            <?php endif; ?>
          </div>
        </div>
      <?php endif; ?>
    <?php endif; ?>
  <?php endif; ?>

  <?php if ($disambiguationPrompt !== null && $currentUser !== null):
      $f = $disambiguationPrompt['form_data'];
  ?>
    <div class="modal-backdrop" role="dialog" aria-modal="true" aria-labelledby="disambigTitle">
      <div class="modal-card">
        <span class="tag">Mehrere Treffer gefunden</span>
        <h2 id="disambigTitle" style="margin:10px 0 6px; font-size:1.25rem; color:var(--stavo-plum);">Bitte Schüler*in auswählen</h2>
        <p style="margin:0 0 14px; font-size:0.9rem; color:var(--stavo-muted);">
          Für mindestens einen eingetragenen Namen gibt es mehrere passende Schüler*innen. Wähle aus, wer gemeint ist:
        </p>

        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= h(csrfToken()) ?>">
          <input type="hidden" name="tab" value="classbook">
          <input type="hidden" name="action" value="add_classbook">
          <input type="hidden" name="force_save_ambiguity" value="1">
          <input type="hidden" name="entry_date" value="<?= h((string) $f['entry_date']) ?>">
          <input type="hidden" name="slot_label" value="<?= h((string) $f['slot_label']) ?>">
          <input type="hidden" name="group_or_class" value="<?= h((string) $f['group_or_class']) ?>">
          <input type="hidden" name="room_label" value="<?= h((string) $f['room_label']) ?>">
          <input type="hidden" name="mood_tag" value="<?= h((string) $f['mood_tag']) ?>">
          <input type="hidden" name="topic_summary" value="<?= h((string) $f['topic_summary']) ?>">
          <input type="hidden" name="notes" value="<?= h((string) $f['notes']) ?>">
          <input type="hidden" name="follow_up" value="<?= h((string) $f['follow_up']) ?>">
          <input type="hidden" name="attendees_csv" value="<?= h((string) $f['attendees_csv']) ?>">
          <?php if (!empty($f['visible_to_students'])): ?>
            <input type="hidden" name="visible_to_students" value="1">
          <?php endif; ?>
          <?php if (!empty($f['visible_to_parents'])): ?>
            <input type="hidden" name="visible_to_parents" value="1">
          <?php endif; ?>
          <?php foreach (($f['selected_classes'] ?? []) as $sc): ?>
            <input type="hidden" name="selected_classes[]" value="<?= h((string) $sc) ?>">
          <?php endforeach; ?>
          <?php foreach (($f['selected_student_ids'] ?? []) as $ssid): ?>
            <input type="hidden" name="selected_student_ids[]" value="<?= h((string) $ssid) ?>">
          <?php endforeach; ?>

          <?php foreach ($disambiguationPrompt['ambiguous_groups'] as $grp): ?>
            <div style="border:1px solid var(--stavo-line); border-radius:12px; padding:12px; margin-bottom:12px; background:#fcf9fb;">
              <div style="font-weight:700; margin-bottom:8px;">Eingabe: „<?= h((string) $grp['query']) ?>“</div>
              <?php foreach (($grp['candidates'] ?? []) as $cand): ?>
                <label class="picker-item">
                  <input type="checkbox" name="selected_student_ids[]" value="<?= h((string) $cand['id']) ?>" checked>
                  <span>
                    <strong><?= h((string) $cand['display_name']) ?></strong>
                    <?= (string) ($cand['class_label'] ?? '') !== '' ? ' · Klasse ' . h((string) $cand['class_label']) : '' ?>
                  </span>
                </label>
              <?php endforeach; ?>
            </div>
          <?php endforeach; ?>

          <div style="display:flex; gap:10px; justify-content:flex-end; flex-wrap:wrap;">
            <a class="btn btn-sm" style="border:1px solid var(--stavo-line);" href="?tab=classbook">Abbrechen</a>
            <button class="btn btn-sm" style="background:var(--stavo-wine); color:#fff;" type="submit">Auswahl übernehmen &amp; speichern</button>
          </div>
        </form>
      </div>
    </div>
  <?php endif; ?>
</main>
<script nonce="<?= stavoCspNonce() ?>">
  (function () {
    const studentSearch = document.getElementById('studentDirectorySearch');
    const studentGroups = Array.from(document.querySelectorAll('[data-student-class]'));
    const studentCount = document.getElementById('studentDirectoryCount');
    if (studentSearch && studentCount) {
      const studentRows = studentGroups.flatMap(group => Array.from(group.querySelectorAll('.student-directory-row')));
      const updateStudents = () => {
        const query = studentSearch.value.trim().toLocaleLowerCase();
        let visibleCount = 0;
        studentGroups.forEach(group => {
          let groupCount = 0;
          group.querySelectorAll('.student-directory-row').forEach(row => {
            const matches = query === '' || row.textContent.toLocaleLowerCase().includes(query);
            row.hidden = !matches;
            if (matches) groupCount += 1;
          });
          group.hidden = groupCount === 0;
          group.open = query !== '' && groupCount > 0;
          visibleCount += groupCount;
        });
        studentCount.textContent = query === ''
          ? `${studentRows.length} Schülerprofile`
          : `${visibleCount} von ${studentRows.length} Schülerprofilen`;
      };
      studentSearch.addEventListener('input', updateStudents);
      updateStudents();
    }

    const accountSearch = document.getElementById('accountDirectorySearch');
    const accountRole = document.getElementById('accountDirectoryRole');
    const accountCount = document.getElementById('accountDirectoryCount');
    const accountCards = Array.from(document.querySelectorAll('[data-account-card]'));
    if (accountSearch && accountRole && accountCount) {
      const updateAccounts = () => {
        const query = accountSearch.value.trim().toLocaleLowerCase();
        const role = accountRole.value;
        let visibleCount = 0;
        accountCards.forEach(card => {
          const matches = card.dataset.accountName.includes(query)
            && (role === '' || card.dataset.accountRole === role);
          card.hidden = !matches;
          if (matches) visibleCount += 1;
        });
        accountCount.textContent = query === '' && role === ''
          ? `${visibleCount} Konten`
          : `${visibleCount} passende Konten`;
      };
      accountSearch.addEventListener('input', updateAccounts);
      accountRole.addEventListener('change', updateAccounts);
      updateAccounts();
    }
  })();
</script>
<?= stavoRenderAutoSyncScript('api_sync.php', 60000, false) ?>
<script src="assets/security-ui.js" defer></script>
<script nonce="<?= stavoCspNonce() ?>" src="assets/localization.js" defer></script>
</body>
</html>