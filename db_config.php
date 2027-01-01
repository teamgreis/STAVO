<?php
declare(strict_types=1);

const STAVO_DATA_DIR = __DIR__ . '/data';
const STAVO_CONFIG_FILE = STAVO_DATA_DIR . '/config.php';
const STAVO_LEGACY_CONTENT_FILE = STAVO_DATA_DIR . '/content.json';
const STAVO_DB_CONNECT_TIMEOUT_SECONDS = 5;
const STAVO_LATEST_SCHEMA_VERSION = 35;
const STAVO_APP_VERSION = '6.1.9';
const STAVO_ONBOARDING_VERSION = '1.1';

require_once __DIR__ . '/auth_security.php';
require_once __DIR__ . '/backup_crypto.php';

function stavoHandleUncaughtException(Throwable $exception): void
{
    $incidentId = bin2hex(random_bytes(8));
    $diagnostic = preg_replace('/[\r\n]+/', ' ', $exception->getMessage()) ?? '';
    error_log('STAVO request failure ' . $incidentId . ' [' . get_class($exception) . ']: ' . substr($diagnostic, 0, 1000));

    $isDatabaseFailure = $exception instanceof PDOException;
    $status = $isDatabaseFailure ? 503 : 500;
    $script = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    $accept = strtolower((string) ($_SERVER['HTTP_ACCEPT'] ?? ''));
    $isJsonRequest = $script === 'api_sync.php' || str_contains($accept, 'application/json');
    if (!headers_sent()) {
        http_response_code($status);
        header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
        if ($isDatabaseFailure) {
            header('Retry-After: 5');
        }
        stavoSendSecurityHeaders();
        header('Content-Type: ' . ($isJsonRequest ? 'application/json' : 'text/html') . '; charset=utf-8');
    }

    if ($isJsonRequest) {
        echo json_encode([
            'ok' => false,
            'status' => $isDatabaseFailure ? 'unavailable' : 'error',
            'error' => 'Anfrage konnte nicht verarbeitet werden.',
            'request_id' => $incidentId,
        ], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
        return;
    }

    $escapedId = htmlspecialchars($incidentId, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    echo '<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">'
        . '<title>STAVO – vorübergehend nicht verfügbar</title></head><body><main>'
        . '<h1>STAVO ist vorübergehend nicht verfügbar</h1>'
        . '<p>Die Anfrage konnte nicht abgeschlossen werden. Bitte versuche es später erneut.</p>'
        . '<p>Anfrage-ID: <code>' . $escapedId . '</code></p>'
        . '</main></body></html>';
}

if (PHP_SAPI !== 'cli') {
    set_exception_handler('stavoHandleUncaughtException');
}

function stavoModuleCatalog(): array
{
    return [
        'timetable' => [
            'label' => 'Stunden- und Vertretungsplan',
            'description' => 'Öffentlicher Stundenplan und geschützte Planverwaltung.',
            'files' => ['plan.php', 'plan_admin.php'],
        ],
        'teacher_portal' => [
            'label' => 'Lehrerportal',
            'description' => 'Lehrerportal, Anwesenheit, Aufgaben und Klassenbuch.',
            'files' => ['teachers.php'],
        ],
        'student_parent' => [
            'label' => 'Schüler- und Elternbereich',
            'description' => 'Schüler-/Elternportal und Hausaufgabenfoto-Abgabe.',
            'files' => ['student_parent.php', 'homework_photo.php'],
        ],
        'identity' => [
            'label' => 'Profile und Ausweise',
            'description' => 'Profile, Ausweise, Bescheinigungen und Verifikation.',
            'files' => ['profile.php', 'id_card.php', 'school_document.php', 'verify.php'],
        ],
        'team_hub' => [
            'label' => 'Team und Hilfe',
            'description' => 'Interne Team-Werkzeuge, Ressourcen und Kommunikation.',
            'files' => ['stavo_hub.php'],
        ],
        'emergency' => [
            'label' => 'Notfallmanagement',
            'description' => 'Notfallpläne, Lageverwaltung und Mitarbeiter-Lagebild.',
            'files' => ['emergency_admin.php', 'emergency_plans_admin.php', 'emergency_display.php'],
        ],
        'monitor' => [
            'label' => 'Monitor-Board',
            'description' => 'Öffentliche Monitoransicht und deren Verwaltung.',
            'files' => ['display.php'],
        ],
        'insights' => [
            'label' => 'Kennzahlen und Barrierefreiheit',
            'description' => 'Aggregierte Kennzahlen, Anzeigeoptionen und Audit-Log.',
            'files' => ['portal_insights.php'],
        ],
    ];
}

function stavoGetModuleSettings(PDO $db): array
{
    $settings = array_fill_keys(array_keys(stavoModuleCatalog()), true);
    $stmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'module_settings' LIMIT 1");
    $stmt->execute();
    $raw = $stmt->fetchColumn();
    $saved = is_string($raw) ? json_decode($raw, true) : null;
    if (is_array($saved)) {
        foreach ($settings as $key => $_enabled) {
            if (array_key_exists($key, $saved)) {
                $settings[$key] = (bool) $saved[$key];
            }
        }
    }
    return $settings;
}

function stavoSaveModuleSettings(PDO $db, array $submitted): array
{
    $modules = stavoModuleCatalog();
    foreach ($submitted as $key => $enabled) {
        if (!is_string($key) || !array_key_exists($key, $modules) || !is_string($enabled) || !in_array($enabled, ['0', '1'], true)) {
            throw new InvalidArgumentException('Ungültige Moduleinstellung.');
        }
    }

    $settings = [];
    foreach ($modules as $key => $_module) {
        $settings[$key] = ($submitted[$key] ?? '0') === '1';
    }

    $stmt = $db->prepare(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('module_settings', :value)
         ON DUPLICATE KEY UPDATE `meta_value` = VALUES(`meta_value`)"
    );
    $stmt->execute([
        ':value' => json_encode($settings, JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR),
    ]);
    return $settings;
}

function stavoNormalizeClassTeacherNames(mixed $submitted): array
{
    if (!is_string($submitted)) {
        throw new InvalidArgumentException('Ungültige Liste zuständiger Lehrkräfte.');
    }

    $names = [];
    $seen = [];
    foreach (preg_split('/\r\n|\r|\n/', $submitted) ?: [] as $name) {
        $name = trim($name);
        if ($name === '') {
            continue;
        }
        if (mb_strlen($name, 'UTF-8') > 120) {
            throw new InvalidArgumentException('Jeder Lehrkraftname darf höchstens 120 Zeichen lang sein.');
        }
        $normalized = mb_strtolower($name, 'UTF-8');
        if (!isset($seen[$normalized])) {
            $seen[$normalized] = true;
            $names[] = $name;
        }
        if (count($names) > 50) {
            throw new InvalidArgumentException('Pro Klasse können höchstens 50 Lehrkräfte hinterlegt werden.');
        }
    }
    return $names;
}

function stavoModuleForAdminTab(string $tab): ?string
{
    return [
        'teachers' => 'teacher_portal',
        'students' => 'student_parent',
        'classbook' => 'teacher_portal',
        'monitors' => 'monitor',
    ][$tab] ?? null;
}

function stavoModuleForAdminAction(string $action): ?string
{
    return match ($action) {
        'add_duty', 'delete_duty', 'add_classbook', 'delete_classbook' => 'teacher_portal',
        'save_class', 'delete_class', 'add_student', 'link_parent_student', 'delete_student' => 'student_parent',
        'save_display_config', 'add_slide', 'toggle_slide', 'delete_slide' => 'monitor',
        default => null,
    };
}

function stavoRequestModule(): ?string
{
    $file = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    foreach (stavoModuleCatalog() as $key => $module) {
        if (in_array($file, $module['files'], true)) {
            return $key;
        }
    }
    return null;
}

function renderStavoModuleDisabledPage(string $moduleName): void
{
    http_response_code(404);
    header('Cache-Control: no-store');
    $esc = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    ?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO – Funktion deaktiviert</title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<main class="container setup-wrap" style="max-width:560px; margin:48px auto;">
  <div class="surface">
    <span class="tag">Funktion deaktiviert</span>
    <h1 style="margin:10px 0 6px; color:var(--stavo-plum); font-size:1.5rem;"><?= $esc($moduleName) ?></h1>
    <p style="margin:0; color:var(--stavo-muted);">Diese Funktion ist momentan von der Systemverwaltung deaktiviert.</p>
    <p style="margin:16px 0 0;"><a class="btn" href="index.php">Zur Startseite</a></p>
  </div>
</main>
</body>
</html>
    <?php
}

function stavoSystemStarted(PDO $db): bool
{
    $stmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'system_started' LIMIT 1");
    $stmt->execute();
    return $stmt->fetchColumn() === '1';
}

function stavoCurrentSessionIsAdministrator(PDO $db): bool
{
    $username = $_SESSION['stavo_db_user'] ?? '';
    if (!is_string($username) || trim($username) === '') {
        return false;
    }

    $stmt = $db->prepare(
        "SELECT 1 FROM `stavo_users`
         WHERE LOWER(`username`) = :username AND `role` = 'admin' AND `active` = 1
         LIMIT 1"
    );
    $stmt->execute([':username' => strtolower(trim($username))]);
    return (bool) $stmt->fetchColumn();
}

function stavoSystemControlRequestAllowed(PDO $db): bool
{
    $file = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    if ($file === 'admin.php') {
        if (stavoCurrentSessionIsAdministrator($db)) {
            return true;
        }
        if (isset($_GET['logout'])) {
            return true;
        }
        if (!empty($_SESSION['stavo_db_user'])) {
            unset($_SESSION['stavo_db_user']);
            return false;
        }
        return ($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST'
            || ($_POST['action'] ?? '') === 'login';
    }

    if ($file === 'mfa.php' && ($_SESSION['stavo_mfa_pending_context'] ?? null) === 'admin') {
        $username = $_SESSION['stavo_mfa_pending_user'] ?? '';
        if (is_string($username) && $username !== '') {
            $stmt = $db->prepare(
                "SELECT 1 FROM `stavo_users`
                 WHERE LOWER(`username`) = :username AND `role` = 'admin' AND `active` = 1
                 LIMIT 1"
            );
            $stmt->execute([':username' => strtolower(trim($username))]);
            return (bool) $stmt->fetchColumn();
        }
    }

    return false;
}

function renderStavoSystemShutdownPage(): void
{
    http_response_code(503);
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    ?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO – not-abgeschaltet</title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<main class="container" style="max-width:620px; margin:48px auto;">
  <div class="surface">
    <span class="tag">System abgeschaltet</span>
    <h1 style="margin:10px 0 6px; color:var(--stavo-plum); font-size:1.5rem;">STAVO wurde not-abgeschaltet.</h1>
    <p style="margin:0 0 14px; color:var(--stavo-muted);">Das System ist derzeit nicht verfügbar.</p>
    <a class="btn" href="admin.php" style="background:var(--stavo-wine); color:#fff;">Zur Admin-Anmeldung</a>
  </div>
</main>
</body>
</html>
    <?php
}

function stavoSendSecurityHeaders(): void
{
    if (headers_sent()) {
        return;
    }
    $nonce = stavoCspNonce();
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: SAMEORIGIN');
    header('Referrer-Policy: strict-origin-when-cross-origin');
    header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
    header(
        "Content-Security-Policy: default-src 'self'; base-uri 'self'; object-src 'none'; "
        . "frame-ancestors 'self'; form-action 'self'; script-src 'self' 'nonce-{$nonce}'; "
        . "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; "
        . "connect-src 'self' https://api.github.com"
    );
    if (stavoRequestIsHttps()) {
        header('Strict-Transport-Security: max-age=31536000');
    }
}

function stavoCspNonce(): string
{
    if (!isset($GLOBALS['stavo_csp_nonce']) || !is_string($GLOBALS['stavo_csp_nonce'])) {
        $GLOBALS['stavo_csp_nonce'] = bin2hex(random_bytes(16));
    }
    return $GLOBALS['stavo_csp_nonce'];
}

function stavoRequestIsHttps(): bool
{
    if (
        (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (string) ($_SERVER['SERVER_PORT'] ?? '') === '443'
    ) {
        return true;
    }
    return getenv('STAVO_TRUST_PROXY_HEADERS') === '1'
        && strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
}

function stavoMarkAuthenticatedSession(): void
{
    $now = time();
    $_SESSION['stavo_auth_started_at'] = $now;
    $_SESSION['stavo_last_activity_at'] = $now;
}

function stavoOnboardingContextForRequest(string $scriptName): ?string
{
    $script = basename($scriptName);
    if ($script === 'profile.php') {
        $context = match ($_GET['portal'] ?? '') {
            'admin' => 'stavo_db_user',
            'teacher' => 'stavo_teacher_user',
            'student_parent' => 'stavo_sp_user',
            default => null,
        };
        if ($context !== null) {
            return $context;
        }
        foreach (['stavo_sp_user', 'stavo_teacher_user', 'stavo_db_user'] as $candidateContext) {
            if (is_string($_SESSION[$candidateContext] ?? null) && trim($_SESSION[$candidateContext]) !== '') {
                return $candidateContext;
            }
        }
        return null;
    }

    return match ($script) {
        'admin.php' => 'stavo_db_user',
        'teachers.php' => 'stavo_teacher_user',
        'stavo_hub.php' => 'stavo_hub_user',
        'student_parent.php' => 'stavo_sp_user',
        default => null,
    };
}

function stavoOnboardingRequiredForSession(PDO $db, ?string $context = null): bool
{
    $contexts = $context === null
        ? ['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user', 'stavo_sp_user']
        : [$context];
    if (array_diff($contexts, ['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user', 'stavo_sp_user']) !== []) {
        throw new InvalidArgumentException('Ungültiger STAVO-Einführungskontext.');
    }
    $checkedUsers = [];
    $stmt = $db->prepare(
        "SELECT u.`id`, o.`completed_version`
         FROM `stavo_users` u
         LEFT JOIN `stavo_user_onboarding` o ON o.`user_id` = u.`id`
         WHERE LOWER(u.`username`) = :username AND u.`active` = 1 LIMIT 1"
    );
    foreach ($contexts as $context) {
        $username = $_SESSION[$context] ?? null;
        if (!is_string($username) || trim($username) === '') {
            continue;
        }
        $username = strtolower(trim($username));
        if (isset($checkedUsers[$username])) {
            continue;
        }
        $checkedUsers[$username] = true;
        $stmt->execute([':username' => $username]);
        $account = $stmt->fetch();
        if (is_array($account) && (string) ($account['completed_version'] ?? '') !== STAVO_ONBOARDING_VERSION) {
            return true;
        }
    }
    return false;
}

function stavoGetOnboardingProgress(PDO $db, int $userId): array
{
    if ($userId < 1) {
        throw new InvalidArgumentException('Ungültige Nutzer-ID für die STAVO-Einführung.');
    }

    $db->prepare(
        "INSERT IGNORE INTO `stavo_user_onboarding` (`user_id`) VALUES (:user_id)"
    )->execute([':user_id' => $userId]);

    $selectProgress = $db->prepare(
        "SELECT `current_step`, `completed_version` FROM `stavo_user_onboarding`
         WHERE `user_id` = :user_id LIMIT 1"
    );
    $selectProgress->execute([':user_id' => $userId]);
    $progress = $selectProgress->fetch(PDO::FETCH_ASSOC);
    if (!is_array($progress)) {
        throw new RuntimeException('Der Einführungsfortschritt konnte nicht geladen werden.');
    }
    if ((string) $progress['completed_version'] === STAVO_ONBOARDING_VERSION) {
        return $progress;
    }

    $inProgressVersion = 'in_progress:' . STAVO_ONBOARDING_VERSION;
    if (strlen($inProgressVersion) > 16) {
        throw new LogicException('Die Kennung der STAVO-Einführung überschreitet die Datenbanklänge.');
    }
    if ((string) $progress['completed_version'] !== $inProgressVersion) {
        $restartProgress = $db->prepare(
            "UPDATE `stavo_user_onboarding`
             SET `current_step` = 0, `completed_version` = :progress_version
             WHERE `user_id` = :user_id AND `completed_version` = :previous_version"
        );
        $restartProgress->execute([
            ':progress_version' => $inProgressVersion,
            ':user_id' => $userId,
            ':previous_version' => (string) $progress['completed_version'],
        ]);
        $selectProgress->execute([':user_id' => $userId]);
        $progress = $selectProgress->fetch(PDO::FETCH_ASSOC);
        if (!is_array($progress)) {
            throw new RuntimeException('Der Einführungsfortschritt konnte nach dem Update nicht geladen werden.');
        }
    }

    return $progress;
}

function stavoOnboardingStepAfter(int $currentStep, string $direction, int $stepCount): ?int
{
    if ($stepCount < 1 || $currentStep < 0 || $currentStep >= $stepCount) {
        return null;
    }
    if ($direction === 'next' && $currentStep < $stepCount - 1) {
        return $currentStep + 1;
    }
    if ($direction === 'back' && $currentStep > 0) {
        return $currentStep - 1;
    }
    return null;
}

function stavoSyncSessionPasswordGeneration(PDO $db, string $username): void
{
    $stmt = $db->prepare(
        "SELECT `password_session_generation` FROM `stavo_users`
         WHERE LOWER(`username`) = :username AND `active` = 1 LIMIT 1"
    );
    $stmt->execute([':username' => strtolower(trim($username))]);
    $generation = (int) ($stmt->fetchColumn() ?: 0);
    if (!is_array($_SESSION['stavo_password_generations'] ?? null)) {
        $_SESSION['stavo_password_generations'] = [];
    }
    $_SESSION['stavo_password_generations'][strtolower(trim($username))] = $generation;
}

function stavoInvalidatePasswordSessions(PDO $db, string $username): void
{
    $db->prepare(
        "UPDATE `stavo_users`
         SET `password_session_generation` = `password_session_generation` + 1
         WHERE LOWER(`username`) = :username"
    )->execute([':username' => strtolower(trim($username))]);
    stavoSyncSessionPasswordGeneration($db, $username);
}

function stavoSchoolRegionCatalog(): array
{
    return [
        'DE' => [
            'DE-BW' => 'Baden-Württemberg',
            'DE-BY' => 'Bayern',
            'DE-BE' => 'Berlin',
            'DE-BB' => 'Brandenburg',
            'DE-HB' => 'Bremen',
            'DE-HH' => 'Hamburg',
            'DE-HE' => 'Hessen',
            'DE-MV' => 'Mecklenburg-Vorpommern',
            'DE-NI' => 'Niedersachsen',
            'DE-NW' => 'Nordrhein-Westfalen',
            'DE-RP' => 'Rheinland-Pfalz',
            'DE-SL' => 'Saarland',
            'DE-SN' => 'Sachsen',
            'DE-ST' => 'Sachsen-Anhalt',
            'DE-SH' => 'Schleswig-Holstein',
            'DE-TH' => 'Thüringen',
        ],
        'AT' => [
            'AT-1' => 'Burgenland',
            'AT-2' => 'Kärnten',
            'AT-3' => 'Niederösterreich',
            'AT-4' => 'Oberösterreich',
            'AT-5' => 'Salzburg',
            'AT-6' => 'Steiermark',
            'AT-7' => 'Tirol',
            'AT-8' => 'Vorarlberg',
            'AT-9' => 'Wien',
        ],
        'FR' => [
            'FR-ARA' => 'Auvergne-Rhône-Alpes',
            'FR-BFC' => 'Bourgogne-Franche-Comté',
            'FR-BRE' => 'Bretagne',
            'FR-CVL' => 'Centre-Val de Loire',
            'FR-COR' => 'Corse',
            'FR-GES' => 'Grand Est',
            'FR-HDF' => 'Hauts-de-France',
            'FR-IDF' => 'Île-de-France',
            'FR-NOR' => 'Normandie',
            'FR-NAQ' => 'Nouvelle-Aquitaine',
            'FR-OCC' => 'Occitanie',
            'FR-PDL' => 'Pays de la Loire',
            'FR-PAC' => 'Provence-Alpes-Côte d’Azur',
            'FR-GUA' => 'Guadeloupe',
            'FR-MAQ' => 'Martinique',
            'FR-GUF' => 'Guyane',
            'FR-LRE' => 'La Réunion',
            'FR-MAY' => 'Mayotte',
        ],
        'LU' => [
            'LU-CAP' => 'Capellen',
            'LU-CLV' => 'Clervaux',
            'LU-DIK' => 'Diekirch',
            'LU-ECH' => 'Echternach',
            'LU-ESL' => 'Esch-sur-Alzette',
            'LU-GRE' => 'Grevenmacher',
            'LU-LUX' => 'Luxembourg',
            'LU-MER' => 'Mersch',
            'LU-RED' => 'Redange',
            'LU-REM' => 'Remich',
            'LU-VIA' => 'Vianden',
            'LU-WIL' => 'Wiltz',
        ],
        'US' => [
            'US-AL' => 'Alabama',
            'US-AK' => 'Alaska',
            'US-AZ' => 'Arizona',
            'US-AR' => 'Arkansas',
            'US-CA' => 'California',
            'US-CO' => 'Colorado',
            'US-CT' => 'Connecticut',
            'US-DE' => 'Delaware',
            'US-FL' => 'Florida',
            'US-GA' => 'Georgia',
            'US-HI' => 'Hawaii',
            'US-ID' => 'Idaho',
            'US-IL' => 'Illinois',
            'US-IN' => 'Indiana',
            'US-IA' => 'Iowa',
            'US-KS' => 'Kansas',
            'US-KY' => 'Kentucky',
            'US-LA' => 'Louisiana',
            'US-ME' => 'Maine',
            'US-MD' => 'Maryland',
            'US-MA' => 'Massachusetts',
            'US-MI' => 'Michigan',
            'US-MN' => 'Minnesota',
            'US-MS' => 'Mississippi',
            'US-MO' => 'Missouri',
            'US-MT' => 'Montana',
            'US-NE' => 'Nebraska',
            'US-NV' => 'Nevada',
            'US-NH' => 'New Hampshire',
            'US-NJ' => 'New Jersey',
            'US-NM' => 'New Mexico',
            'US-NY' => 'New York',
            'US-NC' => 'North Carolina',
            'US-ND' => 'North Dakota',
            'US-OH' => 'Ohio',
            'US-OK' => 'Oklahoma',
            'US-OR' => 'Oregon',
            'US-PA' => 'Pennsylvania',
            'US-RI' => 'Rhode Island',
            'US-SC' => 'South Carolina',
            'US-SD' => 'South Dakota',
            'US-TN' => 'Tennessee',
            'US-TX' => 'Texas',
            'US-UT' => 'Utah',
            'US-VT' => 'Vermont',
            'US-VA' => 'Virginia',
            'US-WA' => 'Washington',
            'US-WV' => 'West Virginia',
            'US-WI' => 'Wisconsin',
            'US-WY' => 'Wyoming',
            'US-DC' => 'District of Columbia',
        ],
        'GB' => [
            'GB-EM' => 'East Midlands',
            'GB-EE' => 'East of England',
            'GB-LON' => 'London',
            'GB-NE' => 'North East',
            'GB-NW' => 'North West',
            'GB-SE' => 'South East',
            'GB-SW' => 'South West',
            'GB-WM' => 'West Midlands',
            'GB-YH' => 'Yorkshire and the Humber',
            'GB-SCT' => 'Scotland',
            'GB-WLS' => 'Wales',
            'GB-NIR' => 'Northern Ireland',
        ],
        'PL' => [
            'PL-DS' => 'Dolnośląskie',
            'PL-KP' => 'Kujawsko-Pomorskie',
            'PL-LU' => 'Lubelskie',
            'PL-LB' => 'Lubuskie',
            'PL-LD' => 'Łódzkie',
            'PL-MA' => 'Małopolskie',
            'PL-MZ' => 'Mazowieckie',
            'PL-OP' => 'Opolskie',
            'PL-PK' => 'Podkarpackie',
            'PL-PD' => 'Podlaskie',
            'PL-PM' => 'Pomorskie',
            'PL-SL' => 'Śląskie',
            'PL-SK' => 'Świętokrzyskie',
            'PL-WN' => 'Warmińsko-Mazurskie',
            'PL-WP' => 'Wielkopolskie',
            'PL-ZP' => 'Zachodniopomorskie',
        ],
    ];
}

function stavoSchoolRegionOptions(string $country = 'DE'): array
{
    $catalog = stavoSchoolRegionCatalog();
    $regions = $catalog[$country] ?? $catalog['DE'];
    if ($country !== 'DE' && isset($catalog[$country])) {
        $regions[$country] = 'Region noch nicht angegeben (Bestandswert)';
    }
    return $regions;
}

function stavoSchoolRegionFieldLabel(string $country): string
{
    return match ($country) {
        'DE', 'AT' => 'Bundesland der Schule',
        'FR' => 'Region der Schule',
        'LU' => 'Kanton der Schule',
        'US' => 'Bundesstaat / District der Schule',
        'GB' => 'Region / Landesteil der Schule',
        'PL' => 'Woiwodschaft der Schule',
        default => 'Region der Schule',
    };
}

function stavoSchoolRegionOptionsJson(): string
{
    $regionsByCountry = [];
    $labelsByCountry = [];
    foreach (stavoSchoolRegionCatalog() as $country => $regions) {
        if ($country !== 'DE') {
            $regions[$country] = 'Region noch nicht angegeben (Bestandswert)';
        }
        $regionsByCountry[$country] = $regions;
        $labelsByCountry[$country] = stavoSchoolRegionFieldLabel($country);
    }
    $json = json_encode([
        'regions' => $regionsByCountry,
        'labels' => $labelsByCountry,
    ], JSON_UNESCAPED_UNICODE | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_HEX_AMP | JSON_HEX_TAG);
    return is_string($json) ? $json : '{}';
}

function stavoSetupFailureMessage(Throwable $exception): string
{
    $reference = bin2hex(random_bytes(6));
    $diagnostic = preg_replace('/[\r\n]+/', ' ', $exception->getMessage()) ?? '';
    $diagnostic = preg_replace('/\b(password|pass|pwd)\s*=\s*\S+/i', '$1=[redacted]', $diagnostic) ?? '';
    error_log(
        'STAVO setup failure ' . $reference . ' [' . get_class($exception) . ']: '
        . substr($diagnostic, 0, 1000)
    );

    $isDatabaseFailure = $exception instanceof PDOException
        || str_contains($exception->getMessage(), 'Datenbankverbindung fehlgeschlagen:');
    if ($isDatabaseFailure) {
        return 'Datenbankverbindung abgelehnt oder fehlgeschlagen (Referenz ' . $reference
            . '). Prüfe Datenbank-Host, Datenbankname, Benutzername und Passwort sowie die Rechte des Datenbankkontos. '
            . 'Bei einem externen Datenbankserver muss der Webserver-Host ebenfalls zugelassen sein. '
            . 'Das Passwort wird aus Sicherheitsgründen nicht in der Fehlermeldung angezeigt.';
    }

    return 'Einrichtung fehlgeschlagen (Referenz ' . $reference
        . '). Bitte prüfe die Serverprotokolle oder gib der Administration nur diese Referenz weiter.';
}

function stavoCountryOptions(): array
{
    return [
        'DE' => 'Deutschland',
        'AT' => 'Österreich',
        'FR' => 'Frankreich',
        'LU' => 'Luxemburg',
        'US' => 'USA',
        'GB' => 'England / Vereinigtes Königreich',
        'PL' => 'Polen',
    ];
}

function stavoTimezoneOptions(): array
{
    return [
        'Europe/Berlin' => 'Europa/Berlin (Mitteleuropa)',
        'Europe/Vienna' => 'Europa/Wien (Österreich)',
        'Europe/Paris' => 'Europa/Paris (Frankreich)',
        'Europe/Luxembourg' => 'Europa/Luxemburg',
        'Europe/London' => 'Europa/London (England)',
        'Europe/Warsaw' => 'Europa/Warschau (Polen)',
        'America/New_York' => 'Amerika/New York (Eastern)',
        'America/Chicago' => 'Amerika/Chicago (Central)',
        'America/Denver' => 'Amerika/Denver (Mountain)',
        'America/Los_Angeles' => 'Amerika/Los Angeles (Pacific)',
        'America/Anchorage' => 'Amerika/Anchorage (Alaska)',
        'Pacific/Honolulu' => 'Amerika/Honolulu (Hawaii)',
    ];
}

function stavoDefaultTimezoneForCountry(string $country): string
{
    return match ($country) {
        'AT' => 'Europe/Vienna',
        'FR' => 'Europe/Paris',
        'LU' => 'Europe/Luxembourg',
        'GB' => 'Europe/London',
        'PL' => 'Europe/Warsaw',
        'US' => 'America/New_York',
        default => 'Europe/Berlin',
    };
}

function stavoLocaleForCountry(string $country): string
{
    return match ($country) {
        'AT' => 'de-AT',
        'FR' => 'fr-FR',
        'LU' => 'fr-LU',
        'GB' => 'en-GB',
        'PL' => 'pl-PL',
        'US' => 'en-US',
        default => 'de-DE',
    };
}

function stavoApplySchoolTimezone(PDO $db): void
{
    date_default_timezone_set('UTC');
    $tableStmt = $db->prepare(
        "SELECT 1 FROM information_schema.tables
         WHERE table_schema = DATABASE() AND table_name = 'stavo_meta' LIMIT 1"
    );
    $tableStmt->execute();
    if (!$tableStmt->fetchColumn()) {
        return;
    }

    $stmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
    $stmt->execute();
    $raw = $stmt->fetchColumn();
    $settings = is_string($raw) ? json_decode($raw, true) : [];
    $timezone = is_array($settings) && is_string($settings['school_timezone'] ?? null)
        ? (string) $settings['school_timezone']
        : '';
    if (!in_array($timezone, stavoTimezoneOptions(), true) && !in_array($timezone, array_keys(stavoTimezoneOptions()), true)) {
        $timezone = stavoDefaultTimezoneForCountry(is_array($settings) ? (string) ($settings['school_country'] ?? 'DE') : 'DE');
    }
    if (in_array($timezone, timezone_identifiers_list(), true)) {
        date_default_timezone_set($timezone);
    }
}

function stavoStartSession(): void
{
    stavoSendSecurityHeaders();
    if (getenv('STAVO_REQUIRE_HTTPS') === '1' && !stavoRequestIsHttps()) {
        http_response_code(400);
        header('Cache-Control: no-store');
        exit('STAVO ist für diese Installation auf HTTPS beschränkt.');
    }
    if (session_status() !== PHP_SESSION_ACTIVE) {
        ini_set('session.use_strict_mode', '1');
        ini_set('session.use_only_cookies', '1');
        ini_set('session.use_trans_sid', '0');
        session_set_cookie_params([
            'lifetime' => 0,
            'path' => '/',
            'httponly' => true,
            'samesite' => 'Lax',
            'secure' => stavoRequestIsHttps(),
        ]);
        session_start();
    }

    $authKeys = ['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user', 'stavo_sp_user'];
    $hasAuthenticatedUser = false;
    foreach ($authKeys as $authKey) {
        if (is_string($_SESSION[$authKey] ?? null) && $_SESSION[$authKey] !== '') {
            $hasAuthenticatedUser = true;
            break;
        }
    }
    if ($hasAuthenticatedUser) {
        if (stavoLoadConfig() !== null) {
            stavoDb();
        }
        $now = time();
        $startedAt = (int) ($_SESSION['stavo_auth_started_at'] ?? $now);
        $lastActivityAt = (int) ($_SESSION['stavo_last_activity_at'] ?? $now);
        if (($now - $lastActivityAt) > 1800 || ($now - $startedAt) > 43200) {
            foreach ($authKeys as $authKey) {
                unset($_SESSION[$authKey]);
            }
            unset(
                $_SESSION['stavo_teacher_role'],
                $_SESSION['stavo_hub_role'],
                $_SESSION['stavo_sp_role'],
                $_SESSION['stavo_auth_started_at'],
                $_SESSION['stavo_last_activity_at'],
                $_SESSION['stavo_mfa_authenticated_users']
            );
            session_regenerate_id(true);
        } elseif (basename((string) ($_SERVER['PHP_SELF'] ?? '')) !== 'api_sync.php') {
            $_SESSION['stavo_last_activity_at'] = $now;
        }
    }
}

function stavoInvalidateUserSessions(PDO $db, string $username): void
{
    $stmt = $db->prepare(
        "UPDATE `stavo_users`
         SET `password_session_generation` = `password_session_generation` + 1,
             `mfa_last_counter` = 0
         WHERE LOWER(`username`) = :username"
    );
    $stmt->execute([':username' => strtolower(trim($username))]);
}

function stavoImageProcessingCapabilities(): array
{
    $gdAvailable = extension_loaded('gd')
        && function_exists('imagecreatefromstring')
        && function_exists('imagetypes');
    if (!$gdAvailable) {
        return ['gd' => false, 'jpeg' => false, 'png' => false, 'webp' => false];
    }

    $supportedTypes = imagetypes();
    return [
        'gd' => true,
        'jpeg' => function_exists('imagecreatefromjpeg')
            && function_exists('imagejpeg')
            && defined('IMG_JPG')
            && ($supportedTypes & IMG_JPG) !== 0,
        'png' => function_exists('imagecreatefrompng')
            && function_exists('imagepng')
            && defined('IMG_PNG')
            && ($supportedTypes & IMG_PNG) !== 0,
        'webp' => function_exists('imagecreatefromwebp')
            && function_exists('imagewebp')
            && defined('IMG_WEBP')
            && ($supportedTypes & IMG_WEBP) !== 0,
    ];
}

function stavoReencodeUploadedPhoto(string $tmpName, string $mime): array
{
    if (!is_file($tmpName) || !is_readable($tmpName)) {
        throw new RuntimeException('Die hochgeladene Bilddatei kann nicht gelesen werden.');
    }

    $capabilities = stavoImageProcessingCapabilities();
    if (!$capabilities['gd']) {
        throw new RuntimeException(
            'PHP-GD fehlt. Installiere die GD-Erweiterung für die verwendete PHP-FPM-Version mit JPEG- und PNG-Unterstützung und starte PHP-FPM neu.'
        );
    }
    if (!in_array($mime, ['image/jpeg', 'image/png', 'image/webp'], true)) {
        throw new InvalidArgumentException('Es werden nur JPEG-, PNG- und WebP-Bilder verarbeitet.');
    }
    if ($mime === 'image/jpeg' && !$capabilities['jpeg']) {
        throw new RuntimeException('PHP-GD wurde ohne JPEG-Unterstützung installiert.');
    }
    if ($mime === 'image/png' && !$capabilities['png']) {
        throw new RuntimeException('PHP-GD wurde ohne PNG-Unterstützung installiert.');
    }
    $sourceData = file_get_contents($tmpName);
    $source = is_string($sourceData) ? @imagecreatefromstring($sourceData) : false;
    if (!is_resource($source) && !($source instanceof GdImage)) {
        throw new RuntimeException('Das Bild konnte nicht dekodiert werden.');
    }
    $width = imagesx($source);
    $height = imagesy($source);
    if ($mime === 'image/jpeg' && function_exists('exif_imagetype') && @exif_imagetype($tmpName) === IMAGETYPE_JPEG) {
        $orientation = function_exists('exif_read_data') ? (@exif_read_data($tmpName, 'IFD0', true)['IFD0']['Orientation'] ?? null) : null;
        $orientation = is_numeric($orientation) ? (int) $orientation : 1;
        if ($orientation === 6) {
            $rotated = imagerotate($source, -90, 0);
            if ($rotated !== false) { imagedestroy($source); $source = $rotated; }
        } elseif ($orientation === 8) {
            $rotated = imagerotate($source, 90, 0);
            if ($rotated !== false) { imagedestroy($source); $source = $rotated; }
        } elseif ($orientation === 3) {
            $rotated = imagerotate($source, 180, 0);
            if ($rotated !== false) { imagedestroy($source); $source = $rotated; }
        } elseif ($orientation === 5) {
            $rotated = imagerotate($source, -90, 0);
            if ($rotated !== false) { imagedestroy($source); $source = $rotated; if (function_exists('imageflip')) { imageflip($source, IMG_FLIP_HORIZONTAL); } }
        } elseif ($orientation === 7) {
            $rotated = imagerotate($source, 90, 0);
            if ($rotated !== false) { imagedestroy($source); $source = $rotated; if (function_exists('imageflip')) { imageflip($source, IMG_FLIP_HORIZONTAL); } }
        } elseif ($orientation === 2 && function_exists('imageflip')) {
            imageflip($source, IMG_FLIP_HORIZONTAL);
        } elseif ($orientation === 4 && function_exists('imageflip')) {
            imageflip($source, IMG_FLIP_VERTICAL);
        }
        $width = imagesx($source);
        $height = imagesy($source);
    }
    ob_start();
    if ($mime === 'image/png') {
        imagealphablending($source, false);
        imagesavealpha($source, true);
        $ok = imagepng($source, null, 6);
        $outputMime = 'image/png';
    } elseif ($mime === 'image/webp' && function_exists('imagewebp')) {
        $ok = imagewebp($source, null, 82);
        $outputMime = 'image/webp';
    } else {
        if (!$capabilities['jpeg']) {
            imagedestroy($source);
            throw new RuntimeException('PHP-GD benötigt JPEG-Unterstützung, um dieses Bild auszugeben.');
        }
        $background = imagecreatetruecolor($width, $height);
        imagefill($background, 0, 0, imagecolorallocate($background, 255, 255, 255));
        imagecopy($background, $source, 0, 0, 0, 0, $width, $height);
        imagedestroy($source);
        $source = $background;
        $ok = imagejpeg($source, null, 88);
        $outputMime = 'image/jpeg';
    }
    $output = ob_get_clean();
    imagedestroy($source);
    if (!$ok || !is_string($output) || $output === '') {
        throw new RuntimeException('Das Bild konnte nicht neu kodiert werden.');
    }
    return [
        'mime' => $outputMime,
        'data' => $output,
        'sha256' => hash('sha256', $output),
    ];
}

function stavoFormatMonthYear(int $timestamp): string
{
    if (class_exists('IntlDateFormatter')) {
        $fmt = new IntlDateFormatter(
            'de_DE',
            IntlDateFormatter::NONE,
            IntlDateFormatter::NONE,
            date_default_timezone_get(),
            IntlDateFormatter::GREGORIAN,
            'MMMM yyyy'
        );
        $formatted = $fmt->format($timestamp);
        if (is_string($formatted) && $formatted !== '') {
            return $formatted;
        }
    }

    $months = [
        1 => 'Januar', 2 => 'Februar', 3 => 'März', 4 => 'April',
        5 => 'Mai', 6 => 'Juni', 7 => 'Juli', 8 => 'August',
        9 => 'September', 10 => 'Oktober', 11 => 'November', 12 => 'Dezember',
    ];
    $m = (int) date('n', $timestamp);
    $y = (int) date('Y', $timestamp);
    return ($months[$m] ?? date('F', $timestamp)) . ' ' . $y;
}

function stavoLoadConfig(): ?array
{
    $envHost = getenv('STAVO_DB_HOST');
    $envName = getenv('STAVO_DB_NAME');
    $envUser = getenv('STAVO_DB_USER');
    $envPass = getenv('STAVO_DB_PASS');

    if (
        is_string($envHost) && $envHost !== '' &&
        is_string($envName) && $envName !== '' &&
        is_string($envUser) && $envUser !== ''
    ) {
        return [
            'host' => $envHost,
            'name' => $envName,
            'user' => $envUser,
            'pass' => is_string($envPass) ? $envPass : '',
        ];
    }

    if (is_file(STAVO_CONFIG_FILE) && is_readable(STAVO_CONFIG_FILE)) {
        if (function_exists('opcache_invalidate')) {
            @opcache_invalidate(STAVO_CONFIG_FILE, true);
        }
        $cfg = require STAVO_CONFIG_FILE;
        if (is_array($cfg) && !empty($cfg['host']) && !empty($cfg['name']) && !empty($cfg['user'])) {
            return [
                'host' => (string) $cfg['host'],
                'name' => (string) $cfg['name'],
                'user' => (string) $cfg['user'],
                'pass' => (string) ($cfg['pass'] ?? ''),
            ];
        }
    }

    return null;
}

function stavoSaveConfig(array $cfg): void
{
    if (!is_dir(STAVO_DATA_DIR) && !@mkdir(STAVO_DATA_DIR, 0770, true) && !is_dir(STAVO_DATA_DIR)) {
        throw new RuntimeException('Verzeichnis data/ konnte nicht angelegt werden.');
    }
    @chmod(STAVO_DATA_DIR, 0770);

    if (!is_writable(STAVO_DATA_DIR)) {
        throw new RuntimeException('Verzeichnis data/ ist für den PHP-Prozess nicht beschreibbar.');
    }

    $export = var_export([
        'host' => (string) $cfg['host'],
        'name' => (string) $cfg['name'],
        'user' => (string) $cfg['user'],
        'pass' => (string) ($cfg['pass'] ?? ''),
    ], true);

    $php = "<?php\ndeclare(strict_types=1);\n\nreturn " . $export . ";\n";
    $tmpFile = STAVO_CONFIG_FILE . '.tmp.' . bin2hex(random_bytes(4));

    if (@file_put_contents($tmpFile, $php, LOCK_EX) === false) {
        throw new RuntimeException('Konfigurationsdatei data/config.php konnte nicht geschrieben werden.');
    }

    @chmod($tmpFile, 0660);

    if (!@rename($tmpFile, STAVO_CONFIG_FILE)) {
        @unlink($tmpFile);
        if (@file_put_contents(STAVO_CONFIG_FILE, $php, LOCK_EX) === false) {
            throw new RuntimeException('Konfigurationsdatei data/config.php konnte nicht finalisiert werden.');
        }
    }

    @chmod(STAVO_CONFIG_FILE, 0660);

    if (function_exists('opcache_invalidate')) {
        @opcache_invalidate(STAVO_CONFIG_FILE, true);
    }

    if (stavoLoadConfig() === null) {
        throw new RuntimeException('Konfigurationsdatei data/config.php wurde geschrieben, ist aber nicht lesbar.');
    }
}

function stavoCreatePdo(array $cfg, bool $includeDbName = true): PDO
{
    $host = trim((string) ($cfg['host'] ?? ''));
    $port = null;
    if (preg_match('/^\[([^\]]+)\]:(\d+)$/', $host, $m)) {
        $host = $m[1];
        $port = (int) $m[2];
    } elseif (substr_count($host, ':') === 1 && preg_match('/^([^:]+):(\d+)$/', $host, $m)) {
        $host = $m[1];
        $port = (int) $m[2];
    }

    $dsn = 'mysql:host=' . $host . ';connect_timeout=' . STAVO_DB_CONNECT_TIMEOUT_SECONDS;
    if ($port !== null && $port > 0 && $port <= 65535) {
        $dsn .= ';port=' . $port;
    }
    $dsn .= ';charset=utf8mb4';
    if ($includeDbName) {
        $dsn .= ';dbname=' . $cfg['name'];
    }

    return new PDO($dsn, (string) $cfg['user'], (string) ($cfg['pass'] ?? ''), [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);
}

function stavoDb(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $cfg = stavoLoadConfig();
    if ($cfg === null) {
        throw new RuntimeException('Datenbank ist noch nicht konfiguriert.');
    }

    $pdo = stavoCreatePdo($cfg, true);
    stavoEnforceMfaSession($pdo);
    stavoApplySchoolTimezone($pdo);
    return $pdo;
}

function stavoGetSchemaVersion(PDO $db): int
{
    $stmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'schema_version' LIMIT 1");
    $stmt->execute();
    $val = $stmt->fetchColumn();
    return is_string($val) && ctype_digit(trim($val)) ? (int) trim($val) : 0;
}

function stavoSetSchemaVersion(PDO $db, int $version): void
{
    $stmt = $db->prepare(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('schema_version', :v)
         ON DUPLICATE KEY UPDATE `meta_value` = VALUES(`meta_value`)"
    );
    $stmt->execute([':v' => (string) $version]);
}

function stavoGetSavedAppVersion(PDO $db): string
{
    $stmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'app_version' LIMIT 1");
    $stmt->execute();
    $val = $stmt->fetchColumn();
    if (!is_string($val) || trim($val) === '') {
        return STAVO_APP_VERSION;
    }
    $decoded = json_decode($val, true);
    if (is_array($decoded) && !empty($decoded['version'])) {
        return (string) $decoded['version'];
    }
    return trim($val, "\" \t\n\r");
}

function stavoSyncAppVersion(PDO $db, string $version = STAVO_APP_VERSION): string
{
    $ver = trim($version) !== '' ? trim($version) : STAVO_APP_VERSION;
    $payload = json_encode([
        'version' => $ver,
        'schema_version' => STAVO_LATEST_SCHEMA_VERSION,
        'updated_at' => date('c'),
    ], JSON_UNESCAPED_UNICODE);

    $stmt = $db->prepare(
        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('app_version', :v)
         ON DUPLICATE KEY UPDATE `meta_value` = VALUES(`meta_value`)"
    );
    $stmt->execute([':v' => $payload !== false ? $payload : $ver]);

    $sStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
    $sStmt->execute();
    $rawSettings = $sStmt->fetchColumn();
    if (is_string($rawSettings) && $rawSettings !== '') {
        $dec = json_decode($rawSettings, true);
        if (is_array($dec) && (($dec['app_version'] ?? '') !== $ver)) {
            $dec['app_version'] = $ver;
            $uStmt = $db->prepare("UPDATE `stavo_meta` SET `meta_value` = :v WHERE `meta_key` = 'settings'");
            $uStmt->execute([':v' => json_encode($dec, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE) ?: $rawSettings]);
        }
    }

    return $ver;
}

function stavoGetDataFingerprint(PDO $db): string
{
    $counter = (string) $db->query(
        "SELECT `change_counter` FROM `stavo_data_change_state` WHERE `id` = 1"
    )->fetchColumn();
    if (!preg_match('/^\d+$/', $counter)) {
        $counter = '0';
    }
    return hash('sha256', STAVO_APP_VERSION . '|' . stavoGetSchemaVersion($db) . '|counter|' . $counter);

    /* Full table hashing was intentionally removed. */
    /*
    $primaryKeys = [
        'stavo_appointments' => ['id'],
        'stavo_audit_logs' => ['id'],
        'stavo_blocks' => ['id'],
        'stavo_break_duty' => ['id'],
        'stavo_classbook_entries' => ['id'],
        'stavo_classes' => ['id'],
        'stavo_event_registrations' => ['id'],
        'stavo_events' => ['id'],
        'stavo_emergency_incidents' => ['id'],
        'stavo_emergency_plans' => ['id'],
        'stavo_emergency_updates' => ['id'],
        'stavo_access_groups' => ['id'],
        'stavo_group_members' => ['group_id', 'user_id'],
        'stavo_group_permissions' => ['group_id', 'perm_key'],
        'stavo_group_workspace_items' => ['id'],
        'stavo_homework' => ['id'],
        'stavo_assessments' => ['id'],
        'stavo_student_grades' => ['assessment_id', 'student_id'],
        'stavo_homework_reviews' => ['homework_id', 'student_id'],
        'stavo_homework_submissions' => ['homework_id', 'student_id'],
        'stavo_attendance' => ['id'],
        'stavo_excuses' => ['id'],
        'stavo_user_profiles' => ['username'],
        'stavo_identity_cards' => ['id'],
        'stavo_school_documents' => ['id'],
        'stavo_messages' => ['id'],
        'stavo_meta' => ['meta_key'],
        'stavo_notifications' => ['id'],
        'stavo_parent_students' => ['id'],
        'stavo_permissions' => ['perm_key'],
        'stavo_period_times' => ['period_number'],
        'stavo_resources' => ['id'],
        'stavo_role_permissions' => ['role', 'perm_key'],
        'stavo_room_bookings' => ['id'],
        'stavo_rooms' => ['id'],
        'stavo_slides' => ['id'],
        'stavo_students' => ['id'],
        'stavo_support_requests' => ['id'],
        'stavo_substitutions' => ['id'],
        'stavo_teacher_absences' => ['id'],
        'stavo_task_comments' => ['id'],
        'stavo_tasks' => ['id'],
        'stavo_timetable_entries' => ['id'],
        'stavo_user_permissions' => ['user_id', 'perm_key'],
        'stavo_users' => ['id'],
    ];
    $hash = hash_init('sha256');
    hash_update($hash, STAVO_APP_VERSION . '|' . stavoGetSchemaVersion($db));

    foreach ($primaryKeys as $table => $keys) {
        hash_update($hash, '|' . $table . '|');
        $orderBy = implode(', ', array_map(
            static function (string $key): string {
                return '`' . str_replace('`', '``', $key) . '`';
            },
            $keys
        ));
        $where = $table === 'stavo_meta' ? " WHERE `meta_key` != 'app_version'" : '';
        $columns = match ($table) {
            'stavo_homework_submissions' => '`id`, `homework_id`, `student_id`, `submitted_by`, `photo_mime`, `photo_sha256`, `submitted_at`',
            'stavo_user_profiles' => '`username`, `school_email`, `phone`, `first_name`, `last_name`, `birth_date`, `photo_mime`, `photo_sha256`, `updated_at`',
            'stavo_identity_cards' => '`id`, `username`, `card_type`, `issue_year`, `school_year_start`, `school_name`, `school_address`, `principal_name`, `issued_by`, `issued_at`, `revoked_at`',
            default => '*',
        };
        $stmt = $db->query('SELECT ' . $columns . ' FROM `' . $table . '`' . $where . ' ORDER BY ' . $orderBy);
        while ($row = $stmt->fetch(PDO::FETCH_ASSOC)) {
            $encoded = json_encode($row, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_PARTIAL_OUTPUT_ON_ERROR);
            if ($encoded === false) {
                throw new RuntimeException('Datenbankzeile für den Änderungsabgleich konnte nicht codiert werden.');
            }
            hash_update($hash, pack('N', strlen($encoded)) . $encoded);
        }
    }

    return hash_final($hash);
    */
}

function stavoIsPublicDisplaySyncRequest(string $scope): bool
{
    return $scope === 'display';
}

function stavoSyncScopeAllowed(bool $authenticated, string $scope, string $method = 'GET'): bool
{
    return $authenticated || ($method === 'GET' && stavoIsPublicDisplaySyncRequest($scope));
}

function stavoGetPublicDisplayFingerprint(PDO $db): string
{
    $metaStmt = $db->query(
        "SELECT `meta_key`, `meta_value`
         FROM `stavo_meta`
         WHERE `meta_key` IN ('settings', 'display_config', 'announcement')
         ORDER BY `meta_key`"
    );
    $meta = [];
    foreach ($metaStmt->fetchAll(PDO::FETCH_ASSOC) as $row) {
        $decoded = json_decode((string) $row['meta_value'], true);
        $meta[(string) $row['meta_key']] = is_array($decoded) ? $decoded : [];
    }

    $settings = array_merge([
        'site_title' => 'STAVO',
        'school_line' => 'Schulname im Team-Studio eintragen',
        'accent_primary' => '#7254c6',
        'accent_secondary' => '#4f397f',
        'logo_mode' => 'own',
        'own_logo_path' => 'assets/STAVO Logo.png',
        'own_logo_label' => 'STAVO',
        'school_logo_path' => '',
        'school_logo_label' => 'Schule',
        'school_timezone' => 'Europe/Berlin',
        'school_locale' => 'de-DE',
    ], $meta['settings'] ?? []);
    $publicSettingKeys = [
        'site_title',
        'school_line',
        'accent_primary',
        'accent_secondary',
        'logo_mode',
        'own_logo_path',
        'own_logo_label',
        'school_logo_path',
        'school_logo_label',
        'school_timezone',
        'school_locale',
    ];
    $publicSettings = array_intersect_key($settings, array_flip($publicSettingKeys));

    $displayConfig = array_merge([
        'layout' => 'split',
        'audience' => 'all',
        'auto_rotate' => true,
        'ticker_enabled' => true,
        'ticker_speed' => 24,
    ], $meta['display_config'] ?? []);
    $publicDisplayConfig = [
        'layout' => in_array(strtolower((string) $displayConfig['layout']), ['split', 'grid'], true)
            ? strtolower((string) $displayConfig['layout'])
            : 'split',
        'audience' => in_array(strtolower((string) $displayConfig['audience']), ['all', 'public', 'teachers'], true)
            ? strtolower((string) $displayConfig['audience'])
            : 'all',
        'auto_rotate' => !empty($displayConfig['auto_rotate']),
        'ticker_enabled' => !empty($displayConfig['ticker_enabled']),
        'ticker_speed' => max(6, min(120, (int) $displayConfig['ticker_speed'])),
    ];

    $announcementData = $meta['announcement'] ?? [];
    $announcements = [];
    if (isset($announcementData['announcements']) && is_array($announcementData['announcements'])) {
        foreach ($announcementData['announcements'] as $announcement) {
            if (is_array($announcement)) {
                $announcements[] = array_merge([
                    'enabled' => false,
                    'level' => 'info',
                    'title' => '',
                    'text' => '',
                ], $announcement);
            }
        }
    }
    if ($announcements === []) {
        $announcements[] = array_merge([
            'enabled' => false,
            'level' => 'info',
            'title' => '',
            'text' => '',
        ], $announcementData);
    }
    $publicAnnouncements = [];
    foreach ($announcements as $announcement) {
        $title = trim((string) ($announcement['title'] ?? ''));
        $text = preg_replace('/\s+/', ' ', trim((string) ($announcement['text'] ?? ''))) ?? '';
        if (!empty($announcement['enabled']) && ($title !== '' || $text !== '')) {
            $level = in_array((string) ($announcement['level'] ?? 'info'), ['info', 'warning', 'urgent'], true)
                ? (string) $announcement['level']
                : 'info';
            $publicAnnouncements[] = ['level' => $level, 'title' => $title, 'text' => $text];
        }
    }

    $slides = $db->query(
        "SELECT `id`, `sort_order`, `title`, `badge`, `body`, `image_url`, `duration_sec`, `audience`
         FROM `stavo_slides`
         WHERE `visible` = 1 AND `audience` IN ('both', 'public')
         ORDER BY `sort_order` ASC, `id` ASC"
    )->fetchAll(PDO::FETCH_ASSOC);
    $eventsStmt = $db->prepare(
        "SELECT `title`, `event_date`, `start_time`, `end_time`, `location`, `category`
         FROM `stavo_events`
         WHERE `event_date` >= :today
         ORDER BY `event_date` ASC, `start_time` ASC
         LIMIT 6"
    );
    $today = date('Y-m-d');
    $eventsStmt->execute([':today' => $today]);
    $events = $eventsStmt->fetchAll(PDO::FETCH_ASSOC);
    $emergencyAlerts = $db->query(
        "SELECT i.`id`, i.`title`, i.`severity`, i.`affected_area`, i.`summary`,
                (
                    SELECT u.`message`
                    FROM `stavo_emergency_updates` u
                    WHERE u.`incident_id` = i.`id`
                    ORDER BY u.`created_at` DESC, u.`id` DESC
                    LIMIT 1
                ) AS `latest_message`
         FROM `stavo_emergency_incidents` i
         WHERE i.`status` = 'active' AND i.`severity` IN ('warning', 'critical')
         ORDER BY CASE i.`severity` WHEN 'critical' THEN 0 ELSE 1 END, i.`updated_at` DESC, i.`id` ASC"
    )->fetchAll(PDO::FETCH_ASSOC);

    $payload = json_encode([
        'app_version' => STAVO_APP_VERSION,
        'schema_version' => stavoGetSchemaVersion($db),
        'today' => $today,
        'settings' => $publicSettings,
        'display_config' => $publicDisplayConfig,
        'announcements' => $publicAnnouncements,
        'slides' => $slides,
        'events' => $events,
        'emergency_alerts' => $emergencyAlerts,
    ], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE);
    if (!is_string($payload)) {
        throw new RuntimeException('Monitor-Board-Sync-Fingerprint konnte nicht erstellt werden.');
    }
    return hash('sha256', $payload);
}

function stavoRenderAutoSyncScript(string $pollUrl = 'api_sync.php', int $intervalMs = 15000, bool $autoReload = true): string
{
    $verEsc = htmlspecialchars(STAVO_APP_VERSION, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    $nonce = stavoCspNonce();
    $urlJson = json_encode($pollUrl, JSON_UNESCAPED_SLASHES | JSON_HEX_TAG);
    $ms = max(5000, min(120000, $intervalMs));
    $reloadBool = $autoReload ? 'true' : 'false';

    return <<<HTML
<script nonce="{$nonce}">
(function () {
  const POLL_URL = {$urlJson};
  const INTERVAL_MS = {$ms};
  const AUTO_RELOAD = {$reloadBool};
  const CLIENT_VERSION = "{$verEsc}";
  let lastFingerprint = null;
  let syncing = false;

  async function checkUpdates(forceReloadIfChanged) {
    if (syncing || document.hidden) return;
    syncing = true;
    try {
      const sep = POLL_URL.includes('?') ? '&' : '?';
      const res = await fetch(POLL_URL + sep + '_t=' + Date.now(), {
        cache: 'no-store',
        credentials: 'same-origin',
        headers: { 'Accept': 'application/json' }
      });
      if (!res.ok) throw new Error('Datenbankprüfung fehlgeschlagen.');
      const data = await res.json();
      if (!data || !data.ok) throw new Error('Datenbankprüfung fehlgeschlagen.');

      const fp = String(data.fingerprint || '');
      const srvVer = String(data.app_version || CLIENT_VERSION);

      if (lastFingerprint === null) {
        lastFingerprint = fp;
        return;
      }

      if (fp !== lastFingerprint || srvVer !== CLIENT_VERSION) {
        lastFingerprint = fp;
        window.dispatchEvent(new CustomEvent('stavo:data-updated', { detail: data }));
        if (AUTO_RELOAD || forceReloadIfChanged) {
          window.location.reload();
        }
      }
    } catch (err) {
      window.dispatchEvent(new CustomEvent('stavo:sync-error'));
    } finally {
      syncing = false;
    }
  }

  checkUpdates(false);
  setInterval(function () {
    checkUpdates(false);
  }, INTERVAL_MS);

  document.addEventListener('visibilitychange', function () {
    if (!document.hidden) {
      checkUpdates(false);
    }
  });
})();
</script>
HTML;
}

function stavoHasColumn(PDO $db, string $table, string $column): bool
{
    $stmt = $db->prepare(
        "SELECT COUNT(*) FROM `information_schema`.`COLUMNS`
         WHERE `TABLE_SCHEMA` = DATABASE() AND `TABLE_NAME` = :t AND `COLUMN_NAME` = :c"
    );
    $stmt->execute([':t' => $table, ':c' => $column]);
    return (int) $stmt->fetchColumn() > 0;
}

function stavoCurrentSchoolYearStart(?DateTimeImmutable $today = null): int
{
    $today = $today ?? new DateTimeImmutable('today');
    $year = (int) $today->format('Y');
    return (int) $today->format('n') >= 8 ? $year : $year - 1;
}

function stavoSchoolYearLabel(int $startYear): string
{
    return $startYear . '/' . str_pad((string) (($startYear + 1) % 100), 2, '0', STR_PAD_LEFT);
}

function stavoCanManageClassGrades(PDO $db, string $username, string $className): bool
{
    $user = strtolower(trim($username));
    $class = trim($className);
    if ($user === '' || $class === '' || !stavoHasPermission($db, $user, 'grades.manage')) {
        return false;
    }
    if (stavoHasPermission($db, $user, 'system.manage')) {
        return true;
    }

    $stmt = $db->prepare(
        "SELECT 1 FROM `stavo_timetable_entries`
         WHERE LOWER(`teacher_user`) = :teacher_user AND `class_name` = :class_name
         LIMIT 1"
    );
    $stmt->execute([':teacher_user' => $user, ':class_name' => $class]);
    return (bool) $stmt->fetchColumn();
}

function runStavoMigrations(PDO $db): void
{
    $db->exec(
        "CREATE TABLE IF NOT EXISTS `stavo_meta` (
          `meta_key` VARCHAR(64) NOT NULL,
          `meta_value` LONGTEXT NOT NULL,
          PRIMARY KEY (`meta_key`)
        ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
    );
    $current = stavoGetSchemaVersion($db);

    if ($current < 1) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_users` (
              `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
              `username` VARCHAR(64) NOT NULL,
              `password_hash` VARCHAR(255) NOT NULL,
              `role` VARCHAR(32) NOT NULL DEFAULT 'editor',
              `active` TINYINT(1) NOT NULL DEFAULT 1,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_username` (`username`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_events` (
              `id` VARCHAR(40) NOT NULL,
              `title` VARCHAR(200) NOT NULL,
              `event_date` DATE NOT NULL,
              `start_time` VARCHAR(10) NOT NULL DEFAULT '',
              `end_time` VARCHAR(10) NOT NULL DEFAULT '',
              `location` VARCHAR(150) NOT NULL DEFAULT '',
              `category` VARCHAR(80) NOT NULL DEFAULT 'Offener Treff',
              `description` TEXT NOT NULL,
              PRIMARY KEY (`id`),
              KEY `idx_event_date` (`event_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_blocks` (
              `id` VARCHAR(40) NOT NULL,
              `sort_order` INT NOT NULL DEFAULT 0,
              `block_type` VARCHAR(20) NOT NULL DEFAULT 'text',
              `title` VARCHAR(200) NOT NULL,
              `subtitle` VARCHAR(255) NOT NULL DEFAULT '',
              `body` TEXT NOT NULL,
              `items_json` LONGTEXT NOT NULL,
              `visible` TINYINT(1) NOT NULL DEFAULT 1,
              PRIMARY KEY (`id`),
              KEY `idx_sort` (`sort_order`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_meta` (
              `meta_key` VARCHAR(64) NOT NULL,
              `meta_value` LONGTEXT NOT NULL,
              PRIMARY KEY (`meta_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        stavoSetSchemaVersion($db, 1);
        $current = 1;
    }

    if ($current < 2) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_break_duty` (
              `id` VARCHAR(40) NOT NULL,
              `duty_date` DATE NOT NULL,
              `break_slot` VARCHAR(60) NOT NULL DEFAULT '1. Pause',
              `person_name` VARCHAR(120) NOT NULL,
              `person_role` VARCHAR(60) NOT NULL DEFAULT 'Lehrkraft',
              `room_or_area` VARCHAR(120) NOT NULL DEFAULT 'Schulbereich',
              `notes` TEXT NOT NULL,
              PRIMARY KEY (`id`),
              KEY `idx_duty_date_slot` (`duty_date`, `break_slot`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_slides` (
              `id` VARCHAR(40) NOT NULL,
              `sort_order` INT NOT NULL DEFAULT 0,
              `title` VARCHAR(200) NOT NULL,
              `badge` VARCHAR(80) NOT NULL DEFAULT 'Info',
              `body` TEXT NOT NULL,
              `image_url` VARCHAR(255) NOT NULL DEFAULT '',
              `duration_sec` INT NOT NULL DEFAULT 12,
              `audience` VARCHAR(30) NOT NULL DEFAULT 'both',
              `visible` TINYINT(1) NOT NULL DEFAULT 1,
              PRIMARY KEY (`id`),
              KEY `idx_slide_order` (`sort_order`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $slideCount = (int) $db->query("SELECT COUNT(*) FROM `stavo_slides`")->fetchColumn();
        if ($slideCount === 0) {
            $sStmt = $db->prepare(
                "INSERT INTO `stavo_slides` (`id`, `sort_order`, `title`, `badge`, `body`, `image_url`, `duration_sec`, `audience`, `visible`)
                 VALUES (:id, :ord, :title, :badge, :body, :img, :dur, :aud, 1)"
            );
            $sStmt->execute([
                ':id' => 'sld_welcome',
                ':ord' => 1,
                ':title' => 'Willkommen bei STAVO',
                ':badge' => 'Schule',
                ':body' => 'Aktuelle Informationen und Angebote für den Schulalltag.',
                ':img' => 'assets/STAVO Banner.png',
                ':dur' => 12,
                ':aud' => 'both',
            ]);
            $sStmt->execute([
                ':id' => 'sld_team',
                ':ord' => 2,
                ':title' => 'Hinweise für Mitarbeitende',
                ':badge' => 'Team',
                ':body' => 'Freigegebene schulinterne Hinweise für Lehrkräfte und Mitarbeitende.',
                ':img' => '',
                ':dur' => 12,
                ':aud' => 'teachers',
            ]);
        }

        stavoSetSchemaVersion($db, 2);
        $current = 2;
    }

    if ($current < 3) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_students` (
              `id` VARCHAR(40) NOT NULL,
              `username` VARCHAR(64) DEFAULT NULL,
              `first_name` VARCHAR(80) NOT NULL DEFAULT '',
              `last_name` VARCHAR(80) NOT NULL DEFAULT '',
              `display_name` VARCHAR(140) NOT NULL,
              `class_label` VARCHAR(60) NOT NULL DEFAULT '',
              `group_tag` VARCHAR(80) NOT NULL DEFAULT 'Offener Raum',
              `support_note` TEXT NOT NULL,
              `share_with_parents` TINYINT(1) NOT NULL DEFAULT 0,
              `active` TINYINT(1) NOT NULL DEFAULT 1,
              PRIMARY KEY (`id`),
              KEY `idx_student_class` (`class_label`),
              KEY `idx_student_user` (`username`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_parent_students` (
              `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
              `parent_username` VARCHAR(64) NOT NULL,
              `student_id` VARCHAR(40) NOT NULL,
              `relation_label` VARCHAR(60) NOT NULL DEFAULT 'Erziehungsberechtigte/r',
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_parent_student` (`parent_username`, `student_id`),
              KEY `idx_parent_user` (`parent_username`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_classbook_entries` (
              `id` VARCHAR(40) NOT NULL,
              `entry_date` DATE NOT NULL,
              `slot_label` VARCHAR(60) NOT NULL DEFAULT '1. Pause',
              `group_or_class` VARCHAR(100) NOT NULL DEFAULT 'Allgemein',
              `room_label` VARCHAR(100) NOT NULL DEFAULT 'Schulbereich',
              `author_user` VARCHAR(64) NOT NULL DEFAULT '',
              `mood_tag` VARCHAR(60) NOT NULL DEFAULT 'Ruhig & offen',
              `topic_summary` VARCHAR(220) NOT NULL,
              `notes` TEXT NOT NULL,
              `follow_up` TEXT NOT NULL,
              `attendees_json` LONGTEXT NOT NULL,
              `student_ids_json` LONGTEXT NOT NULL,
              `visible_to_students` TINYINT(1) NOT NULL DEFAULT 1,
              `visible_to_parents` TINYINT(1) NOT NULL DEFAULT 0,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_cb_date` (`entry_date`),
              KEY `idx_cb_group` (`group_or_class`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        stavoSetSchemaVersion($db, 3);
        $current = 3;
    }

    if ($current < 4) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_permissions` (
              `perm_key` VARCHAR(80) NOT NULL,
              `description` VARCHAR(200) NOT NULL DEFAULT '',
              PRIMARY KEY (`perm_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_role_permissions` (
              `role` VARCHAR(32) NOT NULL,
              `perm_key` VARCHAR(80) NOT NULL,
              PRIMARY KEY (`role`, `perm_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_user_permissions` (
              `user_id` INT UNSIGNED NOT NULL,
              `perm_key` VARCHAR(80) NOT NULL,
              `allowed` TINYINT(1) NOT NULL DEFAULT 1,
              PRIMARY KEY (`user_id`, `perm_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_audit_logs` (
              `id` BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
              `actor_user` VARCHAR(64) NOT NULL DEFAULT '',
              `action_key` VARCHAR(80) NOT NULL,
              `target_type` VARCHAR(60) NOT NULL DEFAULT '',
              `target_id` VARCHAR(80) NOT NULL DEFAULT '',
              `details` VARCHAR(255) NOT NULL DEFAULT '',
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_audit_created` (`created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_notifications` (
              `id` VARCHAR(40) NOT NULL,
              `recipient_user` VARCHAR(64) NOT NULL,
              `title` VARCHAR(180) NOT NULL,
              `body` TEXT NOT NULL,
              `link_url` VARCHAR(255) NOT NULL DEFAULT '',
              `is_read` TINYINT(1) NOT NULL DEFAULT 0,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_notif_user_read` (`recipient_user`, `is_read`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_messages` (
              `id` VARCHAR(40) NOT NULL,
              `sender_user` VARCHAR(64) NOT NULL,
              `recipient_user` VARCHAR(64) NOT NULL,
              `subject` VARCHAR(180) NOT NULL,
              `body` TEXT NOT NULL,
              `read_at` TIMESTAMP NULL DEFAULT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_msg_recipient` (`recipient_user`, `created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_tasks` (
              `id` VARCHAR(40) NOT NULL,
              `title` VARCHAR(200) NOT NULL,
              `project_area` VARCHAR(80) NOT NULL DEFAULT 'Schule',
              `priority` VARCHAR(20) NOT NULL DEFAULT 'normal',
              `status` VARCHAR(24) NOT NULL DEFAULT 'open',
              `assignee_user` VARCHAR(64) NOT NULL DEFAULT '',
              `due_date` DATE DEFAULT NULL,
              `description` TEXT NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_task_status` (`status`, `priority`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_task_comments` (
              `id` VARCHAR(40) NOT NULL,
              `task_id` VARCHAR(40) NOT NULL,
              `author_user` VARCHAR(64) NOT NULL,
              `comment_text` TEXT NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_tc_task` (`task_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_resources` (
              `id` VARCHAR(40) NOT NULL,
              `category` VARCHAR(80) NOT NULL DEFAULT 'Allgemein',
              `title` VARCHAR(200) NOT NULL,
              `summary` TEXT NOT NULL,
              `contact_info` VARCHAR(200) NOT NULL DEFAULT '',
              `audience` VARCHAR(30) NOT NULL DEFAULT 'all',
              `published` TINYINT(1) NOT NULL DEFAULT 1,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_res_cat` (`category`, `published`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_rooms` (
              `id` VARCHAR(40) NOT NULL,
              `name` VARCHAR(120) NOT NULL,
              `location` VARCHAR(120) NOT NULL DEFAULT '',
              `capacity` INT NOT NULL DEFAULT 10,
              `equipment` VARCHAR(255) NOT NULL DEFAULT '',
              `active` TINYINT(1) NOT NULL DEFAULT 1,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_room_bookings` (
              `id` VARCHAR(40) NOT NULL,
              `room_id` VARCHAR(40) NOT NULL,
              `booking_date` DATE NOT NULL,
              `start_time` VARCHAR(10) NOT NULL,
              `end_time` VARCHAR(10) NOT NULL,
              `purpose` VARCHAR(200) NOT NULL,
              `booked_by` VARCHAR(64) NOT NULL DEFAULT '',
              PRIMARY KEY (`id`),
              KEY `idx_rb_room_date` (`room_id`, `booking_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_event_registrations` (
              `id` VARCHAR(40) NOT NULL,
              `event_id` VARCHAR(40) NOT NULL,
              `participant_label` VARCHAR(140) NOT NULL,
              `status` VARCHAR(24) NOT NULL DEFAULT 'registered',
              `notes` VARCHAR(255) NOT NULL DEFAULT '',
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_er_event` (`event_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_support_requests` (
              `id` VARCHAR(40) NOT NULL,
              `requester_user` VARCHAR(64) DEFAULT NULL,
              `is_anonymous` TINYINT(1) NOT NULL DEFAULT 0,
              `assigned_to` VARCHAR(64) NOT NULL DEFAULT '',
              `topic_category` VARCHAR(80) NOT NULL DEFAULT 'Allgemein',
              `message` TEXT NOT NULL,
              `status` VARCHAR(24) NOT NULL DEFAULT 'open',
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_sr_status` (`status`, `assigned_to`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_appointments` (
              `id` VARCHAR(40) NOT NULL,
              `request_id` VARCHAR(40) DEFAULT NULL,
              `counselor_user` VARCHAR(64) NOT NULL,
              `appt_date` DATE NOT NULL,
              `start_time` VARCHAR(10) NOT NULL,
              `end_time` VARCHAR(10) NOT NULL,
              `status` VARCHAR(24) NOT NULL DEFAULT 'available',
              `notes` VARCHAR(255) NOT NULL DEFAULT '',
              PRIMARY KEY (`id`),
              KEY `idx_appt_date_status` (`appt_date`, `status`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $perms = [
            ['dashboard.view', 'Übersicht und Kennzahlen einsehen'],
            ['calendar.view', 'Kalender einsehen'],
            ['calendar.create', 'Termine anlegen'],
            ['calendar.edit', 'Termine bearbeiten'],
            ['calendar.delete', 'Termine löschen'],
            ['students.view', 'Schülerprofile einsehen'],
            ['students.create', 'Schülerprofile anlegen'],
            ['students.edit', 'Schülerprofile und Zuordnungen pflegen'],
            ['classbook.view', 'Klassenbuch einsehen'],
            ['classbook.create', 'Klassenbucheinträge erstellen'],
            ['classbook.edit', 'Klassenbucheinträge bearbeiten'],
            ['classbook.export', 'Klassenbuch exportieren'],
            ['requests.view_assigned', 'Zugewiesene Gesprächsanfragen einsehen'],
            ['requests.manage_assigned', 'Zugewiesene Gesprächsanfragen bearbeiten'],
            ['team.manage', 'Team- und Nutzerkonten verwalten'],
            ['system.manage', 'Systemeinstellungen, Migrationen und Backups verwalten'],
            ['audit.view', 'Audit-Protokoll einsehen'],
        ];
        $pStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`) VALUES (:k, :d)"
        );
        foreach ($perms as [$pk, $pd]) {
            $pStmt->execute([':k' => $pk, ':d' => $pd]);
        }

        $rolePerms = [
            'admin' => array_column($perms, 0),
            'editor' => ['dashboard.view', 'calendar.view', 'calendar.create', 'calendar.edit', 'students.view', 'students.create', 'students.edit', 'classbook.view', 'classbook.create', 'classbook.edit'],
            'teacher' => ['dashboard.view', 'calendar.view', 'students.view', 'classbook.view', 'classbook.create', 'requests.view_assigned', 'requests.manage_assigned'],
            'student' => ['calendar.view', 'classbook.view'],
            'parent' => ['calendar.view', 'classbook.view'],
        ];
        $rpStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`) VALUES (:r, :k)"
        );
        foreach ($rolePerms as $rName => $rList) {
            foreach ($rList as $pk) {
                $rpStmt->execute([':r' => $rName, ':k' => $pk]);
            }
        }

        stavoSetSchemaVersion($db, 4);
        $current = 4;
    }

    if ($current < 5) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_classes` (
              `id` VARCHAR(40) NOT NULL,
              `class_name` VARCHAR(60) NOT NULL,
              `grade_label` VARCHAR(40) NOT NULL DEFAULT '',
              `teacher_1` VARCHAR(120) NOT NULL DEFAULT '',
              `teacher_2` VARCHAR(120) NOT NULL DEFAULT '',
              `notes` VARCHAR(255) NOT NULL DEFAULT '',
              `sort_order` INT NOT NULL DEFAULT 0,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_class_name` (`class_name`),
              KEY `idx_class_sort` (`sort_order`, `class_name`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        if (!stavoHasColumn($db, 'stavo_students', 'first_name')) {
            $db->exec("ALTER TABLE `stavo_students` ADD COLUMN `first_name` VARCHAR(80) NOT NULL DEFAULT '' AFTER `username`");
        }
        if (!stavoHasColumn($db, 'stavo_students', 'last_name')) {
            $db->exec("ALTER TABLE `stavo_students` ADD COLUMN `last_name` VARCHAR(80) NOT NULL DEFAULT '' AFTER `first_name`");
        }
        if (!stavoHasColumn($db, 'stavo_classbook_entries', 'student_ids_json')) {
            $db->exec("ALTER TABLE `stavo_classbook_entries` ADD COLUMN `student_ids_json` LONGTEXT NOT NULL AFTER `attendees_json`");
        }

        $existingStudents = $db->query("SELECT `id`, `first_name`, `last_name`, `display_name` FROM `stavo_students`")->fetchAll();
        $updStudent = $db->prepare(
            "UPDATE `stavo_students` SET `first_name` = :fn, `last_name` = :ln, `display_name` = :dn WHERE `id` = :id"
        );
        foreach ($existingStudents as $st) {
            $fn = trim((string) ($st['first_name'] ?? ''));
            $ln = trim((string) ($st['last_name'] ?? ''));
            $dn = trim((string) ($st['display_name'] ?? ''));
            if ($fn === '' && $ln === '' && $dn !== '') {
                $parts = preg_split('/\s+/', $dn, 2) ?: [$dn];
                $fn = trim($parts[0] ?? '');
                $ln = trim($parts[1] ?? '');
            }
            $finalDn = trim($fn . ' ' . $ln) ?: $dn;
            $updStudent->execute([
                ':id' => (string) $st['id'],
                ':fn' => $fn,
                ':ln' => $ln,
                ':dn' => $finalDn,
            ]);
        }

        $existingClasses = $db->query("SELECT DISTINCT TRIM(`class_label`) AS c FROM `stavo_students` WHERE TRIM(`class_label`) != ''")->fetchAll();
        $insClass = $db->prepare(
            "INSERT IGNORE INTO `stavo_classes` (`id`, `class_name`, `grade_label`, `teacher_1`, `teacher_2`, `notes`, `sort_order`)
             VALUES (:id, :cname, :glabel, '', '', '', :ord)"
        );
        $ord = 1;
        foreach ($existingClasses as $cRow) {
            $cName = (string) ($cRow['c'] ?? '');
            if ($cName !== '') {
                $insClass->execute([
                    ':id' => 'cls_' . substr(md5(mb_strtolower($cName)), 0, 12),
                    ':cname' => $cName,
                    ':glabel' => preg_replace('/[^0-9]/', '', $cName) ?? '',
                    ':ord' => $ord++,
                ]);
            }
        }

        stavoSetSchemaVersion($db, 5);
        $current = 5;
    }

    if ($current < 6) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_period_times` (
              `period_number` TINYINT UNSIGNED NOT NULL,
              `start_time` VARCHAR(5) NOT NULL DEFAULT '',
              `end_time` VARCHAR(5) NOT NULL DEFAULT '',
              PRIMARY KEY (`period_number`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_timetable_entries` (
              `id` VARCHAR(40) NOT NULL,
              `class_name` VARCHAR(60) NOT NULL,
              `weekday` TINYINT UNSIGNED NOT NULL,
              `period_number` TINYINT UNSIGNED NOT NULL,
              `period_count` TINYINT UNSIGNED NOT NULL DEFAULT 1,
              `subject` VARCHAR(100) NOT NULL DEFAULT '',
              `teacher` VARCHAR(120) NOT NULL DEFAULT '',
              `teacher_user` VARCHAR(64) NOT NULL DEFAULT '',
              `room` VARCHAR(80) NOT NULL DEFAULT '',
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_timetable_class_slot` (`class_name`, `weekday`, `period_number`),
              KEY `idx_timetable_slot` (`weekday`, `period_number`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_substitutions` (
              `id` VARCHAR(40) NOT NULL,
              `substitute_date` DATE NOT NULL,
              `class_name` VARCHAR(60) NOT NULL,
              `period_number` TINYINT UNSIGNED NOT NULL,
              `period_count` TINYINT UNSIGNED NOT NULL DEFAULT 1,
              `status` VARCHAR(20) NOT NULL DEFAULT 'changed',
              `subject` VARCHAR(100) NOT NULL DEFAULT '',
              `teacher` VARCHAR(120) NOT NULL DEFAULT '',
              `teacher_user` VARCHAR(64) NOT NULL DEFAULT '',
              `room` VARCHAR(80) NOT NULL DEFAULT '',
              `notes` VARCHAR(255) NOT NULL DEFAULT '',
              `updated_by` VARCHAR(64) NOT NULL DEFAULT '',
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_substitution_class_slot` (`substitute_date`, `class_name`, `period_number`),
              KEY `idx_substitution_date` (`substitute_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $periodStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_period_times` (`period_number`, `start_time`, `end_time`)
             VALUES (:period, '', '')"
        );
        for ($period = 1; $period <= 9; $period++) {
            $periodStmt->execute([':period' => $period]);
        }

        stavoSetSchemaVersion($db, 6);
        $current = 6;
    }

    if ($current < 7) {
        if (!stavoHasColumn($db, 'stavo_timetable_entries', 'period_count')) {
            $db->exec("ALTER TABLE `stavo_timetable_entries` ADD COLUMN `period_count` TINYINT UNSIGNED NOT NULL DEFAULT 1 AFTER `period_number`");
        }
        if (!stavoHasColumn($db, 'stavo_substitutions', 'period_count')) {
            $db->exec("ALTER TABLE `stavo_substitutions` ADD COLUMN `period_count` TINYINT UNSIGNED NOT NULL DEFAULT 1 AFTER `period_number`");
        }
        stavoSetSchemaVersion($db, 7);
        $current = 7;
    }

    if ($current < 8) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_emergency_incidents` (
              `id` VARCHAR(40) NOT NULL,
              `title` VARCHAR(160) NOT NULL,
              `status` VARCHAR(16) NOT NULL DEFAULT 'prepared',
              `severity` VARCHAR(16) NOT NULL DEFAULT 'warning',
              `affected_area` VARCHAR(160) NOT NULL DEFAULT '',
              `summary` TEXT NOT NULL,
              `coordinator` VARCHAR(120) NOT NULL DEFAULT '',
              `created_by` VARCHAR(64) NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              `resolved_at` TIMESTAMP NULL DEFAULT NULL,
              PRIMARY KEY (`id`),
              KEY `idx_emergency_status_updated` (`status`, `updated_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_emergency_updates` (
              `id` VARCHAR(40) NOT NULL,
              `incident_id` VARCHAR(40) NOT NULL,
              `status` VARCHAR(16) NOT NULL,
              `severity` VARCHAR(16) NOT NULL,
              `message` TEXT NOT NULL,
              `created_by` VARCHAR(64) NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_emergency_update_incident` (`incident_id`, `created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        stavoSetSchemaVersion($db, 8);
        $current = 8;
    }

    if ($current < 9) {
        $db->exec("ALTER TABLE `stavo_break_duty` ALTER COLUMN `room_or_area` SET DEFAULT 'Schulbereich'");
        $db->exec("ALTER TABLE `stavo_classbook_entries` ALTER COLUMN `group_or_class` SET DEFAULT 'Allgemein'");
        $db->exec("ALTER TABLE `stavo_classbook_entries` ALTER COLUMN `room_label` SET DEFAULT 'Schulbereich'");
        $db->exec("ALTER TABLE `stavo_tasks` ALTER COLUMN `project_area` SET DEFAULT 'Schule'");
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_emergency_plans` (
              `id` VARCHAR(40) NOT NULL,
              `school_region` VARCHAR(12) NOT NULL DEFAULT '',
              `situation` VARCHAR(120) NOT NULL,
              `title` VARCHAR(160) NOT NULL,
              `official_source` VARCHAR(255) NOT NULL DEFAULT '',
              `purpose` TEXT NOT NULL,
              `procedure_text` LONGTEXT NOT NULL,
              `communication` TEXT NOT NULL,
              `status` VARCHAR(16) NOT NULL DEFAULT 'draft',
              `created_by` VARCHAR(64) NOT NULL,
              `updated_by` VARCHAR(64) NOT NULL,
              `approved_by` VARCHAR(64) DEFAULT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              `approved_at` TIMESTAMP NULL DEFAULT NULL,
              PRIMARY KEY (`id`),
              KEY `idx_emergency_plan_status` (`status`, `situation`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        if (!stavoHasColumn($db, 'stavo_emergency_incidents', 'plan_id')) {
            $db->exec("ALTER TABLE `stavo_emergency_incidents` ADD COLUMN `plan_id` VARCHAR(40) DEFAULT NULL AFTER `coordinator`");
            $db->exec("ALTER TABLE `stavo_emergency_incidents` ADD KEY `idx_emergency_incident_plan` (`plan_id`)");
        }

        $db->exec(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`)
             VALUES ('emergency.view', 'Freigegebene Notfallpläne und aktuelle Lageinformationen einsehen')"
        );
        $rolePermissionStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`) VALUES (:role, 'emergency.view')"
        );
        foreach (['editor', 'teacher'] as $role) {
            $rolePermissionStmt->execute([':role' => $role]);
        }

        $slideMigrations = [
            [
                'id' => 'sld_welcome',
                'old_title' => 'Willkommen im Stavo Safe Space',
                'old_badge' => 'Safe Space',
                'old_body' => 'Ruhe, offene Ohren und gemeinsame Aktionen an der Carl-Krämer-Realschule Hilchenbach.',
                'image' => 'assets/STAVO Banner.png',
                'title' => 'Willkommen bei STAVO',
                'badge' => 'Schule',
                'body' => 'Aktuelle Informationen und Angebote für den Schulalltag.',
            ],
            [
                'id' => 'sld_team',
                'old_title' => 'Pausen- & Team-Infos',
                'old_badge' => 'Pausen',
                'old_body' => 'Aktuelle Pausenbesetzung und Hinweise für Lehrkräfte und Team im geschützten Bereich.',
                'image' => '',
                'title' => 'Hinweise für Mitarbeitende',
                'badge' => 'Team',
                'body' => 'Freigegebene schulinterne Hinweise für Lehrkräfte und Mitarbeitende.',
            ],
        ];
        $updateSlide = $db->prepare(
            "UPDATE `stavo_slides`
             SET `title` = :title, `badge` = :badge, `body` = :body, `image_url` = :image
             WHERE `id` = :id AND `title` = :old_title AND `badge` = :old_badge
               AND `body` = :old_body"
        );
        foreach ($slideMigrations as $slide) {
            $updateSlide->execute([
                ':id' => $slide['id'],
                ':title' => $slide['title'],
                ':badge' => $slide['badge'],
                ':body' => $slide['body'],
                ':image' => $slide['image'],
                ':old_title' => $slide['old_title'],
                ':old_badge' => $slide['old_badge'],
                ':old_body' => $slide['old_body'],
            ]);
        }

        $updateWelcomeBlock = $db->prepare(
            "UPDATE `stavo_blocks`
             SET `title` = :title, `subtitle` = :subtitle, `body` = :body
             WHERE `id` = 'blk_welcome' AND `title` = :old_title
               AND `subtitle` = :old_subtitle AND `body` = :old_body"
        );
        $updateWelcomeBlock->execute([
            ':title' => 'Willkommen bei STAVO',
            ':subtitle' => 'Informationen rund um den Schulalltag',
            ':body' => "Hier bündelt die Schule aktuelle Informationen, Termine und digitale Angebote.\nSeitentitel, Inhalte und schulische Angaben lassen sich standortbezogen konfigurieren.",
            ':old_title' => 'Willkommen im Stavo',
            ':old_subtitle' => 'Unser Safe Space an der Carl-Krämer-Realschule Hilchenbach',
            ':old_body' => "Ein geschützter Ort zum Durchatmen, Reden, Zuhören und Gemeinschaft erleben.\nAlle Gespräche bleiben vertraulich, respektvoll und wertschätzend.",
        ]);
        $legacyOfferItems = json_encode([
            ['title' => 'Offener Raum', 'meta' => 'Ruhe & Ankommen', 'text' => 'Ein sicherer Rückzugsort mit entspannter Atmosphäre im Schulalltag.'],
            ['title' => 'Gespräche & Ideen', 'meta' => 'Vertraulich & offen', 'text' => 'Raum für Fragen, Themenrunden und gemeinsame Projekte aus der Schülerschaft.'],
        ], JSON_UNESCAPED_UNICODE);
        $schoolOfferItems = json_encode([
            ['title' => 'Stunden- und Vertretungsplan', 'meta' => 'Schulweit', 'text' => 'Klassenstundenpläne und datumsbezogene Vertretungen an einer Stelle.'],
            ['title' => 'Kommunikation & Hilfe', 'meta' => 'Interne Werkzeuge', 'text' => 'Nachrichten, Dateien, Ressourcen und Aufgaben für berechtigte Nutzer.'],
        ], JSON_UNESCAPED_UNICODE);
        if ($legacyOfferItems !== false && $schoolOfferItems !== false) {
            $updateOffersBlock = $db->prepare(
                "UPDATE `stavo_blocks`
                 SET `title` = :title, `subtitle` = :subtitle, `items_json` = :items
                 WHERE `id` = 'blk_offers' AND `title` = :old_title
                   AND `subtitle` = :old_subtitle AND `items_json` = :old_items"
            );
            $updateOffersBlock->execute([
                ':title' => 'Bereiche in STAVO',
                ':subtitle' => 'Informationen und Werkzeuge für den Schulalltag',
                ':items' => $schoolOfferItems,
                ':old_title' => 'Was dich im Stavo erwartet',
                ':old_subtitle' => 'Angebote für Austausch, Ruhe und Miteinander',
                ':old_items' => $legacyOfferItems,
            ]);
        }

        $settingsStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
        $settingsStmt->execute();
        $rawSettings = $settingsStmt->fetchColumn();
        if (is_string($rawSettings)) {
            $settings = json_decode($rawSettings, true);
            if (is_array($settings)) {
                $legacyText = [
                    'site_title' => [
                        'Stavo – Safe Space',
                        'STAVO',
                    ],
                    'hero_eyebrow' => [
                        'Safe Space · Schule · Gemeinschaft',
                        'STAVO · Information · Organisation',
                    ],
                    'hero_title' => [
                        'Ein geschützter Raum für dich im Schulalltag',
                        'STAVO – dein Portal für die Schule',
                    ],
                    'hero_lead' => [
                        'Im Stavo findest du Ruhe, offene Ohren, vertraulichen Austausch und gemeinsame Aktionen – respektvoll und ohne Druck.',
                        'Schulweite Informationen, Termine, Stunden- und Vertretungsplan sowie interne Abläufe an einem Ort.',
                    ],
                    'own_logo_label' => [
                        'Stavo',
                        'STAVO',
                    ],
                    'legal_note' => [
                        'Impressum & Datenschutz – Schulprojekt Stavo (Carl-Krämer-Realschule Hilchenbach).',
                        'Impressum und Datenschutz bitte für den jeweiligen Schulstandort ergänzen.',
                    ],
                ];
                $settingsChanged = false;
                foreach ($legacyText as $key => [$legacyValue, $newValue]) {
                    if (($settings[$key] ?? null) === $legacyValue) {
                        $settings[$key] = $newValue;
                        $settingsChanged = true;
                    }
                }
                if ($settingsChanged) {
                    $saveSettings = $db->prepare("UPDATE `stavo_meta` SET `meta_value` = :value WHERE `meta_key` = 'settings'");
                    $saveSettings->execute([
                        ':value' => json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                    ]);
                }
            }
        }

        stavoSetSchemaVersion($db, 9);
        $current = 9;
    }

    if ($current < 10) {
        $settingsStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
        $settingsStmt->execute();
        $rawSettings = $settingsStmt->fetchColumn();
        if (is_string($rawSettings)) {
            $settings = json_decode($rawSettings, true);
            if (is_array($settings)) {
                $brandDefaults = [
                    'site_title' => ['Schulportal', 'Stavo – Safe Space'],
                    'hero_eyebrow' => ['Schulportal · Information · Organisation', 'Safe Space · Schule · Gemeinschaft'],
                    'hero_title' => ['Das digitale Schulportal', 'Ein geschützter Raum für dich im Schulalltag'],
                    'hero_lead' => ['Im Stavo findest du Ruhe, offene Ohren, vertraulichen Austausch und gemeinsame Aktionen – respektvoll und ohne Druck.'],
                    'own_logo_label' => ['Schulportal', 'Stavo'],
                    'legal_note' => ['Impressum & Datenschutz – Schulprojekt Stavo (Carl-Krämer-Realschule Hilchenbach).'],
                ];
                $settingsChanged = false;
                foreach ($brandDefaults as $key => $legacyValues) {
                    if (in_array($settings[$key] ?? null, $legacyValues, true)) {
                        $settings[$key] = match ($key) {
                            'hero_eyebrow' => 'STAVO · Information · Organisation',
                            'hero_title' => 'STAVO – dein Portal für die Schule',
                            'hero_lead' => 'Schulweite Informationen, Termine, Stunden- und Vertretungsplan sowie interne Abläufe an einem Ort.',
                            'legal_note' => 'Impressum und Datenschutz bitte für den jeweiligen Schulstandort ergänzen.',
                            default => 'STAVO',
                        };
                        $settingsChanged = true;
                    }
                }
                if ($settingsChanged) {
                    $saveSettings = $db->prepare("UPDATE `stavo_meta` SET `meta_value` = :value WHERE `meta_key` = 'settings'");
                    $saveSettings->execute([
                        ':value' => json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                    ]);
                }
            }
        }

        $db->exec(
            "UPDATE `stavo_slides`
             SET `title` = 'Willkommen bei STAVO', `image_url` = 'assets/STAVO Banner.png'
             WHERE `id` = 'sld_welcome'
               AND `title` = 'Willkommen im Schulportal'
               AND `badge` = 'Schule'
               AND `body` = 'Aktuelle Informationen und Angebote für den Schulalltag.'
               AND `image_url` = ''"
        );
        $db->exec(
            "UPDATE `stavo_blocks`
             SET `title` = 'Willkommen bei STAVO'
             WHERE `id` = 'blk_welcome'
               AND `title` = 'Willkommen im Schulportal'
               AND `subtitle` = 'Informationen rund um den Schulalltag'"
        );
        $db->exec(
            "UPDATE `stavo_blocks`
             SET `title` = 'Bereiche in STAVO'
             WHERE `id` = 'blk_offers'
               AND `title` = 'Bereiche im Schulportal'
               AND `subtitle` = 'Informationen und Werkzeuge für den Schulalltag'"
        );

        stavoSetSchemaVersion($db, 10);
        $current = 10;
    }

    if ($current < 11) {
        $settingsStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
        $settingsStmt->execute();
        $rawSettings = $settingsStmt->fetchColumn();
        if (is_string($rawSettings)) {
            $settings = json_decode($rawSettings, true);
            if (is_array($settings)) {
                $brandDefaults = [
                    'site_title' => ['Stave', 'STAVO'],
                    'hero_eyebrow' => ['Stave · Information · Organisation', 'STAVO · Information · Organisation'],
                    'hero_title' => ['Stave – dein Portal für die Schule', 'STAVO – dein Portal für die Schule'],
                    'own_logo_label' => ['Stave', 'STAVO'],
                ];
                $settingsChanged = false;
                foreach ($brandDefaults as $key => [$oldValue, $newValue]) {
                    if (($settings[$key] ?? null) === $oldValue) {
                        $settings[$key] = $newValue;
                        $settingsChanged = true;
                    }
                }

                $deletedLogoPaths = [
                    'assets/ckr-logo.jpg',
                ];
                $ownLogoPath = trim((string) ($settings['own_logo_path'] ?? ''));
                $schoolLogoPath = trim((string) ($settings['school_logo_path'] ?? ''));
                $logoMode = (string) ($settings['logo_mode'] ?? 'none');

                if (in_array($ownLogoPath, $deletedLogoPaths, true)) {
                    $ownLogoPath = 'assets/STAVO Logo.png';
                    $settings['own_logo_path'] = $ownLogoPath;
                    $settings['own_logo_label'] = 'STAVO';
                    $settingsChanged = true;
                }
                if (in_array($schoolLogoPath, $deletedLogoPaths, true)) {
                    $schoolLogoPath = '';
                    $settings['school_logo_path'] = '';
                    $settingsChanged = true;
                    if (in_array($logoMode, ['school', 'both'], true)) {
                        $settings['logo_mode'] = $ownLogoPath !== '' ? 'own' : 'none';
                    }
                }
                if (
                    $ownLogoPath === ''
                    && $schoolLogoPath === ''
                    && $logoMode === 'none'
                    && in_array((string) ($settings['site_title'] ?? ''), ['Stave', 'STAVO'], true)
                ) {
                    $settings['logo_mode'] = 'own';
                    $settings['own_logo_path'] = 'assets/STAVO Logo.png';
                    $settings['own_logo_label'] = 'STAVO';
                    $settingsChanged = true;
                } elseif (
                    $ownLogoPath === ''
                    && $schoolLogoPath === ''
                    && in_array($logoMode, ['school', 'both'], true)
                    && in_array((string) ($settings['site_title'] ?? ''), ['Stave', 'STAVO'], true)
                ) {
                    $settings['logo_mode'] = 'own';
                    $settings['own_logo_path'] = 'assets/STAVO Logo.png';
                    $settings['own_logo_label'] = 'STAVO';
                    $settingsChanged = true;
                }

                if ($settingsChanged) {
                    $saveSettings = $db->prepare("UPDATE `stavo_meta` SET `meta_value` = :value WHERE `meta_key` = 'settings'");
                    $saveSettings->execute([
                        ':value' => json_encode($settings, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                    ]);
                }
            }
        }

        $db->exec(
            "UPDATE `stavo_slides`
             SET `title` = 'Willkommen bei STAVO', `image_url` = 'assets/STAVO Banner.png'
             WHERE `id` = 'sld_welcome'
               AND `title` = 'Willkommen bei Stave'
               AND `badge` = 'Schule'
               AND `body` = 'Aktuelle Informationen und Angebote für den Schulalltag.'
               AND `image_url` = ''"
        );
        $db->exec(
            "UPDATE `stavo_blocks`
             SET `title` = 'Willkommen bei STAVO'
             WHERE `id` = 'blk_welcome'
               AND `title` = 'Willkommen bei Stave'
               AND `subtitle` = 'Informationen rund um den Schulalltag'"
        );
        $db->exec(
            "UPDATE `stavo_blocks`
             SET `title` = 'Bereiche in STAVO'
             WHERE `id` = 'blk_offers'
               AND `title` = 'Bereiche in Stave'
               AND `subtitle` = 'Informationen und Werkzeuge für den Schulalltag'"
        );

        stavoSetSchemaVersion($db, 11);
        $current = 11;
    }

    if ($current < 12) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_teacher_absences` (
              `id` VARCHAR(40) NOT NULL,
              `absence_date` DATE NOT NULL,
              `teacher` VARCHAR(120) NOT NULL,
              `teacher_user` VARCHAR(64) NOT NULL DEFAULT '',
              `period_start` TINYINT UNSIGNED NOT NULL,
              `period_end` TINYINT UNSIGNED NOT NULL,
              `updated_by` VARCHAR(64) NOT NULL DEFAULT '',
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_teacher_absence_slot` (`absence_date`, `teacher`, `period_start`),
              KEY `idx_teacher_absence_date` (`absence_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        stavoSetSchemaVersion($db, 12);
        $current = 12;
    }

    if ($current < 13) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_access_groups` (
              `id` VARCHAR(40) NOT NULL,
              `group_key` VARCHAR(64) NOT NULL,
              `name` VARCHAR(120) NOT NULL,
              `description` VARCHAR(255) NOT NULL DEFAULT '',
              `is_system` TINYINT(1) NOT NULL DEFAULT 0,
              `created_by` VARCHAR(64) NOT NULL DEFAULT '',
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_access_group_key` (`group_key`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_group_members` (
              `group_id` VARCHAR(40) NOT NULL,
              `user_id` INT UNSIGNED NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`group_id`, `user_id`),
              KEY `idx_group_member_user` (`user_id`, `group_id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_group_permissions` (
              `group_id` VARCHAR(40) NOT NULL,
              `perm_key` VARCHAR(80) NOT NULL,
              `allowed` TINYINT(1) NOT NULL DEFAULT 1,
              PRIMARY KEY (`group_id`, `perm_key`),
              KEY `idx_group_permission_key` (`perm_key`, `allowed`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_group_workspace_items` (
              `id` VARCHAR(40) NOT NULL,
              `group_id` VARCHAR(40) NOT NULL,
              `item_type` VARCHAR(20) NOT NULL,
              `title` VARCHAR(200) NOT NULL,
              `body` TEXT NOT NULL,
              `due_date` DATE DEFAULT NULL,
              `status` VARCHAR(24) NOT NULL DEFAULT 'open',
              `created_by` VARCHAR(64) NOT NULL DEFAULT '',
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_group_workspace_items` (`group_id`, `item_type`, `created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );

        $newPermissions = [
            ['hub.resources.view', 'Ressourcen und Hilfsangebote ansehen'],
            ['hub.resources.manage', 'Ressourcen und Hilfsangebote verwalten'],
            ['hub.tasks.view', 'Schulweite Aufgaben ansehen'],
            ['hub.tasks.manage', 'Schulweite Aufgaben verwalten'],
            ['hub.messages.view', 'Interne Nachrichten ansehen'],
            ['hub.messages.send', 'Interne Nachrichten senden'],
            ['hub.rooms.view', 'Räume und Buchungen ansehen'],
            ['hub.rooms.book', 'Räume reservieren'],
            ['hub.rooms.manage', 'Räume und Raumdaten verwalten'],
            ['requests.create', 'Vertrauliche Gesprächsanfragen stellen'],
            ['timetable.manage', 'Stunden- und Vertretungsplan verwalten'],
            ['emergency.manage', 'Notfallpläne und Lageinformationen verwalten'],
            ['groups.workspace.view', 'Eigene Gruppenbereiche ansehen'],
            ['groups.workspace.manage', 'Inhalte im eigenen Gruppenbereich verwalten'],
            ['teacher.portal.view', 'Lehrer-Portal öffnen'],
            ['classbook.view_all', 'Alle Klassenbuch-Einträge im Team-Studio ansehen'],
        ];
        $permissionStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`) VALUES (:key, :description)"
        );
        foreach ($newPermissions as [$key, $description]) {
            $permissionStmt->execute([':key' => $key, ':description' => $description]);
        }

        $additionalRolePermissions = [
            'editor' => [
                'hub.resources.view', 'hub.resources.manage', 'hub.tasks.view', 'hub.tasks.manage',
                'hub.messages.view', 'hub.messages.send', 'hub.rooms.view', 'hub.rooms.book', 'hub.rooms.manage',
                'requests.create', 'teacher.portal.view', 'classbook.view_all',
            ],
            'teacher' => [
                'hub.resources.view', 'hub.resources.manage', 'hub.tasks.view', 'hub.tasks.manage',
                'hub.messages.view', 'hub.messages.send', 'hub.rooms.view', 'hub.rooms.book', 'hub.rooms.manage',
                'requests.create', 'teacher.portal.view', 'classbook.view_all',
            ],
            'student' => ['hub.resources.view', 'requests.create'],
            'parent' => ['hub.resources.view', 'requests.create'],
        ];
        $rolePermissionStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`) VALUES (:role, :perm_key)"
        );
        foreach ($additionalRolePermissions as $role => $permissions) {
            foreach ($permissions as $permission) {
                $rolePermissionStmt->execute([':role' => $role, ':perm_key' => $permission]);
            }
        }

        $defaultGroups = [
            ['grp_system_admin', 'system_admin', 'Systemadministration', 'Technische Administration und Systempflege', 'admin'],
            ['grp_editorial_team', 'editorial_team', 'Team-Studio-Redaktion', 'Redaktion und schulische Organisation', 'editor'],
            ['grp_teachers', 'teachers', 'Lehrkräfte', 'Lehrkräfte der Schule', 'teacher'],
            ['grp_students', 'students', 'Schüler:innen', 'Schüler:innen der Schule', 'student'],
            ['grp_parents', 'parents', 'Eltern und Erziehungsberechtigte', 'Eltern und Erziehungsberechtigte', 'parent'],
            ['grp_school_leadership', 'school_leadership', 'Schulleitung', 'Schulleiter:in und Schulleitung', null],
            ['grp_deputy_principals', 'deputy_principals', 'Konrektor:in', 'Stellvertretende Schulleitung', null],
            ['grp_support_association', 'support_association', 'Förderverein', 'Förderverein der Schule', null],
            ['grp_secretariat', 'secretariat', 'Sekretariat', 'Schulsekretariat', null],
            ['grp_school_it', 'school_it', 'IT', 'IT-Verantwortliche der Schule', null],
        ];
        $groupStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_access_groups` (`id`, `group_key`, `name`, `description`, `is_system`)
             VALUES (:id, :group_key, :name, :description, 1)"
        );
        $membershipStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_group_members` (`group_id`, `user_id`)
             SELECT :group_id, `id` FROM `stavo_users` WHERE `role` = :role"
        );
        foreach ($defaultGroups as [$id, $groupKey, $name, $description, $role]) {
            $groupStmt->execute([
                ':id' => $id,
                ':group_key' => $groupKey,
                ':name' => $name,
                ':description' => $description,
            ]);
            if ($role !== null) {
                $membershipStmt->execute([':group_id' => $id, ':role' => $role]);
            }
        }

        stavoSetSchemaVersion($db, 13);
        $current = 13;
    }

    if ($current < 14) {
        if (!stavoHasColumn($db, 'stavo_emergency_plans', 'school_region')) {
            $db->exec("ALTER TABLE `stavo_emergency_plans` ADD COLUMN `school_region` VARCHAR(12) NOT NULL DEFAULT '' AFTER `id`");
        }
        stavoSetSchemaVersion($db, 14);
        $current = 14;
    }

    if ($current < 15) {
        stavoSetSchemaVersion($db, 15);
        $current = 15;
    }

    if ($current < 16) {
        $settingsStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
        $settingsStmt->execute();
        $rawSettings = $settingsStmt->fetchColumn();
        $settings = is_string($rawSettings) ? json_decode($rawSettings, true) : null;
        if (is_array($settings)) {
            $settingsChanged = false;
            if (($settings['accent_primary'] ?? null) === '#6e1d36') {
                $settings['accent_primary'] = '#7254c6';
                $settingsChanged = true;
            }
            if (($settings['accent_secondary'] ?? null) === '#36163b') {
                $settings['accent_secondary'] = '#4f397f';
                $settingsChanged = true;
            }
            if ($settingsChanged) {
                $encodedSettings = json_encode(
                    $settings,
                    JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE
                );
                if ($encodedSettings === false) {
                    throw new RuntimeException('Die Lavendel-Standardeinstellungen konnten nicht gespeichert werden.');
                }
                $db->prepare("UPDATE `stavo_meta` SET `meta_value` = :value WHERE `meta_key` = 'settings'")
                    ->execute([':value' => $encodedSettings]);
            }
        }
        stavoSetSchemaVersion($db, 16);
        $current = 16;
    }

    if ($current < 17) {
        foreach ([
            ['stavo_timetable_entries', 'teacher_user', 'VARCHAR(64) NOT NULL DEFAULT \'\' AFTER `teacher`'],
            ['stavo_substitutions', 'teacher_user', 'VARCHAR(64) NOT NULL DEFAULT \'\' AFTER `teacher`'],
            ['stavo_teacher_absences', 'teacher_user', 'VARCHAR(64) NOT NULL DEFAULT \'\' AFTER `teacher`'],
        ] as [$table, $column, $definition]) {
            if (!stavoHasColumn($db, $table, $column)) {
                $db->exec("ALTER TABLE `{$table}` ADD COLUMN `{$column}` {$definition}");
            }
        }

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_homework` (
              `id` VARCHAR(40) NOT NULL,
              `class_name` VARCHAR(60) NOT NULL,
              `lesson_date` DATE NOT NULL,
              `period_number` TINYINT UNSIGNED NOT NULL,
              `period_count` TINYINT UNSIGNED NOT NULL DEFAULT 1,
              `subject` VARCHAR(100) NOT NULL,
              `teacher_user` VARCHAR(64) NOT NULL,
              `teacher_label` VARCHAR(120) NOT NULL DEFAULT '',
              `title` VARCHAR(180) NOT NULL,
              `description` TEXT NOT NULL,
              `due_date` DATE DEFAULT NULL,
              `created_by` VARCHAR(64) NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_homework_class_lesson` (`class_name`, `lesson_date`, `period_number`),
              KEY `idx_homework_teacher` (`teacher_user`, `lesson_date`),
              KEY `idx_homework_due_date` (`due_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`) VALUES
             ('homework.manage', 'Hausaufgaben für zugewiesene Unterrichtsstunden erstellen'),
             ('homework.view', 'Hausaufgaben der eigenen Klasse einsehen')"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`) VALUES
             ('editor', 'homework.manage'),
             ('teacher', 'homework.manage'),
             ('student', 'homework.view'),
             ('parent', 'homework.view')"
        );

        stavoSetSchemaVersion($db, 17);
        $current = 17;
    }

    if ($current < 18) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_homework_submissions` (
              `id` VARCHAR(40) NOT NULL,
              `homework_id` VARCHAR(40) NOT NULL,
              `student_id` VARCHAR(40) NOT NULL,
              `submitted_by` VARCHAR(64) NOT NULL,
              `photo_mime` VARCHAR(32) NOT NULL,
              `photo_data` MEDIUMBLOB NOT NULL,
              `photo_sha256` CHAR(64) NOT NULL,
              `submitted_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_homework_submission_student` (`homework_id`, `student_id`),
              KEY `idx_homework_submission_student` (`student_id`, `submitted_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_homework_reviews` (
              `homework_id` VARCHAR(40) NOT NULL,
              `student_id` VARCHAR(40) NOT NULL,
              `status` VARCHAR(16) NOT NULL,
              `reviewed_by` VARCHAR(64) NOT NULL,
              `reviewed_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`homework_id`, `student_id`),
              KEY `idx_homework_review_status` (`status`, `reviewed_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_attendance` (
              `id` VARCHAR(40) NOT NULL,
              `attendance_date` DATE NOT NULL,
              `class_name` VARCHAR(60) NOT NULL,
              `period_number` TINYINT UNSIGNED NOT NULL,
              `subject` VARCHAR(100) NOT NULL DEFAULT '',
              `teacher_user` VARCHAR(64) NOT NULL,
              `student_id` VARCHAR(40) NOT NULL,
              `status` VARCHAR(16) NOT NULL,
              `late_minutes` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
              `excuse_required` TINYINT(1) NOT NULL DEFAULT 0,
              `marked_by` VARCHAR(64) NOT NULL,
              `marked_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_attendance_student_slot` (`attendance_date`, `class_name`, `period_number`, `student_id`),
              KEY `idx_attendance_student_date` (`student_id`, `attendance_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_excuses` (
              `id` VARCHAR(40) NOT NULL,
              `student_id` VARCHAR(40) NOT NULL,
              `start_date` DATE NOT NULL,
              `end_date` DATE NOT NULL,
              `all_day` TINYINT(1) NOT NULL DEFAULT 0,
              `period_start` TINYINT UNSIGNED NOT NULL DEFAULT 1,
              `period_end` TINYINT UNSIGNED NOT NULL DEFAULT 9,
              `reason` VARCHAR(2000) NOT NULL DEFAULT '',
              `source` VARCHAR(16) NOT NULL DEFAULT 'online',
              `status` VARCHAR(16) NOT NULL DEFAULT 'pending',
              `submitted_by` VARCHAR(64) NOT NULL,
              `reviewed_by` VARCHAR(64) NOT NULL DEFAULT '',
              `reviewed_at` DATETIME DEFAULT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_excuse_student_dates` (`student_id`, `start_date`, `end_date`),
              KEY `idx_excuse_status` (`status`, `start_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`) VALUES
             ('homework.submit', 'Hausaufgaben online einreichen'),
             ('homework.review', 'Hausaufgabenabgaben kontrollieren'),
             ('attendance.manage', 'Stundenweise Anwesenheit erfassen'),
             ('attendance.view', 'Eigene oder freigegebene Anwesenheit einsehen'),
             ('excuses.submit', 'Entschuldigungen einreichen'),
             ('excuses.manage', 'Entschuldigungen verwalten und erfassen')"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`) VALUES
             ('teacher', 'homework.review'),
             ('editor', 'homework.review'),
             ('teacher', 'attendance.manage'),
             ('editor', 'attendance.manage'),
             ('student', 'attendance.view'),
             ('parent', 'attendance.view'),
             ('teacher', 'excuses.manage'),
             ('editor', 'excuses.manage'),
             ('student', 'excuses.submit'),
             ('parent', 'excuses.submit'),
             ('student', 'homework.submit'),
             ('parent', 'homework.submit')"
        );

        stavoSetSchemaVersion($db, 18);
        $current = 18;
    }

    if ($current < 19) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_user_profiles` (
              `username` VARCHAR(64) NOT NULL,
              `school_email` VARCHAR(254) NOT NULL DEFAULT '',
              `phone` VARCHAR(40) NOT NULL DEFAULT '',
              `first_name` VARCHAR(80) NOT NULL DEFAULT '',
              `last_name` VARCHAR(80) NOT NULL DEFAULT '',
              `birth_date` DATE DEFAULT NULL,
              `photo_mime` VARCHAR(32) NOT NULL DEFAULT '',
              `photo_data` MEDIUMBLOB DEFAULT NULL,
              `photo_sha256` CHAR(64) NOT NULL DEFAULT '',
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`username`),
              KEY `idx_user_profile_email` (`school_email`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_identity_cards` (
              `id` VARCHAR(40) NOT NULL,
              `username` VARCHAR(64) NOT NULL,
              `card_type` VARCHAR(16) NOT NULL,
              `issue_year` SMALLINT UNSIGNED NOT NULL,
              `school_year_start` SMALLINT UNSIGNED NOT NULL DEFAULT 0,
              `verification_id` CHAR(32) NOT NULL,
              `school_name` VARCHAR(180) NOT NULL DEFAULT '',
              `school_address` VARCHAR(255) NOT NULL DEFAULT '',
              `principal_name` VARCHAR(120) NOT NULL DEFAULT '',
              `issued_by` VARCHAR(64) NOT NULL,
              `issued_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              `revoked_at` DATETIME DEFAULT NULL,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_identity_user_year` (`username`, `card_type`, `issue_year`),
              UNIQUE KEY `uniq_identity_verification` (`verification_id`),
              KEY `idx_identity_user` (`username`, `issue_year`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_school_documents` (
              `id` VARCHAR(40) NOT NULL,
              `student_username` VARCHAR(64) NOT NULL,
              `title` VARCHAR(180) NOT NULL,
              `body` TEXT NOT NULL,
              `issue_date` DATE NOT NULL,
              `verification_id` CHAR(32) NOT NULL,
              `issued_by` VARCHAR(64) NOT NULL,
              `revoked_at` DATETIME DEFAULT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              UNIQUE KEY `uniq_school_document_verification` (`verification_id`),
              KEY `idx_school_document_student` (`student_username`, `issue_date`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`)
             VALUES ('identity.manage', 'Profile, Schulausweise und Schulbescheinigungen verwalten')"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`)
             VALUES ('admin', 'identity.manage')"
        );

        stavoSetSchemaVersion($db, 19);
        $current = 19;
    }

    if ($current < 20) {
        if (!stavoHasColumn($db, 'stavo_identity_cards', 'school_name')) {
            $db->exec("ALTER TABLE `stavo_identity_cards` ADD COLUMN `school_name` VARCHAR(180) NOT NULL DEFAULT '' AFTER `verification_id`");
        }
        if (!stavoHasColumn($db, 'stavo_identity_cards', 'principal_name')) {
            $db->exec("ALTER TABLE `stavo_identity_cards` ADD COLUMN `principal_name` VARCHAR(120) NOT NULL DEFAULT '' AFTER `school_name`");
        }

        stavoSetSchemaVersion($db, 20);
        $current = 20;
    }

    if ($current < 21) {
        if (!stavoHasColumn($db, 'stavo_identity_cards', 'school_year_start')) {
            $db->exec("ALTER TABLE `stavo_identity_cards` ADD COLUMN `school_year_start` SMALLINT UNSIGNED NOT NULL DEFAULT 0 AFTER `issue_year`");
        }
        if (!stavoHasColumn($db, 'stavo_identity_cards', 'school_address')) {
            $db->exec("ALTER TABLE `stavo_identity_cards` ADD COLUMN `school_address` VARCHAR(255) NOT NULL DEFAULT '' AFTER `school_name`");
        }
        $db->exec("ALTER TABLE `stavo_identity_cards` MODIFY COLUMN `issued_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP");
        $db->exec(
            "UPDATE `stavo_identity_cards`
             SET `school_year_start` = IF(MONTH(`issued_at`) >= 8, YEAR(`issued_at`), YEAR(`issued_at`) - 1),
                 `issued_at` = `issued_at`
             WHERE `school_year_start` = 0"
        );

        stavoSetSchemaVersion($db, 21);
        $current = 21;
    }

    if ($current < 22) {
        $db->exec(
            "INSERT IGNORE INTO `stavo_group_permissions` (`group_id`, `perm_key`, `allowed`)
             SELECT `id`, 'identity.manage', 1
             FROM `stavo_access_groups`
             WHERE `group_key` IN ('secretariat', 'deputy_principals', 'school_leadership', 'system_admin')"
        );

        stavoSetSchemaVersion($db, 22);
        $current = 22;
    }

    if ($current < 23) {
        if (!stavoHasColumn($db, 'stavo_identity_cards', 'verification_hour_bucket')) {
            $db->exec("ALTER TABLE `stavo_identity_cards` ADD COLUMN `verification_hour_bucket` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `verification_id`");
        }

        stavoSetSchemaVersion($db, 23);
        $current = 23;
    }

    if ($current < 24) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_class_teachers` (
              `class_id` VARCHAR(40) NOT NULL,
              `teacher_name` VARCHAR(120) NOT NULL,
              `sort_order` INT NOT NULL DEFAULT 0,
              PRIMARY KEY (`class_id`, `teacher_name`),
              KEY `idx_class_teacher_order` (`class_id`, `sort_order`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_class_teachers` (`class_id`, `teacher_name`, `sort_order`)
             SELECT `id`, TRIM(`teacher_1`), 0 FROM `stavo_classes` WHERE TRIM(`teacher_1`) <> ''"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_class_teachers` (`class_id`, `teacher_name`, `sort_order`)
             SELECT `id`, TRIM(`teacher_2`), 1 FROM `stavo_classes` WHERE TRIM(`teacher_2`) <> ''"
        );
        stavoSetSchemaVersion($db, 24);
        $current = 24;
    }

    if ($current < 25) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_assessments` (
              `id` VARCHAR(40) NOT NULL,
              `class_name` VARCHAR(60) NOT NULL,
              `subject` VARCHAR(100) NOT NULL DEFAULT '',
              `title` VARCHAR(180) NOT NULL,
              `assessment_date` DATE NOT NULL,
              `max_points` DECIMAL(8,2) DEFAULT NULL,
              `visible_to_students` TINYINT(1) NOT NULL DEFAULT 0,
              `visible_to_parents` TINYINT(1) NOT NULL DEFAULT 0,
              `created_by` VARCHAR(64) NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_assessment_class_date` (`class_name`, `assessment_date`, `created_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_student_grades` (
              `assessment_id` VARCHAR(40) NOT NULL,
              `student_id` VARCHAR(40) NOT NULL,
              `grade_value` VARCHAR(24) NOT NULL DEFAULT '',
              `points` DECIMAL(8,2) DEFAULT NULL,
              `feedback` TEXT NOT NULL,
              `updated_by` VARCHAR(64) NOT NULL,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`assessment_id`, `student_id`),
              KEY `idx_student_grade_student` (`student_id`, `updated_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_permissions` (`perm_key`, `description`) VALUES
             ('grades.manage', 'Leistungsnachweise und Noten für zugewiesene Klassen verwalten'),
             ('grades.view', 'Freigegebene eigene Leistungsnachweise einsehen')"
        );
        $db->exec(
            "INSERT IGNORE INTO `stavo_role_permissions` (`role`, `perm_key`) VALUES
             ('teacher', 'grades.manage'),
             ('student', 'grades.view'),
             ('parent', 'grades.view')"
        );
        stavoSetSchemaVersion($db, 25);
        $current = 25;
    }

    if ($current < 26) {
        if (!stavoHasColumn($db, 'stavo_users', 'mfa_secret_enc')) {
            $db->exec("ALTER TABLE `stavo_users` ADD COLUMN `mfa_secret_enc` VARCHAR(255) DEFAULT NULL AFTER `password_hash`");
        }
        if (!stavoHasColumn($db, 'stavo_users', 'mfa_recovery_hashes')) {
            $db->exec("ALTER TABLE `stavo_users` ADD COLUMN `mfa_recovery_hashes` LONGTEXT DEFAULT NULL AFTER `mfa_secret_enc`");
        }
        if (!stavoHasColumn($db, 'stavo_users', 'mfa_last_counter')) {
            $db->exec("ALTER TABLE `stavo_users` ADD COLUMN `mfa_last_counter` BIGINT UNSIGNED NOT NULL DEFAULT 0 AFTER `mfa_recovery_hashes`");
        }
        stavoSetSchemaVersion($db, 26);
        $current = 26;
    }

    if ($current < 27) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_auth_attempts` (
              `scope_hash` CHAR(64) NOT NULL,
              `failed_attempts` TINYINT UNSIGNED NOT NULL DEFAULT 0,
              `window_started_at` DATETIME NOT NULL,
              `blocked_until` DATETIME DEFAULT NULL,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`scope_hash`),
              KEY `idx_auth_attempts_updated` (`updated_at`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        stavoSetSchemaVersion($db, 27);
        $current = 27;
    }

    if ($current < 28) {
        if (!stavoHasColumn($db, 'stavo_users', 'password_session_generation')) {
            $db->exec(
                "ALTER TABLE `stavo_users`
                 ADD COLUMN `password_session_generation` INT UNSIGNED NOT NULL DEFAULT 0 AFTER `active`"
            );
        }
        $db->exec(
            "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('data_change_counter', '0')
             ON DUPLICATE KEY UPDATE `meta_value` = `meta_value`"
        );
        $db->exec(
            "DROP TRIGGER IF EXISTS stavo_data_change_after_insert"
        );
        foreach ([
            'stavo_meta',
            'stavo_slides',
            'stavo_events',
            'stavo_students',
            'stavo_users',
            'stavo_tasks',
            'stavo_timetable_entries',
            'stavo_emergency_incidents',
            'stavo_emergency_updates',
        ] as $table) {
            foreach ([['INSERT', 'insert'], ['UPDATE', 'update'], ['DELETE', 'delete']] as [$event, $eventName]) {
                $triggerName = 'stavo_data_change_' . $eventName . '_' . substr($table, 6);
                $db->exec("DROP TRIGGER IF EXISTS `{$triggerName}`");
                if ($table === 'stavo_meta') {
                    continue;
                }
                $db->exec(
                    "CREATE TRIGGER `{$triggerName}` AFTER {$event} ON `{$table}` FOR EACH ROW
                     BEGIN
                       UPDATE `stavo_meta`
                       SET `meta_value` = CAST(`meta_value` AS UNSIGNED) + 1
                       WHERE `meta_key` = 'data_change_counter';
                     END"
                );
            }
        }
        stavoSetSchemaVersion($db, 28);
        $current = 28;
    }

    if ($current < 29) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_user_onboarding` (
              `user_id` INT UNSIGNED NOT NULL,
              `completed_version` VARCHAR(16) NOT NULL DEFAULT '',
              `current_step` TINYINT UNSIGNED NOT NULL DEFAULT 0,
              `completed_at` DATETIME DEFAULT NULL,
              `updated_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
              PRIMARY KEY (`user_id`),
              KEY `idx_user_onboarding_version` (`completed_version`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        stavoSetSchemaVersion($db, 29);
        $current = 29;
    }

    if ($current < 30) {
        $tables = [
            'stavo_meta',
            'stavo_slides',
            'stavo_events',
            'stavo_students',
            'stavo_users',
            'stavo_tasks',
            'stavo_timetable_entries',
            'stavo_emergency_incidents',
            'stavo_emergency_updates',
        ];
        $legacyCounter = (string) ($db->query(
            "SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'data_change_counter' LIMIT 1"
        )->fetchColumn() ?: '0');
        if (!preg_match('/^\d+$/', $legacyCounter)) {
            $legacyCounter = '0';
        }

        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_data_change_state` (
              `id` TINYINT UNSIGNED NOT NULL,
              `change_counter` BIGINT UNSIGNED NOT NULL DEFAULT 0,
              PRIMARY KEY (`id`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        $seedCounter = $db->prepare(
            "INSERT INTO `stavo_data_change_state` (`id`, `change_counter`) VALUES (1, :counter)
             ON DUPLICATE KEY UPDATE `change_counter` = GREATEST(`change_counter`, VALUES(`change_counter`))"
        );
        $seedCounter->execute([':counter' => $legacyCounter]);

        foreach ($tables as $table) {
            foreach ([['INSERT', 'insert'], ['UPDATE', 'update'], ['DELETE', 'delete']] as [$event, $eventName]) {
                $triggerName = 'stavo_data_change_' . $eventName . '_' . substr($table, 6);
                $db->exec("DROP TRIGGER IF EXISTS `{$triggerName}`");
            }
        }
        foreach ($tables as $table) {
            foreach ([['INSERT', 'insert'], ['UPDATE', 'update'], ['DELETE', 'delete']] as [$event, $eventName]) {
                $triggerName = 'stavo_data_change_' . $eventName . '_' . substr($table, 6);
                $db->exec(
                    "CREATE TRIGGER `{$triggerName}` AFTER {$event} ON `{$table}` FOR EACH ROW
                     BEGIN
                       UPDATE `stavo_data_change_state`
                       SET `change_counter` = `change_counter` + 1
                       WHERE `id` = 1;
                     END"
                );
            }
        }
        stavoSetSchemaVersion($db, 30);
        $current = 30;
    }

    if ($current < 31) {
        $userCount = (int) $db->query("SELECT COUNT(*) FROM `stavo_users`")->fetchColumn();
        $lockdownStmt = $db->prepare(
            "SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'emergency_lockdown' LIMIT 1"
        );
        $lockdownStmt->execute();
        $wasLockedDown = $lockdownStmt->fetchColumn() === '1';
        $systemStarted = $userCount > 0 && !$wasLockedDown ? '1' : '0';
        $setSystemState = $db->prepare(
            "INSERT IGNORE INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('system_started', :value)"
        );
        $setSystemState->execute([':value' => $systemStarted]);
        $db->exec("DELETE FROM `stavo_meta` WHERE `meta_key` = 'emergency_lockdown'");
        stavoSetSchemaVersion($db, 31);
        $current = 31;
    }

    if ($current < 32) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_hub_files` (
              `id` CHAR(32) NOT NULL,
              `uploader_user` VARCHAR(64) NOT NULL,
              `original_name` VARCHAR(255) NOT NULL,
              `mime_type` VARCHAR(127) NOT NULL,
              `audience` VARCHAR(16) NOT NULL DEFAULT 'staff',
              `file_size` INT UNSIGNED NOT NULL,
              `content` MEDIUMBLOB NOT NULL,
              `created_at` TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
              PRIMARY KEY (`id`),
              KEY `idx_hub_files_created` (`created_at`),
              KEY `idx_hub_files_uploader` (`uploader_user`)
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        stavoSetSchemaVersion($db, 32);
        $current = 32;
    }

    if ($current < 33) {
        $audienceColumn = $db->query(
            "SELECT COUNT(*) FROM information_schema.columns
             WHERE table_schema = DATABASE()
               AND table_name = 'stavo_hub_files'
               AND column_name = 'audience'"
        );
        if ((int) $audienceColumn->fetchColumn() === 0) {
            $db->exec(
                "ALTER TABLE `stavo_hub_files`
                 ADD COLUMN `audience` VARCHAR(16) NOT NULL DEFAULT 'staff' AFTER `mime_type`"
            );
        }

        foreach ([['INSERT', 'insert'], ['UPDATE', 'update'], ['DELETE', 'delete']] as [$event, $eventName]) {
            $triggerName = 'stavo_data_change_' . $eventName . '_hub_files';
            $db->exec("DROP TRIGGER IF EXISTS `{$triggerName}`");
            $db->exec(
                "CREATE TRIGGER `{$triggerName}` AFTER {$event} ON `stavo_hub_files` FOR EACH ROW
                 BEGIN
                   UPDATE `stavo_data_change_state`
                   SET `change_counter` = `change_counter` + 1
                   WHERE `id` = 1;
                 END"
            );
        }
        stavoSetSchemaVersion($db, 33);
        $current = 33;
    }

    if ($current < 34) {
        $messageAttachmentColumns = [
            'attachment_name' => "ADD COLUMN `attachment_name` VARCHAR(255) DEFAULT NULL",
            'attachment_mime' => "ADD COLUMN `attachment_mime` VARCHAR(127) DEFAULT NULL",
            'attachment_size' => "ADD COLUMN `attachment_size` INT UNSIGNED DEFAULT NULL",
            'attachment_data' => "ADD COLUMN `attachment_data` MEDIUMBLOB DEFAULT NULL",
        ];
        foreach ($messageAttachmentColumns as $column => $definition) {
            if (!stavoHasColumn($db, 'stavo_messages', $column)) {
                $db->exec("ALTER TABLE `stavo_messages` {$definition}");
            }
        }
        stavoSetSchemaVersion($db, 34);
        $current = 34;
    }

    if ($current < 35) {
        $db->exec(
            "CREATE TABLE IF NOT EXISTS `stavo_student_timetable_overrides` (
              `student_id` VARCHAR(40) NOT NULL,
              `weekday` TINYINT UNSIGNED NOT NULL,
              `period_number` TINYINT UNSIGNED NOT NULL,
              `kind` VARCHAR(16) NOT NULL,
              `subject` VARCHAR(100) NOT NULL DEFAULT '',
              `teacher` VARCHAR(120) NOT NULL DEFAULT '',
              `room` VARCHAR(80) NOT NULL DEFAULT '',
              PRIMARY KEY (`student_id`, `weekday`, `period_number`),
              CONSTRAINT `fk_student_timetable_student` FOREIGN KEY (`student_id`)
                REFERENCES `stavo_students` (`id`) ON DELETE CASCADE
            ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci"
        );
        stavoSetSchemaVersion($db, 35);
        $current = 35;
    }

    stavoSyncAppVersion($db, STAVO_APP_VERSION);
    stavoEnforceMfaSession($db);
}

function stavoHasPermission(PDO $db, string $username, string $permKey): bool
{
    $u = strtolower(trim($username));
    if ($u === '' || $permKey === '') {
        return false;
    }

    $uStmt = $db->prepare("SELECT `id`, `role`, `active` FROM `stavo_users` WHERE LOWER(`username`) = :u LIMIT 1");
    $uStmt->execute([':u' => $u]);
    $userRow = $uStmt->fetch();
    if (!$userRow || (int) ($userRow['active'] ?? 0) !== 1) {
        return false;
    }

    $uid = (int) $userRow['id'];
    $role = strtolower((string) ($userRow['role'] ?? ''));

    $upStmt = $db->prepare("SELECT `allowed` FROM `stavo_user_permissions` WHERE `user_id` = :uid AND `perm_key` = :pk LIMIT 1");
    $upStmt->execute([':uid' => $uid, ':pk' => $permKey]);
    $override = $upStmt->fetchColumn();
    if ($override !== false) {
        return (int) $override === 1;
    }

    if ($role === 'admin') {
        return true;
    }

    $groupPermissionStmt = $db->prepare(
        "SELECT gp.`allowed`
         FROM `stavo_group_members` gm
         INNER JOIN `stavo_group_permissions` gp ON gp.`group_id` = gm.`group_id`
         WHERE gm.`user_id` = :uid AND gp.`perm_key` = :pk"
    );
    $groupPermissionStmt->execute([':uid' => $uid, ':pk' => $permKey]);
    $groupPermissions = $groupPermissionStmt->fetchAll(PDO::FETCH_COLUMN);
    if (in_array(0, array_map('intval', $groupPermissions), true)) {
        return false;
    }
    if (in_array(1, array_map('intval', $groupPermissions), true)) {
        return true;
    }

    $rpStmt = $db->prepare("SELECT 1 FROM `stavo_role_permissions` WHERE `role` = :r AND `perm_key` = :pk LIMIT 1");
    $rpStmt->execute([':r' => $role, ':pk' => $permKey]);
    return (bool) $rpStmt->fetchColumn();
}

function stavoHasGroupPermission(PDO $db, string $username, string $groupId, string $permKey): bool
{
    $u = strtolower(trim($username));
    if ($u === '' || $groupId === '' || $permKey === '') {
        return false;
    }

    $userStmt = $db->prepare("SELECT `id`, `role`, `active` FROM `stavo_users` WHERE LOWER(`username`) = :u LIMIT 1");
    $userStmt->execute([':u' => $u]);
    $userRow = $userStmt->fetch();
    if (!$userRow || (int) ($userRow['active'] ?? 0) !== 1) {
        return false;
    }

    $userId = (int) $userRow['id'];
    $overrideStmt = $db->prepare(
        "SELECT `allowed` FROM `stavo_user_permissions` WHERE `user_id` = :uid AND `perm_key` = :pk LIMIT 1"
    );
    $overrideStmt->execute([':uid' => $userId, ':pk' => $permKey]);
    $override = $overrideStmt->fetchColumn();
    if ($override !== false) {
        return (int) $override === 1;
    }

    $role = strtolower((string) ($userRow['role'] ?? ''));
    if ($role === 'admin') {
        return true;
    }

    $membershipStmt = $db->prepare(
        "SELECT 1 FROM `stavo_group_members` WHERE `group_id` = :group_id AND `user_id` = :user_id LIMIT 1"
    );
    $membershipStmt->execute([':group_id' => $groupId, ':user_id' => $userId]);
    if (!$membershipStmt->fetchColumn()) {
        return false;
    }

    $groupPermissionStmt = $db->prepare(
        "SELECT `allowed` FROM `stavo_group_permissions` WHERE `group_id` = :group_id AND `perm_key` = :pk LIMIT 1"
    );
    $groupPermissionStmt->execute([':group_id' => $groupId, ':pk' => $permKey]);
    $groupPermission = $groupPermissionStmt->fetchColumn();
    if ($groupPermission !== false) {
        return (int) $groupPermission === 1;
    }

    $rolePermissionStmt = $db->prepare(
        "SELECT 1 FROM `stavo_role_permissions` WHERE `role` = :role AND `perm_key` = :pk LIMIT 1"
    );
    $rolePermissionStmt->execute([':role' => $role, ':pk' => $permKey]);
    return (bool) $rolePermissionStmt->fetchColumn();
}

function stavoWriteAuditLog(
    PDO $db,
    string $actorUser,
    string $actionKey,
    string $targetType = '',
    string $targetId = '',
    string $details = ''
): void {
    $stmt = $db->prepare(
        "INSERT INTO `stavo_audit_logs` (`actor_user`, `action_key`, `target_type`, `target_id`, `details`)
         VALUES (:act, :key, :ttype, :tid, :det)"
    );
    $stmt->execute([
        ':act' => strtolower(trim($actorUser)),
        ':key' => $actionKey,
        ':ttype' => $targetType,
        ':tid' => $targetId,
        ':det' => mb_substr($details, 0, 250),
    ]);
}

function stavoNormalizeToken(string $val): string
{
    $s = mb_strtolower(trim($val), 'UTF-8');
    $s = str_replace(['ä', 'ö', 'ü', 'ß'], ['ae', 'oe', 'ue', 'ss'], $s);
    $s = preg_replace('/[^\p{L}\p{N}]+/u', ' ', $s) ?? $s;
    return trim(preg_replace('/\s+/', ' ', $s) ?? $s);
}

function stavoResolveStudentMentions(array $rawTokens, array $students): array
{
    $normStudents = [];
    foreach ($students as $st) {
        $id = (string) ($st['id'] ?? '');
        $fn = trim((string) ($st['first_name'] ?? ''));
        $ln = trim((string) ($st['last_name'] ?? ''));
        $dn = trim((string) ($st['display_name'] ?? ''));
        if ($fn === '' && $ln === '' && $dn !== '') {
            $parts = preg_split('/\s+/', $dn, 2) ?: [$dn];
            $fn = trim($parts[0] ?? '');
            $ln = trim($parts[1] ?? '');
        }
        $fullDisplay = trim($fn . ' ' . $ln) ?: $dn;
        $nFirst = stavoNormalizeToken($fn);
        $nLast = stavoNormalizeToken($ln);
        $nFull = stavoNormalizeToken($fullDisplay);
        $firstInitial = $nFirst !== '' ? mb_substr($nFirst, 0, 1, 'UTF-8') : '';
        $lastInitial = $nLast !== '' ? mb_substr($nLast, 0, 1, 'UTF-8') : '';

        $normStudents[] = [
            'id' => $id,
            'first_name' => $fn,
            'last_name' => $ln,
            'display_name' => $fullDisplay,
            'class_label' => trim((string) ($st['class_label'] ?? '')),
            'n_first' => $nFirst,
            'n_last' => $nLast,
            'n_full' => $nFull,
            'n_first_last_init' => ($nFirst !== '' && $lastInitial !== '') ? ($nFirst . ' ' . $lastInitial) : '',
            'n_last_first_init' => ($nLast !== '' && $firstInitial !== '') ? ($nLast . ' ' . $firstInitial) : '',
            'n_first_init_last' => ($firstInitial !== '' && $nLast !== '') ? ($firstInitial . ' ' . $nLast) : '',
        ];
    }

    $resolvedIds = [];
    $matchedLabels = [];
    $ambiguousGroups = [];

    foreach ($rawTokens as $raw) {
        $qOrig = trim((string) $raw);
        if ($qOrig === '') {
            continue;
        }
        $q = stavoNormalizeToken($qOrig);
        if ($q === '') {
            continue;
        }

        $exactFull = array_values(array_filter(
            $normStudents,
            static fn(array $s): bool => $s['n_full'] !== '' && $s['n_full'] === $q
        ));
        if (count($exactFull) === 1) {
            $sid = $exactFull[0]['id'];
            $resolvedIds[$sid] = $sid;
            $matchedLabels[$sid] = $exactFull[0]['display_name'];
            continue;
        }
        if (count($exactFull) > 1) {
            $ambiguousGroups[] = ['query' => $qOrig, 'candidates' => $exactFull];
            continue;
        }

        $parts = explode(' ', $q);
        if (count($parts) === 2) {
            [$p0, $p1] = $parts;
            $initMatches = array_values(array_filter(
                $normStudents,
                static function (array $s) use ($q, $p0, $p1): bool {
                    if ($s['n_first_last_init'] === $q || $s['n_last_first_init'] === $q || $s['n_first_init_last'] === $q) {
                        return true;
                    }
                    if ($s['n_first'] === $p0 && $s['n_last'] !== '' && str_starts_with($s['n_last'], $p1)) {
                        return true;
                    }
                    if ($s['n_last'] === $p0 && $s['n_first'] !== '' && str_starts_with($s['n_first'], $p1)) {
                        return true;
                    }
                    return false;
                }
            ));
            if (count($initMatches) === 1) {
                $sid = $initMatches[0]['id'];
                $resolvedIds[$sid] = $sid;
                $matchedLabels[$sid] = $initMatches[0]['display_name'];
                continue;
            }
            if (count($initMatches) > 1) {
                $ambiguousGroups[] = ['query' => $qOrig, 'candidates' => $initMatches];
                continue;
            }
        }

        if (count($parts) === 1) {
            $singleMatches = array_values(array_filter(
                $normStudents,
                static fn(array $s): bool => ($s['n_first'] !== '' && $s['n_first'] === $q)
                    || ($s['n_last'] !== '' && $s['n_last'] === $q)
            ));
            if (count($singleMatches) === 1) {
                $sid = $singleMatches[0]['id'];
                $resolvedIds[$sid] = $sid;
                $matchedLabels[$sid] = $singleMatches[0]['display_name'];
                continue;
            }
            if (count($singleMatches) > 1) {
                $ambiguousGroups[] = ['query' => $qOrig, 'candidates' => $singleMatches];
                continue;
            }
        }

        $matchedLabels['free_' . md5($q)] = $qOrig;
    }

    return [
        'resolved_student_ids' => array_values($resolvedIds),
        'matched_labels' => array_values($matchedLabels),
        'ambiguous_groups' => $ambiguousGroups,
    ];
}

function ensureStavoSchema(): void
{
    static $initialized = false;
    if ($initialized) {
        return;
    }

    $db = stavoDb();
    $initialized = true;

    runStavoMigrations($db);

    $defaultAnnouncement = [
        'enabled' => false,
        'level' => 'info',
        'title' => '',
        'text' => '',
        'cta_label' => '',
        'cta_url' => '',
    ];
    $defaultEvents = [];

    if (is_file(STAVO_LEGACY_CONTENT_FILE)) {
        $rawJson = @file_get_contents(STAVO_LEGACY_CONTENT_FILE);
        if (is_string($rawJson) && $rawJson !== '') {
            $decoded = json_decode($rawJson, true);
            if (is_array($decoded)) {
                if (isset($decoded['announcement']) && is_array($decoded['announcement'])) {
                    $defaultAnnouncement = array_merge($defaultAnnouncement, $decoded['announcement']);
                }
                if (isset($decoded['events']) && is_array($decoded['events'])) {
                    $defaultEvents = $decoded['events'];
                }
            }
        }
    }

    $metaCount = (int) $db->query("SELECT COUNT(*) FROM `stavo_meta` WHERE `meta_key` NOT IN ('schema_version', 'app_version')")->fetchColumn();
    if ($metaCount === 0) {
        $defaultsMeta = [
            'announcement' => json_encode($defaultAnnouncement, JSON_UNESCAPED_UNICODE),
            'display_config' => json_encode([
                'layout' => 'split',
                'audience' => 'all',
                'auto_rotate' => true,
                'ticker_enabled' => true,
                'ticker_speed' => 24,
            ], JSON_UNESCAPED_UNICODE),
            'settings' => json_encode([
                'site_title' => 'STAVO',
                'school_line' => 'Schulname im Team-Studio eintragen',
                'school_address' => '',
                'school_region' => '',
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
            ], JSON_UNESCAPED_UNICODE),
        ];
        $stmt = $db->prepare("INSERT IGNORE INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES (:k, :v)");
        foreach ($defaultsMeta as $k => $v) {
            $stmt->execute([':k' => $k, ':v' => $v]);
        }
    } else {
        $db->prepare(
            "INSERT IGNORE INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('display_config', :v)"
        )->execute([
            ':v' => json_encode([
                'layout' => 'split',
                'audience' => 'all',
                'auto_rotate' => true,
                'ticker_enabled' => true,
                'ticker_speed' => 24,
            ], JSON_UNESCAPED_UNICODE),
        ]);
    }

    stavoSyncAppVersion($db, STAVO_APP_VERSION);

    $eventCount = (int) $db->query("SELECT COUNT(*) FROM `stavo_events`")->fetchColumn();
    if ($eventCount === 0 && !empty($defaultEvents)) {
        $evStmt = $db->prepare(
            "INSERT IGNORE INTO `stavo_events` (`id`, `title`, `event_date`, `start_time`, `end_time`, `location`, `category`, `description`)
             VALUES (:id, :title, :ev_date, :st, :et, :loc, :cat, :desc)"
        );
        foreach ($defaultEvents as $idx => $ev) {
            if (!is_array($ev) || empty($ev['title']) || empty($ev['event_date'])) {
                continue;
            }
            $evStmt->execute([
                ':id' => (string) ($ev['id'] ?? ('ev_mig_' . ($idx + 1))),
                ':title' => (string) $ev['title'],
                ':ev_date' => (string) $ev['event_date'],
                ':st' => (string) ($ev['start_time'] ?? ''),
                ':et' => (string) ($ev['end_time'] ?? ''),
                ':loc' => (string) ($ev['location'] ?? ''),
                ':cat' => (string) ($ev['category'] ?? 'Offener Treff'),
                ':desc' => (string) ($ev['description'] ?? ''),
            ]);
        }
    }

    $blockCount = (int) $db->query("SELECT COUNT(*) FROM `stavo_blocks`")->fetchColumn();
    if ($blockCount === 0) {
        $stmt = $db->prepare(
            "INSERT INTO `stavo_blocks` (`id`, `sort_order`, `block_type`, `title`, `subtitle`, `body`, `items_json`, `visible`)
             VALUES (:id, :ord, :type, :title, :sub, :body, :items, :vis)"
        );
        $stmt->execute([
            ':id' => 'blk_welcome',
            ':ord' => 1,
            ':type' => 'text',
            ':title' => 'Willkommen bei STAVO',
            ':sub' => 'Informationen rund um den Schulalltag',
            ':body' => "Hier bündelt die Schule aktuelle Informationen, Termine und digitale Angebote.\nSeitentitel, Inhalte und schulische Angaben lassen sich standortbezogen konfigurieren.",
            ':items' => '[]',
            ':vis' => 1,
        ]);
        $stmt->execute([
            ':id' => 'blk_offers',
            ':ord' => 2,
            ':type' => 'cards',
            ':title' => 'Bereiche in STAVO',
            ':sub' => 'Informationen und Werkzeuge für den Schulalltag',
            ':body' => '',
            ':items' => json_encode([
                ['title' => 'Stunden- und Vertretungsplan', 'meta' => 'Schulweit', 'text' => 'Klassenstundenpläne und datumsbezogene Vertretungen an einer Stelle.'],
                ['title' => 'Kommunikation & Hilfe', 'meta' => 'Interne Werkzeuge', 'text' => 'Nachrichten, Dateien, Ressourcen und Aufgaben für berechtigte Nutzer.'],
            ], JSON_UNESCAPED_UNICODE),
            ':vis' => 1,
        ]);
    }

    stavoApplySchoolTimezone($db);
}

function stavoIsSetupEntryPoint(string $scriptName): bool
{
    return in_array(basename($scriptName), ['index.php', 'admin.php'], true);
}

function stavoRedirectToSetupEntryPoint(): void
{
    header('Location: index.php', true, 303);
}

function ensureStavoConfiguredOrRenderSetup(): bool
{
    stavoSendSecurityHeaders();
    try {
        $cfg = stavoLoadConfig();
    } catch (Throwable $e) {
        error_log('STAVO-Konfiguration konnte nicht geladen werden: ' . $e->getMessage());
        renderStavoUnavailablePage(
            'Die gespeicherte Konfiguration konnte nicht gelesen werden. Bitte wende dich an die Administration.'
        );
        return false;
    }

    $setupAction = ($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST'
        && ($_POST['setup_action'] ?? '') === 'init_stavo';
    if ($setupAction && !stavoIsSetupEntryPoint((string) ($_SERVER['SCRIPT_NAME'] ?? ''))) {
        stavoRedirectToSetupEntryPoint();
        return false;
    }
    $bootstrapDb = null;
    if ($setupAction) {
        stavoStartSession();
        if (!stavoVerifySetupCsrfToken()) {
            http_response_code(400);
            header('Cache-Control: no-store');
            echo 'Sicherheitstoken ungültig. Bitte Einrichtung neu laden.';
            return false;
        }

        if ($cfg !== null) {
            try {
                ensureStavoSchema();
                $bootstrapDb = stavoDb();
                $configuredUsers = (int) $bootstrapDb->query("SELECT COUNT(*) FROM `stavo_users`")->fetchColumn();
                if ($configuredUsers > 0) {
                    $setupAction = false;
                }
            } catch (Throwable $e) {
                error_log('STAVO-Ersteinrichtung konnte den konfigurierten Datenbankstatus nicht prüfen: ' . $e->getMessage());
                renderStavoUnavailablePage(
                    'Die Datenbank konnte für die Ersteinrichtung nicht geprüft werden. Die gespeicherte Einrichtung wurde nicht verändert.'
                );
                return false;
            }
        }
    }

    if ($setupAction) {
        $onlyAdminStep = $cfg !== null;
        $host = $onlyAdminStep ? (string) $cfg['host'] : trim((string) ($_POST['db_host'] ?? '127.0.0.1'));
        $rawName = $onlyAdminStep ? (string) $cfg['name'] : trim((string) ($_POST['db_name'] ?? 'stavo'));
        $name = $onlyAdminStep
            ? $rawName
            : (preg_replace('/[^a-zA-Z0-9_]/', '', $rawName) ?: 'stavo');
        $user = $onlyAdminStep ? (string) $cfg['user'] : trim((string) ($_POST['db_user'] ?? 'stavo'));
        $pass = $onlyAdminStep ? (string) ($cfg['pass'] ?? '') : (string) ($_POST['db_pass'] ?? '');
        $adminUser = strtolower(trim((string) ($_POST['admin_user'] ?? '')));
        $adminPass = (string) ($_POST['admin_pass'] ?? '');
        $schoolRegion = $_POST['school_region'] ?? '';
        $schoolCountry = $_POST['school_country'] ?? 'DE';
        $schoolTimezone = $_POST['school_timezone'] ?? '';

        $setupErrors = [];
        if (!is_string($schoolCountry) || !array_key_exists($schoolCountry, stavoCountryOptions())) {
            $setupErrors[] = 'Bitte ein gültiges Land auswählen.';
            $schoolCountry = 'DE';
        }
        if (!is_string($schoolRegion) || !array_key_exists($schoolRegion, stavoSchoolRegionOptions($schoolCountry))) {
            $setupErrors[] = 'Bitte eine gültige Region für das ausgewählte Land auswählen.';
            $schoolRegion = '';
        }
        if (!is_string($schoolTimezone) || !array_key_exists($schoolTimezone, stavoTimezoneOptions())) {
            $setupErrors[] = 'Bitte eine gültige IANA-Zeitzone auswählen.';
            $schoolTimezone = stavoDefaultTimezoneForCountry($schoolCountry);
        }
        if (!$onlyAdminStep && ($host === '' || $name === '' || $user === '')) {
            $setupErrors[] = 'Bitte Host, Datenbankname und Benutzername angeben.';
        }
        if ($adminUser === '' || mb_strlen($adminPass, 'UTF-8') < 8) {
            $setupErrors[] = 'Für den ersten Admin-Account bitte einen Benutzernamen und ein Passwort mit mindestens 8 Zeichen angeben.';
        }

        if (empty($setupErrors)) {
            try {
                $candidate = [
                    'host' => $host,
                    'name' => $name,
                    'user' => $user,
                    'pass' => $pass,
                ];

                if (!$onlyAdminStep) {
                    $dbConnectError = null;
                    try {
                        $candidateDb = stavoCreatePdo($candidate, true);
                    } catch (PDOException $ex) {
                        $dbConnectError = $ex->getMessage();
                        try {
                            $serverPdo = stavoCreatePdo($candidate, false);
                            $quotedDb = '`' . str_replace('`', '``', $name) . '`';
                            $serverPdo->exec(
                                "CREATE DATABASE IF NOT EXISTS " . $quotedDb . " CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci"
                            );
                            $candidateDb = stavoCreatePdo($candidate, true);
                            $dbConnectError = null;
                        } catch (PDOException $ex2) {
                            $dbConnectError = $ex2->getMessage();
                        }
                    }

                    if ($dbConnectError !== null) {
                        throw new RuntimeException('Datenbankverbindung fehlgeschlagen: ' . $dbConnectError);
                    }

                    $usersTableStmt = $candidateDb->prepare(
                        "SELECT COUNT(*) FROM information_schema.tables
                         WHERE table_schema = DATABASE() AND table_name = 'stavo_users'"
                    );
                    $usersTableStmt->execute();
                    if ((int) $usersTableStmt->fetchColumn() > 0) {
                        $existingUsers = (int) $candidateDb->query("SELECT COUNT(*) FROM `stavo_users`")->fetchColumn();
                        if ($existingUsers > 0) {
                            $setupErrors[] = 'Die ausgewählte Datenbank enthält bereits STAVO-Konten. Die Einrichtung wurde nicht übernommen; verwende die bestehende Konfiguration oder melde dich regulär an.';
                        }
                    }
                }

                if (empty($setupErrors)) {
                    if (!$onlyAdminStep) {
                        stavoSaveConfig($candidate);
                    }
                    ensureStavoSchema();

                    $db = $onlyAdminStep ? $bootstrapDb : stavoDb();
                    $settingsStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
                    $settingsStmt->execute();
                    $rawSettings = $settingsStmt->fetchColumn();
                    $schoolSettings = is_string($rawSettings) ? json_decode($rawSettings, true) : [];
                    if (!is_array($schoolSettings)) {
                        $schoolSettings = [];
                    }
                    $schoolSettings['school_region'] = $schoolRegion;
                    $schoolSettings['school_country'] = $schoolCountry;
                    $schoolSettings['school_timezone'] = $schoolTimezone;
                    $schoolSettings['school_locale'] = stavoLocaleForCountry($schoolCountry);
                    $saveSettingsStmt = $db->prepare(
                        "INSERT INTO `stavo_meta` (`meta_key`, `meta_value`) VALUES ('settings', :value)
                         ON DUPLICATE KEY UPDATE `meta_value` = VALUES(`meta_value`)"
                    );
                    $saveSettingsStmt->execute([
                        ':value' => json_encode($schoolSettings, JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE),
                    ]);
                    stavoApplySchoolTimezone($db);
                    $existingUsers = (int) $db->query("SELECT COUNT(*) FROM `stavo_users`")->fetchColumn();
                    if ($existingUsers === 0) {
                        $ins = $db->prepare(
                            "INSERT INTO `stavo_users` (`username`, `password_hash`, `role`, `active`)
                             VALUES (:u, :h, 'admin', 1)"
                        );
                        $ins->execute([
                            ':u' => $adminUser,
                            ':h' => password_hash($adminPass, PASSWORD_DEFAULT),
                        ]);
                        stavoWriteAuditLog($db, $adminUser, 'setup.init_admin', 'user', $adminUser, 'Initialer Admin-Account angelegt');
                    } else {
                        $setupErrors[] = 'Ein anderes Setup hat bereits einen Team-Account angelegt. Bitte melde dich regulär an.';
                    }
                }

                if (empty($setupErrors)) {
                    if (session_status() === PHP_SESSION_ACTIVE) {
                        $setupAdmin = strtolower(trim($adminUser));
                        session_regenerate_id(true);
                        $_SESSION['stavo_db_user'] = $setupAdmin;
                        stavoMarkAuthenticatedSession();
                        stavoSyncSessionPasswordGeneration($db, $setupAdmin);
                        stavoWriteAuditLog($db, $setupAdmin, 'auth.login', 'session', $setupAdmin, 'Erster Admin-Login ohne verpflichtende MFA');
                        header('Location: admin.php', true, 303);
                        exit;
                    }
                    $target = (basename((string) ($_SERVER['PHP_SELF'] ?? '')) === 'admin.php') ? 'admin.php' : 'index.php';
                    header('Location: ' . $target);
                    exit;
                }
            } catch (Throwable $e) {
                $setupErrors[] = stavoSetupFailureMessage($e);
            }
        }

        renderStavoSetupPage(
            $setupErrors,
            $host,
            $name,
            $user,
            $adminUser,
            $onlyAdminStep,
            $schoolRegion,
            $schoolCountry,
            $schoolTimezone
        );
        return false;
    }

    if ($cfg === null) {
        if (is_file(STAVO_CONFIG_FILE)) {
            error_log('STAVO-Konfigurationsdatei ist vorhanden, aber ungültig oder nicht lesbar.');
            if (basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) === 'api_sync.php') {
                http_response_code(503);
                return false;
            }
            renderStavoUnavailablePage(
                'Die gespeicherte Datenbankkonfiguration ist ungültig oder nicht lesbar. Die Einrichtung wurde nicht zurückgesetzt.'
            );
            return false;
        }
        $scriptName = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
        if (basename($scriptName) === 'api_sync.php') {
            http_response_code(503);
            return false;
        }
        if (!stavoIsSetupEntryPoint($scriptName)) {
            stavoRedirectToSetupEntryPoint();
            return false;
        }
        renderStavoSetupPage([], '127.0.0.1', 'stavo', 'stavo', 'admin');
        return false;
    }

    try {
        ensureStavoSchema();
        $db = stavoDb();
        $userCount = (int) $db->query("SELECT COUNT(*) FROM `stavo_users`")->fetchColumn();
        if ($userCount === 0) {
            stavoStartSession();
            $scriptName = (string) ($_SERVER['SCRIPT_NAME'] ?? '');
            if (basename($scriptName) === 'api_sync.php') {
                http_response_code(503);
                return false;
            }
            if (!stavoIsSetupEntryPoint($scriptName)) {
                stavoRedirectToSetupEntryPoint();
                return false;
            }
            $regionStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
            $regionStmt->execute();
            $settingsRaw = $regionStmt->fetchColumn();
            $savedSettings = is_string($settingsRaw) ? json_decode($settingsRaw, true) : [];
            $schoolRegion = is_array($savedSettings) && is_string($savedSettings['school_region'] ?? null)
                ? (string) $savedSettings['school_region']
                : '';
            $schoolCountry = is_array($savedSettings) && is_string($savedSettings['school_country'] ?? null)
                ? (string) $savedSettings['school_country']
                : 'DE';
            $schoolTimezone = is_array($savedSettings) && is_string($savedSettings['school_timezone'] ?? null)
                ? (string) $savedSettings['school_timezone']
                : stavoDefaultTimezoneForCountry($schoolCountry);
            renderStavoSetupPage(
                ['Datenbank ist bereit – bitte jetzt den ersten Team-Account anlegen.'],
                $cfg['host'],
                $cfg['name'],
                $cfg['user'],
                'admin',
                true,
                $schoolRegion,
                $schoolCountry,
                $schoolTimezone
            );
            return false;
        }
    } catch (Throwable $e) {
        error_log('STAVO-Datenbankprüfung fehlgeschlagen: ' . $e->getMessage());
        if (basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) === 'api_sync.php') {
            http_response_code(503);
            return false;
        }
        renderStavoUnavailablePage(
            'Die Verbindung zur Datenbank oder die Prüfung der Datenbankstruktur ist vorübergehend fehlgeschlagen. '
            . 'Die gespeicherte Einrichtung wurde nicht verändert. Bitte versuche es erneut oder wende dich an die Administration.'
        );
        return false;
    }

    $systemStarted = stavoSystemStarted($db);
    if (!$systemStarted && !stavoSystemControlRequestAllowed($db)) {
        $file = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
        if ($file === 'api_sync.php') {
            http_response_code(423);
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            echo json_encode([
                'ok' => false,
                'system_stopped' => true,
                'message' => 'STAVO wurde not-abgeschaltet.',
            ], JSON_UNESCAPED_UNICODE);
        } else {
            renderStavoSystemShutdownPage();
        }
        return false;
    }

    $requestFile = basename((string) ($_SERVER['SCRIPT_NAME'] ?? ''));
    $adminPowerControl = !$systemStarted
        && $requestFile === 'admin.php'
        && stavoCurrentSessionIsAdministrator($db);
    $onboardingContext = stavoOnboardingContextForRequest($requestFile);
    if ($onboardingContext === null) {
        foreach (['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user', 'stavo_sp_user'] as $candidateContext) {
            if (is_string($_SESSION[$candidateContext] ?? null) && trim($_SESSION[$candidateContext]) !== '') {
                $onboardingContext = $candidateContext;
                break;
            }
        }
    }
    if (
        !$adminPowerControl
        &&
        !in_array($requestFile, ['onboarding.php', 'handbook.php', 'mfa.php'], true)
        && stavoOnboardingRequiredForSession($db, $onboardingContext)
    ) {
        if ($requestFile === 'api_sync.php') {
            http_response_code(428);
            header('Content-Type: application/json; charset=utf-8');
            header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
            echo json_encode([
                'ok' => false,
                'onboarding_required' => true,
                'message' => 'Bitte schließe zuerst die STAVO-Einführung ab.',
            ], JSON_UNESCAPED_UNICODE);
        } else {
            $onboardingTarget = 'onboarding.php';
            if ($onboardingContext !== null) {
                $onboardingTarget .= '?context=' . rawurlencode($onboardingContext);
            }
            header('Location: ' . $onboardingTarget, true, 303);
        }
        return false;
    }

    if (basename((string) ($_SERVER['SCRIPT_NAME'] ?? '')) !== 'api_sync.php') {
        $moduleKey = stavoRequestModule();
        $modules = stavoGetModuleSettings(stavoDb());
        if ($moduleKey !== null && empty($modules[$moduleKey])) {
            $catalog = stavoModuleCatalog();
            renderStavoModuleDisabledPage((string) $catalog[$moduleKey]['label']);
            return false;
        }
    }

    return true;
}

function renderStavoUnavailablePage(string $message): void
{
    http_response_code(503);
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    $esc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    ?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO – vorübergehend nicht verfügbar</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>.setup-wrap { max-width: 560px; margin: 48px auto; }</style>
</head>
<body>
<main class="container setup-wrap">
  <div class="surface">
    <span class="tag">Vorübergehend nicht verfügbar</span>
    <h1 style="margin:10px 0 6px; color:var(--stavo-plum); font-size:1.5rem;">STAVO konnte gerade nicht gestartet werden</h1>
    <p style="margin:0 0 18px; color:var(--stavo-muted); font-size:0.94rem;"><?= $esc($message) ?></p>
    <a class="btn" href="" style="justify-content:center; background:var(--stavo-wine); color:#fff;">Erneut versuchen</a>
  </div>
</main>
</body>
</html>
    <?php
}

function renderStavoSetupPage(
    array $errors,
    string $host,
    string $name,
    string $user,
    string $adminUser,
    bool $onlyAdminStep = false,
    string $schoolRegion = '',
    string $schoolCountry = 'DE',
    string $schoolTimezone = ''
): void {
    stavoStartSession();
    http_response_code(200);
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('Expires: 0');
    $esc = static fn(string $v): string => htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
    if (!array_key_exists($schoolCountry, stavoCountryOptions())) {
        $schoolCountry = 'DE';
    }
    if ($schoolTimezone === '' || !array_key_exists($schoolTimezone, stavoTimezoneOptions())) {
        $schoolTimezone = stavoDefaultTimezoneForCountry($schoolCountry);
    }
    ?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO v<?= $esc(STAVO_APP_VERSION) ?> – Automatische Ersteinrichtung</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    .setup-wrap { max-width: 700px; margin: 36px auto; }
    .setup-guide-steps { display:grid; grid-template-columns:repeat(auto-fit,minmax(170px,1fr)); gap:10px; padding:0; list-style:none; margin:20px 0; }
    .setup-guide-steps li { padding:12px; border:1px solid var(--stavo-line); border-radius:12px; background:rgba(255,255,255,.72); }
    .setup-guide-steps strong, .setup-guide-steps span { display:block; }
    .setup-guide-steps span { color:var(--stavo-muted); font-size:.86rem; margin-top:4px; }
    .setup-section { border-top:1px solid var(--stavo-line); padding-top:14px; margin-top:16px; }
    .setup-section h2 { margin:0 0 6px; color:var(--stavo-plum); font-size:1.08rem; }
    .setup-field { min-width: 0; margin-bottom: 14px; }
    .setup-field label { display: block; color: var(--stavo-ink); font-weight: 650; font-size: 0.9rem; margin-bottom: 6px; }
    .setup-err {
      background: #fdecec; color: #8c1c23; border: 1px solid #f5c2c7;
      padding: 12px 14px; border-radius: 12px; margin-bottom: 16px; font-weight: 600;
    }
  </style>
</head>
<body>
<main class="container setup-wrap">
  <div class="surface">
    <span class="tag">Erststart · v<?= $esc(STAVO_APP_VERSION) ?></span>
    <h1 style="margin:10px 0 6px; color:var(--stavo-plum); font-size:1.5rem;">STAVO Schritt für Schritt einrichten</h1>
    <p style="margin:0 0 18px; color:var(--stavo-muted); font-size:0.94rem;">
      Folge den drei Schritten. Nach dem Speichern prüft STAVO die Verbindung, richtet Tabellen und Startinhalte ein und meldet das erste Admin-Konto ohne verpflichtende MFA an.
    </p>

    <ol class="setup-guide-steps" aria-label="Schritte der Ersteinrichtung">
      <li><strong>1. Server und Datenbank</strong><span><?= $onlyAdminStep ? 'Der gespeicherte Datenbankzugang wird wiederverwendet.' : 'Datenbankverbindung und dedizierten Nutzer angeben.' ?></span></li>
      <li><strong>2. Schulstandort</strong><span>Land, Region und lokale Zeitzone auswählen.</span></li>
      <li><strong>3. Admin-Konto</strong><span>Erstes Konto erstellen und Einführung starten; MFA ist freiwillig.</span></li>
    </ol>

    <?php foreach ($errors as $err): ?>
      <div class="setup-err"><?= $esc($err) ?></div>
    <?php endforeach; ?>

    <form method="post">
      <input type="hidden" name="csrf_token" value="<?= $esc(stavoSetupCsrfToken()) ?>">
      <input type="hidden" name="setup_action" value="init_stavo">

      <section class="setup-section" aria-labelledby="setup-database-heading">
        <h2 id="setup-database-heading">Schritt 1 · Server und Datenbank</h2>
      <?php if (!$onlyAdminStep): ?>
        <p style="color:var(--stavo-muted);">Verwende einen dedizierten Datenbanknutzer, der nur Zugriff auf die STAVO-Datenbank hat. STAVO kann keine Serverkonten oder Datenbanknutzer mit Root-Rechten anlegen.</p>
        <div class="setup-field">
          <label for="db_host">Datenbank-Host</label>
          <input id="db_host" name="db_host" type="text" required value="<?= $esc($host) ?>">
        </div>
        <div class="setup-field">
          <label for="db_name">Datenbankname</label>
          <input id="db_name" name="db_name" type="text" required value="<?= $esc($name) ?>">
        </div>
        <div class="setup-field">
          <label for="db_user">Datenbank-Benutzer</label>
          <input id="db_user" name="db_user" type="text" required value="<?= $esc($user) ?>">
        </div>
        <div class="setup-field">
          <label for="db_pass">Datenbank-Passwort</label>
          <input id="db_pass" name="db_pass" type="password" autocomplete="new-password">
          <small>Bei „Access denied“ Host, Datenbanknutzer, Passwort und Datenbankrechte prüfen. Bei Container-Hosting ist der Datenbank-Host oft der Dienstname statt „localhost“; STAVO kann keine Datenbankkonten oder Serverrechte anlegen.</small>
        </div>
      <?php else: ?>
        <p role="status" style="color:var(--stavo-muted);">Die Datenbankverbindung ist bereits konfiguriert. STAVO verwendet die geschützten Zugangsdaten der Serverkonfiguration; sie werden hier weder angezeigt noch erneut abgefragt. Beim empfohlenen Docker-Erststart erstellt der Starter Datenbank, Nutzer und zufällige Geheimnisse automatisch.</p>
      <?php endif; ?>
      </section>

      <section class="setup-section" aria-labelledby="setup-school-heading">
      <h2 id="setup-school-heading">Schritt 2 · Schulstandort und Zeitzone</h2>
      <div class="setup-field">
        <label for="school_country">Land der Schule</label>
        <select id="school_country" name="school_country" required
                data-region-options="<?= $esc(stavoSchoolRegionOptionsJson()) ?>">
          <?php foreach (stavoCountryOptions() as $countryCode => $countryLabel): ?>
            <option value="<?= $esc($countryCode) ?>" <?= $schoolCountry === $countryCode ? 'selected' : '' ?>><?= $esc($countryLabel) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <div class="setup-field">
        <label for="school_timezone">Zeitzone</label>
        <select id="school_timezone" name="school_timezone" required>
          <?php foreach (stavoTimezoneOptions() as $timezoneCode => $timezoneLabel): ?>
            <option value="<?= $esc($timezoneCode) ?>" <?= $schoolTimezone === $timezoneCode ? 'selected' : '' ?>><?= $esc($timezoneLabel) ?></option>
          <?php endforeach; ?>
        </select>
        <small>Datum und Uhrzeit werden automatisch an diese Zeitzone angepasst. Die Browser-Zeitzone wird im laufenden Betrieb zusätzlich verwendet.</small>
      </div>
      <div class="setup-field">
        <label for="school_region"><?= $esc(stavoSchoolRegionFieldLabel($schoolCountry)) ?></label>
        <select id="school_region" name="school_region" required>
          <option value="">Bitte auswählen</option>
          <?php foreach (stavoSchoolRegionOptions($schoolCountry) as $regionCode => $regionLabel): ?>
            <option value="<?= $esc($regionCode) ?>" <?= $schoolRegion === $regionCode ? 'selected' : '' ?>><?= $esc($regionLabel) ?></option>
          <?php endforeach; ?>
        </select>
        <small>Die Schulnotfallpläne müssen danach von der Schule geprüft und freigegeben werden.</small>
      </div>
      <p style="color:var(--stavo-muted);">Diese Auswahl steuert regionale Angaben und die angezeigte Uhrzeit. Prüfe sie sorgfältig; die Angaben können später im Team-Studio angepasst werden.</p>
      </section>

      <section class="setup-section" aria-labelledby="setup-admin-heading">
      <h2 id="setup-admin-heading">Schritt 3 · Erstes Admin-Konto</h2>
      <p style="color:var(--stavo-muted);">Nutze einen eindeutigen Benutzernamen und ein langes, nur hier verwendetes Passwort. Dieses Konto erhält die Admin-Rolle. MFA kannst du nach der Anmeldung freiwillig im Profil einrichten.</p>
      <div class="setup-field">
        <label for="admin_user">Erster Team-Benutzername</label>
        <input id="admin_user" name="admin_user" type="text" required value="<?= $esc($adminUser) ?>">
      </div>
      <div class="setup-field">
        <label for="admin_pass">Erstes Team-Passwort (mind. 8 Zeichen)</label>
        <input id="admin_pass" name="admin_pass" type="password" required minlength="8" autocomplete="new-password">
      </div>

      <button class="btn" style="width:100%; justify-content:center; background:var(--stavo-wine); color:#fff;" type="submit">
        Einrichtung speichern und fortfahren
      </button>
      </section>
    </form>
    <details style="margin-top:16px;">
      <summary>Was passiert nach dem Speichern?</summary>
      <ol>
        <li>STAVO legt Schema und Startinhalte an und erstellt das erste Admin-Konto.</li>
        <li>Wenn du MFA verwenden möchtest, richte sie nach der Anmeldung freiwillig im Profil ein und bewahre die einmaligen Wiederherstellungscodes sicher auf.</li>
        <li>Melde dich als Admin an und starte STAVO mit dem roten Startknopf.</li>
        <li>Nach dem Start durchläufst du die verpflichtende, rollenbezogene Einführung. Sie führt dich zu den nächsten Einrichtungsaufgaben und ins Handbuch.</li>
      </ol>
    </details>
  </div>
</main>
<script nonce="<?= stavoCspNonce() ?>" src="assets/localization.js" defer></script>
</body>
</html>
    <?php
}

function stavoSetupCsrfToken(): string
{
    if (session_status() !== PHP_SESSION_ACTIVE) {
        stavoStartSession();
    }
    if (!is_string($_SESSION['stavo_setup_csrf_token'] ?? null)) {
        $_SESSION['stavo_setup_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['stavo_setup_csrf_token'];
}

function stavoVerifySetupCsrfToken(): bool
{
    $expected = $_SESSION['stavo_setup_csrf_token'] ?? null;
    $provided = $_POST['csrf_token'] ?? null;
    return is_string($expected) && is_string($provided) && hash_equals($expected, $provided);
}

function verifyDbCredentials(string $username, string $password): bool
{
    ensureStavoSchema();
    $user = strtolower(trim($username));
    if ($user === '' || $password === '') {
        return false;
    }

    $db = stavoDb();
    if (stavoLoginIsRateLimited($db, $user)) {
        return false;
    }
    $stmt = $db->prepare(
        "SELECT `password_hash`, `active` FROM `stavo_users` WHERE LOWER(`username`) = :u LIMIT 1"
    );
    $stmt->execute([':u' => $user]);
    $row = $stmt->fetch();
    if (!$row || (int) ($row['active'] ?? 0) !== 1) {
        stavoRecordFailedLogin($db, $user, false);
        stavoLoginIsRateLimited($db, $user);
        return false;
    }
    $passwordHash = (string) $row['password_hash'];
    if (!password_verify($password, $passwordHash)) {
        stavoRecordFailedLogin($db, $user);
        stavoLoginIsRateLimited($db, $user);
        return false;
    }
    stavoClearLoginFailures($db, $user);
    if (password_needs_rehash($passwordHash, PASSWORD_DEFAULT)) {
        $newHash = password_hash($password, PASSWORD_DEFAULT);
        if (!is_string($newHash)) {
            throw new RuntimeException('Das Passwort konnte nicht mit dem aktuellen Verfahren aktualisiert werden.');
        }
        $rehashStmt = $db->prepare(
            "UPDATE `stavo_users` SET `password_hash` = :new_hash
             WHERE LOWER(`username`) = :u AND `password_hash` = :old_hash AND `active` = 1"
        );
        $rehashStmt->execute([
            ':new_hash' => $newHash,
            ':u' => $user,
            ':old_hash' => $passwordHash,
        ]);
    }
    return true;
}