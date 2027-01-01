<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
stavoStartSession();
header('Cache-Control: no-store, private');

if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

$contexts = [
    'stavo_db_user' => ['portal' => 'admin.php', 'label' => 'Team-Studio'],
    'stavo_teacher_user' => ['portal' => 'teachers.php', 'label' => 'Lehrer-Portal'],
    'stavo_hub_user' => ['portal' => 'stavo_hub.php', 'label' => 'Kommunikation & Hilfe'],
    'stavo_sp_user' => ['portal' => 'student_parent.php', 'label' => 'Schüler- & Elternbereich'],
];
$username = null;
$portal = 'index.php';
$requestedContext = $_GET['context'] ?? '';
if (is_string($requestedContext) && isset($contexts[$requestedContext]) && is_string($_SESSION[$requestedContext] ?? null)) {
    $username = strtolower(trim($_SESSION[$requestedContext]));
    $portal = $contexts[$requestedContext]['portal'];
} else {
    foreach ($contexts as $context => $details) {
        if (is_string($_SESSION[$context] ?? null) && trim($_SESSION[$context]) !== '') {
            $username = strtolower(trim($_SESSION[$context]));
            $portal = $details['portal'];
            break;
        }
    }
}
if ($username === null) {
    header('Location: index.php', true, 303);
    exit;
}

$db = stavoDb();
$accountStmt = $db->prepare(
    "SELECT `id`, `role` FROM `stavo_users`
     WHERE LOWER(`username`) = :username AND `active` = 1 LIMIT 1"
);
$accountStmt->execute([':username' => $username]);
$account = $accountStmt->fetch();
if (!is_array($account)) {
    header('Location: index.php', true, 303);
    exit;
}
$userId = (int) $account['id'];
$role = strtolower((string) $account['role']);
$roleLabel = match ($role) {
    'admin' => 'Administration',
    'teacher' => 'Lehrkraft',
    'student' => 'Schüler:in',
    'parent' => 'Elternkonto',
    default => 'Schulteam / eigene Personalrolle',
};

if (in_array($role, ['student', 'parent'], true)) {
    $portal = 'student_parent.php';
} elseif (stavoHasPermission($db, $username, 'teacher.portal.view')) {
    $portal = 'teachers.php';
} elseif (stavoHasPermission($db, $username, 'system.manage')) {
    $portal = 'admin.php';
} elseif (stavoHasPermission($db, $username, 'hub.resources.view')) {
    $portal = 'stavo_hub.php';
}

$steps = [
    [
        'title' => 'Orientierung: Startseite und Navigation',
        'intro' => 'Auf der Startseite findest du schulweite Informationen, Termine und – wenn von der Schule aktiviert – weitere öffentliche Bereiche.',
        'items' => [
            'Nutze die Navigation, um zwischen Startseite, Plan, Kommunikation & Hilfe und deinem freigegebenen Portal zu wechseln.',
            'Welche Bereiche sichtbar und nutzbar sind, hängt von der Konfiguration deiner Schule ab.',
            'Die STAVO-Kopfzeile führt zur Startseite; das Handbuch bleibt jederzeit erreichbar.',
        ],
    ],
    [
        'title' => 'Dein Konto bestimmt deine Möglichkeiten',
        'intro' => 'Gruppen und Berechtigungen legen fest, welche Daten und Aktionen dein Konto verwenden darf.',
        'items' => [
            'Melde dich nur mit deinem eigenen Konto an und teile weder Passwort noch Wiederherstellungscodes.',
            'Ein fehlender Menüpunkt bedeutet nicht unbedingt einen Fehler: Das Modul kann ausgeschaltet sein oder dein Konto besitzt dafür keine Berechtigung.',
            'Dein von der Schule vorgesehener Einstieg: ' . $roleLabel . ' (nach Abschluss dieser Einführung erreichbar).',
        ],
    ],
    [
        'title' => 'Schuldaten sicher behandeln',
        'intro' => 'In STAVO können personenbezogene und schulinterne Informationen verarbeitet werden. Greife nur auf Daten zu, die du für deine Aufgabe benötigst.',
        'items' => [
            'Nutze auf gemeinsam verwendeten Geräten keine gespeicherten Passwörter und melde dich nach der Arbeit ab.',
            'MFA kannst du freiwillig im Profil aktivieren. Wenn du sie einschaltest, brauchst du den zweiten Faktor bei späteren Anmeldungen.',
            'Lade personenbezogene Daten nicht in private Cloud-Dienste oder unfreigegebene Apps herunter.',
            'Melde verdächtige Vorgänge, verlorene Geräte oder versehentliche Offenlegungen sofort nach dem schulischen Meldeweg.',
            'Die PWA kann eine Offline-Infoseite zeigen; persönliche STAVO-Daten werden dadurch nicht offline verfügbar.',
        ],
    ],
    [
        'title' => 'Hilfe finden und richtig reagieren',
        'intro' => 'Das integrierte Handbuch erklärt die Bereiche, typische Abläufe und Grenzen der Plattform.',
        'items' => [
            '<a href="handbook.php">Handbuch öffnen</a> · Suche dort den Abschnitt passend zu deiner Aufgabe.',
            'Bei Zugriffs- oder Kontofragen wende dich an die STAVO-Administration deiner Schule.',
            'STAVO-Monitorhinweise und die Systemabschaltung sind keine Alarmierung von Einsatzkräften. Im echten Notfall gelten die offiziellen schulischen Abläufe und örtlichen Notrufwege.',
        ],
    ],
];

$roleSteps = match ($role) {
    'admin' => [
        [
            'title' => 'Administration: Standort und Grunddaten einrichten',
            'intro' => 'Die Auswahl von Land, Region und Zeitzone aus der Ersteinrichtung ist gespeichert. Vor dem regulären Schulbetrieb prüfst du die übrigen Angaben.',
            'items' => [
                'Öffne nach Abschluss der Einführung im Team-Studio „Design & Texte“ und trage Schulname, Kontaktstellen, Logos und die für deinen Standort freigegebenen rechtlichen Hinweise ein.',
                'Prüfe, ob Land, Region und Zeitzone zur Schule passen. Zeitangaben und regionale Notfallpläne hängen von diesen Werten ab.',
                '<a href="handbook.php#administration">Zum Handbuch: Betreiber- und Standorteinrichtung</a>.',
            ],
        ],
        [
            'title' => 'Administration: Konten, Gruppen und Rechte',
            'intro' => 'Richte zuerst die verantwortlichen Personen ein und vergib nur die Rechte, die ihre jeweilige Aufgabe benötigt.',
            'items' => [
                'Lege Teamkonten im Bereich „Konten“ an. MFA kann jedes Konto freiwillig im Profil einrichten; teile weder Passwörter noch Wiederherstellungscodes.',
                'Erstelle in „Gruppen & Zugriffsrechte“ passende Gruppen und eigene Personalrollen, zum Beispiel Sekretariat oder Hausmeister. Eine Rollenbezeichnung allein vergibt keine zusätzlichen Rechte.',
                'Verknüpfe Elternkonten ausschließlich mit geprüften Schülerprofilen und kontrolliere individuelle Freigaben.',
            ],
        ],
        [
            'title' => 'Administration: Funktionen und Schulbetrieb vorbereiten',
            'intro' => 'Aktiviere nur benötigte Module und fülle Bereiche schrittweise mit geprüften, notwendigen Angaben.',
            'items' => [
                'Unter „Backup & System“ schaltest du nur die für die Schule freigegebenen Module ein. Prüfe danach den direkten Seitenaufruf und die Rechte einer passenden Testrolle.',
                'Richte Klassen, zuständige Lehrkräfte, Stunden- und Vertretungspläne sowie veröffentlichte Kalender- und Startseiteninhalte ein. Verwende keine echten Schuldaten, bevor Datenschutz und Freigabe geklärt sind.',
                'Plane ein vollständiges Datenbank-Backup samt Wiederherstellungstest. Der STAVO-Export allein ist kein vollständiges Backup; der Healthcheck prüft keine fachliche Vollständigkeit.',
                '<a href="handbook.php#administration">Zum Handbuch: vollständige Admin-Checkliste</a>.',
            ],
        ],
    ],
    'teacher' => [
        [
            'title' => 'Lehrkraft: Klassen und Tagesablauf',
            'intro' => 'Das Lehrer-Portal zeigt nur Funktionen und Klassen, für die dein Konto freigeschaltet wurde.',
            'items' => [
                'Prüfe deinen Stunden- und Vertretungsplan. Melde falsche Zuordnungen der Administration, statt Konten oder Klassen selbst zu umgehen.',
                'Im Lehrer-Portal liegen – je nach Berechtigung – Anwesenheit, Aufgaben, Klassenbuch und Entschuldigungen.',
                'Eine Online-Entschuldigung ist noch keine schulische Genehmigung. Beachte weiterhin die offiziellen Fristen und Abläufe.',
            ],
        ],
        [
            'title' => 'Lehrkraft: Leistungen und sensible Angaben',
            'intro' => 'Noten, Anwesenheit und Schülerunterlagen sind besonders schützenswert.',
            'items' => [
                'Erfasse Angaben nur für zugewiesene Klassen und prüfe vor dem Speichern die ausgewählte Klasse und Person.',
                'Noten werden erst nach der vorgesehenen Freigabe sichtbar. Eltern sehen nur freigegebene Angaben zu verknüpften Profilen.',
                'Korrigiere einen Eintrag über den vorgesehenen Schulweg und teile keine Listen über private Dienste.',
            ],
        ],
    ],
    'student', 'parent' => [
        [
            'title' => 'Schüler:innen und Eltern: Profil und freigegebene Informationen',
            'intro' => 'Der Schüler- und Elternbereich zeigt nur schulisch zugeordnete und freigegebene Inhalte.',
            'items' => [
                'Eltern prüfen, ob sie das richtige verknüpfte Schülerprofil geöffnet haben. Frage bei einer falschen oder fehlenden Zuordnung die Administration.',
                'Prüfe veröffentlichte Termine, Aufgaben und Klassenbuchinformationen regelmäßig; kurzfristige Änderungen können zusätzlich über offizielle Schulkanäle kommen.',
                'Nutze nur das eigene Konto. Bitte teile weder Zugangsdaten noch private Ansichten oder Dokumente weiter.',
            ],
        ],
        [
            'title' => 'Schüler:innen und Eltern: Abgaben und Rückmeldungen',
            'intro' => 'Abgaben und Entschuldigungen werden an die Schule übermittelt, aber nicht automatisch genehmigt.',
            'items' => [
                'Lade bei Aufgaben nur die verlangten Inhalte hoch. Prüfe vor dem Absenden, ob Foto und Datei keine unnötigen privaten Angaben enthalten.',
                'Bei einer Entschuldigung hältst du dich zusätzlich an die von der Schule vorgegebenen Fristen und Kontaktwege.',
                'Wenn ein Status unklar ist, sende nicht wiederholt dieselbe Abgabe, sondern frage die zuständige Lehrkraft oder das Sekretariat.',
            ],
        ],
    ],
    default => [
        [
            'title' => 'Schulteam: dein Arbeitsbereich',
            'intro' => 'Deine Gruppe und individuellen Berechtigungen bestimmen, welche Aufgaben und Daten du sehen darfst.',
            'items' => [
                'Öffne nur den Bereich, der zu deiner Aufgabe gehört. Eigene Personalrollen wie Hausmeister oder Sekretariat erhalten ihre Rechte separat.',
                'Prüfe Empfänger:innen, Klassen und Sichtbarkeit, bevor du interne Inhalte speicherst oder versendest.',
                'Wenn ein Menüpunkt fehlt oder eine Aktion gesperrt ist, bitte die Administration um eine Rechteprüfung.',
            ],
        ],
        [
            'title' => 'Schulteam: Inhalte sicher bearbeiten',
            'intro' => 'Auch bearbeitbare Inhalte können personenbezogene oder vertrauliche Angaben enthalten.',
            'items' => [
                'Verwende nur notwendige und freigegebene Daten und prüfe Änderungen vor dem Speichern.',
                'Veröffentliche keine internen Informationen versehentlich auf der Startseite oder einem öffentlichen Monitor.',
                'Melde versehentliche Änderungen oder Offenlegungen sofort über den schulischen Meldeweg.',
            ],
        ],
    ],
};
$completionStep = [
    'title' => 'Abschluss: kurz prüfen',
    'intro' => 'Beantworte die Frage und bestätige, dass du weißt, wie du sicher mit deinem Konto und den Schuldaten umgehst.',
    'items' => [
        'Bei einem Bereich, den du für deine Aufgabe nicht verwenden darfst, solltest du nicht nach einem Umweg suchen, sondern deine Administration fragen.',
        'Mit dem Abschluss wird diese Einführung für dein Konto gespeichert. Das Handbuch bleibt weiterhin verfügbar.',
    ],
];
$steps = array_merge($steps, $roleSteps, [$completionStep]);

$progress = stavoGetOnboardingProgress($db, $userId);
if ((string) $progress['completed_version'] === STAVO_ONBOARDING_VERSION) {
    header('Location: ' . $portal, true, 303);
    exit;
}
$currentStep = min(max(0, (int) ($progress['current_step'] ?? 0)), count($steps) - 1);
$error = '';
if (!is_string($_SESSION['stavo_onboarding_csrf'] ?? null)) {
    $_SESSION['stavo_onboarding_csrf'] = bin2hex(random_bytes(32));
}
$csrfToken = $_SESSION['stavo_onboarding_csrf'];

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'POST') {
    $providedToken = $_POST['csrf_token'] ?? null;
    if (!is_string($providedToken) || !hash_equals($csrfToken, $providedToken)) {
        http_response_code(400);
        $error = 'Sicherheitstoken ungültig. Bitte lade die Seite neu.';
    } else {
        $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
        if ($action === 'next' || $action === 'back') {
            $nextStep = stavoOnboardingStepAfter($currentStep, $action, count($steps));
            if ($nextStep === null) {
                http_response_code(400);
                $error = 'Dieser Schritt kann nicht übersprungen werden.';
            } else {
                $update = $db->prepare(
                    "UPDATE `stavo_user_onboarding`
                     SET `current_step` = :step
                     WHERE `user_id` = :user_id AND `completed_version` <> :version"
                );
                $update->execute([
                    ':step' => $nextStep,
                    ':user_id' => $userId,
                    ':version' => STAVO_ONBOARDING_VERSION,
                ]);
                header('Location: onboarding.php', true, 303);
                exit;
            }
        } elseif (
            $action === 'complete'
            && $currentStep === count($steps) - 1
            && ($_POST['answer'] ?? '') === 'ask_school_admin'
            && ($_POST['understood'] ?? '') === 'yes'
        ) {
            $complete = $db->prepare(
                "UPDATE `stavo_user_onboarding`
                 SET `completed_version` = :version, `current_step` = :step, `completed_at` = CURRENT_TIMESTAMP
                 WHERE `user_id` = :user_id"
            );
            $complete->execute([
                ':version' => STAVO_ONBOARDING_VERSION,
                ':step' => count($steps),
                ':user_id' => $userId,
            ]);
            unset($_SESSION['stavo_onboarding_csrf']);
            header('Location: ' . $portal, true, 303);
            exit;
        } else {
            http_response_code(400);
            $error = 'Bitte wähle die sichere Vorgehensweise aus und bestätige den Abschluss.';
        }
    }
}

$step = $steps[$currentStep];
$escape = static fn(string $value): string => htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
$progressPercent = (int) round((($currentStep + 1) / count($steps)) * 100);
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
  <meta name="theme-color" content="#7254c6">
  <title>STAVO-Einführung · Schritt <?= $currentStep + 1 ?> von <?= count($steps) ?></title>
  <link rel="stylesheet" href="assets/style.css">
</head>
<body>
<header class="site-header">
  <div class="container header-inner">
    <a class="brand-link" href="index.php"><span class="brand-mark" aria-hidden="true">S</span><span>STAVO-Einführung<span class="brand-sub">Verpflichtender Einstieg für jedes Konto</span></span></a>
    <nav aria-label="Hilfe">
      <ul class="nav-list">
        <li><a href="handbook.php">Handbuch</a></li>
      </ul>
    </nav>
  </div>
</header>
<main class="container guide-wrap">
  <section class="surface guide-card" aria-labelledby="guide-title">
    <p class="tag">Schritt <?= $currentStep + 1 ?> von <?= count($steps) ?> · <?= $progressPercent ?> %</p>
    <div class="guide-progress" role="progressbar" aria-label="Fortschritt der Einführung" aria-valuemin="0" aria-valuemax="<?= count($steps) ?>" aria-valuenow="<?= $currentStep + 1 ?>">
      <span style="width:<?= $progressPercent ?>%"></span>
    </div>
    <h1 id="guide-title"><?= $escape($step['title']) ?></h1>
    <p class="guide-intro"><?= $step['intro'] ?></p>
    <?php if ($error !== ''): ?><div class="guide-error" role="alert"><?= $escape($error) ?></div><?php endif; ?>
    <ul class="guide-points">
      <?php foreach ($step['items'] as $item): ?><li><?= $item ?></li><?php endforeach; ?>
    </ul>
    <?php if ($currentStep === count($steps) - 1): ?>
      <form method="post" class="guide-form">
        <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
        <label for="guide-answer">Wenn du für einen STAVO-Bereich keine Berechtigung hast, was ist der richtige nächste Schritt?</label>
        <select id="guide-answer" name="answer" required>
          <option value="">Bitte auswählen</option>
          <option value="ask_school_admin">Die schulische STAVO-Administration fragen.</option>
          <option value="borrow_account">Ein anderes Konto verwenden.</option>
          <option value="share_link">Einen direkten Link oder Umweg suchen.</option>
        </select>
        <label class="guide-confirm"><input type="checkbox" name="understood" value="yes" required> Ich nutze nur mein eigenes Konto und beachte die schulischen Datenschutz- und Sicherheitsregeln.</label>
        <div class="guide-actions">
          <button class="btn btn-light" type="submit" name="action" value="back">Zurück</button>
          <button class="btn guide-primary" type="submit" name="action" value="complete">Einführung abschließen</button>
        </div>
      </form>
    <?php else: ?>
      <form method="post" class="guide-actions">
        <input type="hidden" name="csrf_token" value="<?= $escape($csrfToken) ?>">
        <?php if ($currentStep > 0): ?><button class="btn btn-light" type="submit" name="action" value="back">Zurück</button><?php endif; ?>
        <button class="btn guide-primary" type="submit" name="action" value="next">Weiter</button>
      </form>
    <?php endif; ?>
  </section>
</main>
</body>
</html>
