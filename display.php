<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
stavoStartSession();
stavoSendSecurityHeaders();

if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

function dh(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function resolveSafeDisplayImage(string $rawPath): ?string
{
    $p = trim($rawPath);
    if ($p === '') {
        return null;
    }
    if (preg_match('/[\x00-\x1F\x7F]/', $p) || preg_match('#^(https?:)?//#i', $p) || str_contains($p, '..') || str_contains($p, '\\')) {
        return null;
    }
    $clean = ltrim($p, '/');
    if ($clean === '') {
        return null;
    }
    $baseReal = realpath(__DIR__);
    $fullReal = realpath(__DIR__ . '/' . $clean);
    if ($baseReal === false || $fullReal === false || !str_starts_with($fullReal, $baseReal . DIRECTORY_SEPARATOR) || !is_file($fullReal)) {
        return null;
    }
    return $clean;
}

$db = stavoDb();
$savedAppVersion = stavoSyncAppVersion($db, STAVO_APP_VERSION);

$metaRows = $db->query("SELECT `meta_key`, `meta_value` FROM `stavo_meta`")->fetchAll();
$metaMap = [];
foreach ($metaRows as $r) {
    $decoded = json_decode((string) $r['meta_value'], true);
    $metaMap[(string) $r['meta_key']] = is_array($decoded) ? $decoded : [];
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
    'school_country' => 'DE',
    'school_timezone' => 'Europe/Berlin',
    'school_locale' => 'de-DE',
], $metaMap['settings'] ?? []);

$displayConfig = array_merge([
    'layout' => 'split',
    'audience' => 'all',
    'auto_rotate' => true,
    'ticker_enabled' => true,
    'ticker_speed' => 24,
], $metaMap['display_config'] ?? []);

$logoMode = in_array((string) ($settings['logo_mode'] ?? 'none'), ['both', 'own', 'school', 'none'], true)
    ? (string) $settings['logo_mode']
    : 'none';
$ownLogoImg = resolveSafeDisplayImage((string) ($settings['own_logo_path'] ?? ''));
$schoolLogoImg = resolveSafeDisplayImage((string) ($settings['school_logo_path'] ?? ''));
$showOwnLogo = ($logoMode === 'both' || $logoMode === 'own') && $ownLogoImg !== null;
$showSchoolLogo = ($logoMode === 'both' || $logoMode === 'school') && $schoolLogoImg !== null;

$announcementData = $metaMap['announcement'] ?? [];
$announcements = [];
if (isset($announcementData['announcements']) && is_array($announcementData['announcements'])) {
    foreach ($announcementData['announcements'] as $item) {
        if (is_array($item)) {
            $announcements[] = array_merge([
                'enabled' => false,
                'level' => 'info',
                'title' => '',
                'text' => '',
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
    ], $announcementData);
}

$activeAnnouncements = [];
$tickerTexts = [];
foreach ($announcements as $announcement) {
    $title = trim((string) ($announcement['title'] ?? ''));
    $body = preg_replace('/\s+/', ' ', trim((string) ($announcement['text'] ?? ''))) ?? '';
    if (!empty($announcement['enabled']) && ($title !== '' || $body !== '')) {
        $level = in_array((string) ($announcement['level'] ?? 'info'), ['info', 'warning', 'urgent'], true)
            ? (string) $announcement['level']
            : 'info';
        $activeAnnouncements[] = array_merge($announcement, ['level' => $level, 'title' => $title, 'text' => $body]);
        $tickerTexts[] = ($title !== '' ? $title . ': ' : '') . $body;
    }
}

$hasAnnouncement = count($activeAnnouncements) > 0;
$tickerText = implode('  •  ', $tickerTexts);

$tickerEnabled = !empty($displayConfig['ticker_enabled']);
$tickerSpeedSec = max(6, min(120, (int) ($displayConfig['ticker_speed'] ?? 24)));
$audience = in_array(strtolower((string) ($displayConfig['audience'] ?? 'all')), ['all', 'public', 'teachers'], true)
    ? strtolower((string) $displayConfig['audience'])
    : 'all';
$layout = in_array(strtolower((string) ($displayConfig['layout'] ?? 'split')), ['split', 'grid'], true)
    ? strtolower((string) $displayConfig['layout'])
    : 'split';
$autoRotate = !empty($displayConfig['auto_rotate']);

$sql = "SELECT * FROM `stavo_slides` WHERE `visible` = 1";
$teacherUser = '';
foreach (['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user'] as $sessionKey) {
    if (is_string($_SESSION[$sessionKey] ?? null) && $_SESSION[$sessionKey] !== '') {
        $teacherUser = strtolower(trim((string) $_SESSION[$sessionKey]));
        break;
    }
}
$canViewTeacherSlides = $teacherUser !== ''
    && (
        stavoHasPermission($db, $teacherUser, 'display.view')
        || stavoHasPermission($db, $teacherUser, 'monitor.manage')
        || stavoHasPermission($db, $teacherUser, 'system.manage')
    );
if ($audience === 'public') {
    $sql .= " AND `audience` IN ('both', 'public')";
} elseif ($audience === 'teachers') {
    $sql .= $canViewTeacherSlides
        ? " AND `audience` IN ('both', 'teachers')"
        : " AND `audience` IN ('both', 'public')";
} elseif (!$canViewTeacherSlides) {
    $sql .= " AND `audience` IN ('both', 'public')";
}
$sql .= " ORDER BY `sort_order` ASC, `id` ASC";

$stmt = $db->prepare($sql);
$stmt->execute();
$slides = $stmt->fetchAll();

$evStmt = $db->prepare(
    "SELECT `id`, `title`, `event_date`, `start_time`, `end_time`, `location`, `category`
     FROM `stavo_events`
     WHERE `event_date` >= :today
     ORDER BY `event_date` ASC, `start_time` ASC
     LIMIT 6"
);
$evStmt->execute([':today' => date('Y-m-d')]);
$upcomingEvents = $evStmt->fetchAll();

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
)->fetchAll();

$p1 = preg_match('/^#[0-9a-fA-F]{6}$/', (string) $settings['accent_primary']) ? (string) $settings['accent_primary'] : '#7254c6';
$p2 = preg_match('/^#[0-9a-fA-F]{6}$/', (string) $settings['accent_secondary']) ? (string) $settings['accent_secondary'] : '#4f397f';

$weekdaysDe = [
    1 => 'Montag', 2 => 'Dienstag', 3 => 'Mittwoch', 4 => 'Donnerstag',
    5 => 'Freitag', 6 => 'Samstag', 7 => 'Sonntag',
];
$monthsDe = [
    1 => 'Januar', 2 => 'Februar', 3 => 'März', 4 => 'April',
    5 => 'Mai', 6 => 'Juni', 7 => 'Juli', 8 => 'August',
    9 => 'September', 10 => 'Oktober', 11 => 'November', 12 => 'Dezember',
];
$nowTs = time();
$initialFullDate = sprintf(
    '%s, %d. %s %s',
    $weekdaysDe[(int) date('N', $nowTs)] ?? '',
    (int) date('j', $nowTs),
    $monthsDe[(int) date('n', $nowTs)] ?? '',
    date('Y', $nowTs)
);
$initialClockSec = date('H:i:s', $nowTs);

$slidesPayload = [];
foreach ($slides as $sl) {
    $slidesPayload[] = [
        'id' => (string) $sl['id'],
        'title' => (string) $sl['title'],
        'badge' => (string) $sl['badge'],
        'body' => (string) $sl['body'],
        'image' => resolveSafeDisplayImage((string) ($sl['image_url'] ?? '')),
        'duration' => max(4, min(120, (int) ($sl['duration_sec'] ?? 12))),
        'audience' => (string) $sl['audience'],
    ];
}
?>
<!doctype html>
<html lang="<?= dh((string) ($settings['school_locale'] ?? 'de-DE')) ?>" data-locale="<?= dh((string) ($settings['school_locale'] ?? 'de-DE')) ?>" data-timezone="<?= dh((string) ($settings['school_timezone'] ?? 'Europe/Berlin')) ?>">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Monitor-Board – <?= dh((string) $settings['site_title']) ?> (v<?= dh($savedAppVersion) ?>)</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    :root {
      --stavo-wine: <?= dh($p1) ?>;
      --stavo-plum: <?= dh($p2) ?>;
      --ticker-duration: <?= (int) $tickerSpeedSec ?>s;
    }
    body.kiosk-body {
      position: relative;
      background:
        linear-gradient(rgba(18, 9, 24, 0.78), rgba(18, 9, 24, 0.82)),
        url("assets/STAVO Hintergrund.png") center / cover fixed no-repeat;
      color: #fff;
      min-height: 100vh;
      display: flex;
      flex-direction: column;
      max-width: 100%;
      overflow-x: clip;
    }
    .kiosk-ambient {
      position: fixed;
      inset: 0;
      z-index: 0;
      pointer-events: none;
      overflow: hidden;
    }
    .kiosk-orb {
      position: absolute;
      border-radius: 999px;
      filter: blur(70px);
      opacity: 0.36;
      animation: kioskFloat 16s ease-in-out infinite alternate;
    }
    .kiosk-orb--1 {
      width: 380px;
      height: 380px;
      top: -90px;
      left: -60px;
      background: radial-gradient(circle, var(--stavo-wine), transparent 72%);
    }
    .kiosk-orb--2 {
      width: 420px;
      height: 420px;
      bottom: -110px;
      right: -70px;
      background: radial-gradient(circle, #9d2b58, transparent 72%);
      animation-delay: -6s;
      animation-duration: 21s;
    }
    @keyframes kioskFloat {
      0% { transform: translate3d(0, 0, 0) scale(1); }
      50% { transform: translate3d(32px, -24px, 0) scale(1.08); }
      100% { transform: translate3d(-24px, 28px, 0) scale(0.96); }
    }
    .kiosk-top,
    .kiosk-main,
    .kiosk-footer,
    .kiosk-emergency-alerts {
      position: relative;
      z-index: 1;
    }
    .kiosk-top {
      background: linear-gradient(135deg, var(--stavo-wine), var(--stavo-plum));
      padding: 14px 0;
      border-bottom: 1px solid rgba(255,255,255,0.16);
      box-shadow: 0 10px 30px rgba(0, 0, 0, 0.28);
      max-width: 100%;
      overflow-x: clip;
    }
    .kiosk-logos {
      display: inline-flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }
    .kiosk-logo-chip {
      display: inline-flex;
      align-items: center;
      gap: 8px;
      padding: 4px 10px 4px 5px;
      border-radius: 12px;
      background: rgba(255, 255, 255, 0.14);
      border: 1px solid rgba(255, 255, 255, 0.25);
      font-size: 0.8rem;
      font-weight: 700;
    }
    .kiosk-logo-chip img {
      width: 30px;
      height: 30px;
      border-radius: 8px;
      object-fit: contain;
      background: #fff;
      padding: 2px;
    }
    .kiosk-datetime {
      display: flex;
      flex-direction: column;
      align-items: flex-end;
      line-height: 1.2;
      margin-left: 4px;
      text-align: right;
    }
    .kiosk-clock-sec {
      font-size: 1.15rem;
      font-weight: 800;
      font-variant-numeric: tabular-nums;
      letter-spacing: 0.02em;
    }
    .kiosk-full-date {
      font-size: 0.8rem;
      opacity: 0.9;
      white-space: nowrap;
    }
    .kiosk-main {
      flex: 1;
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 20px;
      padding-top: 22px;
      padding-bottom: 24px;
    }
    .kiosk-emergency-alerts {
      display: grid;
      gap: 12px;
      padding-top: 18px;
      padding-bottom: 0;
    }
    .kiosk-emergency-alert {
      padding: 18px 24px;
      border: 2px solid;
      border-radius: 18px;
      color: #fff;
      transform-origin: center;
    }
    .kiosk-emergency-alert--critical {
      background: linear-gradient(120deg, #681827, #3e101c);
      border-color: #ff8290;
      animation: kioskEmergencyPulseCritical 2.4s ease-in-out infinite;
    }
    .kiosk-emergency-alert--warning {
      background: linear-gradient(120deg, #60420b, #392908);
      border-color: #ffd166;
      animation: kioskEmergencyPulseWarning 2.8s ease-in-out infinite;
    }
    .kiosk-emergency-alert-head {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
      margin-bottom: 5px;
    }
    .kiosk-emergency-alert-label {
      display: inline-flex;
      align-items: center;
      padding: 5px 9px;
      border-radius: 7px;
      background: rgba(0, 0, 0, .35);
      font-size: .78rem;
      font-weight: 900;
      letter-spacing: .08em;
    }
    .kiosk-emergency-alert-state {
      font-size: .78rem;
      font-weight: 800;
      letter-spacing: .08em;
      opacity: .9;
    }
    .kiosk-emergency-alert h2 {
      margin: 0 0 5px;
      font-size: clamp(1.45rem, 2.4vw, 2rem);
      line-height: 1.15;
      overflow-wrap: anywhere;
    }
    .kiosk-emergency-alert-area {
      margin: 0 0 8px;
      font-size: 1rem;
      font-weight: 700;
    }
    .kiosk-emergency-alert p {
      margin: 0;
      font-size: clamp(1rem, 1.5vw, 1.2rem);
      line-height: 1.45;
      overflow-wrap: anywhere;
    }
    .kiosk-emergency-alert-update {
      margin-top: 8px !important;
      padding-top: 8px;
      border-top: 1px solid rgba(255,255,255,.25);
    }
    @keyframes kioskEmergencyPulseCritical {
      0%, 100% { transform: scale(1); box-shadow: 0 12px 30px rgba(0,0,0,.28); }
      50% { transform: scale(1.006); box-shadow: 0 14px 36px rgba(255,70,90,.32); }
    }
    @keyframes kioskEmergencyPulseWarning {
      0%, 100% { transform: scale(1); box-shadow: 0 12px 30px rgba(0,0,0,.25); }
      50% { transform: scale(1.005); box-shadow: 0 14px 34px rgba(255,195,60,.27); }
    }
    @media (max-width: 600px) {
      .kiosk-emergency-alert { padding: 15px 17px; }
    }
    @media (min-width: 960px) {
      .kiosk-main--split {
        grid-template-columns: minmax(0, 1.55fr) minmax(280px, 1fr);
      }
    }
    .slide-stage {
      position: relative;
      overflow: hidden;
      background: linear-gradient(155deg, rgba(40, 21, 51, 0.92), rgba(24, 12, 33, 0.94));
      backdrop-filter: blur(12px);
      border: 1px solid rgba(255,255,255,0.18);
      border-radius: 22px;
      padding: 26px;
      display: flex;
      flex-direction: column;
      justify-content: space-between;
      min-height: 320px;
      min-width: 0;
      overflow-wrap: anywhere;
      box-shadow: 0 20px 48px rgba(0, 0, 0, 0.35);
    }
    .slide-stage.is-animating {
      animation: slideFadeIn 0.55s cubic-bezier(0.22, 1, 0.36, 1);
    }
    @keyframes slideFadeIn {
      from { opacity: 0; transform: translateY(14px) scale(0.99); }
      to { opacity: 1; transform: translateY(0) scale(1); }
    }
    .slide-img {
      width: 100%;
      max-height: 250px;
      object-fit: contain;
      border-radius: 14px;
      margin: 14px 0;
      background: rgba(255,255,255,0.06);
      padding: 6px;
    }
    .kiosk-progress {
      position: relative;
      height: 4px;
      width: 100%;
      background: rgba(255, 255, 255, 0.14);
      border-radius: 999px;
      overflow: hidden;
      margin-top: 14px;
    }
    .kiosk-progress-bar {
      height: 100%;
      width: 0%;
      background: linear-gradient(90deg, #ff8fb1, #ffffff);
      transition: width linear;
    }
    .side-panel {
      background: linear-gradient(155deg, rgba(40, 21, 51, 0.9), rgba(24, 12, 33, 0.92));
      backdrop-filter: blur(12px);
      border: 1px solid rgba(255,255,255,0.16);
      border-radius: 22px;
      padding: 22px;
      min-width: 0;
      overflow-wrap: anywhere;
      box-shadow: 0 20px 48px rgba(0, 0, 0, 0.3);
    }
    .kiosk-ev {
      border-bottom: 1px solid rgba(255,255,255,0.12);
      padding: 10px 0;
    }
    .kiosk-ev:last-child { border-bottom: none; }
    .kiosk-grid {
      display: grid;
      grid-template-columns: minmax(0, 1fr);
      gap: 16px;
    }
    @media (min-width: 768px) {
      .kiosk-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }
    .kiosk-footer {
      background: #0c0610;
      border-top: 2px solid rgba(255,255,255,0.16);
      padding: 0;
      font-size: 0.95rem;
      position: relative;
      left: 50%;
      width: 100vw;
      max-width: 100vw;
      margin: 0;
      transform: translateX(-50%);
      overflow-x: clip;
    }
    .kiosk-ticker-bar {
      width: 100%;
      max-width: 100vw;
      display: flex;
      align-items: stretch;
      min-height: 48px;
      overflow: hidden;
      background: #142240;
      border-top: 1px solid rgba(255,255,255,0.18);
    }
    .kiosk-ticker-bar--warning { background: #3b2a00; }
    .kiosk-ticker-bar--urgent { background: #5a0e1d; }
    .kiosk-ticker-label {
      flex-shrink: 0;
      display: inline-flex;
      align-items: center;
      padding: 0 16px;
      font-weight: 800;
      font-size: 0.82rem;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      background: rgba(0, 0, 0, 0.35);
      color: #ffde59;
      border-right: 1px solid rgba(255,255,255,0.2);
      z-index: 2;
    }
    .kiosk-ticker-viewport {
      flex: 1;
      width: 100%;
      min-width: 0;
      overflow: hidden;
      display: flex;
      align-items: center;
      white-space: nowrap;
    }
    .kiosk-ticker-track {
      display: inline-flex;
      align-items: center;
      width: max-content;
      will-change: transform;
      animation: dbTickerSeamless var(--ticker-duration, 24s) linear infinite;
    }
    .kiosk-ticker-group {
      display: inline-flex;
      align-items: center;
      flex-shrink: 0;
    }
    .kiosk-ticker-item {
      display: inline-block;
      padding-right: 4rem;
      font-size: 1.08rem;
      font-weight: 600;
      color: #ffffff;
    }
    @keyframes dbTickerSeamless {
      0% {
        transform: translate3d(var(--ticker-start, 100%), 0, 0);
      }
      100% {
        transform: translate3d(-50%, 0, 0);
      }
    }
    .kiosk-footer-meta {
      padding: 10px 0;
    }
    @media (prefers-reduced-motion: reduce) {
      .kiosk-orb,
      .kiosk-emergency-alert,
      .slide-stage.is-animating {
        animation: none !important;
      }
      .kiosk-ticker-track {
        animation: none !important;
        width: auto;
        white-space: normal;
      }
      .kiosk-ticker-group:nth-child(2) {
        display: none;
      }
    }
  </style>
</head>
<body class="kiosk-body">
<div class="kiosk-ambient" aria-hidden="true">
  <span class="kiosk-orb kiosk-orb--1"></span>
  <span class="kiosk-orb kiosk-orb--2"></span>
</div>

<header class="kiosk-top">
  <div class="container header-inner">
    <div style="display:flex; align-items:center; gap:12px; flex-wrap:wrap; min-width:0;">
      <?php if ($showOwnLogo || $showSchoolLogo): ?>
        <div class="kiosk-logos">
          <?php if ($showOwnLogo): ?>
            <span class="kiosk-logo-chip">
              <img src="<?= dh($ownLogoImg) ?>" alt="<?= dh((string) $settings['own_logo_label']) ?>">
              <span><?= dh((string) $settings['own_logo_label']) ?></span>
            </span>
          <?php endif; ?>
          <?php if ($showSchoolLogo): ?>
            <span class="kiosk-logo-chip">
              <img src="<?= dh($schoolLogoImg) ?>" alt="<?= dh((string) $settings['school_logo_label']) ?>">
              <span><?= dh((string) $settings['school_logo_label']) ?></span>
            </span>
          <?php endif; ?>
        </div>
      <?php endif; ?>
      <div style="min-width:0;">
        <strong><?= dh((string) $settings['site_title']) ?> – Monitor-Board</strong>
        <span class="brand-sub" style="color:rgba(255,255,255,0.82);"><?= dh((string) $settings['school_line']) ?> · v<?= dh($savedAppVersion) ?></span>
      </div>
    </div>

    <div class="kiosk-datetime" aria-live="off">
      <strong id="kioskClock" class="kiosk-clock-sec"><?= dh($initialClockSec) ?></strong>
      <span id="kioskFullDate" class="kiosk-full-date"><?= dh($initialFullDate) ?></span>
    </div>
  </div>
</header>

<?php if ($emergencyAlerts !== []): ?>
  <section class="container kiosk-emergency-alerts" aria-label="Aktive Notfallmeldungen" aria-live="assertive">
    <?php foreach ($emergencyAlerts as $emergencyAlert):
        $severity = (string) $emergencyAlert['severity'];
        $severityLabel = $severity === 'critical' ? 'KRITISCH' : 'ERHÖHTE AUFMERKSAMKEIT';
        $summary = trim((string) $emergencyAlert['summary']);
        $latestMessage = trim((string) ($emergencyAlert['latest_message'] ?? ''));
    ?>
      <article class="kiosk-emergency-alert kiosk-emergency-alert--<?= dh($severity) ?>" role="alert">
        <div class="kiosk-emergency-alert-head">
          <span class="kiosk-emergency-alert-label"><?= dh($severityLabel) ?></span>
          <span class="kiosk-emergency-alert-state">AKTIVE LAGE</span>
        </div>
        <h2><?= dh((string) $emergencyAlert['title']) ?></h2>
        <?php if ((string) $emergencyAlert['affected_area'] !== ''): ?>
          <p class="kiosk-emergency-alert-area">Betroffener Bereich: <?= dh((string) $emergencyAlert['affected_area']) ?></p>
        <?php endif; ?>
        <?php if ($summary !== ''): ?>
          <p><?= nl2br(dh($summary)) ?></p>
        <?php endif; ?>
        <?php if ($latestMessage !== '' && $latestMessage !== $summary): ?>
          <p class="kiosk-emergency-alert-update"><strong>Aktueller Stand:</strong> <?= nl2br(dh($latestMessage)) ?></p>
        <?php endif; ?>
      </article>
    <?php endforeach; ?>
  </section>
<?php endif; ?>

<main class="container <?= $layout === 'split' ? 'kiosk-main kiosk-main--split' : 'kiosk-main' ?>">
  <?php if (empty($slidesPayload)): ?>
    <div class="slide-stage">
      <div>
        <span class="tag">Hinweis</span>
        <h1 style="margin:12px 0 8px;">Aktuell keine aktiven Folien</h1>
        <p style="opacity:0.85;">Im Team-Studio unter <strong>Monitor-Board</strong> können Folien und Anzeigeeinstellungen gepflegt werden.</p>
      </div>
    </div>
  <?php elseif ($layout === 'grid'): ?>
    <div class="kiosk-grid">
      <?php foreach ($slidesPayload as $sl): ?>
        <article class="slide-stage" style="min-height:auto;">
          <div>
            <span class="tag"><?= dh($sl['badge']) ?></span>
            <h2 style="margin:10px 0 6px; font-size:1.35rem;"><?= dh($sl['title']) ?></h2>
            <?php if ($sl['image'] !== null): ?>
              <img class="slide-img" src="<?= dh($sl['image']) ?>" alt="<?= dh($sl['title']) ?>">
            <?php endif; ?>
            <?php if ($sl['body'] !== ''): ?>
              <p style="margin:0; font-size:1rem; opacity:0.92;"><?= nl2br(dh($sl['body'])) ?></p>
            <?php endif; ?>
          </div>
          <div style="margin-top:14px; font-size:0.8rem; opacity:0.7;">
            <?= (int) $sl['duration'] ?>s
          </div>
        </article>
      <?php endforeach; ?>
    </div>
  <?php else: ?>
    <section id="slideStage" class="slide-stage is-animating" aria-live="polite">
      <div>
        <span id="slideBadge" class="tag"><?= dh($slidesPayload[0]['badge']) ?></span>
        <h1 id="slideTitle" style="margin:14px 0 10px; font-size:clamp(1.5rem, 3.4vw, 2.4rem); line-height:1.15;">
          <?= dh($slidesPayload[0]['title']) ?>
        </h1>
        <img id="slideImage"
             class="slide-img"
             src="<?= dh($slidesPayload[0]['image'] ?? '') ?>"
             alt="<?= dh($slidesPayload[0]['title']) ?>"
             style="<?= $slidesPayload[0]['image'] !== null ? '' : 'display:none;' ?>">
        <p id="slideBody" style="margin:0; font-size:1.1rem; line-height:1.55; opacity:0.92;">
          <?= nl2br(dh($slidesPayload[0]['body'])) ?>
        </p>
      </div>
      <div>
        <div style="display:flex; justify-content:space-between; align-items:center; gap:12px; flex-wrap:wrap; margin-top:20px; font-size:0.85rem; opacity:0.82;">
          <span id="slideCounter">Folie 1 von <?= count($slidesPayload) ?></span>
          <span id="slideStatus"><?= $autoRotate ? 'Automatische Rotation aktiv' : 'Rotation pausiert' ?></span>
        </div>
        <div class="kiosk-progress" aria-hidden="true">
          <div id="kioskProgressBar" class="kiosk-progress-bar"></div>
        </div>
      </div>
    </section>

    <aside class="side-panel">
      <h2 style="margin:0 0 12px; font-size:1.15rem;">Nächste Termine</h2>
      <?php if (empty($upcomingEvents)): ?>
        <p style="margin:0; opacity:0.75; font-size:0.92rem;">Keine anstehenden Termine eingetragen.</p>
      <?php else: ?>
        <?php foreach ($upcomingEvents as $ev): ?>
          <div class="kiosk-ev">
            <div style="font-size:0.8rem; opacity:0.75;">
              <?= dh((string) $ev['event_date']) ?>
              <?= (string) $ev['start_time'] !== '' ? ' · ' . dh((string) $ev['start_time']) : '' ?>
            </div>
            <strong><?= dh((string) $ev['title']) ?></strong>
            <?php if ((string) $ev['location'] !== ''): ?>
              <div style="font-size:0.84rem; opacity:0.8;"><?= dh((string) $ev['location']) ?></div>
            <?php endif; ?>
          </div>
        <?php endforeach; ?>
      <?php endif; ?>
    </aside>
  <?php endif; ?>
</main>

<footer class="kiosk-footer">
  <?php if ($hasAnnouncement && $tickerEnabled):
      $annLevel = 'info';
      foreach ($activeAnnouncements as $activeAnnouncement) {
          if ($activeAnnouncement['level'] === 'urgent') {
              $annLevel = 'urgent';
          } elseif ($activeAnnouncement['level'] === 'warning' && $annLevel !== 'urgent') {
              $annLevel = 'warning';
          }
      }
      $badgeLabel = $annLevel === 'urgent' ? 'WICHTIG' : ($annLevel === 'warning' ? 'HINWEIS' : 'INFO');
  ?>
    <div id="kioskTickerBar" class="kiosk-ticker-bar kiosk-ticker-bar--<?= dh($annLevel) ?>" role="marquee" aria-label="Ankündigung">
      <span class="kiosk-ticker-label">+++ <?= dh($badgeLabel) ?> +++</span>
      <div class="kiosk-ticker-viewport">
        <div id="kioskTickerTrack" class="kiosk-ticker-track">
          <span class="kiosk-ticker-group">
            <span class="kiosk-ticker-item"><?= dh($tickerText) ?></span>
          </span>
          <span class="kiosk-ticker-group" aria-hidden="true">
            <span class="kiosk-ticker-item"><?= dh($tickerText) ?></span>
          </span>
        </div>
      </div>
    </div>
  <?php endif; ?>
  <div class="container footer-inner kiosk-footer-meta" style="color:rgba(255,255,255,0.85);">
    <span><?= dh((string) $settings['site_title']) ?> · <?= dh((string) $settings['school_line']) ?> · v<?= dh($savedAppVersion) ?></span>
    <a style="color:#fff;" href="index.php">Startseite</a>
  </div>
</footer>

<script nonce="<?= stavoCspNonce() ?>">
(function () {
  const clockEl = document.getElementById('kioskClock');
  const fullDateEl = document.getElementById('kioskFullDate');
  const weekdaysDe = ['Sonntag', 'Montag', 'Dienstag', 'Mittwoch', 'Donnerstag', 'Freitag', 'Samstag'];
  const monthsDe = [
    'Januar', 'Februar', 'März', 'April', 'Mai', 'Juni',
    'Juli', 'August', 'September', 'Oktober', 'November', 'Dezember'
  ];
  const kioskLocale = <?= json_encode((string) ($settings['school_locale'] ?? 'de-DE')) ?>;
  const kioskTimezone = <?= json_encode((string) ($settings['school_timezone'] ?? 'Europe/Berlin')) ?>;

  function pad2(n) {
    return String(n).padStart(2, '0');
  }

  function tickClock() {
    const now = new Date();
    if (clockEl) {
      clockEl.textContent = new Intl.DateTimeFormat(kioskLocale, {
        timeZone: kioskTimezone,
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit',
        hour12: false
      }).format(now);
    }
    if (fullDateEl) {
      fullDateEl.textContent = new Intl.DateTimeFormat(kioskLocale, {
        timeZone: kioskTimezone,
        weekday: 'long',
        day: '2-digit',
        month: '2-digit',
        year: 'numeric'
      }).format(now);
    }
  }
  tickClock();
  setInterval(tickClock, 1000);

  const tickerTrack = document.getElementById('kioskTickerTrack');
  const tickerViewport = tickerTrack ? tickerTrack.parentElement : null;
  const configuredTickerSec = <?= (int) $tickerSpeedSec ?>;
  if (tickerTrack) {
    const applyConfiguredSpeed = function () {
      const clampedSec = Math.max(6, Math.min(120, Number(configuredTickerSec) || 24));
      if (tickerViewport) {
        tickerTrack.style.setProperty('--ticker-start', tickerViewport.clientWidth + 'px');
      }
      tickerTrack.style.setProperty('--ticker-duration', clampedSec + 's');
      tickerTrack.style.animationDuration = clampedSec + 's';
    };
    applyConfiguredSpeed();
    window.addEventListener('resize', applyConfiguredSpeed);
  }

  const slides = <?= json_encode($slidesPayload, JSON_UNESCAPED_UNICODE | JSON_HEX_TAG) ?>;
  const isSplit = <?= $layout === 'split' ? 'true' : 'false' ?>;
  const autoRotate = <?= $autoRotate ? 'true' : 'false' ?>;
  if (!isSplit || !Array.isArray(slides) || slides.length <= 1) return;

  let idx = 0;
  let timer = null;
  const stageEl = document.getElementById('slideStage');
  const badgeEl = document.getElementById('slideBadge');
  const titleEl = document.getElementById('slideTitle');
  const imgEl = document.getElementById('slideImage');
  const bodyEl = document.getElementById('slideBody');
  const counterEl = document.getElementById('slideCounter');
  const progressBar = document.getElementById('kioskProgressBar');

  function animateProgress(durMs) {
    if (!progressBar) return;
    progressBar.style.transition = 'none';
    progressBar.style.width = '0%';
    void progressBar.offsetWidth;
    if (autoRotate) {
      progressBar.style.transition = 'width ' + durMs + 'ms linear';
      progressBar.style.width = '100%';
    }
  }

  function renderSlide(i) {
    const s = slides[i];
    if (!s) return;
    if (stageEl) {
      stageEl.classList.remove('is-animating');
      void stageEl.offsetWidth;
      stageEl.classList.add('is-animating');
    }
    if (badgeEl) badgeEl.textContent = s.badge || 'Info';
    if (titleEl) titleEl.textContent = s.title || '';
    if (bodyEl) bodyEl.textContent = s.body || '';
    if (imgEl) {
      if (s.image) {
        imgEl.src = s.image;
        imgEl.alt = s.title || '';
        imgEl.style.display = '';
      } else {
        imgEl.style.display = 'none';
      }
    }
    if (counterEl) counterEl.textContent = 'Folie ' + (i + 1) + ' von ' + slides.length;
  }

  function scheduleNext() {
    if (timer) clearTimeout(timer);
    const durMs = Math.max(4, Math.min(120, Number(slides[idx]?.duration || 12))) * 1000;
    animateProgress(durMs);
    if (!autoRotate) return;
    timer = setTimeout(function () {
      idx = (idx + 1) % slides.length;
      renderSlide(idx);
      scheduleNext();
    }, durMs);
  }

  scheduleNext();
})();
</script>
<?= stavoRenderAutoSyncScript('api_sync.php?scope=display', 60000, true) ?>
</body>
</html>