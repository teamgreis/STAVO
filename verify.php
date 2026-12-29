<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

$db = stavoDb();
$currentHourBucket = intdiv(time(), 3600);
$code = is_string($_GET['code'] ?? null) ? strtolower(trim($_GET['code'])) : '';
$record = null;
$recordType = '';
$state = 'not_found';
if (preg_match('/^[a-f0-9]{32}$/', $code) === 1) {
    $cardStmt = $db->prepare(
        "SELECT c.`card_type`, c.`school_year_start`, c.`verification_id`, c.`school_name`, c.`principal_name`,
                c.`revoked_at`, u.`active` AS user_active,
                COALESCE(NULLIF(s.`display_name`, ''), NULLIF(CONCAT_WS(' ', p.`first_name`, p.`last_name`), '')) AS `person_name`
         FROM `stavo_identity_cards` c
         INNER JOIN `stavo_users` u ON LOWER(u.`username`) = LOWER(c.`username`)
         LEFT JOIN `stavo_students` s ON LOWER(s.`username`) = LOWER(c.`username`)
         LEFT JOIN `stavo_user_profiles` p ON LOWER(p.`username`) = LOWER(c.`username`)
         WHERE c.`verification_id` = :code AND c.`verification_hour_bucket` = :hour_bucket
         LIMIT 1"
    );
    $cardStmt->execute([':code' => $code, ':hour_bucket' => $currentHourBucket]);
    $record = $cardStmt->fetch();
    if ($record) {
        $recordType = 'card';
        $state = $record['revoked_at'] !== null
            ? 'revoked'
            : ((int) $record['user_active'] !== 1
                ? 'inactive'
                : ((int) $record['school_year_start'] === stavoCurrentSchoolYearStart() ? 'valid' : 'expired'));
    } else {
        $documentStmt = $db->prepare(
            "SELECT d.`issue_date`, d.`verification_id`, d.`revoked_at`,
                    s.`display_name` AS `person_name`, settings.`meta_value` AS `settings_json`
             FROM `stavo_school_documents` d
             INNER JOIN `stavo_students` s ON LOWER(s.`username`) = LOWER(d.`student_username`)
             LEFT JOIN `stavo_meta` settings ON settings.`meta_key` = 'settings'
             WHERE d.`verification_id` = :code LIMIT 1"
        );
        $documentStmt->execute([':code' => $code]);
        $record = $documentStmt->fetch();
        if ($record) {
            $recordType = 'document';
            $state = $record['revoked_at'] !== null ? 'revoked' : 'valid';
        }
    }
}

$stateLabels = [
    'valid' => ['Gültig', 'valid'],
    'expired' => ['Abgelaufen', 'expired'],
    'revoked' => ['Widerrufen', 'revoked'],
    'inactive' => ['Nicht mehr aktiv', 'expired'],
    'not_found' => ['Nicht gefunden', 'expired'],
];
$stateLabel = $stateLabels[$state] ?? $stateLabels['not_found'];
$hourlyCodeExpiresAt = date('H:i', ($currentHourBucket + 1) * 3600);
$schoolName = '';
$principalName = '';
if ($recordType === 'card') {
    $schoolName = (string) $record['school_name'];
    $principalName = (string) $record['principal_name'];
} elseif ($recordType === 'document') {
    $settings = json_decode((string) ($record['settings_json'] ?: '{}'), true);
    if (is_array($settings)) {
        $schoolName = (string) ($settings['school_line'] ?? '');
    }
}
header('X-Content-Type-Options: nosniff');
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO · Nachweis prüfen</title>
  <style>
    *{box-sizing:border-box}body{margin:0;padding:24px;background:#f4efff;color:#33243a;font-family:Arial,sans-serif}
    main{max-width:620px;margin:6vh auto;padding:28px;border:1px solid #e6deea;border-radius:20px;background:#fff;box-shadow:0 12px 32px #27143a20}
    .brand{color:#704b75;font-weight:800;letter-spacing:.08em}.status{margin:20px 0;padding:14px;border-radius:12px;font-size:1.15rem;font-weight:750}
    .valid{color:#17643b;background:#e8f7ed}.expired,.revoked{color:#8a2e3b;background:#fff0f0}
    dl{display:grid;grid-template-columns:150px 1fr;gap:10px}dt{color:#65596b}dd{margin:0;overflow-wrap:anywhere}
  </style>
</head>
<body>
<main>
  <div class="brand">STAVO · NACHWEISPRÜFUNG</div>
  <h1 style="font-size:1.45rem;">Verifikations-ID prüfen</h1>
  <?php if ($state === 'not_found'): ?>
    <div class="status expired">Dieser Code ist unbekannt oder nicht mehr aktuell. Bitte den digitalen Live-Ausweis mit der aktuellen stündlichen Verifikations-ID öffnen und erneut prüfen.</div>
    <form method="get"><label for="code">Verifikations-ID</label><input id="code" name="code" type="text" maxlength="32" pattern="[a-fA-F0-9]{32}" required value="<?= htmlspecialchars($code, ENT_QUOTES, 'UTF-8') ?>"><button type="submit">Prüfen</button></form>
  <?php else: ?>
    <div class="status <?= htmlspecialchars($stateLabel[1], ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($stateLabel[0], ENT_QUOTES, 'UTF-8') ?></div>
    <dl>
      <dt>Dokument</dt><dd><?= $recordType === 'card' ? ((string) $record['card_type'] === 'student' ? 'Schülerausweis' : 'Lehrerausweis') : 'Schulbescheinigung' ?></dd>
      <dt>Name</dt><dd><?= htmlspecialchars((string) ($record['person_name'] ?? ''), ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></dd>
      <dt>Schule</dt><dd><?= htmlspecialchars($schoolName, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></dd>
      <?php if ($recordType === 'card'): ?>
        <dt>Schuljahr</dt><dd><?= stavoSchoolYearLabel((int) $record['school_year_start']) ?> (gültig 01.08.<?= (int) $record['school_year_start'] ?>–31.07.<?= (int) $record['school_year_start'] + 1 ?>)</dd>
        <dt>Schulleitung</dt><dd><?= htmlspecialchars($principalName, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></dd>
      <?php else: ?>
        <dt>Ausgestellt am</dt><dd><?= htmlspecialchars((string) $record['issue_date'], ENT_QUOTES, 'UTF-8') ?></dd>
      <?php endif; ?>
      <dt>Verifikations-ID</dt><dd><?= htmlspecialchars($code, ENT_QUOTES, 'UTF-8') ?></dd>
      <?php if ($recordType === 'card'): ?><dt>Neuer Code wird erstellt um</dt><dd><?= htmlspecialchars($hourlyCodeExpiresAt, ENT_QUOTES, 'UTF-8') ?> Uhr</dd><?php endif; ?>
    </dl>
  <?php endif; ?>
  <p style="margin-top:24px;color:#65596b;font-size:.86rem;">Die Bestätigung erfolgt durch Abgleich mit dem aktuellen STAVO-Serverdatensatz. Ein kopiertes Bildzeichen allein bestätigt keine Echtheit.</p>
</main>
</body>
</html>
