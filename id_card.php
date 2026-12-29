<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
require_once __DIR__ . '/qr_code.php';
stavoStartSession();
if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

$db = stavoDb();
$cardId = is_string($_GET['id'] ?? null) ? trim($_GET['id']) : '';
if (preg_match('/^idc_[a-f0-9]{16}$/', $cardId) !== 1) {
    http_response_code(404);
    exit('Ausweis nicht gefunden.');
}

$stmt = $db->prepare(
    "SELECT c.*, u.`role`, u.`active` AS user_active,
            p.`first_name`, p.`last_name`, p.`school_email`, p.`photo_mime`, p.`photo_data`,
            s.`display_name` AS student_name, s.`class_label`
     FROM `stavo_identity_cards` c
     INNER JOIN `stavo_users` u ON LOWER(u.`username`) = LOWER(c.`username`)
     LEFT JOIN `stavo_user_profiles` p ON LOWER(p.`username`) = LOWER(c.`username`)
     LEFT JOIN `stavo_students` s ON LOWER(s.`username`) = LOWER(c.`username`) AND s.`active` = 1
     WHERE c.`id` = :card_id LIMIT 1"
);
$stmt->execute([':card_id' => $cardId]);
$card = $stmt->fetch();
if (
    !$card || $card['revoked_at'] !== null
    || (int) $card['school_year_start'] !== stavoCurrentSchoolYearStart()
    || (int) $card['user_active'] !== 1
) {
    http_response_code(404);
    exit('Dieser Ausweis ist nicht verfügbar. Bitte prüfe die Verifikations-ID auf der STAVO-Prüfseite.');
}

$username = strtolower((string) $card['username']);
$sessionUsers = [
    $_SESSION['stavo_sp_user'] ?? null,
    $_SESSION['stavo_teacher_user'] ?? null,
    $_SESSION['stavo_db_user'] ?? null,
];
$isOwner = false;
foreach ($sessionUsers as $sessionUser) {
    if (is_string($sessionUser) && strtolower(trim($sessionUser)) === $username) {
        $isOwner = true;
        break;
    }
}
$isManager = false;
foreach ([$_SESSION['stavo_sp_user'] ?? null, $_SESSION['stavo_teacher_user'] ?? null, $_SESSION['stavo_db_user'] ?? null] as $sessionUser) {
    if (is_string($sessionUser) && $sessionUser !== '' && stavoHasPermission($db, strtolower(trim($sessionUser)), 'identity.manage')) {
        $isManager = true;
        break;
    }
}
if (!$isOwner && !$isManager) {
    http_response_code(403);
    exit('Bitte melde dich mit deinem Konto an, um diesen Ausweis anzusehen.');
}

$schoolAddress = trim((string) $card['school_address']);
if ($schoolAddress === '') {
    $settingsStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'settings' LIMIT 1");
    $settingsStmt->execute();
    $settings = json_decode((string) ($settingsStmt->fetchColumn() ?: '{}'), true);
    $schoolAddress = is_array($settings) ? trim((string) ($settings['school_address'] ?? '')) : '';
}
if ($schoolAddress === '') {
    http_response_code(409);
    exit('Hinterlege zuerst die Schulanschrift in der Verwaltung und stelle den Ausweis anschließend neu aus.');
}

$publicBaseUrl = getenv('STAVO_PUBLIC_URL');
if (!is_string($publicBaseUrl) || trim($publicBaseUrl) === '') {
    $host = is_string($_SERVER['HTTP_HOST'] ?? null) ? trim($_SERVER['HTTP_HOST']) : '';
    if ($host === '' || preg_match('/[\x00-\x20\/\\\\?#@]/', $host) === 1) {
        http_response_code(500);
        exit('Die öffentliche Serveradresse ist ungültig. Bitte STAVO_PUBLIC_URL konfigurieren.');
    }
    $isHttps = stavoRequestIsHttps();
    $scriptDirectory = str_replace('\\', '/', dirname((string) ($_SERVER['SCRIPT_NAME'] ?? '/id_card.php')));
    $scriptDirectory = $scriptDirectory === '/' || $scriptDirectory === '.' ? '' : '/' . trim($scriptDirectory, '/');
    $publicBaseUrl = ($isHttps ? 'https://' : 'http://') . $host . $scriptDirectory;
}
$publicBaseUrl = rtrim(trim($publicBaseUrl), '/');
$publicUrlParts = parse_url($publicBaseUrl);
if (
    filter_var($publicBaseUrl, FILTER_VALIDATE_URL) === false
    || !is_array($publicUrlParts)
    || !in_array(strtolower((string) ($publicUrlParts['scheme'] ?? '')), ['http', 'https'], true)
    || empty($publicUrlParts['host'])
    || isset($publicUrlParts['user'])
    || isset($publicUrlParts['pass'])
    || isset($publicUrlParts['query'])
    || isset($publicUrlParts['fragment'])
) {
    http_response_code(500);
    exit('Die öffentliche Serveradresse ist ungültig. Bitte STAVO_PUBLIC_URL konfigurieren.');
}
$verifyUrlPrefix = $publicBaseUrl . '/verify.php?code=';
if (strlen($verifyUrlPrefix) + 32 > 134) {
    http_response_code(500);
    exit('Die Prüfadresse ist zu lang für einen Ausweis-QR-Code. Bitte STAVO_PUBLIC_URL kürzen.');
}

$hourBucket = intdiv(time(), 3600);
$newHourlyToken = bin2hex(random_bytes(16));
$db->prepare(
    "UPDATE `stavo_identity_cards`
     SET `verification_id` = IF(`verification_hour_bucket` = :current_bucket, `verification_id`, :new_token),
         `verification_hour_bucket` = :updated_bucket
     WHERE `id` = :card_id AND `revoked_at` IS NULL"
)->execute([
    ':current_bucket' => $hourBucket,
    ':new_token' => $newHourlyToken,
    ':updated_bucket' => $hourBucket,
    ':card_id' => $cardId,
]);
$tokenStmt = $db->prepare(
    "SELECT `verification_id` FROM `stavo_identity_cards`
     WHERE `id` = :card_id AND `verification_hour_bucket` = :hour_bucket AND `revoked_at` IS NULL
     LIMIT 1"
);
$tokenStmt->execute([':card_id' => $cardId, ':hour_bucket' => $hourBucket]);
$token = $tokenStmt->fetchColumn();
if (!is_string($token) || preg_match('/^[a-f0-9]{32}$/', $token) !== 1) {
    http_response_code(500);
    exit('Der aktuelle digitale Ausweiscode konnte nicht bereitgestellt werden.');
}

$name = trim((string) ($card['student_name'] ?? ''));
if ($name === '') {
    $name = trim((string) ($card['first_name'] ?? '') . ' ' . (string) ($card['last_name'] ?? ''));
}
$schoolName = trim((string) $card['school_name']);
$principalName = trim((string) $card['principal_name']);
$verifyUrl = $verifyUrlPrefix . rawurlencode($token);
$tokenExpiresAt = date('H:i', ($hourBucket + 1) * 3600);
$refreshAfterMilliseconds = max(250, (($hourBucket + 1) * 3600 - time()) * 1000 + 250);
$qrSvg = '';
$qrError = '';
try {
    $qrSvg = stavoQrCodeSvg($verifyUrl);
} catch (LengthException $exception) {
    $qrError = 'Die Prüfadresse ist zu lang für einen Ausweis-QR-Code. Bitte STAVO_PUBLIC_URL kürzen.';
}
header('Cache-Control: no-store, private');
header('X-Content-Type-Options: nosniff');
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title><?= htmlspecialchars((string) $card['card_type'] === 'student' ? 'Schülerausweis' : 'Lehrerausweis', ENT_QUOTES, 'UTF-8') ?> · STAVO</title>
  <style>
    * { box-sizing:border-box; }
    body { margin:0; padding:24px; color:#33243a; font-family:Arial,sans-serif; background:#f4efff; }
    .card { position:relative; width:min(820px,100%); min-height:480px; margin:0 auto; padding:30px; overflow:hidden; border:2px solid #6f4a78; border-radius:24px; background:linear-gradient(135deg,#fff 0%,#f8f2ff 100%); box-shadow:0 12px 32px #27143a20; }
    .top { display:flex; justify-content:space-between; gap:18px; align-items:flex-start; border-bottom:2px solid #eadcf0; padding-bottom:16px; }
    .brand { color:#6f4a78; font-size:1.55rem; font-weight:800; letter-spacing:.08em; }
    .kind { color:#704b75; font-size:1.05rem; font-weight:700; text-align:right; }
    .main { display:grid; grid-template-columns:150px 1fr; gap:26px; padding:26px 0 20px; }
    .photo { width:150px; height:178px; object-fit:cover; border:1px solid #c9b7d0; border-radius:12px; background:#efe7f6; }
    .name { font-size:1.75rem; font-weight:750; margin:2px 0 12px; }
    .meta { margin:7px 0; color:#5f5265; }
    .stamp { margin-top:20px; padding:14px; border:2px solid #875a8b; border-radius:14px; color:#65396f; max-width:370px; }
    .stamp strong { display:block; font-size:1.1rem; }
    .school-address { margin-top:4px; white-space:pre-line; color:#5f5265; }
    .verification-row { display:flex; justify-content:space-between; align-items:center; gap:18px; margin-top:20px; padding-top:14px; border-top:1px solid #e1d4e5; }
    .verification { color:#65596b; font-size:.84rem; overflow-wrap:anywhere; }
    .qr-code { flex:0 0 142px; width:142px; text-align:center; color:#5f5265; font-size:.78rem; font-weight:700; }
    .qr-code svg { display:block; width:138px; height:138px; margin:4px auto 0; border:1px solid #ddd2e2; }
    .qr-error { max-width:190px; color:#8a2e3b; font-size:.8rem; }
    .actions { width:min(820px,100%); margin:16px auto; text-align:right; }
    .print-warning { display:none; }
    @media(max-width:540px) { body{padding:10px}.card{padding:18px}.main{grid-template-columns:100px 1fr;gap:14px}.photo{width:100px;height:125px}.name{font-size:1.35rem}.top{align-items:center}.verification-row{align-items:flex-start}.qr-code{flex-basis:112px;width:112px}.qr-code svg{width:108px;height:108px} }
    @media print { body{padding:0;background:#fff}.card,.actions{display:none!important}.print-warning{display:block!important;padding:24px;font:18px Arial,sans-serif;color:#33243a} }
  </style>
</head>
<body>
  <div class="actions">Digitaler Live-Ausweis · QR-Code und Verifikations-ID wechseln zu jeder vollen Stunde.</div>
  <div class="print-warning">Dieser Ausweis ist nur live digital gültig. Der QR-Code und die Verifikations-ID wechseln stündlich; Ausdrucke sind nicht prüfbar.</div>
  <main class="card">
    <div class="top">
      <div><div class="brand">STAVO</div><div><?= htmlspecialchars($schoolName, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></div><div class="school-address"><?= htmlspecialchars($schoolAddress, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></div></div>
      <div class="kind"><?= (string) $card['card_type'] === 'student' ? 'SCHÜLERAUSWEIS' : 'LEHRERAUSWEIS' ?><br>Schuljahr <?= stavoSchoolYearLabel((int) $card['school_year_start']) ?></div>
    </div>
    <div class="main">
      <?php if (is_string($card['photo_data'] ?? null) && (string) ($card['photo_mime'] ?? '') !== ''): ?>
        <img class="photo" src="data:<?= htmlspecialchars((string) $card['photo_mime'], ENT_QUOTES, 'UTF-8') ?>;base64,<?= base64_encode((string) $card['photo_data']) ?>" alt="Ausweisfoto">
      <?php else: ?>
        <div class="photo" aria-label="Kein Foto hinterlegt"></div>
      <?php endif; ?>
      <div>
        <div class="name"><?= htmlspecialchars($name !== '' ? $name : $username, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></div>
        <?php if ((string) $card['card_type'] === 'student' && trim((string) ($card['class_label'] ?? '')) !== ''): ?><div class="meta">Klasse <?= htmlspecialchars((string) $card['class_label'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></div><?php endif; ?>
        <div class="meta"><?= htmlspecialchars((string) $card['school_email'], ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></div>
        <div class="stamp"><strong>Schuljahr <?= stavoSchoolYearLabel((int) $card['school_year_start']) ?></strong>Gültig 01.08.<?= (int) $card['school_year_start'] ?>–31.07.<?= (int) $card['school_year_start'] + 1 ?><br>Digital ausgestellt durch STAVO<br><?= htmlspecialchars($principalName, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?> · Schulleitung</div>
      </div>
    </div>
    <div class="verification-row">
      <div class="verification">Verifikations-ID: <strong><?= htmlspecialchars($token, ENT_QUOTES, 'UTF-8') ?></strong><br>Dieser Code wird erneuert um <?= htmlspecialchars($tokenExpiresAt, ENT_QUOTES, 'UTF-8') ?> Uhr.<br>Echtheit und aktuellen Status online prüfen: <a href="<?= htmlspecialchars($verifyUrl, ENT_QUOTES, 'UTF-8') ?>"><?= htmlspecialchars($verifyUrl, ENT_QUOTES, 'UTF-8') ?></a></div>
      <?php if ($qrSvg !== ''): ?><div class="qr-code">QR-Code scannen<?= $qrSvg ?></div><?php else: ?><div class="qr-error" role="status"><?= htmlspecialchars($qrError, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8') ?></div><?php endif; ?>
    </div>
  </main>
<script nonce="<?= stavoCspNonce() ?>">
  window.setTimeout(function () {
    window.location.reload();
  }, <?= $refreshAfterMilliseconds ?>);
</script>
</body>
</html>
