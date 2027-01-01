<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
require_once __DIR__ . '/timetable.php';
stavoStartSession();
header('Cache-Control: private, no-store');

if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

function sph(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function spCsrfToken(): string
{
    if (empty($_SESSION['sp_csrf_token'])) {
        $_SESSION['sp_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['sp_csrf_token'];
}

function verifySpCsrf(): bool
{
    $token = $_POST['csrf_token'] ?? '';
    return is_string($token) && hash_equals(spCsrfToken(), $token);
}

function spIntegerValue(mixed $value): int|false
{
    if (!is_string($value) && !is_int($value)) {
        return false;
    }
    return filter_var($value, FILTER_VALIDATE_INT);
}

function spCanAccessStudentProfile(PDO $db, string $username, string $role, string $studentId): bool
{
    if ($role === 'student') {
        $stmt = $db->prepare(
            "SELECT 1 FROM `stavo_students`
             WHERE `id` = :student_id AND LOWER(`username`) = :username AND `active` = 1 LIMIT 1"
        );
        $stmt->execute([':student_id' => $studentId, ':username' => strtolower($username)]);
        return (bool) $stmt->fetchColumn();
    }
    if ($role === 'parent') {
        $stmt = $db->prepare(
            "SELECT 1
             FROM `stavo_parent_students` ps
             INNER JOIN `stavo_students` s ON s.`id` = ps.`student_id`
             WHERE LOWER(ps.`parent_username`) = :username AND s.`id` = :student_id
               AND s.`active` = 1 AND s.`share_with_parents` = 1
             LIMIT 1"
        );
        $stmt->execute([':username' => strtolower($username), ':student_id' => $studentId]);
        return (bool) $stmt->fetchColumn();
    }
    return false;
}

$db = stavoDb();
$errors = [];
$notices = [];

if (isset($_GET['logout'])) {
    if (!empty($_SESSION['stavo_sp_user'])) {
        stavoWriteAuditLog($db, (string) $_SESSION['stavo_sp_user'], 'auth.sp_logout', 'session', '', 'Logout Schüler/Eltern');
    }
    unset($_SESSION['stavo_sp_user'], $_SESSION['stavo_sp_role']);
    header('Location: student_parent.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'sp_login') {
    if (!verifySpCsrf()) {
        $errors[] = 'Sicherheitstoken ungültig. Bitte Seite neu laden.';
    } else {
        $u = strtolower(trim((string) ($_POST['username'] ?? '')));
        $p = (string) ($_POST['password'] ?? '');
        if (!verifyDbCredentials($u, $p)) {
            $errors[] = stavoConsumeRateLimitNotice()
                ? stavoLoginRateLimitMessage($db, $u)
                : 'Benutzername oder Passwort ungültig.';
        } else {
            $rStmt = $db->prepare("SELECT `role` FROM `stavo_users` WHERE LOWER(`username`) = :u AND `active` = 1 LIMIT 1");
            $rStmt->execute([':u' => $u]);
            $role = strtolower((string) ($rStmt->fetchColumn() ?? ''));
            if (stavoUserRequiresMfa($db, $u)) {
                stavoBeginMfaChallenge($u, 'student_parent');
                header('Location: mfa.php');
                exit;
            }
            session_regenerate_id(true);
            $_SESSION['stavo_sp_user'] = $u;
            $_SESSION['stavo_sp_role'] = $role !== '' ? $role : 'student';
            stavoMarkAuthenticatedSession();
            stavoSyncSessionPasswordGeneration($db, $u);
            stavoWriteAuditLog($db, $u, 'auth.sp_login', 'session', $u, 'Login Schüler/Eltern');
            header('Location: student_parent.php');
            exit;
        }
    }
}

$spUser = isset($_SESSION['stavo_sp_user']) && is_string($_SESSION['stavo_sp_user']) && $_SESSION['stavo_sp_user'] !== ''
    ? strtolower(trim($_SESSION['stavo_sp_user']))
    : null;
$spRole = '';
if ($spUser !== null) {
    $accountStmt = $db->prepare("SELECT `role` FROM `stavo_users` WHERE LOWER(`username`) = :u AND `active` = 1 LIMIT 1");
    $accountStmt->execute([':u' => $spUser]);
    $spRole = strtolower((string) ($accountStmt->fetchColumn() ?? ''));
    if ($spRole === '') {
        unset($_SESSION['stavo_sp_user'], $_SESSION['stavo_sp_role']);
        $spUser = null;
    } else {
        $_SESSION['stavo_sp_role'] = $spRole;
    }
}

$homeworkSubmit = $spUser !== null && stavoHasPermission($db, $spUser, 'homework.submit');
$excuseSubmit = $spUser !== null && stavoHasPermission($db, $spUser, 'excuses.submit');
if ($spUser !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $action = is_string($_POST['action'] ?? null) ? $_POST['action'] : '';
    if (in_array($action, ['submit_homework', 'submit_excuse'], true)) {
        if (!verifySpCsrf()) {
            $errors[] = 'Sicherheitstoken abgelaufen. Bitte Seite neu laden.';
        } elseif ($action === 'submit_homework') {
            if (!$homeworkSubmit || !in_array($spRole, ['student', 'parent'], true)) {
                $errors[] = 'Keine Berechtigung zum Einreichen dieser Hausaufgabe.';
            } else {
                $homeworkId = is_string($_POST['homework_id'] ?? null) ? trim($_POST['homework_id']) : '';
                $studentId = is_string($_POST['student_id'] ?? null) ? trim($_POST['student_id']) : '';
                $homeworkStmt = $db->prepare("SELECT `class_name` FROM `stavo_homework` WHERE `id` = :id LIMIT 1");
                $homeworkStmt->execute([':id' => $homeworkId]);
                $homeworkClass = $homeworkStmt->fetchColumn();
                $file = $_FILES['homework_photo'] ?? null;
                if (
                    !is_string($homeworkClass)
                    || !spCanAccessStudentProfile($db, $spUser, $spRole, $studentId)
                    || !is_array($file)
                    || (int) ($file['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK
                    || !isset($file['tmp_name']) || !is_string($file['tmp_name'])
                    || !is_uploaded_file($file['tmp_name'])
                ) {
                    $errors[] = 'Bitte wähle eine Hausaufgabe, ein freigegebenes Schülerprofil und ein gültiges Foto aus.';
                } else {
                    $classStmt = $db->prepare(
                        "SELECT 1 FROM `stavo_students`
                         WHERE `id` = :student_id AND `class_label` = :class_name AND `active` = 1 LIMIT 1"
                    );
                    $classStmt->execute([':student_id' => $studentId, ':class_name' => $homeworkClass]);
                    $fileSize = (int) ($file['size'] ?? 0);
                    $imageInfo = $fileSize > 0 && $fileSize <= 5 * 1024 * 1024
                        ? @getimagesize($file['tmp_name'])
                        : false;
                    $finfo = class_exists('finfo') ? new finfo(FILEINFO_MIME_TYPE) : null;
                    $mime = $finfo instanceof finfo ? $finfo->file($file['tmp_name']) : false;
                    $allowedImages = [
                        'image/jpeg' => true,
                        'image/png' => true,
                        'image/webp' => true,
                    ];
                    if (
                        !$classStmt->fetchColumn() || !is_array($imageInfo)
                        || !is_string($mime) || !isset($allowedImages[$mime])
                        || (int) ($imageInfo[0] ?? 0) > 8000 || (int) ($imageInfo[1] ?? 0) > 8000
                        || (int) ($imageInfo[0] ?? 0) * (int) ($imageInfo[1] ?? 0) > 32000000
                    ) {
                        $errors[] = 'Das Foto muss ein gültiges JPEG-, PNG- oder WebP-Bild mit höchstens 5 MB sein.';
                    } else {
                        try {
                            $photo = stavoReencodeUploadedPhoto($file['tmp_name'], $mime);
                            $photoData = $photo['data'];
                            $photoMime = $photo['mime'];
                            $photoSha256 = $photo['sha256'];
                            $submissionId = 'hws_' . bin2hex(random_bytes(8));
                            $submissionStmt = $db->prepare(
                                "INSERT INTO `stavo_homework_submissions`
                                 (`id`, `homework_id`, `student_id`, `submitted_by`, `photo_mime`, `photo_data`, `photo_sha256`)
                                 VALUES (:id, :homework_id, :student_id, :submitted_by, :photo_mime, :photo_data, :photo_sha256)
                                 ON DUPLICATE KEY UPDATE
                                  `id` = VALUES(`id`), `submitted_by` = VALUES(`submitted_by`),
                                  `photo_mime` = VALUES(`photo_mime`), `photo_data` = VALUES(`photo_data`),
                                  `photo_sha256` = VALUES(`photo_sha256`), `submitted_at` = CURRENT_TIMESTAMP"
                            );
                            $submissionStmt->bindValue(':id', $submissionId);
                            $submissionStmt->bindValue(':homework_id', $homeworkId);
                            $submissionStmt->bindValue(':student_id', $studentId);
                            $submissionStmt->bindValue(':submitted_by', $spUser);
                            $submissionStmt->bindValue(':photo_mime', $photoMime);
                            $submissionStmt->bindValue(':photo_data', $photoData, PDO::PARAM_LOB);
                            $submissionStmt->bindValue(':photo_sha256', $photoSha256);
                            $db->beginTransaction();
                            $submissionStmt->execute();
                            $db->prepare(
                                "DELETE FROM `stavo_homework_reviews`
                                 WHERE `homework_id` = :homework_id AND `student_id` = :student_id"
                            )->execute([':homework_id' => $homeworkId, ':student_id' => $studentId]);
                            $db->commit();
                            stavoWriteAuditLog($db, $spUser, 'homework.submit', 'homework', $homeworkId, $studentId . ' · Foto');
                            header('Location: student_parent.php?homework_submitted=1');
                            exit;
                        } catch (Throwable $exception) {
                            $errors[] = $exception->getMessage();
                        }
                    }
                }
            }
        } elseif ($action === 'submit_excuse') {
            if (!$excuseSubmit || !in_array($spRole, ['student', 'parent'], true)) {
                $errors[] = 'Keine Berechtigung zum Einreichen einer Entschuldigung.';
            } else {
                $studentId = is_string($_POST['student_id'] ?? null) ? trim($_POST['student_id']) : '';
                $startDate = is_string($_POST['start_date'] ?? null) ? trim($_POST['start_date']) : '';
                $endDate = is_string($_POST['end_date'] ?? null) ? trim($_POST['end_date']) : '';
                $allDay = ($_POST['all_day'] ?? '') === '1';
                $periodStart = $allDay ? 1 : spIntegerValue($_POST['period_start'] ?? null);
                $periodEnd = $allDay ? 9 : spIntegerValue($_POST['period_end'] ?? null);
                $reason = is_string($_POST['reason'] ?? null) ? trim($_POST['reason']) : '';
                $validDates = preg_match('/^\d{4}-\d{2}-\d{2}$/', $startDate) === 1
                    && preg_match('/^\d{4}-\d{2}-\d{2}$/', $endDate) === 1;
                if ($validDates) {
                    [$startYear, $startMonth, $startDay] = array_map('intval', explode('-', $startDate));
                    [$endYear, $endMonth, $endDay] = array_map('intval', explode('-', $endDate));
                    $validDates = checkdate($startMonth, $startDay, $startYear)
                        && checkdate($endMonth, $endDay, $endYear)
                        && $startDate <= $endDate
                        && (strtotime($endDate) - strtotime($startDate)) <= 366 * 86400;
                }
                if (
                    !$validDates || $periodStart === false || $periodEnd === false
                    || $periodStart < 1 || $periodEnd > 9 || $periodStart > $periodEnd
                    || mb_strlen($reason, 'UTF-8') > 2000
                    || !spCanAccessStudentProfile($db, $spUser, $spRole, $studentId)
                ) {
                    $errors[] = 'Bitte prüfe Schülerprofil, Datum und Stunden der Entschuldigung.';
                } else {
                    $excuseId = 'exc_' . bin2hex(random_bytes(8));
                    $db->prepare(
                        "INSERT INTO `stavo_excuses`
                         (`id`, `student_id`, `start_date`, `end_date`, `all_day`, `period_start`, `period_end`,
                          `reason`, `source`, `status`, `submitted_by`)
                         VALUES (:id, :student_id, :start_date, :end_date, :all_day, :period_start, :period_end,
                          :reason, 'online', 'pending', :submitted_by)"
                    )->execute([
                        ':id' => $excuseId,
                        ':student_id' => $studentId,
                        ':start_date' => $startDate,
                        ':end_date' => $endDate,
                        ':all_day' => $allDay ? 1 : 0,
                        ':period_start' => $allDay ? 1 : $periodStart,
                        ':period_end' => $allDay ? 9 : $periodEnd,
                        ':reason' => $reason,
                        ':submitted_by' => $spUser,
                    ]);
                    stavoWriteAuditLog($db, $spUser, 'excuse.submit', 'excuse', $excuseId, $studentId);
                    header('Location: student_parent.php?excuse_submitted=1');
                    exit;
                }
            }
        }
    }
}
if (($_GET['homework_submitted'] ?? '') === '1') {
    $notices[] = 'Das Hausaufgabenfoto wurde eingereicht.';
}
if (($_GET['excuse_submitted'] ?? '') === '1') {
    $notices[] = 'Die Entschuldigung wurde eingereicht und wartet auf Prüfung.';
}

$students = [];
$classbookEntries = [];
$homeworkEntries = [];
$attendanceEntries = [];
$excuseEntries = [];
$submissionProfiles = [];
$hasStudentParentAccess = false;
$canViewHomework = false;
$canViewAttendance = false;
$canViewGrades = false;
$gradeEntries = [];
$personalSchedules = [];
$scheduleTimes = [];

if ($spUser !== null) {
    $canViewAllStudents = stavoHasPermission($db, $spUser, 'students.view');
    $canViewClassbook = stavoHasPermission($db, $spUser, 'classbook.view');
    $canViewHomework = stavoHasPermission($db, $spUser, 'homework.view');
    $canViewAttendance = stavoHasPermission($db, $spUser, 'attendance.view');
    $canViewGrades = stavoHasPermission($db, $spUser, 'grades.view');
    $hasStudentParentAccess = $canViewAllStudents
        || $canViewClassbook
        || $canViewHomework
        || $canViewGrades
        || in_array($spRole, ['student', 'parent'], true);

    if ($canViewHomework && $spRole === 'parent') {
        $homeworkStmt = $db->prepare(
            "SELECT DISTINCT h.*, s.`id` AS learner_id, s.`display_name` AS learner_name,
                    sub.`submitted_at`, review.`status` AS review_status
             FROM `stavo_homework` h
             INNER JOIN `stavo_parent_students` ps ON LOWER(ps.parent_username) = :parent_username
             INNER JOIN `stavo_students` s ON s.id = ps.student_id
                 AND s.class_label = h.class_name
             LEFT JOIN `stavo_homework_submissions` sub
               ON sub.`homework_id` = h.`id` AND sub.`student_id` = s.`id`
             LEFT JOIN `stavo_homework_reviews` review
               ON review.`homework_id` = h.`id` AND review.`student_id` = s.`id`
             WHERE s.active = 1 AND s.share_with_parents = 1
             ORDER BY h.lesson_date DESC, h.period_number DESC
             LIMIT 100"
        );
        $homeworkStmt->execute([':parent_username' => $spUser]);
        $homeworkEntries = $homeworkStmt->fetchAll();
    } elseif ($canViewHomework && $spRole === 'student') {
        $homeworkStmt = $db->prepare(
            "SELECT DISTINCT h.*, s.`id` AS learner_id, s.`display_name` AS learner_name,
                    sub.`submitted_at`, review.`status` AS review_status
             FROM `stavo_homework` h
             INNER JOIN `stavo_students` s ON LOWER(s.username) = :student_username
                 AND s.class_label = h.class_name
             LEFT JOIN `stavo_homework_submissions` sub
               ON sub.`homework_id` = h.`id` AND sub.`student_id` = s.`id`
             LEFT JOIN `stavo_homework_reviews` review
               ON review.`homework_id` = h.`id` AND review.`student_id` = s.`id`
             WHERE s.active = 1
             ORDER BY h.lesson_date DESC, h.period_number DESC
             LIMIT 100"
        );
        $homeworkStmt->execute([':student_username' => $spUser]);
        $homeworkEntries = $homeworkStmt->fetchAll();
    }

    if ($spRole === 'parent' && !$canViewAllStudents) {
        $stStmt = $db->prepare(
            "SELECT s.*, ps.relation_label
             FROM `stavo_parent_students` ps
             INNER JOIN `stavo_students` s ON s.id = ps.student_id
             WHERE LOWER(ps.parent_username) = :u AND s.active = 1 AND s.share_with_parents = 1
             ORDER BY s.display_name ASC"
        );
        $stStmt->execute([':u' => $spUser]);
        $students = $stStmt->fetchAll();

        if ($canViewClassbook) {
            $cbStmt = $db->query(
                "SELECT * FROM `stavo_classbook_entries`
                 WHERE `visible_to_parents` = 1
                 ORDER BY `entry_date` DESC, `created_at` DESC
                 LIMIT 30"
            );
            $classbookEntries = $cbStmt->fetchAll();
        }
    } elseif ($spRole === 'student' && !$canViewAllStudents) {
        $stStmt = $db->prepare(
            "SELECT * FROM `stavo_students`
             WHERE LOWER(`username`) = :u AND `active` = 1"
        );
        $stStmt->execute([':u' => $spUser]);
        $students = $stStmt->fetchAll();

        if ($canViewClassbook) {
            $cbStmt = $db->query(
                "SELECT * FROM `stavo_classbook_entries`
                 WHERE `visible_to_students` = 1
                 ORDER BY `entry_date` DESC, `created_at` DESC
                 LIMIT 30"
            );
            $classbookEntries = $cbStmt->fetchAll();
        }
    } else {
        if ($canViewAllStudents) {
            $students = $db->query("SELECT * FROM `stavo_students` WHERE `active` = 1 ORDER BY `class_label` ASC, `display_name` ASC LIMIT 30")->fetchAll();
        }
        if ($canViewClassbook) {
            $classbookEntries = $db->query("SELECT * FROM `stavo_classbook_entries` ORDER BY `entry_date` DESC, `created_at` DESC LIMIT 30")->fetchAll();
        }
    }

    if ($spRole === 'parent') {
        $profileStmt = $db->prepare(
            "SELECT s.*
             FROM `stavo_parent_students` ps
             INNER JOIN `stavo_students` s ON s.`id` = ps.`student_id`
             WHERE LOWER(ps.`parent_username`) = :username
               AND s.`active` = 1 AND s.`share_with_parents` = 1"
        );
        $profileStmt->execute([':username' => $spUser]);
        $submissionProfiles = $profileStmt->fetchAll();
    } elseif ($spRole === 'student') {
        $profileStmt = $db->prepare(
            "SELECT * FROM `stavo_students`
             WHERE LOWER(`username`) = :username AND `active` = 1"
        );
        $profileStmt->execute([':username' => $spUser]);
        $submissionProfiles = $profileStmt->fetchAll();
    }
    $moduleSettings = stavoGetModuleSettings($db);
    if (!empty($moduleSettings['timetable']) && $submissionProfiles !== []) {
        foreach ($submissionProfiles as $profile) {
            $personalSchedules[(string) $profile['id']] = stavoLoadStudentTimetable(
                $db,
                (string) $profile['id'],
                (string) $profile['class_label']
            );
        }
        foreach ($db->query("SELECT `period_number`, `start_time`, `end_time` FROM `stavo_period_times` WHERE `period_number` BETWEEN 1 AND 9")->fetchAll() as $periodTime) {
            $scheduleTimes[(int) $periodTime['period_number']] = $periodTime;
        }
    }
    $profileIds = array_map(static fn(array $profile): string => (string) $profile['id'], $submissionProfiles);
    if ($canViewGrades && $profileIds !== [] && in_array($spRole, ['student', 'parent'], true)) {
        $placeholders = implode(',', array_fill(0, count($profileIds), '?'));
        $visibilityColumn = $spRole === 'parent' ? 'visible_to_parents' : 'visible_to_students';
        $parentShareClause = $spRole === 'parent' ? ' AND s.`share_with_parents` = 1' : '';
        $gradesStmt = $db->prepare(
            "SELECT g.`grade_value`, g.`points`, g.`feedback`, g.`updated_at`,
                    a.`subject`, a.`title`, a.`assessment_date`, a.`max_points`,
                    s.`display_name`, s.`class_label`
             FROM `stavo_student_grades` g
             INNER JOIN `stavo_assessments` a ON a.`id` = g.`assessment_id`
             INNER JOIN `stavo_students` s ON s.`id` = g.`student_id`
             WHERE g.`student_id` IN ({$placeholders})
               AND s.`active` = 1{$parentShareClause} AND a.`{$visibilityColumn}` = 1
             ORDER BY a.`assessment_date` DESC, a.`created_at` DESC
             LIMIT 200"
        );
        $gradesStmt->execute($profileIds);
        $gradeEntries = $gradesStmt->fetchAll();
    }
    if ($canViewAttendance && $profileIds !== [] && in_array($spRole, ['student', 'parent'], true)) {
        $placeholders = implode(',', array_fill(0, count($profileIds), '?'));
        $attendanceStmt = $db->prepare(
            "SELECT a.*, s.`display_name`
             FROM `stavo_attendance` a
             INNER JOIN `stavo_students` s ON s.`id` = a.`student_id`
             WHERE a.`student_id` IN ({$placeholders})
               AND a.`attendance_date` >= DATE_SUB(CURDATE(), INTERVAL 180 DAY)
             ORDER BY a.`attendance_date` DESC, a.`period_number` DESC
             LIMIT 200"
        );
        $attendanceStmt->execute($profileIds);
        $attendanceEntries = $attendanceStmt->fetchAll();
        $excuseStmt = $db->prepare(
            "SELECT * FROM `stavo_excuses`
             WHERE `student_id` IN ({$placeholders})
               AND `end_date` >= DATE_SUB(CURDATE(), INTERVAL 180 DAY)
             ORDER BY `start_date` DESC, `created_at` DESC
             LIMIT 100"
        );
        $excuseStmt->execute($profileIds);
        $excuseEntries = $excuseStmt->fetchAll();
    }
}
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO – Schüler- &amp; Elternbereich</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    .sp-field { min-width: 0; margin-bottom: 14px; }
    .sp-field label { display: block; color: var(--stavo-ink); font-weight: 650; font-size: 0.9rem; margin-bottom: 6px; }
    .sp-err { background: #fdecec; color: #8c1c23; border: 1px solid #f5c2c7; padding: 12px 14px; border-radius: 12px; margin-top: 14px; font-weight: 600; }
    .sp-timetable-wrap { overflow-x: auto; }
    .sp-timetable { width: 100%; min-width: 700px; border-collapse: collapse; }
    .sp-timetable th, .sp-timetable td { padding: 9px; border: 1px solid var(--stavo-line); text-align: left; vertical-align: top; }
    .sp-timetable th { background: #f6effa; }
  </style>
</head>
<body>
<header class="site-header">
  <div class="container header-inner">
    <a class="brand-link" href="index.php">
      <span class="brand-mark" aria-hidden="true">S</span>
      <span>
        STAVO · Schüler &amp; Eltern
        <span class="brand-sub">Freigegebene Klassen- und Schulinfos</span>
      </span>
    </a>
    <nav aria-label="Navigation">
      <ul class="nav-list">
        <li><a href="index.php">Startseite</a></li>
        <li><a href="handbook.php">Handbuch</a></li>
        <li><a href="stavo_hub.php">Kommunikation &amp; Hilfe</a></li>
        <li><a href="teachers.php">Lehrer-Portal</a></li>
        <?php if ($spUser !== null): ?><li><a href="profile.php?portal=student_parent">Mein Profil &amp; Dokumente</a></li><?php endif; ?>
        <li><a class="nav-pill" href="admin.php">Team-Studio</a></li>
        <?php if ($spUser !== null): ?>
          <li><a href="student_parent.php?logout=1">Logout (<?= sph($spUser) ?>)</a></li>
        <?php endif; ?>
      </ul>
    </nav>
  </div>
</header>

<main class="container" style="padding-bottom:56px;">
  <?php foreach ($notices as $notice): ?>
    <div class="notice" style="margin-top:14px;"><?= sph($notice) ?></div>
  <?php endforeach; ?>
  <?php foreach ($errors as $e): ?>
    <div class="sp-err"><?= sph($e) ?></div>
  <?php endforeach; ?>

  <?php if ($spUser === null): ?>
    <div class="surface" style="max-width:440px; margin:36px auto;">
      <h1 style="margin:0 0 6px; font-size:1.3rem; color:var(--stavo-plum);">Schüler- &amp; Eltern-Login</h1>
      <p style="margin:0 0 16px; color:var(--stavo-muted); font-size:0.92rem;">
        Zugriff auf dein Profil und freigegebene Klassenbuch-Einträge.
      </p>
      <form method="post">
        <input type="hidden" name="csrf_token" value="<?= sph(spCsrfToken()) ?>">
        <input type="hidden" name="action" value="sp_login">
        <div class="sp-field">
          <label for="sp_u">Benutzername</label>
          <input id="sp_u" name="username" type="text" required autocomplete="username">
        </div>
        <div class="sp-field">
          <label for="sp_p">Passwort</label>
          <input id="sp_p" name="password" type="password" required autocomplete="current-password">
        </div>
        <button class="btn" style="width:100%; justify-content:center; background:var(--stavo-wine); color:#fff;" type="submit">Einloggen</button>
      </form>
    </div>
  <?php else: ?>
    <?php if (!$hasStudentParentAccess): ?>
      <div class="surface" style="margin-top:20px;">Für diesen Bereich hast du keine Berechtigung. Wende dich an die Schuladministration.</div>
    <?php else: ?>
    <div class="grid-2" style="margin-top:20px;">
      <section class="surface">
        <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Freigegebene Profile</h2>
        <?php if (empty($students)): ?>
          <p style="margin:0; color:var(--stavo-muted);">Keine freigegebenen Profile für diesen Account hinterlegt.</p>
        <?php else: ?>
          <?php foreach ($students as $st): ?>
            <div class="event-card">
              <div class="event-top">
                <span class="tag"><?= sph((string) $st['group_tag']) ?></span>
                <?php if ((string) $st['class_label'] !== ''): ?>
                  <small style="color:var(--stavo-muted);">Klasse <?= sph((string) $st['class_label']) ?></small>
                <?php endif; ?>
              </div>
              <strong><?= sph((string) $st['display_name']) ?></strong>
              <?php if (!empty($st['relation_label'])): ?>
                <div style="font-size:0.84rem; color:var(--stavo-muted);">Bezug: <?= sph((string) $st['relation_label']) ?></div>
              <?php endif; ?>
              <?php if ((string) $st['support_note'] !== ''): ?>
                <p style="margin:6px 0 0; font-size:0.92rem;"><?= nl2br(sph((string) $st['support_note'])) ?></p>
              <?php endif; ?>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </section>

      <section class="surface">
        <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Freigegebene Klassenbuch-Einträge</h2>
        <?php if (empty($classbookEntries)): ?>
          <p style="margin:0; color:var(--stavo-muted);">Keine freigegebenen Einträge vorhanden.</p>
        <?php else: ?>
          <?php foreach ($classbookEntries as $cb): ?>
            <article class="event-card">
              <div class="event-top">
                <span class="tag"><?= sph((string) $cb['entry_date']) ?> · <?= sph((string) $cb['slot_label']) ?></span>
                <small style="color:var(--stavo-muted);"><?= sph((string) $cb['mood_tag']) ?></small>
              </div>
              <h3 style="margin:0 0 4px; font-size:1.05rem;"><?= sph((string) $cb['topic_summary']) ?></h3>
              <div style="font-size:0.84rem; color:var(--stavo-muted); margin-bottom:4px;">
                <?= sph((string) $cb['group_or_class']) ?> · <?= sph((string) $cb['room_label']) ?>
              </div>
              <?php if ((string) $cb['notes'] !== ''): ?>
                <p style="margin:0; font-size:0.92rem;"><?= nl2br(sph((string) $cb['notes'])) ?></p>
              <?php endif; ?>
              <?php if ((string) $cb['follow_up'] !== ''): ?>
                <div style="font-size:0.86rem; color:var(--stavo-wine); margin-top:6px;">
                  <strong>Nachfassen:</strong> <?= sph((string) $cb['follow_up']) ?>
                </div>
              <?php endif; ?>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>
      </section>
    </div>
    <?php if ($personalSchedules !== []): ?>
      <section class="surface" style="margin-top:18px;">
        <h2 style="margin:0 0 8px;color:var(--stavo-plum);">Persönlicher Wochenstundenplan</h2>
        <p style="color:var(--stavo-muted);">Wiederkehrender Wochenplan einschließlich individueller Stunden. Tagesaktuelle Vertretungen werden hier nicht eingerechnet; bitte zusätzlich den <a href="plan.php">Vertretungsplan</a> beachten.</p>
        <?php foreach ($submissionProfiles as $profile): ?>
          <?php $personalSchedule = $personalSchedules[(string) $profile['id']]; ?>
          <h3><?= sph((string) $profile['display_name']) ?> · <?= sph((string) $profile['class_label']) ?></h3>
          <div class="sp-timetable-wrap"><table class="sp-timetable">
            <thead><tr><th>Stunde</th><th>Montag</th><th>Dienstag</th><th>Mittwoch</th><th>Donnerstag</th><th>Freitag</th></tr></thead>
            <tbody>
              <?php for ($period = 1; $period <= 9; $period++): ?>
                <tr><th><?= $period ?>. Stunde
                  <?php if (!empty($scheduleTimes[$period]['start_time']) && !empty($scheduleTimes[$period]['end_time'])): ?>
                    <small style="display:block;white-space:nowrap;"><?= sph((string) $scheduleTimes[$period]['start_time']) ?>–<?= sph((string) $scheduleTimes[$period]['end_time']) ?></small>
                  <?php endif; ?>
                </th>
                <?php for ($day = 1; $day <= 5; $day++): ?>
                  <?php $lesson = $personalSchedule[$day][$period] ?? null; ?>
                  <td>
                    <?php if ($lesson === null): ?>–<?php elseif ($lesson['source'] === 'free'): ?>Frei
                    <?php else: ?>
                      <strong><?= sph($lesson['subject']) ?></strong>
                      <?php if ($lesson['teacher'] !== ''): ?><div><?= sph($lesson['teacher']) ?></div><?php endif; ?>
                      <?php if ($lesson['room'] !== ''): ?><div>Raum <?= sph($lesson['room']) ?></div><?php endif; ?>
                    <?php endif; ?>
                  </td>
                <?php endfor; ?>
                </tr>
              <?php endfor; ?>
            </tbody>
          </table></div>
        <?php endforeach; ?>
      </section>
    <?php endif; ?>
    <?php if ($canViewGrades && in_array($spRole, ['student', 'parent'], true)): ?>
      <section class="surface" style="margin-top:18px;">
        <h2 style="margin:0 0 12px;font-size:1.2rem;color:var(--stavo-plum);">Freigegebene Noten &amp; Leistungen</h2>
        <?php if ($gradeEntries === []): ?>
          <p style="margin:0;color:var(--stavo-muted);">Es gibt noch keine für dein Profil freigegebenen Leistungsnachweise.</p>
        <?php else: ?>
          <?php foreach ($gradeEntries as $gradeEntry): ?>
            <article class="event-card">
              <div class="event-top">
                <strong><?= sph((string) $gradeEntry['subject']) ?> · <?= sph((string) $gradeEntry['title']) ?></strong>
                <small><?= sph((string) $gradeEntry['assessment_date']) ?></small>
              </div>
              <?php if ($spRole === 'parent'): ?>
                <div style="font-size:.84rem;color:var(--stavo-muted);"><?= sph((string) $gradeEntry['display_name']) ?> · Klasse <?= sph((string) $gradeEntry['class_label']) ?></div>
              <?php endif; ?>
              <div style="margin-top:6px;">
                <?php if ((string) $gradeEntry['grade_value'] !== ''): ?>
                  <strong>Note: <?= sph((string) $gradeEntry['grade_value']) ?></strong>
                <?php endif; ?>
                <?php if ($gradeEntry['points'] !== null): ?>
                  <?= (string) $gradeEntry['grade_value'] !== '' ? ' · ' : '' ?>
                  Punkte: <?= sph((string) $gradeEntry['points']) ?><?= $gradeEntry['max_points'] !== null ? ' / ' . sph((string) $gradeEntry['max_points']) : '' ?>
                <?php endif; ?>
              </div>
              <?php if ((string) $gradeEntry['feedback'] !== ''): ?>
                <p style="margin:6px 0 0;font-size:.92rem;"><?= nl2br(sph((string) $gradeEntry['feedback'])) ?></p>
              <?php endif; ?>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>
      </section>
    <?php endif; ?>
    <?php if ($canViewHomework && in_array($spRole, ['student', 'parent'], true)): ?>
      <section class="surface" style="margin-top:18px;">
        <h2 style="margin:0 0 12px; font-size:1.2rem; color:var(--stavo-plum);">Hausaufgaben deiner Klasse</h2>
        <?php if ($homeworkEntries === []): ?>
          <p style="margin:0; color:var(--stavo-muted);">Für deine freigegebenen Klassen sind noch keine Hausaufgaben eingetragen.</p>
        <?php else: ?>
          <?php foreach ($homeworkEntries as $homework): ?>
            <article class="event-card">
              <div class="event-top">
                <span class="tag">Klasse <?= sph((string) $homework['class_name']) ?> · <?= sph((string) $homework['subject']) ?></span>
                <small style="color:var(--stavo-muted); font-weight:600;">
                  <?= sph((string) $homework['lesson_date']) ?> · <?= (int) $homework['period_number'] ?><?= (int) $homework['period_count'] === 2 ? '.–' . ((int) $homework['period_number'] + 1) . '. Stunde' : '. Stunde' ?>
                </small>
              </div>
              <h3 style="margin:0 0 4px; font-size:1.05rem;"><?= sph((string) $homework['title']) ?></h3>
              <?php if ((string) $homework['teacher_label'] !== ''): ?>
                <div style="font-size:0.84rem; color:var(--stavo-muted);">Lehrkraft: <?= sph((string) $homework['teacher_label']) ?></div>
              <?php endif; ?>
              <?php if ($homework['due_date'] !== null): ?>
                <div style="font-size:0.84rem; color:var(--stavo-wine); font-weight:600;">Fällig am <?= sph((string) $homework['due_date']) ?></div>
              <?php endif; ?>
              <?php if ((string) $homework['description'] !== ''): ?>
                <p style="margin:8px 0 0;"><?= nl2br(sph((string) $homework['description'])) ?></p>
              <?php endif; ?>
              <?php if ($homework['submitted_at'] !== null): ?>
                <div style="font-size:.86rem;color:var(--stavo-muted);margin-top:8px;">
                  Foto eingereicht am <?= sph((string) $homework['submitted_at']) ?>
                  · <a href="homework_photo.php?homework_id=<?= rawurlencode((string) $homework['id']) ?>&amp;student_id=<?= rawurlencode((string) $homework['learner_id']) ?>" target="_blank" rel="noopener">Foto ansehen</a>
                  <?php if ((string) ($homework['review_status'] ?? '') === 'present'): ?>
                    · Lehrkraft: vorgelegt
                  <?php elseif ((string) ($homework['review_status'] ?? '') === 'missing'): ?>
                    · Lehrkraft: fehlt
                  <?php else: ?>
                    · wartet auf Kontrolle
                  <?php endif; ?>
                </div>
              <?php elseif ((string) ($homework['review_status'] ?? '') === 'missing'): ?>
                <div style="font-size:.86rem;color:var(--stavo-wine);margin-top:8px;">Lehrkraft: Hausaufgabe fehlt</div>
              <?php endif; ?>
              <?php if ($homeworkSubmit): ?>
                <form method="post" enctype="multipart/form-data" style="margin-top:10px;">
                  <input type="hidden" name="csrf_token" value="<?= sph(spCsrfToken()) ?>">
                  <input type="hidden" name="action" value="submit_homework">
                  <input type="hidden" name="homework_id" value="<?= sph((string) $homework['id']) ?>">
                  <input type="hidden" name="student_id" value="<?= sph((string) $homework['learner_id']) ?>">
                  <label for="homework_photo_<?= sph((string) $homework['id']) ?>_<?= sph((string) $homework['learner_id']) ?>" style="display:block;font-size:.86rem;font-weight:600;margin-bottom:4px;">
                    <?= $homework['submitted_at'] !== null ? 'Foto ersetzen' : 'Foto einreichen' ?> · JPEG, PNG oder WebP, max. 5 MB
                  </label>
                  <input id="homework_photo_<?= sph((string) $homework['id']) ?>_<?= sph((string) $homework['learner_id']) ?>" name="homework_photo" type="file" accept="image/jpeg,image/png,image/webp" required>
                  <button class="btn" type="submit" style="margin-top:6px;">Hausaufgabe mit Foto einreichen</button>
                </form>
              <?php endif; ?>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>
      </section>
    <?php endif; ?>

    <?php if ($canViewAttendance && in_array($spRole, ['student', 'parent'], true)): ?>
      <section class="surface" style="margin-top:18px;">
        <h2 style="margin:0 0 10px;font-size:1.2rem;color:var(--stavo-plum);">Anwesenheit und Entschuldigungen</h2>
        <?php if ($attendanceEntries === []): ?>
          <p style="color:var(--stavo-muted);">Für die letzten Monate wurden noch keine Anwesenheitsdaten eingetragen.</p>
        <?php else: ?>
          <?php foreach ($attendanceEntries as $attendance):
              $matchingExcuse = null;
              foreach ($excuseEntries as $excuse) {
                  if (
                      (string) $excuse['student_id'] === (string) $attendance['student_id']
                      && (string) $excuse['start_date'] <= (string) $attendance['attendance_date']
                      && (string) $excuse['end_date'] >= (string) $attendance['attendance_date']
                      && (
                          (int) $excuse['all_day'] === 1
                          || ((int) $excuse['period_start'] <= (int) $attendance['period_number']
                              && (int) $excuse['period_end'] >= (int) $attendance['period_number'])
                      )
                      && (string) $excuse['status'] !== 'rejected'
                  ) {
                      if ($matchingExcuse === null || (string) $excuse['status'] === 'accepted') {
                          $matchingExcuse = $excuse;
                      }
                  }
              }
              $statusLabel = (string) $attendance['status'] === 'present'
                  ? 'Da'
                  : ((string) $attendance['status'] === 'late'
                      ? 'Verspätet (' . (int) $attendance['late_minutes'] . ' Min.)'
                      : 'Nicht da');
              $needsExcuse = (int) $attendance['excuse_required'] === 1;
          ?>
            <article class="event-card">
              <div class="event-top">
                <strong><?= sph((string) $attendance['display_name']) ?> · <?= sph((string) $attendance['class_name']) ?></strong>
                <small><?= sph((string) $attendance['attendance_date']) ?> · <?= (int) $attendance['period_number'] ?>. Stunde<?= (string) $attendance['subject'] !== '' ? ' · ' . sph((string) $attendance['subject']) : '' ?></small>
              </div>
              <div><?= sph($statusLabel) ?></div>
              <?php if ($needsExcuse): ?>
                <div style="font-size:.86rem;color:var(--stavo-wine);margin-top:4px;">
                  <?php if ($matchingExcuse !== null && (string) $matchingExcuse['status'] === 'accepted'): ?>
                    Entschuldigung anerkannt
                  <?php elseif ($matchingExcuse !== null): ?>
                    Entschuldigung eingereicht – Prüfung offen
                  <?php else: ?>
                    Entschuldigung erforderlich
                  <?php endif; ?>
                </div>
              <?php endif; ?>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>

        <?php if ($excuseSubmit && $submissionProfiles !== []): ?>
          <h3 style="margin:18px 0 8px;font-size:1rem;">Entschuldigung online einreichen</h3>
          <p style="margin:0 0 10px;color:var(--stavo-muted);font-size:.88rem;">Für einen Stundenbereich oder einen ganzen Tag bzw. Zeitraum. Eine Diagnose ist nicht erforderlich.</p>
          <form method="post" class="grid-3" style="align-items:end;">
            <input type="hidden" name="csrf_token" value="<?= sph(spCsrfToken()) ?>">
            <input type="hidden" name="action" value="submit_excuse">
            <?php if ($spRole === 'parent'): ?>
              <div class="sp-field">
                <label for="excuse_student">Schüler:in</label>
                <select id="excuse_student" name="student_id" required>
                  <?php foreach ($submissionProfiles as $student): ?>
                    <option value="<?= sph((string) $student['id']) ?>"><?= sph((string) $student['display_name']) ?> · <?= sph((string) $student['class_label']) ?></option>
                  <?php endforeach; ?>
                </select>
              </div>
            <?php else: ?>
              <input type="hidden" name="student_id" value="<?= sph((string) $submissionProfiles[0]['id']) ?>">
              <div class="sp-field"><label>Schüler:in</label><div><?= sph((string) $submissionProfiles[0]['display_name']) ?></div></div>
            <?php endif; ?>
            <div class="sp-field"><label for="excuse_start_date">Von Datum</label><input id="excuse_start_date" name="start_date" type="date" required></div>
            <div class="sp-field"><label for="excuse_end_date">Bis Datum</label><input id="excuse_end_date" name="end_date" type="date" required></div>
            <div class="sp-field">
              <label for="excuse_period_start">Erste Stunde</label>
              <select id="excuse_period_start" name="period_start"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>"><?= $period ?>. Stunde</option><?php endfor; ?></select>
            </div>
            <div class="sp-field">
              <label for="excuse_period_end">Letzte Stunde</label>
              <select id="excuse_period_end" name="period_end"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>" <?= $period === 9 ? 'selected' : '' ?>><?= $period ?>. Stunde</option><?php endfor; ?></select>
            </div>
            <label><input type="checkbox" name="all_day" value="1" id="excuse_all_day"> Ganzer Tag / ganzer Zeitraum</label>
            <div class="sp-field" style="grid-column:1/-1;">
              <label for="excuse_reason">Hinweis (optional, keine Diagnose nötig)</label>
              <input id="excuse_reason" name="reason" type="text" maxlength="2000">
            </div>
            <button class="btn" type="submit">Entschuldigung einreichen</button>
          </form>
          <script nonce="<?= stavoCspNonce() ?>">
            (function () {
              const toggle = document.getElementById('excuse_all_day');
              const start = document.getElementById('excuse_period_start');
              const end = document.getElementById('excuse_period_end');
              if (!toggle || !start || !end) return;
              function syncPeriods() {
                start.disabled = toggle.checked;
                end.disabled = toggle.checked;
              }
              toggle.addEventListener('change', syncPeriods);
              syncPeriods();
            })();
          </script>
        <?php endif; ?>
        <?php if ($excuseEntries !== []): ?>
          <h3 style="margin:18px 0 8px;font-size:1rem;">Eingereichte Entschuldigungen</h3>
          <?php foreach ($excuseEntries as $excuse): ?>
            <article class="event-card">
              <div class="event-top">
                <strong><?= sph((string) $excuse['start_date']) ?> bis <?= sph((string) $excuse['end_date']) ?></strong>
                <small><?= (int) $excuse['all_day'] === 1 ? 'Ganzer Tag' : (int) $excuse['period_start'] . '.–' . (int) $excuse['period_end'] . '. Stunde' ?></small>
              </div>
              <div><?= (string) $excuse['status'] === 'accepted' ? 'Anerkannt' : ((string) $excuse['status'] === 'rejected' ? 'Abgelehnt' : 'Wartet auf Prüfung') ?></div>
              <?php if ((string) $excuse['reason'] !== ''): ?><div style="font-size:.86rem;color:var(--stavo-muted);"><?= sph((string) $excuse['reason']) ?></div><?php endif; ?>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>
      </section>
    <?php endif; ?>
    <?php endif; ?>
  <?php endif; ?>
</main>
</body>
</html>