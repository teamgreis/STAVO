<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
require_once __DIR__ . '/timetable.php';
stavoStartSession();
header('Cache-Control: private, no-store');

if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

$db = stavoDb();
$savedAppVersion = stavoSyncAppVersion($db, STAVO_APP_VERSION);
$currentUser = isset($_SESSION['stavo_db_user']) && is_string($_SESSION['stavo_db_user'])
    ? strtolower(trim($_SESSION['stavo_db_user']))
    : '';
if ($currentUser === '') {
    header('Location: admin.php');
    exit;
}
if (!stavoHasPermission($db, $currentUser, 'timetable.manage') && !stavoHasPermission($db, $currentUser, 'system.manage')) {
    http_response_code(403);
    exit('Keine Berechtigung zum Verwalten des Stundenplans.');
}

function planAdminEscape(string $value): string
{
    return htmlspecialchars($value, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function planAdminCsrfToken(): string
{
    if (empty($_SESSION['plan_admin_csrf'])) {
        $_SESSION['plan_admin_csrf'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['plan_admin_csrf'];
}

function planAdminText(string $key, int $maxLength, bool $required = false): string
{
    $rawValue = $_POST[$key] ?? '';
    if (!is_string($rawValue)) {
        throw new InvalidArgumentException('Ungültige Eingabe.');
    }
    $value = trim($rawValue);
    if (($required && $value === '') || mb_strlen($value, 'UTF-8') > $maxLength) {
        throw new InvalidArgumentException('Bitte alle Pflichtfelder ausfüllen und die erlaubte Textlänge beachten.');
    }
    return $value;
}

function planAdminInteger(string $key, int $min, int $max): int
{
    $value = filter_var($_POST[$key] ?? null, FILTER_VALIDATE_INT);
    if ($value === false || $value < $min || $value > $max) {
        throw new InvalidArgumentException('Ungültige Stunde oder Wochentag.');
    }
    return $value;
}

function planAdminTeacherUser(PDO $db, string $key): string
{
    $username = strtolower(planAdminText($key, 64));
    if ($username === '') {
        return '';
    }

    $stmt = $db->prepare("SELECT `username` FROM `stavo_users` WHERE LOWER(`username`) = :username AND `active` = 1 LIMIT 1");
    $stmt->execute([':username' => $username]);
    $account = $stmt->fetchColumn();
    if (!is_string($account) || !stavoHasPermission($db, $username, 'teacher.portal.view')) {
        throw new InvalidArgumentException('Bitte ein aktives Lehrkraftkonto auswählen.');
    }
    return strtolower($account);
}

$errors = [];
$notices = [];
$selectedStudentId = is_string($_POST['student_id'] ?? null)
    ? trim($_POST['student_id'])
    : (is_string($_GET['student_id'] ?? null) ? trim($_GET['student_id']) : '');
$status = is_string($_GET['status'] ?? null) ? $_GET['status'] : '';
if ($status === 'saved') {
    $notices[] = 'Änderungen gespeichert.';
} elseif ($status === 'deleted') {
    $notices[] = 'Eintrag gelöscht.';
}

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $csrf = $_POST['csrf_token'] ?? '';
    if (!is_string($csrf) || !hash_equals(planAdminCsrfToken(), $csrf)) {
        $errors[] = 'Sicherheitstoken ungültig. Bitte Seite neu laden.';
    } else {
        try {
            $action = (string) ($_POST['action'] ?? '');
            if ($action === 'save_period_time') {
                $period = planAdminInteger('period_number', 1, 9);
                $startRaw = $_POST['start_time'] ?? '';
                $endRaw = $_POST['end_time'] ?? '';
                if (!is_string($startRaw) || !is_string($endRaw)) {
                    throw new InvalidArgumentException('Ungültige Stundenzeit.');
                }
                $start = trim($startRaw);
                $end = trim($endRaw);
                $validTime = static function (string $time): bool {
                    if (!preg_match('/^(?:[01]\d|2[0-3]):[0-5]\d$/', $time)) {
                        return false;
                    }
                    return true;
                };
                if (($start === '') !== ($end === '') || ($start !== '' && (!$validTime($start) || !$validTime($end) || $start >= $end))) {
                    throw new InvalidArgumentException('Bitte gültige Anfangs- und Endzeiten angeben; die Endzeit muss später liegen.');
                }
                $stmt = $db->prepare("UPDATE `stavo_period_times` SET `start_time` = :start, `end_time` = :end WHERE `period_number` = :period");
                $stmt->execute([':start' => $start, ':end' => $end, ':period' => $period]);
                stavoWriteAuditLog($db, $currentUser, 'timetable.period_time.save', 'period', (string) $period, $start . '–' . $end);
            } elseif ($action === 'save_student_timetable') {
                $studentId = planAdminText('student_id', 40, true);
                $studentStmt = $db->prepare("SELECT 1 FROM `stavo_students` WHERE `id` = :id AND `active` = 1 LIMIT 1");
                $studentStmt->execute([':id' => $studentId]);
                if (!$studentStmt->fetchColumn()) {
                    throw new InvalidArgumentException('Bitte ein aktives Schülerprofil auswählen.');
                }
                $weekday = planAdminInteger('weekday', 1, 5);
                $period = planAdminInteger('period_number', 1, 9);
                $kind = planAdminText('student_lesson_kind', 16, true);
                if (!in_array($kind, ['class', 'individual', 'free'], true)) {
                    throw new InvalidArgumentException('Bitte eine gültige Art der Stunde auswählen.');
                }
                if ($kind === 'class') {
                    $db->prepare(
                        "DELETE FROM `stavo_student_timetable_overrides`
                         WHERE `student_id` = :student_id AND `weekday` = :weekday AND `period_number` = :period"
                    )->execute([':student_id' => $studentId, ':weekday' => $weekday, ':period' => $period]);
                } else {
                    $subject = $kind === 'individual' ? planAdminText('subject', 100, true) : '';
                    $teacher = $kind === 'individual' ? planAdminText('teacher', 120) : '';
                    $room = $kind === 'individual' ? planAdminText('room', 80) : '';
                    $db->prepare(
                        "INSERT INTO `stavo_student_timetable_overrides`
                         (`student_id`, `weekday`, `period_number`, `kind`, `subject`, `teacher`, `room`)
                         VALUES (:student_id, :weekday, :period, :kind, :subject, :teacher, :room)
                         ON DUPLICATE KEY UPDATE `kind` = VALUES(`kind`), `subject` = VALUES(`subject`),
                           `teacher` = VALUES(`teacher`), `room` = VALUES(`room`)"
                    )->execute([
                        ':student_id' => $studentId,
                        ':weekday' => $weekday,
                        ':period' => $period,
                        ':kind' => $kind,
                        ':subject' => $subject,
                        ':teacher' => $teacher,
                        ':room' => $room,
                    ]);
                }
                stavoWriteAuditLog($db, $currentUser, 'timetable.student.save', 'student', $studentId, 'Wochentag ' . $weekday . ', Stunde ' . $period);
            } elseif ($action === 'save_timetable_entry') {
                $className = planAdminText('class_name', 60, true);
                $weekday = planAdminInteger('weekday', 1, 5);
                $period = planAdminInteger('period_number', 1, 9);
                $periodCount = planAdminInteger('period_count', 1, 2);
                $lastPeriod = $period + $periodCount - 1;
                if ($lastPeriod > 9) {
                    throw new InvalidArgumentException('Eine Doppelstunde muss spätestens in der 8. Stunde beginnen.');
                }
                $subject = planAdminText('subject', 100, true);
                $teacher = planAdminText('teacher', 120);
                $teacherUser = planAdminTeacherUser($db, 'teacher_user');
                if ($teacher === '' && $teacherUser !== '') {
                    $teacher = $teacherUser;
                }
                $room = planAdminText('room', 80);
                $id = bin2hex(random_bytes(16));
                $db->beginTransaction();
                try {
                    $conflictStmt = $db->prepare(
                        "SELECT 1 FROM `stavo_timetable_entries`
                         WHERE `class_name` = :class_name AND `weekday` = :weekday
                           AND `period_number` <= :last_period
                           AND (`period_number` + `period_count` - 1) >= :overlap_first
                           AND `period_number` != :exclude_start
                         LIMIT 1 FOR UPDATE"
                    );
                    $conflictStmt->execute([
                        ':class_name' => $className,
                        ':weekday' => $weekday,
                        ':last_period' => $lastPeriod,
                        ':overlap_first' => $period,
                        ':exclude_start' => $period,
                    ]);
                    if ($conflictStmt->fetchColumn()) {
                        throw new InvalidArgumentException('Dieser Stundenblock überschneidet sich mit einem bestehenden Eintrag derselben Klasse.');
                    }
                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_timetable_entries` (`id`, `class_name`, `weekday`, `period_number`, `period_count`, `subject`, `teacher`, `teacher_user`, `room`)
                         VALUES (:id, :class_name, :weekday, :period, :period_count, :subject, :teacher, :teacher_user, :room)
                         ON DUPLICATE KEY UPDATE `period_count` = VALUES(`period_count`), `subject` = VALUES(`subject`), `teacher` = VALUES(`teacher`), `teacher_user` = VALUES(`teacher_user`), `room` = VALUES(`room`)"
                    );
                    $stmt->execute([
                        ':id' => $id,
                        ':class_name' => $className,
                        ':weekday' => $weekday,
                        ':period' => $period,
                        ':period_count' => $periodCount,
                        ':subject' => $subject,
                        ':teacher' => $teacher,
                        ':teacher_user' => $teacherUser,
                        ':room' => $room,
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'timetable.entry.save', 'timetable', $className, 'Wochentag ' . $weekday . ', Stunden ' . $period . '–' . $lastPeriod);
                    $db->commit();
                } catch (Throwable $e) {
                    if ($db->inTransaction()) {
                        $db->rollBack();
                    }
                    throw $e;
                }
            } elseif ($action === 'delete_timetable_entry') {
                $id = $_POST['entry_id'] ?? '';
                if (!is_string($id)) {
                    throw new InvalidArgumentException('Ungültiger Stundenplaneintrag.');
                }
                if (!preg_match('/^[a-f0-9]{32}$/', $id)) {
                    throw new InvalidArgumentException('Ungültiger Stundenplaneintrag.');
                }
                $stmt = $db->prepare("DELETE FROM `stavo_timetable_entries` WHERE `id` = :id");
                $stmt->execute([':id' => $id]);
                stavoWriteAuditLog($db, $currentUser, 'timetable.entry.delete', 'timetable', $id, 'Stundenplaneintrag gelöscht');
            } elseif ($action === 'save_substitution') {
                $date = $_POST['substitute_date'] ?? '';
                if (!is_string($date)) {
                    throw new InvalidArgumentException('Ungültiges Vertretungsdatum.');
                }
                if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) {
                    throw new InvalidArgumentException('Ungültiges Vertretungsdatum.');
                }
                [$year, $month, $day] = array_map('intval', explode('-', $date));
                if (!checkdate($month, $day, $year) || (int) date('N', strtotime($date)) > 5) {
                    throw new InvalidArgumentException('Bitte ein gültiges Datum von Montag bis Freitag angeben.');
                }
                $className = planAdminText('class_name', 60, true);
                $period = planAdminInteger('period_number', 1, 9);
                $periodCount = planAdminInteger('period_count', 1, 2);
                $lastPeriod = $period + $periodCount - 1;
                if ($lastPeriod > 9) {
                    throw new InvalidArgumentException('Eine Doppelstunde muss spätestens in der 8. Stunde beginnen.');
                }
                $statusValue = $_POST['status'] ?? 'changed';
                if (!is_string($statusValue)) {
                    throw new InvalidArgumentException('Ungültiger Vertretungsstatus.');
                }
                if (!in_array($statusValue, ['changed', 'cancelled'], true)) {
                    throw new InvalidArgumentException('Ungültiger Vertretungsstatus.');
                }
                $subject = planAdminText('subject', 100);
                $teacher = planAdminText('teacher', 120);
                $teacherUser = planAdminTeacherUser($db, 'teacher_user');
                if ($teacher === '' && $teacherUser !== '') {
                    $teacher = $teacherUser;
                }
                $room = planAdminText('room', 80);
                $notes = planAdminText('notes', 255);
                if ($statusValue === 'changed' && $subject === '' && $teacher === '' && $room === '' && $notes === '') {
                    throw new InvalidArgumentException('Für eine Änderung bitte mindestens Fach, Lehrkraft, Raum oder Hinweis eintragen.');
                }
                $id = bin2hex(random_bytes(16));
                $db->beginTransaction();
                try {
                    $conflictStmt = $db->prepare(
                        "SELECT 1 FROM `stavo_substitutions`
                         WHERE `substitute_date` = :sub_date AND `class_name` = :class_name
                           AND `period_number` <= :last_period
                           AND (`period_number` + `period_count` - 1) >= :overlap_first
                           AND `period_number` != :exclude_start
                         LIMIT 1 FOR UPDATE"
                    );
                    $conflictStmt->execute([
                        ':sub_date' => $date,
                        ':class_name' => $className,
                        ':last_period' => $lastPeriod,
                        ':overlap_first' => $period,
                        ':exclude_start' => $period,
                    ]);
                    if ($conflictStmt->fetchColumn()) {
                        throw new InvalidArgumentException('Diese Vertretung überschneidet sich mit einem bestehenden Eintrag derselben Klasse.');
                    }
                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_substitutions` (`id`, `substitute_date`, `class_name`, `period_number`, `period_count`, `status`, `subject`, `teacher`, `teacher_user`, `room`, `notes`, `updated_by`)
                         VALUES (:id, :sub_date, :class_name, :period, :period_count, :status, :subject, :teacher, :teacher_user, :room, :notes, :updated_by)
                         ON DUPLICATE KEY UPDATE `period_count` = VALUES(`period_count`), `status` = VALUES(`status`), `subject` = VALUES(`subject`), `teacher` = VALUES(`teacher`), `teacher_user` = VALUES(`teacher_user`), `room` = VALUES(`room`), `notes` = VALUES(`notes`), `updated_by` = VALUES(`updated_by`)"
                    );
                    $stmt->execute([
                        ':id' => $id,
                        ':sub_date' => $date,
                        ':class_name' => $className,
                        ':period' => $period,
                        ':period_count' => $periodCount,
                        ':status' => $statusValue,
                        ':subject' => $subject,
                        ':teacher' => $teacher,
                        ':teacher_user' => $teacherUser,
                        ':room' => $room,
                        ':notes' => $notes,
                        ':updated_by' => $currentUser,
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'timetable.substitution.save', 'substitution', $className, $date . ', Stunden ' . $period . '–' . $lastPeriod);
                    $db->commit();
                } catch (Throwable $e) {
                    if ($db->inTransaction()) {
                        $db->rollBack();
                    }
                    throw $e;
                }
            } elseif ($action === 'save_teacher_absence') {
                $date = $_POST['absence_date'] ?? '';
                if (!is_string($date) || !preg_match('/^\d{4}-\d{2}-\d{2}$/', $date)) {
                    throw new InvalidArgumentException('Ungültiges Abwesenheitsdatum.');
                }
                [$year, $month, $day] = array_map('intval', explode('-', $date));
                if (!checkdate($month, $day, $year) || (int) date('N', strtotime($date)) > 5) {
                    throw new InvalidArgumentException('Bitte ein gültiges Datum von Montag bis Freitag angeben.');
                }
                $teacher = planAdminText('teacher', 120);
                $teacherUser = planAdminTeacherUser($db, 'teacher_user');
                if ($teacher === '' && $teacherUser !== '') {
                    $teacher = $teacherUser;
                }
                if ($teacher === '') {
                    throw new InvalidArgumentException('Bitte eine Lehrkraft oder ein Lehrkraftkonto auswählen.');
                }
                $periodStart = planAdminInteger('period_start', 1, 9);
                $periodEnd = planAdminInteger('period_end', 1, 9);
                if ($periodStart > $periodEnd) {
                    throw new InvalidArgumentException('Die letzte Stunde muss nach der ersten Stunde liegen.');
                }

                $id = bin2hex(random_bytes(16));
                $db->beginTransaction();
                try {
                    $conflictStmt = $db->prepare(
                        "SELECT 1 FROM `stavo_teacher_absences`
                         WHERE `absence_date` = :absence_date
                           AND (`teacher` = :teacher OR (:teacher_user_check != '' AND `teacher_user` = :teacher_user_match))
                           AND `period_start` <= :period_end AND `period_end` >= :period_start
                           AND `period_start` != :same_start
                         LIMIT 1 FOR UPDATE"
                    );
                    $conflictStmt->execute([
                        ':absence_date' => $date,
                        ':teacher' => $teacher,
                        ':teacher_user_check' => $teacherUser,
                        ':teacher_user_match' => $teacherUser,
                        ':period_end' => $periodEnd,
                        ':period_start' => $periodStart,
                        ':same_start' => $periodStart,
                    ]);
                    if ($conflictStmt->fetchColumn()) {
                        throw new InvalidArgumentException('Diese Abwesenheit überschneidet sich mit einem bestehenden Zeitraum derselben Lehrkraft.');
                    }

                    $stmt = $db->prepare(
                        "INSERT INTO `stavo_teacher_absences` (`id`, `absence_date`, `teacher`, `teacher_user`, `period_start`, `period_end`, `updated_by`)
                         VALUES (:id, :absence_date, :teacher, :teacher_user, :period_start, :period_end, :updated_by)
                         ON DUPLICATE KEY UPDATE `period_end` = VALUES(`period_end`), `teacher_user` = VALUES(`teacher_user`), `updated_by` = VALUES(`updated_by`)"
                    );
                    $stmt->execute([
                        ':id' => $id,
                        ':absence_date' => $date,
                        ':teacher' => $teacher,
                        ':teacher_user' => $teacherUser,
                        ':period_start' => $periodStart,
                        ':period_end' => $periodEnd,
                        ':updated_by' => $currentUser,
                    ]);
                    stavoWriteAuditLog($db, $currentUser, 'timetable.teacher_absence.save', 'teacher_absence', $date, 'Stunden ' . $periodStart . '–' . $periodEnd);
                    $db->commit();
                } catch (Throwable $e) {
                    if ($db->inTransaction()) {
                        $db->rollBack();
                    }
                    throw $e;
                }
            } elseif ($action === 'delete_substitution') {
                $id = $_POST['substitution_id'] ?? '';
                if (!is_string($id)) {
                    throw new InvalidArgumentException('Ungültiger Vertretungseintrag.');
                }
                if (!preg_match('/^[a-f0-9]{32}$/', $id)) {
                    throw new InvalidArgumentException('Ungültiger Vertretungseintrag.');
                }
                $stmt = $db->prepare("DELETE FROM `stavo_substitutions` WHERE `id` = :id");
                $stmt->execute([':id' => $id]);
                stavoWriteAuditLog($db, $currentUser, 'timetable.substitution.delete', 'substitution', $id, 'Vertretung gelöscht');
            } elseif ($action === 'delete_teacher_absence') {
                $id = $_POST['absence_id'] ?? '';
                if (!is_string($id) || !preg_match('/^[a-f0-9]{32}$/', $id)) {
                    throw new InvalidArgumentException('Ungültiger Abwesenheitseintrag.');
                }
                $stmt = $db->prepare("DELETE FROM `stavo_teacher_absences` WHERE `id` = :id");
                $stmt->execute([':id' => $id]);
                stavoWriteAuditLog($db, $currentUser, 'timetable.teacher_absence.delete', 'teacher_absence', $id, 'Abwesenheit gelöscht');
            } else {
                throw new InvalidArgumentException('Unbekannte Aktion.');
            }

            $deleted = in_array($action, ['delete_timetable_entry', 'delete_substitution', 'delete_teacher_absence'], true);
            $redirect = 'plan_admin.php?status=' . ($deleted ? 'deleted' : 'saved');
            if ($action === 'save_student_timetable') {
                $redirect .= '&student_id=' . rawurlencode($studentId) . '#student-timetable';
            }
            header('Location: ' . $redirect, true, 303);
            exit;
        } catch (InvalidArgumentException $e) {
            $errors[] = $e->getMessage();
        } catch (Throwable $e) {
            error_log('STAVO timetable admin failed: ' . $e->getMessage());
            $errors[] = 'Speichern fehlgeschlagen. Bitte Datenbankzugriff prüfen und erneut versuchen.';
        }
    }
}

$periodTimes = $db->query("SELECT `period_number`, `start_time`, `end_time` FROM `stavo_period_times` WHERE `period_number` BETWEEN 1 AND 9 ORDER BY `period_number`")->fetchAll();
$schedule = $db->query(
    "SELECT `id`, `class_name`, `weekday`, `period_number`, `period_count`, `subject`, `teacher`, `teacher_user`, `room`
     FROM `stavo_timetable_entries`
     ORDER BY `class_name`, `weekday`, `period_number`"
)->fetchAll();
$substitutions = $db->query(
    "SELECT `id`, `substitute_date`, `class_name`, `period_number`, `period_count`, `status`, `subject`, `teacher`, `teacher_user`, `room`, `notes`
     FROM `stavo_substitutions`
     WHERE `substitute_date` >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)
     ORDER BY `substitute_date`, `class_name`, `period_number`
     LIMIT 200"
)->fetchAll();
$teacherAbsences = $db->query(
    "SELECT `id`, `absence_date`, `teacher`, `teacher_user`, `period_start`, `period_end`
     FROM `stavo_teacher_absences`
     WHERE `absence_date` >= DATE_SUB(CURDATE(), INTERVAL 7 DAY)
     ORDER BY `absence_date`, `teacher`, `period_start`
     LIMIT 200"
)->fetchAll();
$teachers = $db->query(
    "SELECT DISTINCT `teacher` FROM `stavo_timetable_entries`
     WHERE `teacher` != ''
     ORDER BY `teacher`"
)->fetchAll(PDO::FETCH_COLUMN);
$teacherUsernames = $db->query(
    "SELECT `username` FROM `stavo_users` WHERE `active` = 1 ORDER BY `username`"
)->fetchAll(PDO::FETCH_COLUMN);
$teacherUsers = [];
foreach ($teacherUsernames as $username) {
    $username = strtolower((string) $username);
    if ($username !== '' && stavoHasPermission($db, $username, 'teacher.portal.view')) {
        $teacherUsers[$username] = ['username' => $username, 'label' => $username];
    }
}
$absenceSchedule = $db->query(
    "SELECT `class_name`, `weekday`, `period_number`, `period_count`, `subject`, `room`, `teacher`, `teacher_user`
     FROM `stavo_timetable_entries`
     WHERE `teacher` != '' OR `teacher_user` != ''
     ORDER BY `class_name`, `weekday`, `period_number`"
)->fetchAll();
$availabilityAbsences = $db->query(
    "SELECT `absence_date`, `teacher`, `teacher_user`, `period_start`, `period_end`
     FROM `stavo_teacher_absences`
     WHERE `absence_date` >= CURDATE()"
)->fetchAll();
$availabilitySubstitutions = $db->query(
    "SELECT `substitute_date`, `class_name`, `period_number`, `period_count`, `status`, `teacher`, `teacher_user`
     FROM `stavo_substitutions`
     WHERE `substitute_date` >= CURDATE()"
)->fetchAll();
foreach ($absenceSchedule as $lesson) {
    $username = strtolower(trim((string) $lesson['teacher_user']));
    $label = trim((string) $lesson['teacher']);
    if ($username !== '' && $label !== '' && isset($teacherUsers[$username])) {
        $teacherUsers[$username]['label'] = $label;
    }
}
$absenceImpacts = [];
foreach ($teacherAbsences as $absence) {
    $absenceId = (string) $absence['id'];
    $absenceTeacher = mb_strtolower(trim((string) $absence['teacher']), 'UTF-8');
    $absenceTeacherUser = strtolower(trim((string) $absence['teacher_user']));
    $absenceWeekday = (int) date('N', strtotime((string) $absence['absence_date']));
    $absenceStart = (int) $absence['period_start'];
    $absenceEnd = (int) $absence['period_end'];
    foreach ($absenceSchedule as $lesson) {
        $lessonTeacher = mb_strtolower(trim((string) $lesson['teacher']), 'UTF-8');
        $lessonTeacherUser = strtolower(trim((string) $lesson['teacher_user']));
        $teacherMatches = $absenceTeacherUser !== ''
            ? ($lessonTeacherUser === $absenceTeacherUser || ($lessonTeacherUser === '' && $lessonTeacher === $absenceTeacher))
            : $lessonTeacher === $absenceTeacher;
        if (
            !$teacherMatches
            || (int) $lesson['weekday'] !== $absenceWeekday
        ) {
            continue;
        }
        $lessonStart = (int) $lesson['period_number'];
        $lessonEnd = $lessonStart + (int) $lesson['period_count'] - 1;
        if ($lessonStart <= $absenceEnd && $lessonEnd >= $absenceStart) {
            $absenceImpacts[$absenceId][] = $lesson;
        }
    }
}
$classes = $db->query(
    "SELECT `class_name` FROM `stavo_classes`
     UNION SELECT DISTINCT `class_name` FROM `stavo_timetable_entries`
     ORDER BY `class_name`"
)->fetchAll(PDO::FETCH_COLUMN);
$planStudents = $db->query(
    "SELECT `id`, `display_name`, `class_label` FROM `stavo_students`
     WHERE `active` = 1 ORDER BY `class_label`, `display_name`, `id`"
)->fetchAll();
$selectedPlanStudent = null;
foreach ($planStudents as $planStudent) {
    if ((string) $planStudent['id'] === $selectedStudentId) {
        $selectedPlanStudent = $planStudent;
        break;
    }
}
$studentSchedule = $selectedPlanStudent !== null
    ? stavoLoadStudentTimetable($db, $selectedStudentId, (string) $selectedPlanStudent['class_label'])
    : [];
$weekdays = [1 => 'Montag', 2 => 'Dienstag', 3 => 'Mittwoch', 4 => 'Donnerstag', 5 => 'Freitag'];
$today = date('Y-m-d');
$availabilityJson = json_encode([
    'teachers' => array_values($teacherUsers),
    'schedule' => $absenceSchedule,
    'absences' => $availabilityAbsences,
    'substitutions' => $availabilitySubstitutions,
], JSON_UNESCAPED_UNICODE | JSON_INVALID_UTF8_SUBSTITUTE | JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT);
if ($availabilityJson === false) {
    throw new RuntimeException('Die Verfügbarkeitsdaten konnten nicht für die Anzeige vorbereitet werden.');
}
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO · Stunden- &amp; Vertretungsplan verwalten (v<?= planAdminEscape($savedAppVersion) ?>)</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    .plan-admin-page { display:grid; gap:18px; padding-top:24px; padding-bottom:64px; }
    .plan-admin-hero { padding:0; }
    .plan-admin-hero .hero-card { margin:0; }
    .plan-admin-section { min-width:0; }
    .plan-admin-section h2 { margin:0 0 14px; color:var(--stavo-plum); font-size:1.2rem; }
    .plan-admin-intro { margin:0; color:var(--stavo-muted); }
    .plan-admin-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; }
    .plan-time-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; }
    .plan-time-card { margin:0; padding:14px; box-shadow:none; }
    .plan-time-card strong { display:block; margin-bottom:8px; color:var(--stavo-plum); }
    .plan-time-card .grid-2 { gap:8px; }
    .plan-admin-form .field { margin-bottom:0; }
    .plan-admin-form-actions { margin-top:14px; }
    .plan-admin-help { margin:0 0 14px; color:var(--stavo-muted); font-size:.9rem; }
    .plan-admin-warning { padding:10px 12px; border-left:4px solid #d59a2a; border-radius:8px; background:#fff7e6; color:#5c3b00; }
    .plan-admin-table-wrap { overflow-x:auto; border:1px solid var(--stavo-line); border-radius:12px; }
    .plan-admin-table { width:100%; border-collapse:collapse; min-width:720px; }
    .plan-admin-table th,.plan-admin-table td { border-bottom:1px solid var(--stavo-line); padding:10px 12px; text-align:left; vertical-align:top; }
    .plan-admin-table thead th { background:#f6effa; color:var(--stavo-plum); font-size:.85rem; white-space:nowrap; }
    .plan-admin-table tbody tr:nth-child(even) { background:#fcfafc; }
    .plan-admin-table tbody tr:last-child > * { border-bottom:0; }
    .plan-admin-table td:last-child { white-space:nowrap; }
    .plan-admin-status { display:inline-block; padding:3px 8px; border-radius:999px; background:#f4e8f0; color:var(--stavo-wine); font-size:.78rem; font-weight:700; white-space:nowrap; }
    .plan-admin-status--cancelled { background:#fff0f3; color:#7d152b; }
    .teacher-availability { margin-top:14px; padding:12px 14px; border:1px solid var(--stavo-line); border-radius:12px; background:rgba(255,255,255,.55); }
    .teacher-availability strong { display:block; margin-bottom:4px; color:var(--stavo-plum); }
    .teacher-availability p { margin:0; color:var(--stavo-muted); font-size:.88rem; }
    .teacher-availability-list { display:flex; flex-wrap:wrap; gap:7px; margin-top:8px; }
    .teacher-availability-list button { padding:6px 10px; border:1px solid var(--stavo-line); border-radius:999px; background:#fff; color:var(--stavo-plum); cursor:pointer; font:inherit; font-size:.84rem; }
    .teacher-availability-list button:hover,.teacher-availability-list button:focus-visible { border-color:var(--stavo-wine); outline:2px solid rgba(114,84,198,.22); }
  </style>
</head>
<body>
<header class="site-header">
  <div class="container header-inner">
    <a class="brand-link" href="admin.php">Team-Studio · Stundenplan · v<?= planAdminEscape($savedAppVersion) ?></a>
    <nav aria-label="Stundenplan-Navigation">
      <ul class="nav-list">
        <li><a href="plan.php">Öffentliche Anzeige</a></li>
        <li><a href="admin.php?tab=system">Backup &amp; Migration</a></li>
        <li><a href="admin.php?logout=1">Abmelden</a></li>
      </ul>
    </nav>
  </div>
</header>
<main class="container plan-admin-page">
  <section class="hero plan-admin-hero">
    <div class="hero-card">
      <span class="hero-eyebrow">Team-Studio · Verwaltung</span>
      <h1>Stunden- &amp; Vertretungsplan</h1>
      <p>Pflege den Wochenplan und veröffentliche tagesbezogene Änderungen für alle Klassen. Ein bereits belegtes Klassen-/Tages-/Stundenfeld wird beim Speichern aktualisiert.</p>
      <a class="btn btn-light" href="plan.php">Öffentliche Anzeige öffnen</a>
    </div>
  </section>
  <?php foreach ($notices as $notice): ?><div class="notice notice--ok"><?= planAdminEscape($notice) ?></div><?php endforeach; ?>
  <?php foreach ($errors as $error): ?><div class="notice notice--err"><?= planAdminEscape($error) ?></div><?php endforeach; ?>

  <section class="surface plan-admin-section">
    <h2>Stundenzeiten</h2>
    <div class="plan-time-grid">
      <?php foreach ($periodTimes as $period): ?>
        <form method="post" class="surface plan-time-card">
          <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
          <input type="hidden" name="action" value="save_period_time">
          <input type="hidden" name="period_number" value="<?= (int) $period['period_number'] ?>">
          <strong><?= (int) $period['period_number'] ?>. Stunde</strong>
          <div class="grid-2">
            <div class="field"><label>Beginn</label><input type="time" name="start_time" value="<?= planAdminEscape((string) $period['start_time']) ?>"></div>
            <div class="field"><label>Ende</label><input type="time" name="end_time" value="<?= planAdminEscape((string) $period['end_time']) ?>"></div>
          </div>
          <button class="btn btn-sm" type="submit">Zeiten speichern</button>
        </form>
      <?php endforeach; ?>
    </div>
  </section>

  <section class="surface plan-admin-section">
    <h2>Wöchentlichen Stundenplan eintragen</h2>
    <p class="plan-admin-help">Ordne ein Lehrkraftkonto zu, damit die Stunde der Lehrkraft im Portal erscheint und für Hausaufgaben sowie Verfügbarkeitsprüfungen verwendet werden kann. Bestehende Einträge ohne Kontozuordnung müssen einmalig ergänzt werden.</p>
    <form method="post" class="plan-admin-form">
      <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
      <input type="hidden" name="action" value="save_timetable_entry">
      <div class="plan-admin-grid">
        <div class="field"><label for="schedule_class">Klasse</label><input id="schedule_class" name="class_name" list="schoolClasses" maxlength="60" required></div>
        <div class="field"><label for="schedule_day">Wochentag</label><select id="schedule_day" name="weekday"><?php foreach ($weekdays as $number => $name): ?><option value="<?= $number ?>"><?= planAdminEscape($name) ?></option><?php endforeach; ?></select></div>
        <div class="field"><label for="schedule_period">Stunde</label><select id="schedule_period" name="period_number"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>"><?= $period ?>. Stunde</option><?php endfor; ?></select></div>
        <div class="field"><label for="schedule_period_count">Dauer</label><select id="schedule_period_count" name="period_count"><option value="1">Einzelstunde</option><option value="2">Doppelstunde (2 Stunden)</option></select></div>
        <div class="field"><label for="schedule_subject">Fach / Eintrag</label><input id="schedule_subject" name="subject" maxlength="100" required></div>
        <div class="field"><label for="schedule_teacher">Lehrkraft</label><input id="schedule_teacher" name="teacher" maxlength="120"></div>
        <div class="field"><label for="schedule_teacher_user">Lehrkraftkonto</label><select id="schedule_teacher_user" name="teacher_user"><option value="">Kein Konto zugeordnet</option><?php foreach ($teacherUsers as $teacherAccount): ?><option value="<?= planAdminEscape($teacherAccount['username']) ?>"><?= planAdminEscape($teacherAccount['label']) ?> · <?= planAdminEscape($teacherAccount['username']) ?></option><?php endforeach; ?></select></div>
        <div class="field"><label for="schedule_room">Raum</label><input id="schedule_room" name="room" maxlength="80"></div>
      </div>
      <div class="plan-admin-form-actions"><button class="btn" type="submit">Stundenplaneintrag speichern</button></div>
    </form>
    <div class="teacher-availability" data-availability="schedule" aria-live="polite">
      <strong>Verfügbare Lehrkräfte für diese Stunde</strong>
      <p>Wähle Wochentag und Stunde, um freie Lehrkraftkonten anzuzeigen.</p>
      <div class="teacher-availability-list"></div>
    </div>
  </section>

  <section class="surface plan-admin-section" id="student-timetable">
    <h2>Individueller Schülerstundenplan</h2>
    <p class="plan-admin-help">Wähle ein Schülerprofil. Für jede einzelne Stunde kannst du den Klassenplan übernehmen, eine eigene Stunde eintragen oder die Stunde freilassen. Änderungen gelten wöchentlich nur für dieses Profil; auch einzelne Stunden einer Doppelstunde können geändert werden.</p>
    <p class="plan-admin-help plan-admin-warning">Individuelle Stunden erscheinen nur im Schüler- und Elternbereich, nicht im öffentlichen Klassenplan. Klassenvertretungen und Lehrkraft-Verfügbarkeit werden weiterhin anhand des Klassenplans verwaltet und nicht automatisch auf individuelle Stunden übertragen.</p>
    <form method="get" action="plan_admin.php#student-timetable" class="plan-admin-form">
      <div class="field">
        <label for="plan_student">Schülerprofil</label>
        <select id="plan_student" name="student_id" required>
          <option value="">Bitte auswählen</option>
          <?php foreach ($planStudents as $planStudent): ?>
            <option value="<?= planAdminEscape((string) $planStudent['id']) ?>" <?= $selectedStudentId === (string) $planStudent['id'] ? 'selected' : '' ?>><?= planAdminEscape((string) $planStudent['display_name']) ?> · <?= planAdminEscape((string) $planStudent['class_label']) ?></option>
          <?php endforeach; ?>
        </select>
      </div>
      <div class="plan-admin-form-actions"><button class="btn" type="submit">Stundenplan anzeigen</button></div>
    </form>
    <?php if ($selectedPlanStudent !== null): ?>
      <h3><?= planAdminEscape((string) $selectedPlanStudent['display_name']) ?> · <?= planAdminEscape((string) $selectedPlanStudent['class_label']) ?></h3>
      <div class="plan-admin-table-wrap"><table class="plan-admin-table">
        <thead><tr><th>Stunde</th><?php foreach ($weekdays as $name): ?><th><?= planAdminEscape($name) ?></th><?php endforeach; ?></tr></thead>
        <tbody>
        <?php for ($period = 1; $period <= 9; $period++): ?>
          <tr><th><?= $period ?>. Stunde</th>
          <?php foreach ($weekdays as $day => $name): ?>
            <?php $lesson = $studentSchedule[$day][$period] ?? null; ?>
            <td>
              <?php if ($lesson === null): ?>–<?php elseif ($lesson['source'] === 'free'): ?>
                Frei <small>(individuell)</small>
              <?php else: ?>
                <strong><?= planAdminEscape($lesson['subject']) ?></strong>
                <?php if ($lesson['source'] === 'individual'): ?><small>(individuell)</small><?php endif; ?>
                <?php if ($lesson['teacher'] !== ''): ?><div><?= planAdminEscape($lesson['teacher']) ?></div><?php endif; ?>
                <?php if ($lesson['room'] !== ''): ?><div>Raum <?= planAdminEscape($lesson['room']) ?></div><?php endif; ?>
              <?php endif; ?>
            </td>
          <?php endforeach; ?>
          </tr>
        <?php endfor; ?>
        </tbody>
      </table></div>
      <form method="post" class="plan-admin-form" style="margin-top:16px;">
        <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
        <input type="hidden" name="action" value="save_student_timetable">
        <input type="hidden" name="student_id" value="<?= planAdminEscape($selectedStudentId) ?>">
        <div class="plan-admin-grid">
          <div class="field"><label for="student_day">Wochentag</label><select id="student_day" name="weekday"><?php foreach ($weekdays as $number => $name): ?><option value="<?= $number ?>"><?= planAdminEscape($name) ?></option><?php endforeach; ?></select></div>
          <div class="field"><label for="student_period">Stunde</label><select id="student_period" name="period_number"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>"><?= $period ?>. Stunde</option><?php endfor; ?></select></div>
          <div class="field"><label for="student_lesson_kind">Regelung</label><select id="student_lesson_kind" name="student_lesson_kind"><option value="individual">Eigene Stunde</option><option value="free">Frei / Stunde entfernen</option><option value="class">Klassenplan wieder übernehmen</option></select></div>
          <div class="field"><label for="student_subject">Fach (für eigene Stunde erforderlich)</label><input id="student_subject" name="subject" maxlength="100"></div>
          <div class="field"><label for="student_teacher">Lehrkraft (optional)</label><input id="student_teacher" name="teacher" maxlength="120"></div>
          <div class="field"><label for="student_room">Raum (optional)</label><input id="student_room" name="room" maxlength="80"></div>
        </div>
        <div class="plan-admin-form-actions"><button class="btn" type="submit">Für dieses Profil speichern</button></div>
      </form>
    <?php elseif ($selectedStudentId !== ''): ?>
      <p class="plan-admin-warning">Dieses Schülerprofil ist nicht verfügbar.</p>
    <?php endif; ?>
  </section>

  <section class="surface plan-admin-section">
    <h2>Vertretung / Änderung für ein Datum</h2>
    <p class="plan-admin-help plan-admin-warning">Alle Angaben werden öffentlich angezeigt. Bitte keine personenbezogenen oder vertraulichen Informationen eintragen.</p>
    <form method="post" class="plan-admin-form">
      <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
      <input type="hidden" name="action" value="save_substitution">
      <div class="plan-admin-grid">
        <div class="field"><label for="sub_date">Datum</label><input id="sub_date" name="substitute_date" type="date" value="<?= planAdminEscape($today) ?>" required></div>
        <div class="field"><label for="sub_class">Klasse</label><input id="sub_class" name="class_name" list="schoolClasses" maxlength="60" required></div>
        <div class="field"><label for="sub_period">Stunde</label><select id="sub_period" name="period_number"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>"><?= $period ?>. Stunde</option><?php endfor; ?></select></div>
        <div class="field"><label for="sub_period_count">Dauer</label><select id="sub_period_count" name="period_count"><option value="1">Einzelstunde</option><option value="2">Doppelstunde (2 Stunden)</option></select></div>
        <div class="field"><label for="sub_status">Änderung</label><select id="sub_status" name="status"><option value="changed">Geändert / vertreten</option><option value="cancelled">Entfällt</option></select></div>
        <div class="field"><label for="sub_subject">Fach / neuer Eintrag</label><input id="sub_subject" name="subject" maxlength="100"></div>
        <div class="field"><label for="sub_teacher">Lehrkraft / Vertretung</label><input id="sub_teacher" name="teacher" list="schoolTeachers" maxlength="120"></div>
        <div class="field"><label for="sub_teacher_user">Lehrkraftkonto</label><select id="sub_teacher_user" name="teacher_user"><option value="">Kein Konto zugeordnet</option><?php foreach ($teacherUsers as $teacherAccount): ?><option value="<?= planAdminEscape($teacherAccount['username']) ?>"><?= planAdminEscape($teacherAccount['label']) ?> · <?= planAdminEscape($teacherAccount['username']) ?></option><?php endforeach; ?></select></div>
        <div class="field"><label for="sub_room">Raum</label><input id="sub_room" name="room" maxlength="80"></div>
        <div class="field"><label for="sub_notes">Hinweis</label><input id="sub_notes" name="notes" maxlength="255"></div>
      </div>
      <div class="plan-admin-form-actions"><button class="btn" type="submit">Änderung veröffentlichen</button></div>
    </form>
    <div class="teacher-availability" data-availability="substitution" aria-live="polite">
      <strong>Verfügbare Lehrkräfte für die Vertretung</strong>
      <p>Wähle Datum und Stunde, um Lehrkräfte ohne zeitgleiche Stunde, Abwesenheit oder Vertretung zu sehen.</p>
      <div class="teacher-availability-list"></div>
    </div>
  </section>

  <section class="surface plan-admin-section">
    <h2>Lehrkraft-Abwesenheit intern erfassen</h2>
    <p class="plan-admin-help plan-admin-warning">Nur für die interne Planung. Abwesenheitsgründe werden nicht gespeichert oder öffentlich angezeigt. Betroffene Stunden werden aus dem Wochenplan ermittelt; Vertretungen müssen separat eingetragen und veröffentlicht werden.</p>
    <form method="post" class="plan-admin-form">
      <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
      <input type="hidden" name="action" value="save_teacher_absence">
      <div class="plan-admin-grid">
        <div class="field"><label for="absence_date">Datum</label><input id="absence_date" name="absence_date" type="date" value="<?= planAdminEscape($today) ?>" required></div>
        <div class="field"><label for="absence_teacher">Lehrkraft</label><input id="absence_teacher" name="teacher" list="schoolTeachers" maxlength="120"></div>
        <div class="field"><label for="absence_teacher_user">Lehrkraftkonto (optional)</label><select id="absence_teacher_user" name="teacher_user"><option value="">Kein Konto zugeordnet</option><?php foreach ($teacherUsers as $teacherAccount): ?><option value="<?= planAdminEscape($teacherAccount['username']) ?>"><?= planAdminEscape($teacherAccount['label']) ?> · <?= planAdminEscape($teacherAccount['username']) ?></option><?php endforeach; ?></select></div>
        <div class="field"><label for="absence_period_start">Erste Stunde</label><select id="absence_period_start" name="period_start"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>"><?= $period ?>. Stunde</option><?php endfor; ?></select></div>
        <div class="field"><label for="absence_period_end">Letzte Stunde</label><select id="absence_period_end" name="period_end"><?php for ($period = 1; $period <= 9; $period++): ?><option value="<?= $period ?>" <?= $period === 9 ? 'selected' : '' ?>><?= $period ?>. Stunde</option><?php endfor; ?></select></div>
      </div>
      <div class="plan-admin-form-actions"><button class="btn" type="submit">Abwesenheit intern speichern</button></div>
    </form>
  </section>

  <datalist id="schoolClasses"><?php foreach ($classes as $class): ?><option value="<?= planAdminEscape((string) $class) ?>"><?php endforeach; ?></datalist>
  <datalist id="schoolTeachers"><?php foreach ($teachers as $teacher): ?><option value="<?= planAdminEscape((string) $teacher) ?>"><?php endforeach; ?></datalist>

  <section class="surface plan-admin-section">
    <h2>Eingetragener Wochenplan</h2>
    <?php if ($schedule === []): ?>
      <p>Noch keine Stundenplaneinträge erfasst.</p>
    <?php else: ?>
      <div class="plan-admin-table-wrap"><table class="plan-admin-table">
        <thead><tr><th>Klasse</th><th>Tag</th><th>Stunde</th><th>Fach</th><th>Lehrkraft</th><th>Raum</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($schedule as $entry): ?>
          <tr>
            <td><?= planAdminEscape((string) $entry['class_name']) ?></td>
            <td><?= planAdminEscape($weekdays[(int) $entry['weekday']] ?? '') ?></td>
            <td><?= (int) $entry['period_number'] ?><?= (int) $entry['period_count'] === 2 ? '.–' . ((int) $entry['period_number'] + 1) . '. Stunde' : '. Stunde' ?></td>
            <td><?= planAdminEscape((string) $entry['subject']) ?></td>
            <td><?= planAdminEscape((string) $entry['teacher']) ?><?php if ((string) $entry['teacher_user'] !== ''): ?><small style="display:block;color:var(--stavo-muted);">Konto: <?= planAdminEscape((string) $entry['teacher_user']) ?></small><?php endif; ?></td>
            <td><?= planAdminEscape((string) $entry['room']) ?></td>
            <td><form method="post" data-confirm="Stundenplaneintrag löschen?">
              <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
              <input type="hidden" name="action" value="delete_timetable_entry">
              <input type="hidden" name="entry_id" value="<?= planAdminEscape((string) $entry['id']) ?>">
              <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
            </form></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php endif; ?>
  </section>

  <section class="surface plan-admin-section">
    <h2>Vertretungen und Änderungen</h2>
    <?php if ($substitutions === []): ?>
      <p>Keine Vertretungen im Zeitraum der letzten sieben Tage und der Zukunft eingetragen.</p>
    <?php else: ?>
      <div class="plan-admin-table-wrap"><table class="plan-admin-table">
        <thead><tr><th>Datum</th><th>Klasse</th><th>Stunde</th><th>Status</th><th>Fach</th><th>Lehrkraft</th><th>Raum</th><th>Hinweis</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($substitutions as $substitution): ?>
          <tr>
            <td><?= planAdminEscape((string) $substitution['substitute_date']) ?></td>
            <td><?= planAdminEscape((string) $substitution['class_name']) ?></td>
            <td><?= (int) $substitution['period_number'] ?><?= (int) $substitution['period_count'] === 2 ? '.–' . ((int) $substitution['period_number'] + 1) . '. Stunde' : '. Stunde' ?></td>
            <td><span class="plan-admin-status <?= $substitution['status'] === 'cancelled' ? 'plan-admin-status--cancelled' : '' ?>"><?= $substitution['status'] === 'cancelled' ? 'Entfällt' : 'Geändert' ?></span></td>
            <td><?= planAdminEscape((string) $substitution['subject']) ?></td>
            <td><?= planAdminEscape((string) $substitution['teacher']) ?><?php if ((string) $substitution['teacher_user'] !== ''): ?><small style="display:block;color:var(--stavo-muted);">Konto: <?= planAdminEscape((string) $substitution['teacher_user']) ?></small><?php endif; ?></td>
            <td><?= planAdminEscape((string) $substitution['room']) ?></td>
            <td><?= planAdminEscape((string) $substitution['notes']) ?></td>
            <td><form method="post" data-confirm="Vertretung löschen?">
              <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
              <input type="hidden" name="action" value="delete_substitution">
              <input type="hidden" name="substitution_id" value="<?= planAdminEscape((string) $substitution['id']) ?>">
              <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
            </form></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php endif; ?>
  </section>

  <section class="surface plan-admin-section">
    <h2>Erfasste Lehrkraft-Abwesenheiten (intern)</h2>
    <?php if ($teacherAbsences === []): ?>
      <p>Keine Abwesenheiten im Zeitraum der letzten sieben Tage und der Zukunft eingetragen.</p>
    <?php else: ?>
      <div class="plan-admin-table-wrap"><table class="plan-admin-table">
        <thead><tr><th>Datum</th><th>Lehrkraft</th><th>Stunden</th><th>Betroffene Wochenplanstunden</th><th></th></tr></thead>
        <tbody>
        <?php foreach ($teacherAbsences as $absence): ?>
          <tr>
            <td><?= planAdminEscape((string) $absence['absence_date']) ?></td>
            <td><?= planAdminEscape((string) $absence['teacher']) ?><?php if ((string) $absence['teacher_user'] !== ''): ?><small style="display:block;color:var(--stavo-muted);">Konto: <?= planAdminEscape((string) $absence['teacher_user']) ?></small><?php endif; ?></td>
            <td><?= (int) $absence['period_start'] ?>.–<?= (int) $absence['period_end'] ?>. Stunde</td>
            <td>
              <?php $impacts = $absenceImpacts[(string) $absence['id']] ?? []; ?>
              <?php if ($impacts === []): ?>
                Keine passenden Wochenplanstunden gefunden.
              <?php else: ?>
                <ul style="margin:0; padding-left:18px;">
                  <?php foreach ($impacts as $lesson): ?>
                    <li><?= planAdminEscape((string) $lesson['class_name']) ?> · <?= (int) $lesson['period_number'] ?><?= (int) $lesson['period_count'] === 2 ? '.–' . ((int) $lesson['period_number'] + 1) . '.' : '.' ?> Stunde · <?= planAdminEscape((string) $lesson['subject']) ?><?= (string) $lesson['room'] !== '' ? ' · Raum ' . planAdminEscape((string) $lesson['room']) : '' ?></li>
                  <?php endforeach; ?>
                </ul>
              <?php endif; ?>
            </td>
            <td><form method="post" data-confirm="Interne Abwesenheit löschen?">
              <input type="hidden" name="csrf_token" value="<?= planAdminEscape(planAdminCsrfToken()) ?>">
              <input type="hidden" name="action" value="delete_teacher_absence">
              <input type="hidden" name="absence_id" value="<?= planAdminEscape((string) $absence['id']) ?>">
              <button class="btn btn-sm btn-danger" type="submit">Löschen</button>
            </form></td>
          </tr>
        <?php endforeach; ?>
        </tbody>
      </table></div>
    <?php endif; ?>
  </section>
</main>
<?= stavoRenderAutoSyncScript('api_sync.php', 60000, false) ?>
<script id="teacher-availability-data" type="application/json" nonce="<?= stavoCspNonce() ?>"><?= $availabilityJson ?></script>
<script nonce="<?= stavoCspNonce() ?>">
(() => {
  const dataNode = document.getElementById('teacher-availability-data');
  if (!dataNode) return;
  const data = JSON.parse(dataNode.textContent || '{}');
  const lower = (value) => String(value || '').trim().toLocaleLowerCase();
  const overlaps = (aStart, aEnd, bStart, bEnd) => aStart <= bEnd && bStart <= aEnd;
  const periodLabel = (start, end) => start === end ? `${start}. Stunde` : `${start}.–${end}. Stunde`;

  function weekdayFromDate(value) {
    const parts = String(value || '').split('-').map(Number);
    if (parts.length !== 3 || parts.some((part) => !Number.isInteger(part))) return null;
    const weekday = new Date(Date.UTC(parts[0], parts[1] - 1, parts[2])).getUTCDay();
    return weekday === 0 ? 7 : weekday;
  }

  function refreshAvailability(panel) {
    const type = panel.dataset.availability;
    const isSubstitution = type === 'substitution';
    const startField = document.getElementById(isSubstitution ? 'sub_period' : 'schedule_period');
    const countField = document.getElementById(isSubstitution ? 'sub_period_count' : 'schedule_period_count');
    const classField = document.getElementById(isSubstitution ? 'sub_class' : 'schedule_class');
    const dateField = document.getElementById('sub_date');
    const weekdayField = document.getElementById('schedule_day');
    const summary = panel.querySelector('p');
    const list = panel.querySelector('.teacher-availability-list');
    const start = Number(startField.value);
    const count = Number(countField.value);
    const end = start + count - 1;
    const date = isSubstitution ? dateField.value : '';
    const weekday = isSubstitution ? weekdayFromDate(date) : Number(weekdayField.value);

    list.replaceChildren();
    if (isSubstitution && (weekday === null || weekday < 1 || weekday > 5)) {
      summary.textContent = 'Wähle einen gültigen Schultag von Montag bis Freitag.';
      return;
    }
    if (!Number.isInteger(start) || !Number.isInteger(end) || end > 9) {
      summary.textContent = 'Eine Doppelstunde muss spätestens in der 8. Stunde beginnen.';
      return;
    }
    if (!Array.isArray(data.teachers) || data.teachers.length === 0) {
      summary.textContent = 'Es sind noch keine aktiven Lehrkraftkonten mit Lehrer-Portal-Zugriff hinterlegt.';
      return;
    }

    const busy = new Map();
    const targetClass = lower(classField.value);
    for (const lesson of data.schedule || []) {
      const username = lower(lesson.teacher_user);
      if (!username || Number(lesson.weekday) !== weekday) continue;
      const lessonStart = Number(lesson.period_number);
      const lessonEnd = lessonStart + Number(lesson.period_count || 1) - 1;
      const replacingSameSlot = !isSubstitution
        && lower(lesson.class_name) === targetClass
        && lessonStart === start;
      let hasBusyPeriod = false;
      for (let period = Math.max(start, lessonStart); period <= Math.min(end, lessonEnd); period++) {
        if (replacingSameSlot) continue;
        if (isSubstitution) {
          const replacement = (data.substitutions || []).find((item) =>
            item.substitute_date === date
            && lower(item.class_name) === lower(lesson.class_name)
            && Number(item.period_number) <= period
            && Number(item.period_number) + Number(item.period_count || 1) - 1 >= period
          );
          if (replacement && replacement.status === 'cancelled') continue;
          if (replacement && replacement.status === 'changed') {
            const replacementUser = lower(replacement.teacher_user);
            const replacementName = lower(replacement.teacher);
            if (
              (replacementUser !== '' && replacementUser !== username)
              || (replacementUser === '' && replacementName !== '' && replacementName !== lower(lesson.teacher))
            ) {
              continue;
            }
          }
        }
        hasBusyPeriod = true;
      }
      if (hasBusyPeriod) {
        busy.set(username, `Unterricht: ${lesson.class_name}, ${periodLabel(lessonStart, lessonEnd)}`);
      }
    }

    if (isSubstitution) {
      for (const absence of data.absences || []) {
        if (absence.absence_date !== date) continue;
        const absenceStart = Number(absence.period_start);
        const absenceEnd = Number(absence.period_end);
        if (!overlaps(start, end, absenceStart, absenceEnd)) continue;
        for (const account of data.teachers) {
          const matchesUser = lower(absence.teacher_user) !== ''
            && lower(absence.teacher_user) === lower(account.username);
          const matchesLegacyName = lower(absence.teacher_user) === ''
            && lower(absence.teacher) === lower(account.label);
          if (matchesUser || matchesLegacyName) {
            busy.set(lower(account.username), `Abwesend: ${periodLabel(absenceStart, absenceEnd)}`);
          }
        }
      }
      for (const substitution of data.substitutions || []) {
        if (substitution.substitute_date !== date || substitution.status !== 'changed') continue;
        const assignedStart = Number(substitution.period_number);
        const assignedEnd = assignedStart + Number(substitution.period_count || 1) - 1;
        if (!overlaps(start, end, assignedStart, assignedEnd)) continue;
        const replacingSameSlot = lower(substitution.class_name) === targetClass
          && assignedStart === start;
        if (replacingSameSlot) continue;
        for (const account of data.teachers) {
          const matchesUser = lower(substitution.teacher_user) !== ''
            && lower(substitution.teacher_user) === lower(account.username);
          const matchesLegacyName = lower(substitution.teacher_user) === ''
            && lower(substitution.teacher) === lower(account.label);
          if (matchesUser || matchesLegacyName) {
            busy.set(lower(account.username), `Bereits als Vertretung in ${substitution.class_name} eingeteilt`);
          }
        }
      }
    }

    const available = data.teachers
      .filter((account) => !busy.has(lower(account.username)))
      .sort((a, b) => String(a.label).localeCompare(String(b.label), 'de'));
    summary.textContent = available.length
      ? `${available.length} freie Lehrkraft${available.length === 1 ? '' : 'kräfte'} für ${periodLabel(start, end)}.`
      : `Keine verfügbare Lehrkraft für ${periodLabel(start, end)} gefunden.`;

    for (const account of available) {
      const button = document.createElement('button');
      button.type = 'button';
      button.textContent = account.label;
      button.addEventListener('click', () => {
        const userField = document.getElementById(isSubstitution ? 'sub_teacher_user' : 'schedule_teacher_user');
        const nameField = document.getElementById(isSubstitution ? 'sub_teacher' : 'schedule_teacher');
        userField.value = account.username;
        if (nameField.value.trim() === '') nameField.value = account.label;
        userField.dispatchEvent(new Event('change', { bubbles: true }));
      });
      list.append(button);
    }
  }

  document.querySelectorAll('.teacher-availability').forEach((panel) => {
    const isSubstitution = panel.dataset.availability === 'substitution';
    const ids = isSubstitution
      ? ['sub_date', 'sub_class', 'sub_period', 'sub_period_count']
      : ['schedule_class', 'schedule_day', 'schedule_period', 'schedule_period_count'];
    ids.forEach((id) => document.getElementById(id).addEventListener('change', () => refreshAvailability(panel)));
    ids.forEach((id) => document.getElementById(id).addEventListener('input', () => refreshAvailability(panel)));
    refreshAvailability(panel);
  });
})();
</script>
<script src="assets/security-ui.js" defer></script>
</body>
</html>
