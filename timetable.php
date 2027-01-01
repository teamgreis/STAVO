<?php
declare(strict_types=1);

function stavoBuildStudentTimetable(array $classEntries, array $overrides): array
{
    $schedule = [];
    foreach ($classEntries as $entry) {
        $day = (int) $entry['weekday'];
        $first = (int) $entry['period_number'];
        $count = max(1, min(2, (int) $entry['period_count']));
        for ($offset = 0; $offset < $count && $first + $offset <= 9; $offset++) {
            $schedule[$day][$first + $offset] = [
                'source' => 'class',
                'subject' => (string) $entry['subject'],
                'teacher' => (string) $entry['teacher'],
                'room' => (string) $entry['room'],
            ];
        }
    }
    foreach ($overrides as $override) {
        $schedule[(int) $override['weekday']][(int) $override['period_number']] = [
            'source' => (string) $override['kind'],
            'subject' => (string) $override['subject'],
            'teacher' => (string) $override['teacher'],
            'room' => (string) $override['room'],
        ];
    }
    return $schedule;
}

function stavoLoadStudentTimetable(PDO $db, string $studentId, string $className): array
{
    $classStmt = $db->prepare(
        "SELECT `weekday`, `period_number`, `period_count`, `subject`, `teacher`, `room`
         FROM `stavo_timetable_entries`
         WHERE `class_name` = :class_name ORDER BY `weekday`, `period_number`"
    );
    $classStmt->execute([':class_name' => $className]);
    $overrideStmt = $db->prepare(
        "SELECT `weekday`, `period_number`, `kind`, `subject`, `teacher`, `room`
         FROM `stavo_student_timetable_overrides` WHERE `student_id` = :student_id"
    );
    $overrideStmt->execute([':student_id' => $studentId]);
    return stavoBuildStudentTimetable($classStmt->fetchAll(), $overrideStmt->fetchAll());
}
