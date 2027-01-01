<?php
declare(strict_types=1);

require dirname(__DIR__) . '/timetable.php';

function expectStudentTimetable(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

$classEntries = [
    ['weekday' => 1, 'period_number' => 1, 'period_count' => 2, 'subject' => 'Mathematik', 'teacher' => 'Meyer', 'room' => 'A1'],
    ['weekday' => 2, 'period_number' => 3, 'period_count' => 1, 'subject' => 'Deutsch', 'teacher' => 'Schmidt', 'room' => 'B2'],
];
$overrides = [
    ['weekday' => 1, 'period_number' => 2, 'kind' => 'individual', 'subject' => 'Informatik', 'teacher' => 'Weber', 'room' => 'PC'],
    ['weekday' => 2, 'period_number' => 3, 'kind' => 'free', 'subject' => '', 'teacher' => '', 'room' => ''],
    ['weekday' => 3, 'period_number' => 5, 'kind' => 'individual', 'subject' => 'Technik', 'teacher' => '', 'room' => 'Werkstatt'],
];
$personal = stavoBuildStudentTimetable($classEntries, $overrides);
$other = stavoBuildStudentTimetable($classEntries, []);
expectStudentTimetable($personal[1][1]['subject'] === 'Mathematik', 'Der unveränderte Teil der Doppelstunde muss erhalten bleiben.');
expectStudentTimetable($personal[1][2]['subject'] === 'Informatik' && $personal[1][2]['source'] === 'individual', 'Eine einzelne Stunde muss individuell ersetzbar sein.');
expectStudentTimetable($personal[2][3]['source'] === 'free', 'Eine Klassenstunde muss individuell freigestellt werden können.');
expectStudentTimetable($personal[3][5]['subject'] === 'Technik', 'Eine eigene Stunde muss auch auf einem leeren Klassenfeld möglich sein.');
expectStudentTimetable($other[1][2]['subject'] === 'Mathematik' && $other[2][3]['subject'] === 'Deutsch' && !isset($other[3][5]), 'Abweichungen dürfen den Klassenplan oder andere Schüler nicht verändern.');
expectStudentTimetable($classEntries[0]['subject'] === 'Mathematik', 'Der ursprüngliche Klassenplan darf nicht verändert werden.');

echo "Student timetable checks passed.\n";
