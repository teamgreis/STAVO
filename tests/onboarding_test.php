<?php
declare(strict_types=1);

require dirname(__DIR__) . '/db_config.php';

function expectOnboarding(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

expectOnboarding(STAVO_LATEST_SCHEMA_VERSION >= 29, 'Onboarding-Migration muss im aktuellen Schema enthalten sein.');
expectOnboarding(
    stavoIsSetupEntryPoint('/index.php')
    && stavoIsSetupEntryPoint('/admin.php')
    && !stavoIsSetupEntryPoint('/stavo_hub.php')
    && !stavoIsSetupEntryPoint('/api_sync.php'),
    'Die Ersteinrichtung darf nur über Startseite oder Admin-Anmeldung angezeigt werden.'
);
expectOnboarding(stavoOnboardingStepAfter(0, 'next', 5) === 1, 'Einführung muss genau einen Schritt weitergehen.');
expectOnboarding(stavoOnboardingStepAfter(1, 'back', 5) === 0, 'Einführung muss einen Schritt zurückgehen können.');
expectOnboarding(stavoOnboardingStepAfter(0, 'back', 5) === null, 'Einführung darf nicht vor den ersten Schritt zurückspringen.');
expectOnboarding(stavoOnboardingStepAfter(4, 'next', 5) === null, 'Letzter Schritt darf nicht ohne Abschluss übersprungen werden.');
expectOnboarding(stavoOnboardingStepAfter(5, 'back', 5) === null, 'Abgeschlossene Einführung darf nicht als aktiver Schritt gelten.');

$configSource = file_get_contents(dirname(__DIR__) . '/db_config.php');
$authSource = file_get_contents(dirname(__DIR__) . '/auth_security.php');
$tutorialSource = file_get_contents(dirname(__DIR__) . '/onboarding.php');
$handbookSource = file_get_contents(dirname(__DIR__) . '/handbook.php');
expectOnboarding(
    is_string($configSource)
    && str_contains($configSource, 'stavoOnboardingRequiredForSession($db, $onboardingContext)')
    && str_contains($configSource, "'onboarding_required' => true"),
    'Die Einführung muss pro Portal-Konto geprüft werden und zentrale Seitenaufrufe sowie Sync-API erfassen.'
);
expectOnboarding(
    is_string($configSource)
    && str_contains($configSource, "'admin.php' => 'stavo_db_user'")
    && str_contains($configSource, "'stavo_hub.php' => 'stavo_hub_user'")
    && str_contains($configSource, "\$onboardingTarget .= '?context='"),
    'Die Einführung muss für das Portal-Konto geöffnet werden, das den Zugriff ausgelöst hat.'
);
expectOnboarding(
    stavoOnboardingContextForRequest('/admin.php') === 'stavo_db_user'
    && stavoOnboardingContextForRequest('/stavo_hub.php') === 'stavo_hub_user'
    && stavoOnboardingContextForRequest('/teachers.php') === 'stavo_teacher_user'
    && stavoOnboardingContextForRequest('/student_parent.php') === 'stavo_sp_user',
    'Jedes Portal muss sein eigenes Einführungskonto verwenden.'
);
expectOnboarding(
    is_string($authSource)
    && is_string($configSource)
    && str_contains($authSource, "column_name = 'password_session_generation'")
    && str_contains($configSource, 'stavoEnforceMfaSession($db);'),
    'Sessionprüfung muss Schema-Upgrades überstehen und nach der Migration wieder greifen.'
);
expectOnboarding(
    is_string($tutorialSource)
    && is_string($configSource)
    && str_contains($tutorialSource, 'name="csrf_token"')
    && str_contains($tutorialSource, 'ask_school_admin')
    && str_contains($tutorialSource, 'completed_version')
    && str_contains($configSource, 'in_progress:')
    && str_contains($tutorialSource, 'Administration: Standort und Grunddaten einrichten')
    && str_contains($tutorialSource, 'Lehrkraft: Klassen und Tagesablauf')
    && str_contains($tutorialSource, 'Schüler:innen und Eltern: Profil und freigegebene Informationen'),
    'Einführung benötigt versionierten Fortschritt, Rollen-Tutorials, CSRF-Schutz und gespeicherten Abschluss.'
);
expectOnboarding(
    is_string($handbookSource)
    && str_contains($handbookSource, 'id="sicherheit"')
    && str_contains($handbookSource, 'id="portale"')
    && str_contains($handbookSource, 'id="probleme"')
    && str_contains($handbookSource, 'id="setup-checklist"'),
    'Handbuch benötigt Portale, Sicherheit, Fehlerhilfe und ein vollständiges Setup-Tutorial.'
);
expectOnboarding(
    is_string($configSource) && str_contains($configSource, 'STAVO Schritt für Schritt einrichten'),
    'Die Ersteinrichtung muss als geführter Ablauf mit verständlichen Schritten erklärt werden.'
);
expectOnboarding(
    is_string($configSource)
    && str_contains($configSource, "\$_SESSION['stavo_db_user'] = \$setupAdmin;")
    && !str_contains($configSource, 'stavoBeginMfaChallenge($setupAdmin'),
    'Das erste Admin-Konto muss die Ersteinrichtung ohne verpflichtende MFA abschließen können.'
);
expectOnboarding(
    is_string($tutorialSource) && str_contains($tutorialSource, 'MFA kann jedes Konto freiwillig im Profil einrichten'),
    'Die Einführung muss erklären, dass MFA freiwillig aktiviert werden kann.'
);

echo "Onboarding checks passed.\n";
