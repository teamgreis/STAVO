<?php
declare(strict_types=1);

require dirname(__DIR__) . '/db_config.php';

function expectRuntimeReliability(bool $condition, string $message): void
{
    if (!$condition) {
        throw new RuntimeException($message);
    }
}

expectRuntimeReliability(
    stavoSyncScopeAllowed(false, 'display')
    && !stavoSyncScopeAllowed(false, '')
    && !stavoSyncScopeAllowed(false, 'public')
    && !stavoSyncScopeAllowed(false, 'display', 'POST')
    && stavoSyncScopeAllowed(true, ''),
    'Unauthentifizierter Sync darf ausschließlich den ausdrücklich begrenzten Monitorbereich abrufen.'
);
$displaySource = file_get_contents(dirname(__DIR__) . '/display.php');
$apiSyncSource = file_get_contents(dirname(__DIR__) . '/api_sync.php');
expectRuntimeReliability(
    is_string($displaySource)
    && is_string($apiSyncSource)
    && str_contains($displaySource, "stavoRenderAutoSyncScript('api_sync.php?scope=display'")
    && str_contains($apiSyncSource, 'stavoSyncScopeAllowed($authenticated, $scope, $method)')
    && str_contains($apiSyncSource, 'stavoGetPublicDisplayFingerprint($db)'),
    'Das öffentliche Monitor-Board muss den eingeschränkten anonymen Sync-Endpunkt verwenden.'
);

$logPath = tempnam(sys_get_temp_dir(), 'stavo-runtime-test-');
if (!is_string($logPath)) {
    throw new RuntimeException('Runtime-Testlog konnte nicht erstellt werden.');
}
$originalErrorLog = ini_get('error_log');
ini_set('error_log', $logPath);
$_SERVER['SCRIPT_NAME'] = '/api_sync.php';
$_SERVER['HTTP_ACCEPT'] = 'application/json';

try {
    ob_start();
    stavoHandleUncaughtException(new PDOException('private database detail'));
    $databaseResponse = json_decode((string) ob_get_clean(), true, 16, JSON_THROW_ON_ERROR);
    expectRuntimeReliability(http_response_code() === 503, 'Datenbankfehler muss HTTP 503 ergeben.');
    expectRuntimeReliability(($databaseResponse['status'] ?? null) === 'unavailable', 'API erhält keinen Verfügbarkeitsstatus.');
    expectRuntimeReliability(
        preg_match('/^[a-f0-9]{16}$/', (string) ($databaseResponse['request_id'] ?? '')) === 1,
        'Fehlerantwort enthält keine Anfrage-ID.'
    );
    expectRuntimeReliability(
        !str_contains(json_encode($databaseResponse, JSON_THROW_ON_ERROR), 'private database detail'),
        'Interne Datenbankdetails dürfen nicht in der API-Antwort erscheinen.'
    );

    http_response_code(200);
    ob_start();
    stavoHandleUncaughtException(new RuntimeException('private application detail'));
    $applicationResponse = json_decode((string) ob_get_clean(), true, 16, JSON_THROW_ON_ERROR);
    expectRuntimeReliability(http_response_code() === 500, 'Unerwarteter Anwendungsfehler muss HTTP 500 ergeben.');
    expectRuntimeReliability(($applicationResponse['status'] ?? null) === 'error', 'Anwendungsfehlerstatus fehlt.');

    $log = file_get_contents($logPath);
    expectRuntimeReliability(
        is_string($log) && str_contains($log, 'private database detail') && str_contains($log, 'private application detail'),
        'Fehlerdetails wurden nicht im Serverlog festgehalten.'
    );
} finally {
    if (is_string($originalErrorLog)) {
        ini_set('error_log', $originalErrorLog);
    }
    unlink($logPath);
}

echo "Runtime reliability checks passed.\n";
