<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
stavoStartSession();

header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

if (!ensureStavoConfiguredOrRenderSetup()) {
    if (http_response_code() === 423) {
        exit;
    }
    echo json_encode(['ok' => false, 'setup_required' => true, 'app_version' => STAVO_APP_VERSION]);
    exit;
}

try {
    $db = stavoDb();
    $authenticated = false;
    foreach (['stavo_db_user', 'stavo_teacher_user', 'stavo_hub_user', 'stavo_sp_user'] as $key) {
        if (is_string($_SESSION[$key] ?? null) && $_SESSION[$key] !== '') {
            $authenticated = true;
            break;
        }
    }
    $scope = is_string($_GET['scope'] ?? null) ? $_GET['scope'] : '';
    $method = is_string($_SERVER['REQUEST_METHOD'] ?? null) ? $_SERVER['REQUEST_METHOD'] : '';
    if (!stavoSyncScopeAllowed($authenticated, $scope, $method)) {
        http_response_code(403);
        echo json_encode([
            'ok' => false,
            'status' => 'forbidden',
            'error' => 'Anmeldung erforderlich.',
        ], JSON_UNESCAPED_UNICODE);
        exit;
    }
    $appVer = stavoSyncAppVersion($db, STAVO_APP_VERSION);
    $schemaVer = stavoGetSchemaVersion($db);
    $fingerprint = $authenticated
        ? stavoGetDataFingerprint($db)
        : stavoGetPublicDisplayFingerprint($db);
    $response = [
        'ok' => true,
        'app_version' => $appVer,
        'schema_version' => $schemaVer,
        'fingerprint' => $fingerprint,
        'server_time' => date('c'),
    ];
    if ($authenticated) {
        $dispStmt = $db->prepare("SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'display_config' LIMIT 1");
        $dispStmt->execute();
        $rawDisp = $dispStmt->fetchColumn();
        $displayConfig = is_string($rawDisp) && $rawDisp !== '' ? json_decode($rawDisp, true) : [];
        $response['display_config'] = is_array($displayConfig) ? $displayConfig : [];
    }
    echo json_encode($response, JSON_UNESCAPED_UNICODE);
} catch (Throwable $e) {
    $incidentId = bin2hex(random_bytes(6));
    $diagnostic = preg_replace('/[\r\n]+/', ' ', $e->getMessage()) ?? '';
    error_log('STAVO api_sync failure ' . $incidentId . ' [' . get_class($e) . ']: ' . substr($diagnostic, 0, 1000));
    $databaseFailure = $e instanceof PDOException;
    http_response_code($databaseFailure ? 503 : 500);
    if ($databaseFailure) {
        header('Retry-After: 5');
    }
    echo json_encode([
        'ok' => false,
        'status' => $databaseFailure ? 'unavailable' : 'error',
        'app_version' => STAVO_APP_VERSION,
        'error' => 'Interner Fehler. Anfrage-ID: ' . $incidentId,
    ], JSON_UNESCAPED_UNICODE);
}