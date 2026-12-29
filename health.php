<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
stavoSendSecurityHeaders();
header('Content-Type: application/json; charset=utf-8');
header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');

function stavoHealthRespond(int $status, string $state, array $checks = []): never
{
    http_response_code($status);
    echo json_encode(
        ['status' => $state] + $checks,
        JSON_UNESCAPED_UNICODE | JSON_THROW_ON_ERROR
    );
    exit;
}

if (getenv('STAVO_REQUIRE_HTTPS') === '1' && !stavoRequestIsHttps()) {
    stavoHealthRespond(400, 'https_required');
}

try {
    $config = stavoLoadConfig();
    if ($config === null) {
        stavoHealthRespond(503, 'unavailable');
    }

    $db = stavoCreatePdo($config);
    $ping = (int) $db->query('SELECT 1')->fetchColumn();
    $tables = $db->query(
        "SELECT COUNT(*) FROM information_schema.tables
         WHERE table_schema = DATABASE() AND table_name IN ('stavo_meta', 'stavo_users')"
    )->fetchColumn();
    if ($ping !== 1 || (int) $tables !== 2) {
        stavoHealthRespond(503, 'unavailable');
    }
    $systemState = $db->prepare(
        "SELECT `meta_value` FROM `stavo_meta` WHERE `meta_key` = 'system_started' LIMIT 1"
    );
    $systemState->execute();
    if ($systemState->fetchColumn() !== '1') {
        stavoHealthRespond(503, 'system_stopped');
    }
    stavoHealthRespond(200, 'ok', [
        'image_processing' => stavoImageProcessingCapabilities(),
    ]);
} catch (Throwable $exception) {
    $diagnostic = preg_replace('/[\r\n]+/', ' ', $exception->getMessage()) ?? '';
    error_log('STAVO healthcheck failed [' . get_class($exception) . ']: ' . substr($diagnostic, 0, 1000));
    stavoHealthRespond(503, 'unavailable');
}
