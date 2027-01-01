<?php
declare(strict_types=1);

require_once __DIR__ . '/db_config.php';
require_once __DIR__ . '/hub_files.php';
stavoStartSession();

if (!ensureStavoConfiguredOrRenderSetup()) {
    exit;
}

function mh(string $v): string
{
    return htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8');
}

function mCsrfToken(): string
{
    if (empty($_SESSION['hub_csrf_token'])) {
        $_SESSION['hub_csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['hub_csrf_token'];
}

function verifyHubCsrf(): bool
{
    $token = $_POST['csrf_token'] ?? '';
    return is_string($token) && hash_equals(mCsrfToken(), $token);
}

function isHubValidId(string $id): bool
{
    return (bool) preg_match('/^[a-zA-Z0-9_-]{1,40}$/', $id);
}

$db = stavoDb();
$notices = [];
$errors = [];

if (isset($_GET['logout'])) {
    if (!empty($_SESSION['stavo_hub_user'])) {
        stavoWriteAuditLog($db, (string) $_SESSION['stavo_hub_user'], 'auth.hub_logout', 'session', '', 'Logout im STAVO-Hub');
    }
    unset($_SESSION['stavo_hub_user'], $_SESSION['stavo_hub_role']);
    header('Location: stavo_hub.php');
    exit;
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && ($_POST['action'] ?? '') === 'hub_login') {
    if (!verifyHubCsrf()) {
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
                stavoBeginMfaChallenge($u, 'hub');
                header('Location: mfa.php');
                exit;
            }
            session_regenerate_id(true);
            $_SESSION['stavo_hub_user'] = $u;
            $_SESSION['stavo_hub_role'] = $role !== '' ? $role : 'student';
            stavoMarkAuthenticatedSession();
            stavoSyncSessionPasswordGeneration($db, $u);
            stavoWriteAuditLog($db, $u, 'auth.hub_login', 'session', $u, 'Login im STAVO-Hub');
            header('Location: stavo_hub.php');
            exit;
        }
    }
    if (!$canSendMessages) {
        $messageContacts = array_filter(
            $messageContacts,
            static fn(array $contact): bool => $contact['last_at'] !== ''
        );
    }
}

$hubUser = isset($_SESSION['stavo_hub_user']) && is_string($_SESSION['stavo_hub_user']) && $_SESSION['stavo_hub_user'] !== ''
    ? strtolower(trim($_SESSION['stavo_hub_user']))
    : null;
$hubUserId = null;
$hubRole = '';
if ($hubUser !== null) {
    $hubAccountStmt = $db->prepare("SELECT `id`, `role`, `active` FROM `stavo_users` WHERE LOWER(`username`) = :u LIMIT 1");
    $hubAccountStmt->execute([':u' => $hubUser]);
    $hubAccount = $hubAccountStmt->fetch();
    if (!$hubAccount || (int) $hubAccount['active'] !== 1) {
        unset($_SESSION['stavo_hub_user'], $_SESSION['stavo_hub_role']);
        $hubUser = null;
    } else {
        $hubUserId = (int) $hubAccount['id'];
        $hubRole = strtolower((string) $hubAccount['role']);
        $_SESSION['stavo_hub_role'] = $hubRole;
    }
}
$hasHubPermission = static function (string $permission) use ($db, $hubUser): bool {
    return $hubUser !== null && stavoHasPermission($db, $hubUser, $permission);
};
$canManageResources = $hasHubPermission('hub.resources.manage');
$canViewResources = $hubUser === null || $hasHubPermission('hub.resources.view') || $canManageResources;
$canCreateSupport = $hasHubPermission('requests.create');
$canManageSupport = $hasHubPermission('requests.manage_assigned');
$canViewAssignedSupport = $hasHubPermission('requests.view_assigned') || $canManageSupport;
$canManageTasks = $hasHubPermission('hub.tasks.manage');
$canViewTasks = $hasHubPermission('hub.tasks.view') || $canManageTasks;
$canSendMessages = $hasHubPermission('hub.messages.send');
$canViewMessages = $hasHubPermission('hub.messages.view') || $canSendMessages;
$canViewFiles = $hasHubPermission('hub.resources.view') || $canManageResources;
$canViewFileAudience = static fn(string $audience): bool => stavoHubCanViewFileAudience(
    $audience,
    $hubRole,
    $canViewFiles,
    $canManageResources,
    $canViewMessages,
    $canSendMessages
);
$canManageRooms = $hasHubPermission('hub.rooms.manage');
$canBookRooms = $hasHubPermission('hub.rooms.book') || $canManageRooms;
$canViewRooms = $hasHubPermission('hub.rooms.view') || $canBookRooms;

$section = (string) ($_GET['sec'] ?? 'resources');
$allowedSections = ['resources', 'support', 'tasks', 'messages', 'files', 'rooms', 'groups'];
if (!in_array($section, $allowedSections, true)) {
    $section = 'resources';
}
$selectedRecipient = $_GET['with'] ?? $_POST['msg_to'] ?? '';
$selectedRecipient = is_string($selectedRecipient) ? strtolower(trim($selectedRecipient)) : '';

if (isset($_GET['download']) && is_string($_GET['download'])) {
    $downloadId = $_GET['download'];
    if ($hubUser === null || !$canViewFiles || preg_match('/^[a-f0-9]{32}$/', $downloadId) !== 1) {
        http_response_code(404);
        exit('Datei nicht gefunden.');
    }
    $downloadStmt = $db->prepare(
        "SELECT `original_name`, `file_size`, `audience`, `content`
         FROM `stavo_hub_files` WHERE `id` = :id LIMIT 1"
    );
    $downloadStmt->execute([':id' => $downloadId]);
    $download = $downloadStmt->fetch();
    if (
        !is_array($download)
        || !is_string($download['content'] ?? null)
        || !$canViewFileAudience((string) ($download['audience'] ?? ''))
    ) {
        http_response_code(404);
        exit('Datei nicht gefunden.');
    }
    $downloadName = preg_replace('/[\r\n"\\\\]/', '_', (string) $download['original_name']);
    $downloadName = is_string($downloadName) && $downloadName !== '' ? $downloadName : 'datei';
    $asciiDownloadName = preg_replace('/[^A-Za-z0-9._-]/', '_', $downloadName);
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . ($asciiDownloadName ?: 'datei') . '"; filename*=UTF-8\'\'' . rawurlencode($downloadName));
    header('Content-Length: ' . strlen($download['content']));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store');
    echo $download['content'];
    exit;
}

if (isset($_GET['message_attachment']) && is_string($_GET['message_attachment'])) {
    $messageId = $_GET['message_attachment'];
    if ($hubUser === null || !$canViewMessages || !isHubValidId($messageId)) {
        http_response_code(404);
        exit('Datei nicht gefunden.');
    }
    $attachmentStmt = $db->prepare(
        "SELECT `attachment_name`, `attachment_mime`, `attachment_size`, `attachment_data`
         FROM `stavo_messages`
         WHERE `id` = :id AND (`sender_user` = :sender OR `recipient_user` = :recipient)
         LIMIT 1"
    );
    $attachmentStmt->execute([':id' => $messageId, ':sender' => $hubUser, ':recipient' => $hubUser]);
    $attachment = $attachmentStmt->fetch();
    if (
        !is_array($attachment)
        || !is_string($attachment['attachment_data'] ?? null)
        || !is_string($attachment['attachment_name'] ?? null)
        || !is_string($attachment['attachment_mime'] ?? null)
    ) {
        http_response_code(404);
        exit('Datei nicht gefunden.');
    }
    $attachmentName = preg_replace('/[\r\n"\\\\]/', '_', $attachment['attachment_name']);
    $attachmentName = is_string($attachmentName) && $attachmentName !== '' ? $attachmentName : 'datei';
    $asciiAttachmentName = preg_replace('/[^A-Za-z0-9._-]/', '_', $attachmentName);
    header('Content-Type: application/octet-stream');
    header('Content-Disposition: attachment; filename="' . ($asciiAttachmentName ?: 'datei') . '"; filename*=UTF-8\'\'' . rawurlencode($attachmentName));
    header('Content-Length: ' . strlen($attachment['attachment_data']));
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-store');
    echo $attachment['attachment_data'];
    exit;
}

$groupWorkspaceGroups = [];
$groupWorkspaceItems = [];
$selectedGroupId = '';
if ($hubUser !== null && $hubUserId !== null) {
    $groupViewOverrideStmt = $db->prepare(
        "SELECT `allowed` FROM `stavo_user_permissions` WHERE `user_id` = :user_id AND `perm_key` = 'groups.workspace.view' LIMIT 1"
    );
    $groupViewOverrideStmt->execute([':user_id' => $hubUserId]);
    $groupViewOverride = $groupViewOverrideStmt->fetchColumn();
    $hasGlobalGroupView = $hubRole === 'admin' || (int) $groupViewOverride === 1;
    if ($hasGlobalGroupView) {
        $groupWorkspaceGroups = $db->query(
            "SELECT `id`, `name` FROM `stavo_access_groups` ORDER BY `name`"
        )->fetchAll();
    } else {
        $groupStmt = $db->prepare(
            "SELECT g.`id`, g.`name`
             FROM `stavo_access_groups` g
             INNER JOIN `stavo_group_members` gm ON gm.`group_id` = g.`id`
             WHERE gm.`user_id` = :user_id
             ORDER BY g.`name`"
        );
        $groupStmt->execute([':user_id' => $hubUserId]);
        $groupWorkspaceGroups = $groupStmt->fetchAll();
    }
    $groupWorkspaceGroups = array_values(array_filter(
        $groupWorkspaceGroups,
        static fn (array $group): bool => stavoHasGroupPermission($db, $hubUser, (string) $group['id'], 'groups.workspace.view')
    ));

    $requestedGroupId = $_GET['group'] ?? ($_POST['group_id'] ?? '');
    if (is_string($requestedGroupId)) {
        foreach ($groupWorkspaceGroups as $group) {
            if ((string) $group['id'] === $requestedGroupId) {
                $selectedGroupId = $requestedGroupId;
                break;
            }
        }
    }
    if ($selectedGroupId === '' && $groupWorkspaceGroups !== []) {
        $selectedGroupId = (string) $groupWorkspaceGroups[0]['id'];
    }
}

if ($hubUser !== null && $_SERVER['REQUEST_METHOD'] === 'POST') {
    $section = in_array($_POST['sec'] ?? '', $allowedSections, true) ? (string) $_POST['sec'] : $section;
    if (!verifyHubCsrf()) {
        $errors[] = 'Sicherheitstoken abgelaufen.';
    } else {
        $action = (string) ($_POST['action'] ?? '');
        try {
            if ($action === 'add_resource') {
                if (!$canManageResources) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Ressourcen.';
                } else {
                    $title = trim((string) ($_POST['res_title'] ?? ''));
                    if ($title === '') {
                        $errors[] = 'Bitte einen Titel für den Ressourcen-Eintrag angeben.';
                    } else {
                        $id = 'res_' . bin2hex(random_bytes(5));
                        $db->prepare(
                            "INSERT INTO `stavo_resources` (`id`, `category`, `title`, `summary`, `contact_info`, `audience`, `published`)
                             VALUES (:id, :cat, :title, :sum, :cnt, :aud, 1)"
                        )->execute([
                            ':id' => $id,
                            ':cat' => trim((string) ($_POST['res_cat'] ?? 'Hilfe & Beratung')) ?: 'Hilfe & Beratung',
                            ':title' => $title,
                            ':sum' => trim((string) ($_POST['res_summary'] ?? '')),
                            ':cnt' => trim((string) ($_POST['res_contact'] ?? '')),
                            ':aud' => in_array($_POST['res_aud'] ?? 'all', ['all', 'students', 'parents', 'staff'], true)
                                ? (string) $_POST['res_aud'] : 'all',
                        ]);
                        stavoWriteAuditLog($db, $hubUser, 'resource.create', 'resource', $id, $title);
                        $notices[] = 'Ressource gespeichert.';
                    }
                }
            } elseif ($action === 'upload_file') {
                if (!$canManageResources) {
                    $errors[] = 'Keine Berechtigung zum Bereitstellen von Dateien.';
                } else {
                    $upload = $_FILES['hub_file'] ?? null;
                    if (!is_array($upload) || (int) ($upload['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_OK) {
                        $uploadError = is_array($upload) ? (int) ($upload['error'] ?? UPLOAD_ERR_NO_FILE) : UPLOAD_ERR_NO_FILE;
                        $errors[] = $uploadError === UPLOAD_ERR_INI_SIZE || $uploadError === UPLOAD_ERR_FORM_SIZE
                            ? 'Die Datei überschreitet die zulässige Uploadgröße von 5 MB.'
                            : 'Datei konnte nicht hochgeladen werden. Bitte wähle sie erneut aus.';
                    } elseif (
                        !is_string($upload['tmp_name'] ?? null)
                        || !is_uploaded_file($upload['tmp_name'])
                        || (int) ($upload['size'] ?? 0) < 1
                        || (int) ($upload['size'] ?? 0) > STAVO_HUB_MAX_FILE_BYTES
                        || !is_string($upload['name'] ?? null)
                    ) {
                        $errors[] = 'Die Datei muss vorhanden sein und darf höchstens 5 MB groß sein.';
                    } else {
                        $metadata = stavoHubFileMetadata($upload['tmp_name'], $upload['name']);
                        $content = file_get_contents($upload['tmp_name']);
                        if (!is_string($content) || strlen($content) !== $metadata['file_size']) {
                            throw new RuntimeException('Die hochgeladene Datei konnte nicht vollständig gelesen werden.');
                        }
                        $fileId = bin2hex(random_bytes(16));
                        $audience = in_array($_POST['file_audience'] ?? 'staff', ['all', 'students', 'parents', 'staff'], true)
                            ? (string) $_POST['file_audience']
                            : 'staff';
                        $fileStmt = $db->prepare(
                            "INSERT INTO `stavo_hub_files`
                             (`id`, `uploader_user`, `original_name`, `mime_type`, `audience`, `file_size`, `content`)
                             VALUES (:id, :uploader, :name, :mime, :audience, :size, :content)"
                        );
                        $fileStmt->bindValue(':id', $fileId);
                        $fileStmt->bindValue(':uploader', $hubUser);
                        $fileStmt->bindValue(':name', $metadata['original_name']);
                        $fileStmt->bindValue(':mime', $metadata['mime_type']);
                        $fileStmt->bindValue(':audience', $audience);
                        $fileStmt->bindValue(':size', $metadata['file_size'], PDO::PARAM_INT);
                        $fileStmt->bindValue(':content', $content, PDO::PARAM_LOB);
                        $fileStmt->execute();
                        stavoWriteAuditLog($db, $hubUser, 'hub.file_upload', 'hub_file', $fileId, $metadata['original_name']);
                        $notices[] = 'Datei wurde sicher bereitgestellt.';
                    }
                }
            } elseif ($action === 'delete_file') {
                $fileId = (string) ($_POST['file_id'] ?? '');
                if (!$canManageResources) {
                    $errors[] = 'Keine Berechtigung zum Entfernen von Dateien.';
                } elseif (preg_match('/^[a-f0-9]{32}$/', $fileId) !== 1) {
                    $errors[] = 'Ungültige Datei-ID.';
                } else {
                    $fileNameStmt = $db->prepare(
                        "SELECT `original_name` FROM `stavo_hub_files` WHERE `id` = :id LIMIT 1"
                    );
                    $fileNameStmt->execute([':id' => $fileId]);
                    $fileName = $fileNameStmt->fetchColumn();
                    if (!is_string($fileName)) {
                        $errors[] = 'Die Datei wurde nicht gefunden.';
                    } else {
                        $db->prepare("DELETE FROM `stavo_hub_files` WHERE `id` = :id")->execute([':id' => $fileId]);
                        stavoWriteAuditLog($db, $hubUser, 'hub.file_delete', 'hub_file', $fileId, $fileName);
                        $notices[] = 'Datei wurde entfernt.';
                    }
                }
            } elseif ($action === 'create_support_request') {
                $msg = trim((string) ($_POST['sr_message'] ?? ''));
                if (!$canCreateSupport) {
                    $errors[] = 'Keine Berechtigung zum Stellen von Gesprächsanfragen.';
                } elseif ($msg === '') {
                    $errors[] = 'Bitte kurz beschreiben, worum es bei deiner Gesprächsanfrage geht.';
                } else {
                    $anon = !empty($_POST['sr_anon']) ? 1 : 0;
                    $id = 'sr_' . bin2hex(random_bytes(5));
                    $db->prepare(
                        "INSERT INTO `stavo_support_requests` (`id`, `requester_user`, `is_anonymous`, `assigned_to`, `topic_category`, `message`, `status`)
                         VALUES (:id, :req, :anon, :ass, :cat, :msg, 'open')"
                    )->execute([
                        ':id' => $id,
                        ':req' => $anon === 1 ? null : $hubUser,
                        ':anon' => $anon,
                        ':ass' => strtolower(trim((string) ($_POST['sr_assigned'] ?? ''))),
                        ':cat' => trim((string) ($_POST['sr_cat'] ?? 'Vertrauliches Gespräch')) ?: 'Vertrauliches Gespräch',
                        ':msg' => $msg,
                    ]);
                    stavoWriteAuditLog($db, $hubUser, 'support.create', 'support_request', $id, 'Anonyme Anfrage: ' . $anon);
                    $notices[] = 'Gesprächsanfrage vertraulich gespeichert.';
                }
            } elseif ($action === 'update_support_status') {
                $srId = (string) ($_POST['sr_id'] ?? '');
                if (!$canManageSupport) {
                    $errors[] = 'Keine Berechtigung zum Aktualisieren von Gesprächsanfragen.';
                } elseif (!isHubValidId($srId)) {
                    $errors[] = 'Ungültige Anfrage-ID.';
                } else {
                    $nextStatus = in_array($_POST['sr_status'] ?? '', ['open', 'in_progress', 'closed'], true)
                        ? (string) $_POST['sr_status'] : 'open';
                    $db->prepare(
                        "UPDATE `stavo_support_requests` SET `status` = :st WHERE `id` = :id"
                    )->execute([':st' => $nextStatus, ':id' => $srId]);
                    stavoWriteAuditLog($db, $hubUser, 'support.status', 'support_request', $srId, $nextStatus);
                    $notices[] = 'Status der Gesprächsanfrage aktualisiert.';
                }
            } elseif ($action === 'add_task') {
                if (!$canManageTasks) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Aufgaben.';
                } else {
                    $title = trim((string) ($_POST['task_title'] ?? ''));
                    if ($title === '') {
                        $errors[] = 'Bitte einen Aufgabentitel angeben.';
                    } else {
                        $id = 'tsk_' . bin2hex(random_bytes(5));
                        $due = trim((string) ($_POST['task_due'] ?? ''));
                        $validDue = ($due !== '' && preg_match('/^\d{4}-\d{2}-\d{2}$/', $due)) ? $due : null;
                        $db->prepare(
                            "INSERT INTO `stavo_tasks` (`id`, `title`, `project_area`, `priority`, `status`, `assignee_user`, `due_date`, `description`)
                             VALUES (:id, :title, :area, :prio, 'open', :ass, :due, :desc)"
                        )->execute([
                            ':id' => $id,
                            ':title' => $title,
                            ':area' => trim((string) ($_POST['task_area'] ?? 'Schule')) ?: 'Schule',
                            ':prio' => in_array($_POST['task_prio'] ?? 'normal', ['low', 'normal', 'high', 'urgent'], true)
                                ? (string) $_POST['task_prio'] : 'normal',
                            ':ass' => strtolower(trim((string) ($_POST['task_assignee'] ?? $hubUser))),
                            ':due' => $validDue,
                            ':desc' => trim((string) ($_POST['task_desc'] ?? '')),
                        ]);
                        $notices[] = 'Aufgabe angelegt.';
                    }
                }
            } elseif ($action === 'update_task_status') {
                $tid = (string) ($_POST['task_id'] ?? '');
                if (!$canManageTasks) {
                    $errors[] = 'Keine Berechtigung zum Ändern des Aufgabenstatus.';
                } elseif (!isHubValidId($tid)) {
                    $errors[] = 'Ungültige Aufgaben-ID.';
                } else {
                    $st = in_array($_POST['task_status'] ?? '', ['open', 'in_progress', 'done'], true)
                        ? (string) $_POST['task_status'] : 'open';
                    $db->prepare("UPDATE `stavo_tasks` SET `status` = :st WHERE `id` = :id")->execute([':st' => $st, ':id' => $tid]);
                    $notices[] = 'Aufgabenstatus aktualisiert.';
                }
            } elseif ($action === 'send_message') {
                if (!$canSendMessages) {
                    $errors[] = 'Keine Berechtigung zum Senden interner Mitteilungen.';
                } else {
                    $recipientInput = $_POST['msg_to'] ?? '';
                    $bodyInput = $_POST['msg_body'] ?? '';
                    $rec = is_string($recipientInput) ? strtolower(trim($recipientInput)) : '';
                    $body = is_string($bodyInput) ? trim($bodyInput) : '';
                    $recipientStmt = $db->prepare(
                        "SELECT `username` FROM `stavo_users`
                         WHERE LOWER(`username`) = :username AND `active` = 1 LIMIT 1"
                    );
                    $recipientStmt->execute([':username' => $rec]);
                    $recipientUsername = $recipientStmt->fetchColumn();
                    $upload = $_FILES['message_file'] ?? null;
                    $attachmentMetadata = null;
                    $attachmentContent = null;
                    $uploadError = $upload === null
                        ? UPLOAD_ERR_NO_FILE
                        : (is_array($upload) && is_int($upload['error'] ?? null) ? $upload['error'] : -1);
                    if ($uploadError !== UPLOAD_ERR_NO_FILE) {
                        if ($uploadError !== UPLOAD_ERR_OK) {
                            $errors[] = $uploadError === UPLOAD_ERR_INI_SIZE || $uploadError === UPLOAD_ERR_FORM_SIZE
                                ? 'Die Datei darf höchstens 5 MB groß sein.'
                                : 'Datei konnte nicht hochgeladen werden. Bitte wähle sie erneut aus.';
                        } elseif (
                            !is_string($upload['tmp_name'] ?? null)
                            || !is_uploaded_file($upload['tmp_name'])
                            || (int) ($upload['size'] ?? 0) < 1
                            || (int) ($upload['size'] ?? 0) > STAVO_HUB_MAX_FILE_BYTES
                            || !is_string($upload['name'] ?? null)
                        ) {
                            $errors[] = 'Die Datei muss vorhanden sein und darf höchstens 5 MB groß sein.';
                        } else {
                            $attachmentMetadata = stavoHubFileMetadata($upload['tmp_name'], $upload['name']);
                            $attachmentContent = file_get_contents($upload['tmp_name']);
                            if (!is_string($attachmentContent) || strlen($attachmentContent) !== $attachmentMetadata['file_size']) {
                                throw new RuntimeException('Die hochgeladene Datei konnte nicht vollständig gelesen werden.');
                            }
                        }
                    }
                    if ($rec === '' || !is_string($recipientUsername) || $rec === $hubUser) {
                        $errors[] = 'Bitte wähle ein aktives Teamkonto als Empfänger aus.';
                    } elseif (mb_strlen($body, 'UTF-8') > 5000) {
                        $errors[] = 'Nachrichten dürfen höchstens 5.000 Zeichen lang sein.';
                    } elseif ($body === '' && $attachmentMetadata === null) {
                        $errors[] = 'Bitte schreibe eine Nachricht oder wähle eine Datei aus.';
                    } elseif ($errors === []) {
                        $id = 'msg_' . bin2hex(random_bytes(5));
                        $messageStmt = $db->prepare(
                            "INSERT INTO `stavo_messages`
                             (`id`, `sender_user`, `recipient_user`, `subject`, `body`,
                              `attachment_name`, `attachment_mime`, `attachment_size`, `attachment_data`)
                             VALUES (:id, :sender, :recipient, '', :body, :name, :mime, :size, :content)"
                        );
                        $messageStmt->bindValue(':id', $id);
                        $messageStmt->bindValue(':sender', $hubUser);
                        $messageStmt->bindValue(':recipient', $recipientUsername);
                        $messageStmt->bindValue(':body', $body);
                        $messageStmt->bindValue(
                            ':name',
                            $attachmentMetadata['original_name'] ?? null,
                            $attachmentMetadata === null ? PDO::PARAM_NULL : PDO::PARAM_STR
                        );
                        $messageStmt->bindValue(
                            ':mime',
                            $attachmentMetadata['mime_type'] ?? null,
                            $attachmentMetadata === null ? PDO::PARAM_NULL : PDO::PARAM_STR
                        );
                        $messageStmt->bindValue(':size', $attachmentMetadata['file_size'] ?? null, $attachmentMetadata === null ? PDO::PARAM_NULL : PDO::PARAM_INT);
                        $messageStmt->bindValue(':content', $attachmentContent, $attachmentContent === null ? PDO::PARAM_NULL : PDO::PARAM_LOB);
                        $messageStmt->execute();
                        stavoWriteAuditLog($db, $hubUser, 'hub.message_send', 'message', $id, $recipientUsername);
                        header('Location: stavo_hub.php?sec=messages&with=' . rawurlencode($recipientUsername), true, 303);
                        exit;
                    } else {
                        $selectedRecipient = $rec;
                    }
                }
            } elseif ($action === 'book_room') {
                if (!$canBookRooms) {
                    $errors[] = 'Keine Berechtigung zum Reservieren von Räumen.';
                } else {
                    $roomId = trim((string) ($_POST['room_id'] ?? ''));
                    $bDate = trim((string) ($_POST['booking_date'] ?? date('Y-m-d')));
                    $startT = trim((string) ($_POST['start_time'] ?? '13:15'));
                    $endT = trim((string) ($_POST['end_time'] ?? '14:00'));
                    $purpose = trim((string) ($_POST['purpose'] ?? ''));
                    if (!isHubValidId($roomId) || $purpose === '') {
                        $errors[] = 'Bitte gültigen Raum und Zweck angeben.';
                    } elseif ($startT !== '' && $endT !== '' && $endT <= $startT) {
                        $errors[] = 'Die Endzeit muss nach der Startzeit liegen.';
                    } else {
                        $confStmt = $db->prepare(
                            "SELECT COUNT(*) FROM `stavo_room_bookings`
                             WHERE `room_id` = :rid AND `booking_date` = :bdate
                               AND NOT (`end_time` <= :st OR `start_time` >= :et)"
                        );
                        $confStmt->execute([':rid' => $roomId, ':bdate' => $bDate, ':st' => $startT, ':et' => $endT]);
                        if ((int) $confStmt->fetchColumn() > 0) {
                            $errors[] = 'Konflikt: Für diesen Raum und Zeitraum besteht bereits eine Buchung.';
                        } else {
                            $id = 'rb_' . bin2hex(random_bytes(5));
                            $db->prepare(
                                "INSERT INTO `stavo_room_bookings` (`id`, `room_id`, `booking_date`, `start_time`, `end_time`, `purpose`, `booked_by`)
                                 VALUES (:id, :rid, :bdate, :st, :et, :purp, :by)"
                            )->execute([
                                ':id' => $id,
                                ':rid' => $roomId,
                                ':bdate' => $bDate,
                                ':st' => $startT,
                                ':et' => $endT,
                                ':purp' => $purpose,
                                ':by' => $hubUser,
                            ]);
                            $notices[] = 'Raumbuchung eingetragen.';
                        }
                    }
                }
            } elseif ($action === 'add_room') {
                if (!$canManageRooms) {
                    $errors[] = 'Keine Berechtigung zum Anlegen von Räumen.';
                } else {
                    $rName = trim((string) ($_POST['room_name'] ?? ''));
                    if ($rName !== '') {
                        $id = 'rm_' . bin2hex(random_bytes(4));
                        $db->prepare(
                            "INSERT INTO `stavo_rooms` (`id`, `name`, `location`, `capacity`, `equipment`, `active`)
                             VALUES (:id, :n, :loc, :cap, :eq, 1)"
                        )->execute([
                            ':id' => $id,
                            ':n' => $rName,
                            ':loc' => trim((string) ($_POST['room_location'] ?? '')),
                            ':cap' => max(1, (int) ($_POST['room_capacity'] ?? 10)),
                            ':eq' => trim((string) ($_POST['room_equipment'] ?? '')),
                        ]);
                        $notices[] = 'Raum angelegt.';
                    }
                }
            } elseif ($action === 'save_group_item') {
                $groupId = $_POST['group_id'] ?? '';
                if (!is_string($groupId) || !isHubValidId($groupId) || !stavoHasGroupPermission($db, $hubUser, $groupId, 'groups.workspace.manage')) {
                    $errors[] = 'Keine Berechtigung für diesen Gruppenbereich.';
                } else {
                    $itemId = $_POST['item_id'] ?? '';
                    $itemType = $_POST['item_type'] ?? '';
                    $title = $_POST['item_title'] ?? '';
                    $body = $_POST['item_body'] ?? '';
                    $dueDate = $_POST['item_due_date'] ?? '';
                    $itemStatus = $_POST['item_status'] ?? 'open';
                    if (
                        !is_string($itemId)
                        || !is_string($itemType)
                        || !is_string($title)
                        || !is_string($body)
                        || !is_string($dueDate)
                        || !is_string($itemStatus)
                    ) {
                        throw new InvalidArgumentException('Ungültige Gruppeninhalte.');
                    }
                    $title = trim($title);
                    $body = trim($body);
                    if (!in_array($itemType, ['material', 'task', 'message'], true) || $title === '' || mb_strlen($title, 'UTF-8') > 200 || mb_strlen($body, 'UTF-8') > 12000) {
                        throw new InvalidArgumentException('Bitte Inhaltstyp, Titel und zulässige Textlänge prüfen.');
                    }
                    if ($itemType === 'task' && !in_array($itemStatus, ['open', 'in_progress', 'done'], true)) {
                        throw new InvalidArgumentException('Ungültiger Aufgabenstatus.');
                    }
                    $validatedDueDate = null;
                    if ($itemType === 'task' && $dueDate !== '') {
                        if (!preg_match('/^\d{4}-\d{2}-\d{2}$/', $dueDate)) {
                            throw new InvalidArgumentException('Ungültiges Fälligkeitsdatum.');
                        }
                        [$dueYear, $dueMonth, $dueDay] = array_map('intval', explode('-', $dueDate));
                        if (!checkdate($dueMonth, $dueDay, $dueYear)) {
                            throw new InvalidArgumentException('Ungültiges Fälligkeitsdatum.');
                        }
                        $validatedDueDate = $dueDate;
                    }

                    if ($itemId === '') {
                        $itemId = 'gwi_' . bin2hex(random_bytes(6));
                        $db->prepare(
                            "INSERT INTO `stavo_group_workspace_items`
                             (`id`, `group_id`, `item_type`, `title`, `body`, `due_date`, `status`, `created_by`)
                             VALUES (:id, :group_id, :item_type, :title, :body, :due_date, :status, :created_by)"
                        )->execute([
                            ':id' => $itemId,
                            ':group_id' => $groupId,
                            ':item_type' => $itemType,
                            ':title' => $title,
                            ':body' => $body,
                            ':due_date' => $validatedDueDate,
                            ':status' => $itemType === 'task' ? $itemStatus : 'open',
                            ':created_by' => $hubUser,
                        ]);
                        stavoWriteAuditLog($db, $hubUser, 'group_workspace.create', 'group_workspace_item', $itemId, $itemType);
                        $notices[] = 'Gruppeninhalt gespeichert.';
                    } else {
                        if (!isHubValidId($itemId)) {
                            throw new InvalidArgumentException('Ungültige Inhalts-ID.');
                        }
                        $db->prepare(
                            "UPDATE `stavo_group_workspace_items`
                             SET `item_type` = :item_type, `title` = :title, `body` = :body, `due_date` = :due_date, `status` = :status
                             WHERE `id` = :id AND `group_id` = :group_id"
                        )->execute([
                            ':item_type' => $itemType,
                            ':title' => $title,
                            ':body' => $body,
                            ':due_date' => $validatedDueDate,
                            ':status' => $itemType === 'task' ? $itemStatus : 'open',
                            ':id' => $itemId,
                            ':group_id' => $groupId,
                        ]);
                        stavoWriteAuditLog($db, $hubUser, 'group_workspace.update', 'group_workspace_item', $itemId, $itemType);
                        $notices[] = 'Gruppeninhalt aktualisiert.';
                    }
                }
            } elseif ($action === 'delete_group_item') {
                $groupId = $_POST['group_id'] ?? '';
                $itemId = $_POST['item_id'] ?? '';
                if (
                    !is_string($groupId)
                    || !isHubValidId($groupId)
                    || !is_string($itemId)
                    || !isHubValidId($itemId)
                    || !stavoHasGroupPermission($db, $hubUser, $groupId, 'groups.workspace.manage')
                ) {
                    $errors[] = 'Keine Berechtigung für diesen Gruppenbereich.';
                } else {
                    $stmt = $db->prepare(
                        "DELETE FROM `stavo_group_workspace_items` WHERE `id` = :id AND `group_id` = :group_id"
                    );
                    $stmt->execute([':id' => $itemId, ':group_id' => $groupId]);
                    stavoWriteAuditLog($db, $hubUser, 'group_workspace.delete', 'group_workspace_item', $itemId, 'Gruppeninhalt gelöscht');
                    $notices[] = 'Gruppeninhalt gelöscht.';
                }
            }
        } catch (Throwable $ex) {
            $errors[] = 'Fehler beim Speichern: ' . $ex->getMessage();
        }
    }
}

$resources = $canViewResources
    ? $db->query("SELECT * FROM `stavo_resources` WHERE `published` = 1 ORDER BY `category` ASC, `title` ASC")->fetchAll()
    : [];
$files = $canViewFiles
    ? $db->query(
        "SELECT `id`, `uploader_user`, `original_name`, `mime_type`, `audience`, `file_size`, `created_at`
         FROM `stavo_hub_files` ORDER BY `created_at` DESC LIMIT 100"
    )->fetchAll()
    : [];
$files = array_values(array_filter(
    $files,
    static fn(array $file): bool => $canViewFileAudience((string) ($file['audience'] ?? ''))
));
$supportRequests = [];
if ($hubUser !== null) {
    if ($canViewAssignedSupport) {
        $supportRequests = $db->query("SELECT * FROM `stavo_support_requests` ORDER BY `created_at` DESC LIMIT 30")->fetchAll();
    } else {
        $srStmt = $db->prepare(
            "SELECT `id`, `topic_category`, `status`, `created_at`
             FROM `stavo_support_requests`
             WHERE `requester_user` = :u
             ORDER BY `created_at` DESC LIMIT 15"
        );
        $srStmt->execute([':u' => $hubUser]);
        $supportRequests = $srStmt->fetchAll();
    }
}
$tasks = $canViewTasks
    ? $db->query("SELECT * FROM `stavo_tasks` ORDER BY `status` ASC, `due_date` ASC LIMIT 30")->fetchAll()
    : [];
$messageContacts = [];
$messages = [];
if ($canViewMessages && $hubUser !== null) {
    $contactsStmt = $db->prepare(
        "SELECT u.`username`,
                NULLIF(TRIM(CONCAT(COALESCE(p.`first_name`, ''), ' ', COALESCE(p.`last_name`, ''))), '') AS `display_name`
         FROM `stavo_users` u
         LEFT JOIN `stavo_user_profiles` p ON LOWER(p.`username`) = LOWER(u.`username`)
         WHERE u.`active` = 1 AND LOWER(u.`username`) <> :current_user
         ORDER BY `display_name` ASC, u.`username` ASC"
    );
    $contactsStmt->execute([':current_user' => $hubUser]);
    foreach ($contactsStmt->fetchAll() as $contact) {
        $contactUsername = strtolower((string) $contact['username']);
        $messageContacts[$contactUsername] = [
            'username' => (string) $contact['username'],
            'display_name' => is_string($contact['display_name']) ? $contact['display_name'] : (string) $contact['username'],
            'last_at' => '',
            'last_summary' => '',
        ];
    }

    $recentStmt = $db->prepare(
        "SELECT `sender_user`, `recipient_user`, `body`, `attachment_name`, `created_at`
         FROM `stavo_messages`
         WHERE `recipient_user` = :recipient OR `sender_user` = :sender
         ORDER BY `created_at` DESC LIMIT 500"
    );
    $recentStmt->execute([':recipient' => $hubUser, ':sender' => $hubUser]);
    foreach ($recentStmt->fetchAll() as $recentMessage) {
        $peer = strtolower((string) $recentMessage['sender_user']) === $hubUser
            ? strtolower((string) $recentMessage['recipient_user'])
            : strtolower((string) $recentMessage['sender_user']);
        if (isset($messageContacts[$peer]) && $messageContacts[$peer]['last_at'] === '') {
            $preview = trim((string) $recentMessage['body']);
            if ($preview === '' && is_string($recentMessage['attachment_name'])) {
                $preview = 'Datei: ' . $recentMessage['attachment_name'];
            }
            $messageContacts[$peer]['last_summary'] = mb_substr($preview, 0, 90, 'UTF-8');
            $messageContacts[$peer]['last_at'] = (string) $recentMessage['created_at'];
        }
    }
    uasort($messageContacts, static function (array $left, array $right): int {
        $dateOrder = strcmp($right['last_at'], $left['last_at']);
        return $dateOrder !== 0 ? $dateOrder : strcasecmp($left['display_name'], $right['display_name']);
    });

    if ($selectedRecipient !== '' && !isset($messageContacts[$selectedRecipient])) {
        $selectedRecipient = '';
    }
    if ($selectedRecipient !== '') {
        $db->prepare(
            "UPDATE `stavo_messages`
             SET `read_at` = CURRENT_TIMESTAMP
             WHERE `sender_user` = :sender AND `recipient_user` = :recipient AND `read_at` IS NULL"
        )->execute([':sender' => $selectedRecipient, ':recipient' => $hubUser]);
        $threadStmt = $db->prepare(
            "SELECT `id`, `sender_user`, `recipient_user`, `subject`, `body`, `attachment_name`, `attachment_mime`,
                    `attachment_size`, `read_at`, `created_at`
             FROM `stavo_messages`
             WHERE (`sender_user` = :sender AND `recipient_user` = :recipient)
                OR (`sender_user` = :other_sender AND `recipient_user` = :other_recipient)
             ORDER BY `created_at` DESC LIMIT 200"
        );
        $threadStmt->execute([
            ':sender' => $hubUser,
            ':recipient' => $selectedRecipient,
            ':other_sender' => $selectedRecipient,
            ':other_recipient' => $hubUser,
        ]);
        $messages = array_reverse($threadStmt->fetchAll());
    }
}
$rooms = ($canViewRooms || $canBookRooms || $canManageRooms)
    ? $db->query("SELECT * FROM `stavo_rooms` WHERE `active` = 1 ORDER BY `name` ASC")->fetchAll()
    : [];
$bookings = ($canViewRooms || $canBookRooms || $canManageRooms)
    ? $db->query(
        "SELECT rb.*, r.name AS room_name
         FROM `stavo_room_bookings` rb
         LEFT JOIN `stavo_rooms` r ON r.id = rb.room_id
         ORDER BY rb.booking_date DESC, rb.start_time ASC LIMIT 25"
    )->fetchAll()
    : [];
$selectedGroup = null;
if ($selectedGroupId !== '') {
    foreach ($groupWorkspaceGroups as $group) {
        if ((string) $group['id'] === $selectedGroupId) {
            $selectedGroup = $group;
            break;
        }
    }
    $itemStmt = $db->prepare(
        "SELECT `id`, `item_type`, `title`, `body`, `due_date`, `status`, `created_by`, `created_at`
         FROM `stavo_group_workspace_items`
         WHERE `group_id` = :group_id
         ORDER BY `created_at` DESC
         LIMIT 200"
    );
    $itemStmt->execute([':group_id' => $selectedGroupId]);
    $groupWorkspaceItems = $itemStmt->fetchAll();
}
$canManageSelectedGroup = $selectedGroupId !== ''
    && $hubUser !== null
    && stavoHasGroupPermission($db, $hubUser, $selectedGroupId, 'groups.workspace.manage');
?>
<!doctype html>
<html lang="de">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>STAVO – Kommunikation &amp; Hilfe</title>
  <link rel="stylesheet" href="assets/style.css">
  <style>
    .hub-nav {
      display: flex;
      gap: 8px;
      overflow-x: auto;
      -webkit-overflow-scrolling: touch;
      background: #fff;
      border: 1px solid var(--stavo-line);
      border-radius: 14px;
      padding: 8px;
      margin: 20px 0;
    }
    .hub-tab {
      flex: 0 0 auto;
      white-space: nowrap;
      padding: 8px 13px;
      border-radius: 10px;
      text-decoration: none;
      font-weight: 600;
      font-size: 0.9rem;
      color: var(--stavo-muted);
    }
    .hub-tab.is-active {
      background: var(--stavo-wine);
      color: #fff;
    }
    .h-field { min-width: 0; margin-bottom: 14px; }
    .h-field label { display: block; color: var(--stavo-ink); font-weight: 650; font-size: 0.9rem; margin-bottom: 6px; }
    .hub-help { margin: 0 0 14px; color: var(--stavo-muted); font-size: .9rem; }
    .h-alert { padding: 12px 14px; border-radius: 12px; margin-top: 14px; font-weight: 600; }
    .h-alert--ok { background: #eaf7ef; color: #165b33; border: 1px solid #b7e4c7; }
    .h-alert--err { background: #fdecec; color: #8c1c23; border: 1px solid #f5c2c7; }
    .message-layout {
      display: grid;
      grid-template-columns: minmax(230px, 300px) minmax(0, 1fr);
      min-height: 520px;
      overflow: hidden;
      border: 1px solid var(--stavo-line);
      border-radius: 16px;
      background: #fff;
      box-shadow: var(--stavo-shadow);
    }
    .message-sidebar { min-width: 0; border-right: 1px solid var(--stavo-line); }
    .message-sidebar-heading { padding: 16px; border-bottom: 1px solid var(--stavo-line); }
    .message-sidebar-heading h2 { margin: 0 0 10px; color: var(--stavo-plum); font-size: 1.1rem; }
    .message-sidebar-heading input { width: 100%; }
    .message-contact-list { max-height: 62vh; overflow-y: auto; }
    .message-contact {
      display: block;
      padding: 12px 16px;
      border-bottom: 1px solid #eee8f5;
      color: var(--stavo-ink);
      text-decoration: none;
    }
    .message-contact:hover,
    .message-contact:focus-visible,
    .message-contact.is-active { background: #f2edff; }
    .message-contact[hidden],
    #message-search-empty[hidden] { display: none; }
    .message-contact-name { display: flex; justify-content: space-between; gap: 8px; font-weight: 700; }
    .message-contact-preview { display: block; overflow: hidden; color: var(--stavo-muted); font-size: .84rem; text-overflow: ellipsis; white-space: nowrap; }
    .message-thread { display: flex; min-width: 0; flex-direction: column; }
    .message-thread-heading { padding: 14px 18px; border-bottom: 1px solid var(--stavo-line); }
    .message-thread-heading h2 { margin: 0; color: var(--stavo-plum); font-size: 1.05rem; }
    .message-list { display: flex; flex: 1; min-height: 300px; max-height: 58vh; flex-direction: column; gap: 10px; overflow-y: auto; padding: 16px; background: #faf8fd; }
    .message-bubble { align-self: flex-start; max-width: min(82%, 620px); padding: 10px 12px; border: 1px solid var(--stavo-line); border-radius: 14px 14px 14px 4px; background: #fff; overflow-wrap: anywhere; }
    .message-bubble.is-own { align-self: flex-end; border-color: #d9c9f3; border-radius: 14px 14px 4px 14px; background: #efe8fb; }
    .message-bubble p { margin: 5px 0; white-space: pre-wrap; }
    .message-bubble time { color: var(--stavo-muted); font-size: .76rem; }
    .message-attachment { display: block; margin-top: 7px; font-size: .88rem; font-weight: 650; }
    .message-compose { padding: 14px 16px; border-top: 1px solid var(--stavo-line); }
    .message-compose textarea { width: 100%; min-height: 72px; resize: vertical; }
    .message-compose-actions { display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap; margin-top: 8px; }
    .message-empty { display: grid; flex: 1; place-items: center; padding: 28px; color: var(--stavo-muted); text-align: center; }
    @media (max-width: 700px) {
      .message-layout { grid-template-columns: minmax(0, 1fr); }
      .message-sidebar { border-right: 0; border-bottom: 1px solid var(--stavo-line); }
      .message-contact-list { display: flex; max-height: 180px; overflow: auto; }
      .message-contact { min-width: 180px; border-right: 1px solid #eee8f5; border-bottom: 0; }
      .message-list { max-height: 48vh; }
    }
    .emergency-box {
      background: #fff5f7;
      border: 1px solid #f3c6d0;
      border-left: 5px solid var(--stavo-wine);
      border-radius: 14px;
      padding: 14px 16px;
      margin-bottom: 18px;
      font-size: 0.92rem;
    }
  </style>
</head>
<body>
<header class="site-header">
  <div class="container header-inner">
    <a class="brand-link" href="index.php">
      <span class="brand-mark" aria-hidden="true">S</span>
      <span>
        Kommunikation &amp; Hilfe
        <span class="brand-sub">Nachrichten, Dateien, Unterstützung &amp; Organisation</span>
      </span>
    </a>
    <nav aria-label="Bereichswechsel">
      <ul class="nav-list">
        <li><a href="index.php">Startseite</a></li>
        <li><a href="handbook.php">Handbuch</a></li>
        <li><a href="student_parent.php">Schüler &amp; Eltern</a></li>
        <li><a href="teachers.php">Lehrer-Portal</a></li>
        <li><a class="nav-pill" href="admin.php">Team-Studio</a></li>
        <?php if ($hubUser !== null): ?>
          <li><a href="stavo_hub.php?logout=1">Logout (<?= mh($hubUser) ?>)</a></li>
        <?php endif; ?>
      </ul>
    </nav>
  </div>
</header>

<main class="container" style="padding-bottom:56px;">
  <?php foreach ($notices as $n): ?>
    <div class="h-alert h-alert--ok"><?= mh($n) ?></div>
  <?php endforeach; ?>
  <?php foreach ($errors as $e): ?>
    <div class="h-alert h-alert--err"><?= mh($e) ?></div>
  <?php endforeach; ?>

  <div class="emergency-box" style="margin-top:18px;">
    <strong>Wichtiger Hinweis bei akuter Belastung oder Notfällen:</strong>
    Wende dich im Schulalltag direkt an eine Lehrkraft, Schulsozialarbeit oder eine Vertrauensperson – und in akuten Krisen rund um die Uhr an professionelle Hilfsangebote wie die TelefonSeelsorge (<strong>0800 111 0 111</strong> / <strong>0800 111 0 222</strong>) oder den Notruf (<strong>112</strong>).
  </div>

  <?php if ($hubUser === null): ?>
    <div class="surface" style="max-width:440px; margin:28px auto;">
      <h1 style="margin:0 0 6px; font-size:1.3rem; color:var(--stavo-plum);">Anmeldung für vertrauliche &amp; interne Bereiche</h1>
      <p style="margin:0 0 16px; color:var(--stavo-muted); font-size:0.92rem;">
        Mit deinem Account kannst du Gesprächsanfragen stellen oder als Team/Lehrkraft Aufgaben, Nachrichten und Räume verwalten. Öffentliche Hilfsangebote sind auch ohne Login sichtbar.
      </p>
      <form method="post">
        <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
        <input type="hidden" name="action" value="hub_login">
        <div class="h-field">
          <label for="hu">Benutzername</label>
          <input id="hu" name="username" type="text" required autocomplete="username">
        </div>
        <div class="h-field">
          <label for="hp">Passwort</label>
          <input id="hp" name="password" type="password" required autocomplete="current-password">
        </div>
        <button class="btn" style="width:100%; justify-content:center; background:var(--stavo-wine); color:#fff;" type="submit">Anmelden</button>
      </form>
    </div>
  <?php endif; ?>

  <nav class="hub-nav" aria-label="Hub-Module">
    <?php if ($canViewResources): ?><a class="hub-tab <?= $section === 'resources' ? 'is-active' : '' ?>" href="?sec=resources">Ressourcen &amp; Hilfe</a><?php endif; ?>
    <?php if ($hubUser !== null && ($canCreateSupport || $canViewAssignedSupport)): ?><a class="hub-tab <?= $section === 'support' ? 'is-active' : '' ?>" href="?sec=support">Gesprächsanfragen</a><?php endif; ?>
    <?php if ($canViewTasks): ?><a class="hub-tab <?= $section === 'tasks' ? 'is-active' : '' ?>" href="?sec=tasks">Aufgaben</a><?php endif; ?>
    <?php if ($canViewMessages): ?><a class="hub-tab <?= $section === 'messages' ? 'is-active' : '' ?>" href="?sec=messages">Nachrichten</a><?php endif; ?>
    <?php if ($canViewFiles): ?><a class="hub-tab <?= $section === 'files' ? 'is-active' : '' ?>" href="?sec=files">Dateien</a><?php endif; ?>
    <?php if ($canViewRooms): ?><a class="hub-tab <?= $section === 'rooms' ? 'is-active' : '' ?>" href="?sec=rooms">Räume</a><?php endif; ?>
    <?php if ($groupWorkspaceGroups !== []): ?><a class="hub-tab <?= $section === 'groups' ? 'is-active' : '' ?>" href="?sec=groups">Meine Gruppen</a><?php endif; ?>
  </nav>

  <?php if ($section === 'resources'): ?>
    <div class="<?= $canManageResources ? 'grid-2' : 'grid-1' ?>">
      <?php if ($canManageResources): ?>
        <div class="surface">
          <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Neue Ressource / Anlaufstelle</h2>
          <form method="post">
            <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
            <input type="hidden" name="sec" value="resources">
            <input type="hidden" name="action" value="add_resource">
            <div class="h-field">
              <label for="res_cat">Kategorie</label>
              <input id="res_cat" name="res_cat" type="text" value="Hilfe &amp; Beratung">
            </div>
            <div class="h-field">
              <label for="res_title">Titel *</label>
              <input id="res_title" name="res_title" type="text" required>
            </div>
            <div class="h-field">
              <label for="res_contact">Kontakt / Ort / Hinweis</label>
              <input id="res_contact" name="res_contact" type="text">
            </div>
            <div class="h-field">
              <label for="res_aud">Zielgruppe</label>
              <select id="res_aud" name="res_aud">
                <option value="all">Alle</option>
                <option value="students">Schüler*innen</option>
                <option value="parents">Eltern</option>
                <option value="staff">Team &amp; Lehrkräfte</option>
              </select>
            </div>
            <div class="h-field">
              <label for="res_summary">Beschreibung</label>
              <textarea id="res_summary" name="res_summary" rows="3"></textarea>
            </div>
            <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Ressource speichern</button>
          </form>
        </div>
      <?php endif; ?>

      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Ressourcen- &amp; Hilfeverzeichnis</h2>
        <?php if (empty($resources)): ?>
          <p style="margin:0; color:var(--stavo-muted);">Noch keine Ressourcen veröffentlicht.</p>
        <?php else: ?>
          <?php foreach ($resources as $r): ?>
            <article class="event-card">
              <div class="event-top">
                <span class="tag"><?= mh((string) $r['category']) ?></span>
                <small style="color:var(--stavo-muted);"><?= mh((string) $r['audience']) ?></small>
              </div>
              <h3 style="margin:0 0 4px; font-size:1.05rem;"><?= mh((string) $r['title']) ?></h3>
              <?php if ((string) $r['contact_info'] !== ''): ?>
                <div style="font-size:0.86rem; color:var(--stavo-wine); margin-bottom:4px;"><?= mh((string) $r['contact_info']) ?></div>
              <?php endif; ?>
              <?php if ((string) $r['summary'] !== ''): ?>
                <p style="margin:0; font-size:0.92rem;"><?= nl2br(mh((string) $r['summary'])) ?></p>
              <?php endif; ?>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </div>

  <?php elseif ($section === 'support' && $hubUser !== null && ($canCreateSupport || $canViewAssignedSupport)): ?>
    <div class="<?= $canCreateSupport ? 'grid-2' : 'grid-1' ?>">
      <?php if ($canCreateSupport): ?>
      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Vertrauliche Gesprächsanfrage stellen</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
          <input type="hidden" name="sec" value="support">
          <input type="hidden" name="action" value="create_support_request">
          <div class="h-field">
            <label for="sr_cat">Themenbereich</label>
            <input id="sr_cat" name="sr_cat" type="text" value="Vertrauliches Gespräch">
          </div>
          <div class="h-field">
            <label for="sr_assigned">Gewünschte Ansprechperson (optional, Benutzername)</label>
            <input id="sr_assigned" name="sr_assigned" type="text">
          </div>
          <div class="h-field">
            <label for="sr_message">Kurze Nachricht *</label>
            <textarea id="sr_message" name="sr_message" rows="3" required placeholder="Bitte nur das Nötigste schreiben."></textarea>
          </div>
          <div class="h-field">
            <label style="display:inline-flex; align-items:center; gap:8px;">
              <input type="checkbox" name="sr_anon">
              Ohne Verknüpfung zu meinem Benutzernamen speichern (sofern kein Login-Bezug nötig)
            </label>
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Anfrage absenden</button>
        </form>
      </div>
      <?php endif; ?>

      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">
          <?= $canViewAssignedSupport ? 'Zugewiesene / aktuelle Anfragen' : 'Meine Anfragen' ?>
        </h2>
        <?php if (empty($supportRequests)): ?>
          <p style="margin:0; color:var(--stavo-muted);">Keine Anfragen vorhanden.</p>
        <?php else: ?>
          <?php foreach ($supportRequests as $sr): ?>
            <div class="event-card">
              <div class="event-top">
                <span class="tag"><?= mh((string) $sr['status']) ?></span>
                <small style="color:var(--stavo-muted);"><?= mh((string) $sr['created_at']) ?></small>
              </div>
              <strong><?= mh((string) $sr['topic_category']) ?></strong>
              <?php if ($canViewAssignedSupport && isset($sr['message'])): ?>
                <p style="margin:6px 0; font-size:0.92rem;"><?= nl2br(mh((string) $sr['message'])) ?></p>
                <?php if ($canManageSupport): ?>
                  <form method="post" style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
                    <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
                    <input type="hidden" name="sec" value="support">
                    <input type="hidden" name="action" value="update_support_status">
                    <input type="hidden" name="sr_id" value="<?= mh((string) $sr['id']) ?>">
                    <select name="sr_status" style="max-width:200px;">
                      <option value="open" <?= $sr['status'] === 'open' ? 'selected' : '' ?>>offen</option>
                      <option value="in_progress" <?= $sr['status'] === 'in_progress' ? 'selected' : '' ?>>in Bearbeitung</option>
                      <option value="closed" <?= $sr['status'] === 'closed' ? 'selected' : '' ?>>abgeschlossen</option>
                    </select>
                    <button class="btn" style="padding:6px 12px; font-size:0.84rem; background:var(--stavo-wine); color:#fff;" type="submit">Status speichern</button>
                  </form>
                <?php endif; ?>
              <?php endif; ?>
            </div>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </div>

  <?php elseif ($section === 'tasks' && $canViewTasks): ?>
    <div class="<?= $canManageTasks ? 'grid-2' : 'grid-1' ?>">
      <?php if ($canManageTasks): ?>
      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Neue Aufgabe anlegen</h2>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
          <input type="hidden" name="sec" value="tasks">
          <input type="hidden" name="action" value="add_task">
          <div class="h-field">
            <label for="task_title">Titel *</label>
            <input id="task_title" name="task_title" type="text" required>
          </div>
          <div class="grid-2">
            <div class="h-field">
              <label for="task_area">Projektbereich</label>
              <input id="task_area" name="task_area" type="text" value="Schule">
            </div>
            <div class="h-field">
              <label for="task_prio">Priorität</label>
              <select id="task_prio" name="task_prio">
                <option value="low">niedrig</option>
                <option value="normal" selected>normal</option>
                <option value="high">hoch</option>
                <option value="urgent">dringend</option>
              </select>
            </div>
          </div>
          <div class="grid-2">
            <div class="h-field">
              <label for="task_assignee">Verantwortlich (Benutzername)</label>
              <input id="task_assignee" name="task_assignee" type="text" value="<?= mh($hubUser) ?>">
            </div>
            <div class="h-field">
              <label for="task_due">Fällig am</label>
              <input id="task_due" name="task_due" type="date">
            </div>
          </div>
          <div class="h-field">
            <label for="task_desc">Details</label>
            <textarea id="task_desc" name="task_desc" rows="2"></textarea>
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Aufgabe speichern</button>
        </form>
      </div>
      <?php endif; ?>

      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Aufgabenübersicht</h2>
        <?php foreach ($tasks as $t): ?>
          <div class="event-card">
            <div class="event-top">
              <span class="tag"><?= mh((string) $t['priority']) ?> · <?= mh((string) $t['project_area']) ?></span>
              <small style="color:var(--stavo-muted);"><?= mh((string) ($t['due_date'] ?? 'kein Datum')) ?></small>
            </div>
            <strong><?= mh((string) $t['title']) ?></strong>
            <div style="font-size:0.84rem; color:var(--stavo-muted); margin:4px 0 8px;">Zuständig: <?= mh((string) $t['assignee_user']) ?></div>
            <?php if ($canManageTasks): ?><form method="post" style="display:flex; gap:8px; align-items:center; flex-wrap:wrap;">
              <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
              <input type="hidden" name="sec" value="tasks">
              <input type="hidden" name="action" value="update_task_status">
              <input type="hidden" name="task_id" value="<?= mh((string) $t['id']) ?>">
              <select name="task_status" style="max-width:190px;">
                <option value="open" <?= $t['status'] === 'open' ? 'selected' : '' ?>>offen</option>
                <option value="in_progress" <?= $t['status'] === 'in_progress' ? 'selected' : '' ?>>in Bearbeitung</option>
                <option value="done" <?= $t['status'] === 'done' ? 'selected' : '' ?>>erledigt</option>
              </select>
              <button class="btn" style="padding:6px 12px; font-size:0.84rem; background:var(--stavo-wine); color:#fff;" type="submit">Status setzen</button>
            </form><?php endif; ?>
          </div>
        <?php endforeach; ?>
      </div>
    </div>

  <?php elseif ($section === 'messages' && $canViewMessages): ?>
    <div class="message-layout">
      <aside class="message-sidebar" aria-label="Kontakte">
        <div class="message-sidebar-heading">
          <h2>Nachrichten</h2>
          <label for="message-search">Person suchen</label>
          <input id="message-search" type="search" placeholder="Person suchen …" autocomplete="off">
        </div>
        <div class="message-contact-list" id="message-contact-list">
          <?php foreach ($messageContacts as $contactKey => $contact): ?>
            <a class="message-contact <?= $selectedRecipient === $contactKey ? 'is-active' : '' ?>"
               data-message-contact
               data-search="<?= mh(mb_strtolower($contact['display_name'] . ' ' . $contact['username'], 'UTF-8')) ?>"
               href="?sec=messages&amp;with=<?= rawurlencode($contact['username']) ?>"
               <?= $selectedRecipient === $contactKey ? 'aria-current="page"' : '' ?>>
              <span class="message-contact-name">
                <span><?= mh($contact['display_name']) ?></span>
                <?php if ($contact['last_at'] !== ''): ?><time><?= mh(date('H:i', strtotime($contact['last_at']))) ?></time><?php endif; ?>
              </span>
              <span class="message-contact-preview"><?= mh($contact['last_summary'] !== '' ? $contact['last_summary'] : $contact['username']) ?></span>
            </a>
          <?php endforeach; ?>
          <p id="message-search-empty" class="message-empty" <?= $messageContacts !== [] ? 'hidden' : '' ?>>
            <?= $messageContacts === [] ? 'Keine Kontakte verfügbar.' : 'Keine passende Person gefunden.' ?>
          </p>
        </div>
      </aside>

      <section class="message-thread" aria-label="Chat">
        <?php if ($selectedRecipient !== '' && isset($messageContacts[$selectedRecipient])): ?>
          <?php $activeContact = $messageContacts[$selectedRecipient]; ?>
          <div class="message-thread-heading">
            <h2><?= mh($activeContact['display_name']) ?></h2>
            <span style="color:var(--stavo-muted);font-size:.84rem;"><?= mh($activeContact['username']) ?></span>
          </div>
          <div class="message-list" id="message-list" aria-live="polite">
            <?php if ($messages === []): ?>
              <div class="message-empty">Noch keine Nachrichten. Schreib den ersten Satz.</div>
            <?php endif; ?>
            <?php foreach ($messages as $message): ?>
              <?php $isOwnMessage = strtolower((string) $message['sender_user']) === $hubUser; ?>
              <article class="message-bubble <?= $isOwnMessage ? 'is-own' : '' ?>">
                <?php if ((string) $message['subject'] !== ''): ?><strong><?= mh((string) $message['subject']) ?></strong><?php endif; ?>
                <?php if ((string) $message['body'] !== ''): ?><p><?= mh((string) $message['body']) ?></p><?php endif; ?>
                <?php if (is_string($message['attachment_name'])): ?>
                  <a class="message-attachment" href="?message_attachment=<?= rawurlencode((string) $message['id']) ?>">
                    Datei: <?= mh((string) $message['attachment_name']) ?>
                    <?php if (is_numeric($message['attachment_size'])): ?> · <?= number_format((int) $message['attachment_size'] / 1024, 0, ',', '.') ?> KB<?php endif; ?>
                  </a>
                <?php endif; ?>
                <time><?= mh((string) $message['created_at']) ?></time>
              </article>
            <?php endforeach; ?>
          </div>
          <?php if ($canSendMessages): ?>
            <form class="message-compose" method="post" enctype="multipart/form-data">
              <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
              <input type="hidden" name="sec" value="messages">
              <input type="hidden" name="action" value="send_message">
              <input type="hidden" name="msg_to" value="<?= mh($selectedRecipient) ?>">
              <div class="h-field" style="margin:0;">
                <label for="msg_body">Nachricht</label>
                <textarea id="msg_body" name="msg_body" maxlength="5000" placeholder="Nachricht schreiben …"></textarea>
              </div>
              <div class="message-compose-actions">
                <label for="message_file">Datei anhängen (PDF, JPG, PNG, WebP, TXT, CSV · max. 5 MB)</label>
                <input id="message_file" name="message_file" type="file" accept=".pdf,.jpg,.jpeg,.png,.webp,.txt,.csv">
                <button class="btn" style="background:var(--stavo-wine);color:#fff;" type="submit">Senden</button>
              </div>
            </form>
          <?php endif; ?>
        <?php else: ?>
          <div class="message-empty">
            <?= $canSendMessages ? 'Suche links nach einer Person und wähle sie aus, um einen Chat zu beginnen.' : 'Wähle links eine Unterhaltung aus.' ?>
          </div>
        <?php endif; ?>
      </section>
    </div>

  <?php elseif ($section === 'files' && $canViewFiles && $hubUser !== null): ?>
    <div class="<?= $canManageResources ? 'grid-2' : 'grid-1' ?>">
      <?php if ($canManageResources): ?>
        <div class="surface">
          <h2 style="margin:0 0 8px; font-size:1.15rem; color:var(--stavo-plum);">Datei bereitstellen</h2>
          <p style="color:var(--stavo-muted);">Nur berechtigte Teamkonten können Dateien hochladen. Wähle die Zielgruppe; standardmäßig bleiben Dateien auf das Team beschränkt. Erlaubt: PDF, JPG, PNG, WebP, TXT und CSV bis 5 MB.</p>
          <form method="post" enctype="multipart/form-data">
            <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
            <input type="hidden" name="sec" value="files">
            <input type="hidden" name="action" value="upload_file">
            <div class="h-field">
              <label for="hub_file">Datei auswählen</label>
              <input id="hub_file" name="hub_file" type="file" accept=".pdf,.jpg,.jpeg,.png,.webp,.txt,.csv" required>
            </div>
            <div class="h-field">
              <label for="file_audience">Sichtbar für</label>
              <select id="file_audience" name="file_audience">
                <option value="staff">Mitarbeitende (Standard)</option>
                <option value="students">Schüler:innen</option>
                <option value="parents">Eltern</option>
                <option value="all">Alle angemeldeten Konten</option>
              </select>
            </div>
            <button class="btn" type="submit">Datei sicher bereitstellen</button>
          </form>
        </div>
      <?php endif; ?>

      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Bereitgestellte Dateien</h2>
        <?php if ($files === []): ?>
          <p style="color:var(--stavo-muted);">Noch keine Dateien bereitgestellt.</p>
        <?php else: ?>
          <?php foreach ($files as $file): ?>
            <?php
            $sizeKb = max(1, (int) ceil((int) $file['file_size'] / 1024));
            $sizeLabel = $sizeKb >= 1024
                ? number_format($sizeKb / 1024, 1, ',', '.') . ' MB'
                : $sizeKb . ' KB';
            $audienceLabels = [
                'staff' => 'Mitarbeitende',
                'students' => 'Schüler:innen',
                'parents' => 'Eltern',
                'all' => 'Alle angemeldeten Konten',
            ];
            ?>
            <article class="event-card">
              <div class="event-top">
                <strong><?= mh((string) $file['original_name']) ?></strong>
                <small style="color:var(--stavo-muted);"><?= mh((string) $file['created_at']) ?></small>
              </div>
              <p style="margin:0 0 8px;color:var(--stavo-muted);font-size:.88rem;">
                <?= mh($sizeLabel) ?> · <?= mh($audienceLabels[(string) $file['audience']] ?? 'Mitarbeitende') ?>
                · bereitgestellt von <?= mh((string) $file['uploader_user']) ?>
              </p>
              <div style="display:flex;flex-wrap:wrap;gap:8px;">
                <a class="btn btn-sm" href="?sec=files&amp;download=<?= mh((string) $file['id']) ?>">Herunterladen</a>
                <?php if ($canManageResources): ?>
                  <form method="post" data-confirm="Diese Datei dauerhaft entfernen?">
                    <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
                    <input type="hidden" name="sec" value="files">
                    <input type="hidden" name="action" value="delete_file">
                    <input type="hidden" name="file_id" value="<?= mh((string) $file['id']) ?>">
                    <button class="btn btn-sm btn-danger" type="submit">Entfernen</button>
                  </form>
                <?php endif; ?>
              </div>
            </article>
          <?php endforeach; ?>
        <?php endif; ?>
      </div>
    </div>

  <?php elseif ($section === 'files'): ?>
    <div class="surface" role="alert">
      <h2 style="margin:0 0 8px;color:var(--stavo-plum);">Dateien nicht verfügbar</h2>
      <p style="margin:0;color:var(--stavo-muted);">Für den Dateibereich ist ein angemeldetes Konto mit Ressourcen-Zugriff erforderlich.</p>
    </div>

  <?php elseif ($section === 'rooms' && $canViewRooms): ?>
    <div class="<?= ($canManageRooms || $canBookRooms) ? 'grid-2' : 'grid-1' ?>">
      <?php if ($canManageRooms || $canBookRooms): ?>
      <div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Raum anlegen &amp; reservieren</h2>
        <?php if ($canManageRooms): ?>
        <form method="post" style="margin-bottom:20px;">
          <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
          <input type="hidden" name="sec" value="rooms">
          <input type="hidden" name="action" value="add_room">
          <div class="h-field">
            <label for="room_name">Raumname *</label>
            <input id="room_name" name="room_name" type="text" required placeholder="z. B. Klassenraum">
          </div>
          <div class="grid-2">
            <div class="h-field">
              <label for="room_location">Standort</label>
              <input id="room_location" name="room_location" type="text">
            </div>
            <div class="h-field">
              <label for="room_capacity">Kapazität</label>
              <input id="room_capacity" name="room_capacity" type="number" min="1" value="10">
            </div>
          </div>
          <div class="h-field">
            <label for="room_equipment">Ausstattung</label>
            <input id="room_equipment" name="room_equipment" type="text">
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Raum anlegen</button>
        </form>

        <hr style="border:none; border-top:1px solid var(--stavo-line); margin:16px 0;">
        <?php endif; ?>

        <?php if ($canBookRooms): ?>
        <form method="post">
          <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
          <input type="hidden" name="sec" value="rooms">
          <input type="hidden" name="action" value="book_room">
          <div class="h-field">
            <label for="room_id">Raum *</label>
            <select id="room_id" name="room_id" required>
              <?php foreach ($rooms as $rm): ?>
                <option value="<?= mh((string) $rm['id']) ?>"><?= mh((string) $rm['name']) ?> (max. <?= (int) $rm['capacity'] ?>)</option>
              <?php endforeach; ?>
            </select>
          </div>
          <div class="grid-3">
            <div class="h-field">
              <label for="booking_date">Datum</label>
              <input id="booking_date" name="booking_date" type="date" value="<?= mh(date('Y-m-d')) ?>">
            </div>
            <div class="h-field">
              <label for="start_time">Von</label>
              <input id="start_time" name="start_time" type="time" value="13:15">
            </div>
            <div class="h-field">
              <label for="end_time">Bis</label>
              <input id="end_time" name="end_time" type="time" value="14:00">
            </div>
          </div>
          <div class="h-field">
            <label for="purpose">Zweck *</label>
            <input id="purpose" name="purpose" type="text" required>
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Raum reservieren</button>
        </form>
        <?php endif; ?>
      </div>
      <?php endif; ?>

      <?php if ($canViewRooms): ?><div class="surface">
        <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);">Raumbuchungen</h2>
        <?php foreach ($bookings as $b): ?>
          <div class="event-card">
            <div class="event-top">
              <span class="tag"><?= mh((string) ($b['room_name'] ?? $b['room_id'])) ?></span>
              <small style="color:var(--stavo-muted);"><?= mh((string) $b['booking_date']) ?> · <?= mh((string) $b['start_time']) ?>–<?= mh((string) $b['end_time']) ?></small>
            </div>
            <strong><?= mh((string) $b['purpose']) ?></strong>
            <div style="font-size:0.84rem; color:var(--stavo-muted);">Gebucht von: <?= mh((string) $b['booked_by']) ?></div>
          </div>
        <?php endforeach; ?>
      </div>
      <?php endif; ?>
    </div>
  <?php elseif ($section === 'groups' && $hubUser !== null && $selectedGroup !== null): ?>
    <div class="surface">
      <h2 style="margin:0 0 12px; font-size:1.15rem; color:var(--stavo-plum);"><?= mh((string) $selectedGroup['name']) ?> · Gruppenbereich</h2>
      <form method="get" class="grid-2" style="align-items:end; margin-bottom:16px;">
        <input type="hidden" name="sec" value="groups">
        <div class="h-field">
          <label for="workspace_group">Gruppe auswählen</label>
          <select id="workspace_group" name="group">
            <?php foreach ($groupWorkspaceGroups as $group): ?>
              <option value="<?= mh((string) $group['id']) ?>" <?= (string) $group['id'] === $selectedGroupId ? 'selected' : '' ?>><?= mh((string) $group['name']) ?></option>
            <?php endforeach; ?>
          </select>
        </div>
        <button class="btn" type="submit">Bereich öffnen</button>
      </form>
      <p class="hub-help">Dieser Bereich ist nur für berechtigte Mitglieder dieser Gruppe und die Schuladministration sichtbar. Materialien können auch Links und interne Hinweise enthalten; keine besonders sensiblen personenbezogenen Daten eintragen.</p>

      <?php if ($canManageSelectedGroup): ?>
        <form method="post" class="event-card" style="margin-bottom:18px;">
          <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
          <input type="hidden" name="sec" value="groups">
          <input type="hidden" name="action" value="save_group_item">
          <input type="hidden" name="group_id" value="<?= mh($selectedGroupId) ?>">
          <div class="grid-2">
            <div class="h-field">
              <label for="item_type">Inhaltstyp</label>
              <select id="item_type" name="item_type">
                <option value="material">Material / Notiz</option>
                <option value="task">Aufgabe</option>
                <option value="message">Gruppenmitteilung</option>
              </select>
            </div>
            <div class="h-field">
              <label for="item_title">Titel</label>
              <input id="item_title" name="item_title" maxlength="200" required>
            </div>
            <div class="h-field">
              <label for="item_due_date">Fällig am (nur Aufgaben)</label>
              <input id="item_due_date" name="item_due_date" type="date">
            </div>
            <div class="h-field">
              <label for="item_status">Aufgabenstatus</label>
              <select id="item_status" name="item_status">
                <option value="open">Offen</option>
                <option value="in_progress">In Bearbeitung</option>
                <option value="done">Erledigt</option>
              </select>
            </div>
          </div>
          <div class="h-field">
            <label for="item_body">Inhalt</label>
            <textarea id="item_body" name="item_body" rows="4" maxlength="12000"></textarea>
          </div>
          <button class="btn" style="background:var(--stavo-wine); color:#fff;" type="submit">Im Gruppenbereich speichern</button>
        </form>
      <?php endif; ?>

      <?php if ($groupWorkspaceItems === []): ?>
        <p style="color:var(--stavo-muted);">In diesem Gruppenbereich gibt es noch keine Einträge.</p>
      <?php else: ?>
        <?php foreach ($groupWorkspaceItems as $item):
            $itemTypeLabels = ['material' => 'Material / Notiz', 'task' => 'Aufgabe', 'message' => 'Gruppenmitteilung'];
            $itemStatusLabels = ['open' => 'Offen', 'in_progress' => 'In Bearbeitung', 'done' => 'Erledigt'];
        ?>
          <article class="event-card">
            <div class="event-top">
              <span class="tag"><?= mh($itemTypeLabels[(string) $item['item_type']] ?? 'Gruppeneintrag') ?><?= $item['item_type'] === 'task' ? ' · ' . mh($itemStatusLabels[(string) $item['status']] ?? (string) $item['status']) : '' ?></span>
              <small style="color:var(--stavo-muted);"><?= mh((string) $item['created_at']) ?> · <?= mh((string) $item['created_by']) ?></small>
            </div>
            <h3 style="margin:0 0 6px; font-size:1.05rem;"><?= mh((string) $item['title']) ?></h3>
            <?php if ((string) ($item['due_date'] ?? '') !== ''): ?><div class="hub-help">Fällig: <?= mh((string) $item['due_date']) ?></div><?php endif; ?>
            <?php if ((string) $item['body'] !== ''): ?><p style="margin:0;"><?= nl2br(mh((string) $item['body'])) ?></p><?php endif; ?>
            <?php if ($canManageSelectedGroup): ?>
              <details style="margin-top:12px;">
                <summary>Eintrag bearbeiten</summary>
                <form method="post" style="margin-top:10px;">
                  <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
                  <input type="hidden" name="sec" value="groups">
                  <input type="hidden" name="action" value="save_group_item">
                  <input type="hidden" name="group_id" value="<?= mh($selectedGroupId) ?>">
                  <input type="hidden" name="item_id" value="<?= mh((string) $item['id']) ?>">
                  <div class="grid-2">
                    <div class="h-field">
                      <label>Inhaltstyp</label>
                      <select name="item_type">
                        <option value="material" <?= $item['item_type'] === 'material' ? 'selected' : '' ?>>Material / Notiz</option>
                        <option value="task" <?= $item['item_type'] === 'task' ? 'selected' : '' ?>>Aufgabe</option>
                        <option value="message" <?= $item['item_type'] === 'message' ? 'selected' : '' ?>>Gruppenmitteilung</option>
                      </select>
                    </div>
                    <div class="h-field">
                      <label>Titel</label>
                      <input name="item_title" maxlength="200" value="<?= mh((string) $item['title']) ?>" required>
                    </div>
                    <div class="h-field">
                      <label>Fällig am (nur Aufgaben)</label>
                      <input name="item_due_date" type="date" value="<?= mh((string) ($item['due_date'] ?? '')) ?>">
                    </div>
                    <div class="h-field">
                      <label>Aufgabenstatus</label>
                      <select name="item_status">
                        <option value="open" <?= $item['status'] === 'open' ? 'selected' : '' ?>>Offen</option>
                        <option value="in_progress" <?= $item['status'] === 'in_progress' ? 'selected' : '' ?>>In Bearbeitung</option>
                        <option value="done" <?= $item['status'] === 'done' ? 'selected' : '' ?>>Erledigt</option>
                      </select>
                    </div>
                  </div>
                  <div class="h-field"><label>Inhalt</label><textarea name="item_body" rows="4" maxlength="12000"><?= mh((string) $item['body']) ?></textarea></div>
                  <button class="btn btn-sm" type="submit">Änderungen speichern</button>
                </form>
                <form method="post" style="margin-top:8px;" data-confirm="Gruppeneintrag löschen?">
                  <input type="hidden" name="csrf_token" value="<?= mh(mCsrfToken()) ?>">
                  <input type="hidden" name="sec" value="groups">
                  <input type="hidden" name="action" value="delete_group_item">
                  <input type="hidden" name="group_id" value="<?= mh($selectedGroupId) ?>">
                  <input type="hidden" name="item_id" value="<?= mh((string) $item['id']) ?>">
                  <button class="btn btn-sm btn-danger" type="submit">Eintrag löschen</button>
                </form>
              </details>
            <?php endif; ?>
          </article>
        <?php endforeach; ?>
      <?php endif; ?>
    </div>
  <?php else: ?>
    <div class="surface" role="status">Für diesen Bereich hast du keine Berechtigung oder die Gruppe ist nicht verfügbar.</div>
  <?php endif; ?>
</main>
<script src="assets/security-ui.js" defer></script>
<script nonce="<?= stavoCspNonce() ?>">
  (function () {
    const search = document.getElementById('message-search');
    const contacts = Array.from(document.querySelectorAll('[data-message-contact]'));
    const emptyResult = document.getElementById('message-search-empty');
    if (search) {
      search.addEventListener('input', () => {
        let visibleCount = 0;
        const query = search.value.trim().toLocaleLowerCase();
        contacts.forEach(contact => {
          const visible = (contact.dataset.search || '').toLocaleLowerCase().includes(query);
          contact.hidden = !visible;
          if (visible) visibleCount++;
        });
        if (emptyResult) {
          emptyResult.hidden = contacts.length > 0 && visibleCount > 0;
          if (contacts.length > 0) emptyResult.textContent = 'Keine passende Person gefunden.';
        }
      });
    }
    const messageList = document.getElementById('message-list');
    if (messageList) {
      messageList.scrollTop = messageList.scrollHeight;
    }
    const messageForm = document.querySelector('.message-compose');
    if (messageForm) {
      messageForm.addEventListener('submit', event => {
        const body = document.getElementById('msg_body');
        const file = document.getElementById('message_file');
        if ((!body || body.value.trim() === '') && (!file || file.files.length === 0)) {
          event.preventDefault();
          if (body) body.focus();
        }
      });
    }
  })();
</script>
</body>
</html>