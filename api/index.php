<?php
declare(strict_types=1);

ini_set('display_errors', '0');
error_reporting(E_ALL);

require_once __DIR__ . '/config.php';

header('Content-Type: application/json; charset=utf-8');
header('X-Content-Type-Options: nosniff');
header('Referrer-Policy: strict-origin-when-cross-origin');
header('Permissions-Policy: camera=(), microphone=(), geolocation=()');
header('Cache-Control: no-store, no-cache, must-revalidate, private');
header('Pragma: no-cache');

$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if (in_array($origin, ['https://localhost', 'http://localhost', 'capacitor://localhost'], true)) {
    header('Access-Control-Allow-Origin: ' . $origin);
    header('Access-Control-Allow-Methods: GET,POST,PUT,DELETE,OPTIONS');
    header('Access-Control-Allow-Headers: Content-Type,Authorization,X-Requested-With');
    header('Access-Control-Allow-Credentials: true');
}

$method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
if ($method === 'OPTIONS') {
    http_response_code(204);
    exit;
}

const ODM_RATE_WINDOW_SEC = 900;
const ODM_MAX_AUTH_FAILURES = 5;
const ODM_MAX_BODY_BYTES = 2097152; // 2 MB
const ODM_TOKEN_TTL_SEC = 43200; // 12 hours
const ODM_SESSION_COOKIE = 'odm_session';

function odm_json(int $status, $data): void
{
    http_response_code($status);
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function odm_uuid(): string
{
    $bytes = random_bytes(16);
    $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
    $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);
    $hex = bin2hex($bytes);
    return sprintf(
        '%s-%s-%s-%s-%s',
        substr($hex, 0, 8),
        substr($hex, 8, 4),
        substr($hex, 12, 4),
        substr($hex, 16, 4),
        substr($hex, 20, 12)
    );
}

function odm_now_iso(): string
{
    $dt = new DateTimeImmutable('now', new DateTimeZone('UTC'));
    return $dt->format('Y-m-d\TH:i:s.v\Z');
}

function odm_base64url_encode(string $data): string
{
    return rtrim(strtr(base64_encode($data), '+/', '-_'), '=');
}

function odm_base64url_decode(string $data): ?string
{
    $pad = strlen($data) % 4;
    if ($pad > 0) {
        $data .= str_repeat('=', 4 - $pad);
    }
    $decoded = base64_decode(strtr($data, '-_', '+/'), true);
    return $decoded === false ? null : $decoded;
}

function odm_get_route(): string
{
    if (isset($_GET['route']) && is_string($_GET['route'])) {
        return trim($_GET['route'], '/');
    }
    if (!empty($_SERVER['PATH_INFO'])) {
        return trim((string) $_SERVER['PATH_INFO'], '/');
    }
    $uriPath = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
    $pos = strpos($uriPath, '/api/');
    if ($pos !== false) {
        return trim(substr($uriPath, $pos + 5), '/');
    }
    if (substr($uriPath, -4) === '/api') {
        return '';
    }
    return trim($uriPath, '/');
}

function odm_get_json_body(): array
{
    $raw = file_get_contents('php://input', false, null, 0, ODM_MAX_BODY_BYTES + 1);
    if ($raw === false || trim($raw) === '') {
        return [];
    }
    if (strlen($raw) > ODM_MAX_BODY_BYTES) {
        odm_json(413, ['error' => 'Request payload too large']);
    }
    $decoded = json_decode($raw, true);
    if (json_last_error() !== JSON_ERROR_NONE || !is_array($decoded)) {
        odm_json(400, ['error' => 'Invalid JSON payload']);
    }
    return $decoded;
}

function odm_extract_bearer(): ?string
{
    $candidates = [];
    if (!empty($_SERVER['HTTP_AUTHORIZATION'])) {
        $candidates[] = (string) $_SERVER['HTTP_AUTHORIZATION'];
    }
    if (!empty($_SERVER['REDIRECT_HTTP_AUTHORIZATION'])) {
        $candidates[] = (string) $_SERVER['REDIRECT_HTTP_AUTHORIZATION'];
    }
    if (function_exists('apache_request_headers')) {
        $headers = apache_request_headers();
        if (is_array($headers)) {
            foreach ($headers as $k => $v) {
                if (strtolower((string) $k) === 'authorization') {
                    $candidates[] = (string) $v;
                }
            }
        }
    } elseif (function_exists('getallheaders')) {
        $headers = getallheaders();
        if (is_array($headers)) {
            foreach ($headers as $k => $v) {
                if (strtolower((string) $k) === 'authorization') {
                    $candidates[] = (string) $v;
                }
            }
        }
    }

    foreach ($candidates as $header) {
        if (stripos($header, 'Bearer ') === 0) {
            $token = trim(substr($header, 7));
            if ($token !== '') {
                return $token;
            }
        }
    }
    return null;
}

function odm_is_trusted_proxy_ip(string $rawIp): bool
{
    $ip = trim($rawIp);
    if ($ip === '') {
        return false;
    }
    if (stripos($ip, '::ffff:') === 0) {
        $mapped = substr($ip, 7);
        if (filter_var($mapped, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
            $ip = $mapped;
        }
    }
    if (!filter_var($ip, FILTER_VALIDATE_IP)) {
        return false;
    }
    if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4)) {
        if (strpos($ip, '127.') === 0 || strpos($ip, '10.') === 0 || strpos($ip, '192.168.') === 0 || strpos($ip, '169.254.') === 0) {
            return true;
        }
        $parts = explode('.', $ip);
        if ((int) $parts[0] === 172 && (int) $parts[1] >= 16 && (int) $parts[1] <= 31) {
            return true;
        }
        return false;
    }
    $lower = strtolower($ip);
    return $lower === '::1' || strpos($lower, 'fc') === 0 || strpos($lower, 'fd') === 0 || (bool) preg_match('/^fe[89ab][0-9a-f]:/i', $lower);
}

function odm_resolve_client_ip(): string
{
    $remote = trim((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
    if (!filter_var($remote, FILTER_VALIDATE_IP)) {
        return 'unknown';
    }
    if (odm_is_trusted_proxy_ip($remote) && !empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        $chain = array_map('trim', explode(',', (string) $_SERVER['HTTP_X_FORWARDED_FOR']));
        for ($i = count($chain) - 1; $i >= 0; $i--) {
            $hop = $chain[$i];
            if (!filter_var($hop, FILTER_VALIDATE_IP)) {
                return $remote;
            }
            if (!odm_is_trusted_proxy_ip($hop)) {
                return $hop;
            }
        }
    }
    return $remote;
}

function odm_is_https(): bool
{
    if (!empty($_SERVER['HTTPS']) && strtolower((string) $_SERVER['HTTPS']) !== 'off') {
        return true;
    }
    if (($_SERVER['SERVER_PORT'] ?? '') === '443') {
        return true;
    }
    $remote = trim((string) ($_SERVER['REMOTE_ADDR'] ?? ''));
    if (odm_is_trusted_proxy_ip($remote) && strtolower((string) ($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https') {
        return true;
    }
    return false;
}

function odm_extract_cookie(string $name): ?string
{
    $val = $_COOKIE[$name] ?? null;
    if (!is_string($val)) {
        return null;
    }
    $val = trim($val);
    return $val === '' ? null : $val;
}

function odm_extract_auth_token(): ?array
{
    $bearer = odm_extract_bearer();
    if ($bearer !== null) {
        return ['token' => $bearer, 'source' => 'bearer'];
    }
    $cookie = odm_extract_cookie(ODM_SESSION_COOKIE);
    if ($cookie !== null) {
        return ['token' => $cookie, 'source' => 'cookie'];
    }
    return null;
}

function odm_set_session_cookie(string $token): void
{
    setcookie(ODM_SESSION_COOKIE, $token, [
        'expires' => time() + ODM_TOKEN_TTL_SEC,
        'path' => '/',
        'secure' => odm_is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

function odm_clear_session_cookie(): void
{
    setcookie(ODM_SESSION_COOKIE, '', [
        'expires' => time() - 3600,
        'path' => '/',
        'secure' => odm_is_https(),
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
}

function odm_verify_csrf_for_cookie_mutation(): bool
{
    if (!empty($_SERVER['HTTP_X_REQUESTED_WITH']) && trim((string) $_SERVER['HTTP_X_REQUESTED_WITH']) !== '') {
        return true;
    }
    $origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
    if ($origin === '') {
        return false;
    }
    $originHost = strtolower((string) (parse_url($origin, PHP_URL_HOST) ?: ''));
    $originPort = parse_url($origin, PHP_URL_PORT);
    $originFull = $originPort ? ($originHost . ':' . $originPort) : $originHost;
    $host = strtolower(trim((string) ($_SERVER['HTTP_HOST'] ?? '')));
    return $host !== '' && ($originFull === $host || $originHost === $host);
}

function odm_strip_control_chars(string $str): string
{
    return (string) preg_replace('/[\x00-\x08\x0B\x0C\x0E-\x1F\x7F]/u', '', $str);
}

function odm_clean_text($val, int $maxLen = 120): string
{
    if (!is_string($val)) {
        return '';
    }
    $cleaned = trim(odm_strip_control_chars($val));
    if (function_exists('mb_substr')) {
        return mb_substr($cleaned, 0, $maxLen, 'UTF-8');
    }
    return substr($cleaned, 0, $maxLen);
}

function odm_clean_optional_text($val, int $maxLen = 2000): ?string
{
    if (!is_string($val)) {
        return null;
    }
    $cleaned = trim(odm_strip_control_chars($val));
    if ($cleaned === '') {
        return null;
    }
    if (function_exists('mb_substr')) {
        return mb_substr($cleaned, 0, $maxLen, 'UTF-8');
    }
    return substr($cleaned, 0, $maxLen);
}

function odm_is_valid_id(string $val): bool
{
    return preg_match('/^[a-zA-Z0-9_-]{1,64}$/', $val) === 1;
}

function odm_is_valid_date(string $val): bool
{
    if (preg_match('/^(\d{4})-(\d{2})-(\d{2})$/', $val, $m) !== 1) {
        return false;
    }
    $y = (int) $m[1];
    $mo = (int) $m[2];
    $d = (int) $m[3];
    if ($y < 1900 || $y > 2100) {
        return false;
    }
    return checkdate($mo, $d, $y);
}

function odm_validate_password_policy(string $password): ?string
{
    $charLen = function_exists('mb_strlen') ? mb_strlen($password, 'UTF-8') : strlen($password);
    if ($charLen < 8) {
        return 'Password must be at least 8 characters';
    }
    if (strlen($password) > 72) {
        return 'Password must not exceed 72 bytes';
    }
    return null;
}

function odm_is_valid_username(string $username): bool
{
    return preg_match('/^[a-zA-Z0-9._-]{2,32}$/', $username) === 1 && strtolower($username) !== 'admin';
}

function odm_round_days(float $val): float
{
    return round($val * 10.0) / 10.0;
}

function odm_parse_non_negative_days($val, float $fallback = 0.0): ?float
{
    if ($val === null || $val === '') {
        return $fallback;
    }
    if (!is_int($val) && !is_float($val) && !is_numeric($val)) {
        return null;
    }
    $num = (float) $val;
    if (!is_finite($num) || $num < 0 || $num > 3650) {
        return null;
    }
    return odm_round_days($num);
}

function odm_is_valid_leave_type($val): bool
{
    return $val === 'conge' || $val === 'recuperation' || $val === 'mise_a_pied' || $val === 'maladie';
}

function odm_is_valid_signature_key($val): bool
{
    return $val === 'operations' || $val === 'administration' || $val === 'default';
}

function odm_parse_signature_image_data($val): array
{
    if ($val === null) {
        return ['ok' => true, 'value' => null];
    }
    if (!is_string($val)) {
        return ['ok' => false, 'error' => 'Signature image must be a PNG data URL or null'];
    }
    $trimmed = trim($val);
    $len = strlen($trimmed);
    if ($len === 0 || $len > 220000) {
        return ['ok' => false, 'error' => 'Signature image exceeds allowed size limit'];
    }
    if (preg_match('/^data:image\/png;base64,([A-Za-z0-9+\/=]+)$/', $trimmed, $m) !== 1) {
        return ['ok' => false, 'error' => 'Only PNG data URLs are allowed for signatures'];
    }
    $decoded = base64_decode($m[1], true);
    if ($decoded === false || strlen($decoded) < 8 || substr($decoded, 0, 8) !== "\x89PNG\r\n\x1a\n") {
        return ['ok' => false, 'error' => 'Invalid PNG signature image'];
    }
    return ['ok' => true, 'value' => $trimmed];
}

function odm_ensure_signatures_table(PDO $pdo): void
{
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS `app_signatures` (' .
        '`direction_key` VARCHAR(32) NOT NULL,' .
        '`image_data` LONGTEXT NULL,' .
        '`updated_at` VARCHAR(64) NOT NULL,' .
        'PRIMARY KEY (`direction_key`)' .
        ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
    );
}

function odm_get_signatures(PDO $pdo): array
{
    odm_ensure_signatures_table($pdo);
    $result = [
        'operations' => null,
        'administration' => null,
        'default' => null,
    ];
    $stmt = $pdo->query('SELECT direction_key, image_data FROM app_signatures');
    $rows = $stmt->fetchAll();
    foreach ($rows as $row) {
        $k = $row['direction_key'] ?? '';
        if (odm_is_valid_signature_key($k)) {
            $parsed = odm_parse_signature_image_data($row['image_data'] ?? null);
            if ($parsed['ok']) {
                $result[$k] = $parsed['value'];
            }
        }
    }
    return $result;
}

function odm_parse_header_image_data($val): array
{
    if ($val === null || $val === '') {
        return ['ok' => true, 'value' => null];
    }
    if (!is_string($val)) {
        return ['ok' => false, 'error' => 'Image must be a PNG or JPEG data URL or null'];
    }
    $trimmed = trim($val);
    $len = strlen($trimmed);
    if ($len === 0 || $len > 700000) {
        return ['ok' => false, 'error' => 'Image exceeds allowed size limit'];
    }
    if (preg_match('/^data:image\/png;base64,([A-Za-z0-9+\/=]+)$/', $trimmed, $m) === 1) {
        $decoded = base64_decode($m[1], true);
        if ($decoded === false || strlen($decoded) < 8 || substr($decoded, 0, 8) !== "\x89PNG\r\n\x1a\n") {
            return ['ok' => false, 'error' => 'Invalid PNG image'];
        }
        return ['ok' => true, 'value' => $trimmed];
    }
    if (preg_match('/^data:image\/jpeg;base64,([A-Za-z0-9+\/=]+)$/', $trimmed, $m) === 1) {
        $decoded = base64_decode($m[1], true);
        if ($decoded === false || strlen($decoded) < 3 || substr($decoded, 0, 3) !== "\xFF\xD8\xFF") {
            return ['ok' => false, 'error' => 'Invalid JPEG image'];
        }
        return ['ok' => true, 'value' => $trimmed];
    }
    return ['ok' => false, 'error' => 'Only PNG or JPEG images are allowed'];
}

function odm_ensure_header_table(PDO $pdo): void
{
    static $ensured = false;
    if ($ensured) {
        return;
    }
    $ensured = true;
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS `app_header` (' .
        '`id` TINYINT UNSIGNED NOT NULL,' .
        '`enabled` TINYINT(1) NOT NULL DEFAULT 0,' .
        '`image_data` LONGTEXT NULL,' .
        '`footer_image_data` LONGTEXT NULL,' .
        '`source_name` VARCHAR(120) NULL,' .
        '`footer_source_name` VARCHAR(120) NULL,' .
        '`updated_at` VARCHAR(64) NULL,' .
        'PRIMARY KEY (`id`)' .
        ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
    );
    try {
        $cols = $pdo->query('SHOW COLUMNS FROM app_header')->fetchAll(PDO::FETCH_COLUMN);
        $existing = array_flip(array_map('strval', $cols ?: []));
        if (!isset($existing['footer_image_data'])) {
            $pdo->exec('ALTER TABLE app_header ADD COLUMN `footer_image_data` LONGTEXT NULL AFTER `image_data`');
        }
        if (!isset($existing['footer_source_name'])) {
            $pdo->exec('ALTER TABLE app_header ADD COLUMN `footer_source_name` VARCHAR(120) NULL AFTER `source_name`');
        }
        if (isset($existing['lines_json'])) {
            $pdo->exec('ALTER TABLE app_header MODIFY COLUMN `lines_json` LONGTEXT NULL');
        }
    } catch (Throwable $e) {
        // Ignore if database permissions disallow ALTER TABLE; fresh installs include full schema
    }
}

function odm_get_header(PDO $pdo): array
{
    odm_ensure_header_table($pdo);
    $stmt = $pdo->query('SELECT enabled, image_data, footer_image_data, source_name, footer_source_name, updated_at FROM app_header WHERE id = 1 LIMIT 1');
    $row = $stmt->fetch();
    if (!$row) {
        return [
            'enabled' => false,
            'image_data' => null,
            'footer_image_data' => null,
            'source_name' => null,
            'footer_source_name' => null,
            'updated_at' => null,
        ];
    }
    $parsedImg = odm_parse_header_image_data($row['image_data'] ?? null);
    $parsedFooterImg = odm_parse_header_image_data($row['footer_image_data'] ?? null);
    $imgVal = $parsedImg['ok'] ? $parsedImg['value'] : null;
    $footerVal = $parsedFooterImg['ok'] ? $parsedFooterImg['value'] : null;
    $enabled = ((int) ($row['enabled'] ?? 0)) === 1 && ($imgVal !== null || $footerVal !== null);
    return [
        'enabled' => $enabled,
        'image_data' => $enabled ? $imgVal : null,
        'footer_image_data' => $enabled ? $footerVal : null,
        'source_name' => ($enabled && $imgVal !== null && !empty($row['source_name'])) ? (string) $row['source_name'] : null,
        'footer_source_name' => ($enabled && $footerVal !== null && !empty($row['footer_source_name'])) ? (string) $row['footer_source_name'] : null,
        'updated_at' => !empty($row['updated_at']) ? (string) $row['updated_at'] : null,
    ];
}

function odm_ensure_logs_table(PDO $pdo): void
{
    static $ensured = false;
    if ($ensured) {
        return;
    }
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS `audit_logs` (' .
        '`id` VARCHAR(36) NOT NULL,' .
        '`action` VARCHAR(32) NOT NULL,' .
        '`entity` VARCHAR(32) NOT NULL,' .
        '`entity_id` VARCHAR(64) NULL,' .
        '`target_label` VARCHAR(255) NOT NULL,' .
        '`details` TEXT NULL,' .
        '`actor` VARCHAR(64) NOT NULL DEFAULT \'admin\',' .
        '`created_at` VARCHAR(64) NOT NULL,' .
        'PRIMARY KEY (`id`),' .
        'INDEX `idx_audit_logs_created_at` (`created_at`),' .
        'INDEX `idx_audit_logs_entity` (`entity`)' .
        ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
    );
    $ensured = true;
}

function odm_ensure_contracts_table(PDO $pdo): void
{
    static $ensured = false;
    if ($ensured) {
        return;
    }
    $pdo->exec(
        'CREATE TABLE IF NOT EXISTS `employee_contracts` (' .
        '`id` VARCHAR(36) NOT NULL,' .
        '`employee_id` VARCHAR(36) NOT NULL,' .
        '`contract_type` VARCHAR(64) NOT NULL DEFAULT \'CDD\',' .
        '`start_date` VARCHAR(10) NOT NULL,' .
        '`end_date` VARCHAR(10) NULL,' .
        '`notes` TEXT NULL,' .
        '`created_at` VARCHAR(64) NOT NULL,' .
        'PRIMARY KEY (`id`),' .
        'INDEX `idx_employee_contracts_employee` (`employee_id`),' .
        'INDEX `idx_employee_contracts_end_date` (`end_date`),' .
        'CONSTRAINT `fk_employee_contracts_employee` ' .
        'FOREIGN KEY (`employee_id`) REFERENCES `employees` (`id`) ' .
        'ON DELETE CASCADE ON UPDATE CASCADE' .
        ') ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_unicode_ci'
    );
    try {
        $col = $pdo->query("SHOW COLUMNS FROM `employee_contracts` LIKE 'end_date'")->fetch();
        if ($col && strtoupper((string) ($col['Null'] ?? '')) === 'NO') {
            $pdo->exec('ALTER TABLE `employee_contracts` MODIFY COLUMN `end_date` VARCHAR(10) NULL');
        }
    } catch (Throwable $e) {
        // Ignore migration check error
    }
    $ensured = true;
}

function odm_add_log(PDO $pdo, string $action, string $entity, ?string $entityId, string $targetLabel, ?string $details = null, string $actor = 'admin'): void
{
    try {
        odm_ensure_logs_table($pdo);
        $stmt = $pdo->prepare(
            'INSERT INTO audit_logs (id, action, entity, entity_id, target_label, details, actor, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?)'
        );
        $stmt->execute([
            odm_uuid(),
            $action,
            $entity,
            $entityId,
            odm_clean_text($targetLabel, 255),
            $details !== null ? odm_clean_optional_text($details, 2000) : null,
            odm_clean_text($actor, 64) ?: 'admin',
            odm_now_iso(),
        ]);
    } catch (Throwable $e) {
        // Non-blocking audit log
    }
}

function odm_parse_active_leave($val): array
{
    if ($val === null) {
        return ['ok' => true, 'value' => null];
    }
    if (!is_array($val)) {
        return ['ok' => false, 'error' => 'Invalid active leave payload'];
    }
    $type = $val['type'] ?? null;
    if (!odm_is_valid_leave_type($type)) {
        return ['ok' => false, 'error' => 'Leave type must be conge, recuperation, mise_a_pied, or maladie'];
    }
    $daysRaw = $val['days'] ?? null;
    if (!is_int($daysRaw) && !is_float($daysRaw) && !is_numeric($daysRaw)) {
        return ['ok' => false, 'error' => 'Leave days must be between 0.1 and 3650'];
    }
    $daysNum = (float) $daysRaw;
    if (!is_finite($daysNum) || $daysNum <= 0 || $daysNum > 3650) {
        return ['ok' => false, 'error' => 'Leave days must be between 0.1 and 3650'];
    }
    $startDate = odm_clean_text($val['start_date'] ?? '', 10);
    $endDate = odm_clean_text($val['end_date'] ?? '', 10);
    if (!odm_is_valid_date($startDate) || !odm_is_valid_date($endDate) || $endDate < $startDate) {
        return ['ok' => false, 'error' => 'Invalid leave start or end date'];
    }
    return [
        'ok' => true,
        'value' => [
            'type' => $type,
            'days' => odm_round_days($daysNum),
            'start_date' => $startDate,
            'end_date' => $endDate,
            'address' => odm_clean_optional_text($val['address'] ?? null, 255),
            'interim' => odm_clean_optional_text($val['interim'] ?? null, 120),
            'notes' => odm_clean_optional_text($val['notes'] ?? null),
        ],
    ];
}

function odm_parse_departure($val): array
{
    if ($val === null) {
        return ['ok' => true, 'value' => null];
    }
    if (!is_array($val)) {
        return ['ok' => false, 'error' => 'Invalid departure payload'];
    }
    $date = odm_clean_text($val['date'] ?? '', 10);
    $reason = odm_clean_text($val['reason'] ?? '', 2000);
    if (!odm_is_valid_date($date)) {
        return ['ok' => false, 'error' => 'Valid departure date is required'];
    }
    if ($reason === '') {
        return ['ok' => false, 'error' => 'Departure reason is required'];
    }
    $recordedAt = is_string($val['recorded_at'] ?? null) && trim($val['recorded_at']) !== ''
        ? odm_clean_text($val['recorded_at'], 64)
        : odm_now_iso();
    return [
        'ok' => true,
        'value' => [
            'date' => $date,
            'reason' => $reason,
            'recorded_at' => $recordedAt,
        ],
    ];
}

function odm_is_valid_status($val): bool
{
    return $val === 'draft' || $val === 'issued' || $val === 'archived';
}

function odm_is_valid_authorized_by($val): bool
{
    return $val === null || $val === '' || $val === 'operations' || $val === 'administration';
}

function odm_normalize_authorized_by($val): ?string
{
    if ($val === 'operations' || $val === 'administration') {
        return $val;
    }
    return null;
}

function odm_format_employee(array $row): array
{
    $activeLeave = null;
    if (!empty($row['active_leave'])) {
        $decoded = json_decode((string) $row['active_leave'], true);
        if (is_array($decoded)) {
            $parsed = odm_parse_active_leave($decoded);
            $activeLeave = $parsed['ok'] ? $parsed['value'] : null;
        }
    }

    $departure = null;
    if (!empty($row['departure'])) {
        $decoded = json_decode((string) $row['departure'], true);
        if (is_array($decoded)) {
            $parsed = odm_parse_departure($decoded);
            $departure = $parsed['ok'] ? $parsed['value'] : null;
        }
    }

    $leaveHistory = [];
    if (!empty($row['leave_history'])) {
        $decoded = json_decode((string) $row['leave_history'], true);
        if (is_array($decoded)) {
            foreach ($decoded as $h) {
                if (!is_array($h) || !odm_is_valid_leave_type($h['type'] ?? null)) {
                    continue;
                }
                $leaveHistory[] = [
                    'id' => is_string($h['id'] ?? null) && odm_is_valid_id($h['id']) ? $h['id'] : odm_uuid(),
                    'type' => $h['type'],
                    'days' => isset($h['days']) && is_numeric($h['days']) ? odm_round_days((float) $h['days']) : 0.0,
                    'start_date' => is_string($h['start_date'] ?? null) ? $h['start_date'] : '',
                    'end_date' => is_string($h['end_date'] ?? null) ? $h['end_date'] : '',
                    'address' => odm_clean_optional_text($h['address'] ?? null, 255),
                    'interim' => odm_clean_optional_text($h['interim'] ?? null, 120),
                    'notes' => odm_clean_optional_text($h['notes'] ?? null),
                    'completed_at' => is_string($h['completed_at'] ?? null) ? $h['completed_at'] : odm_now_iso(),
                ];
            }
        }
    }

    $entryDate = null;
    if (!empty($row['entry_date']) && odm_is_valid_date((string) $row['entry_date'])) {
        $entryDate = (string) $row['entry_date'];
    }

    return [
        'id' => (string) $row['id'],
        'first_name' => (string) $row['first_name'],
        'last_name' => (string) $row['last_name'],
        'position' => (string) $row['position'],
        'entry_date' => $entryDate,
        'conge_days' => odm_round_days(max(0.0, (float) $row['conge_days'])),
        'recuperation_days' => odm_round_days(max(0.0, (float) $row['recuperation_days'])),
        'active_leave' => $activeLeave,
        'leave_history' => array_values($leaveHistory),
        'departure' => $departure,
        'created_at' => (string) $row['created_at'],
    ];
}

function odm_format_vehicle(array $row): array
{
    return [
        'id' => (string) $row['id'],
        'model' => (string) $row['model'],
        'registration_plate' => (string) $row['registration_plate'],
        'created_at' => (string) $row['created_at'],
    ];
}

function odm_format_project(array $row): array
{
    return [
        'id' => (string) $row['id'],
        'name' => (string) $row['name'],
        'description' => $row['description'] !== null && $row['description'] !== '' ? (string) $row['description'] : null,
        'created_at' => (string) $row['created_at'],
        'mission_count' => isset($row['mission_count']) ? (int) $row['mission_count'] : 0,
    ];
}

function odm_normalize_order_number(string $orderNumber): string
{
    if (preg_match('/^MO-(\d{4})-(\d+)$/', $orderNumber, $m)) {
        return sprintf('Ref N°/%03d/DAF/OPTISERVE/%s', (int) $m[2], $m[1]);
    }
    return $orderNumber;
}

function odm_ensure_mission_order_columns(PDO $pdo): void
{
    static $checked = false;
    if ($checked) {
        return;
    }
    $checked = true;
    try {
        $cols = $pdo->query('SHOW COLUMNS FROM mission_orders')->fetchAll();
        $existing = [];
        foreach ($cols ?: [] as $col) {
            $existing[(string) $col['Field']] = $col;
        }
        if (!isset($existing['self_drive'])) {
            $pdo->exec('ALTER TABLE mission_orders ADD COLUMN `self_drive` TINYINT(1) NOT NULL DEFAULT 1 AFTER `authorized_by`');
        }
        if (!isset($existing['transport_type'])) {
            $pdo->exec("ALTER TABLE mission_orders ADD COLUMN `transport_type` ENUM('vehicle','plane','any_transport','other') NOT NULL DEFAULT 'vehicle' AFTER `vehicle_id`");
        }
        if (!isset($existing['transport_custom'])) {
            $pdo->exec('ALTER TABLE mission_orders ADD COLUMN `transport_custom` VARCHAR(160) NULL AFTER `transport_type`');
        }
        if (isset($existing['vehicle_id']) && strtoupper((string) ($existing['vehicle_id']['Null'] ?? '')) === 'NO') {
            $pdo->exec('ALTER TABLE mission_orders MODIFY COLUMN `vehicle_id` VARCHAR(36) NULL');
        }
    } catch (Throwable $e) {
        // Ignore if database permissions disallow ALTER TABLE; database.sql includes these columns
    }
}

function odm_is_valid_transport_type($val): bool
{
    return $val === 'vehicle' || $val === 'plane' || $val === 'any_transport' || $val === 'other';
}

function odm_parse_self_drive($val, bool $fallback): array
{
    if ($val === null) {
        return ['ok' => true, 'value' => $fallback];
    }
    if (is_bool($val)) {
        return ['ok' => true, 'value' => $val];
    }
    return ['ok' => false, 'error' => 'Invalid self_drive value'];
}

function odm_format_mission_order_base(array $row): array
{
    $rawType = $row['transport_type'] ?? 'vehicle';
    $transportType = odm_is_valid_transport_type($rawType) ? $rawType : 'vehicle';
    $vehicleId = $transportType === 'vehicle' && isset($row['vehicle_id']) && $row['vehicle_id'] !== '' ? (string) $row['vehicle_id'] : null;
    $transportCustom = $transportType === 'other' && isset($row['transport_custom']) && $row['transport_custom'] !== '' ? (string) $row['transport_custom'] : null;
    return [
        'id' => (string) $row['id'],
        'order_number' => odm_normalize_order_number((string) $row['order_number']),
        'employee_id' => (string) $row['employee_id'],
        'vehicle_id' => $vehicleId,
        'transport_type' => $transportType,
        'transport_custom' => $transportCustom,
        'project_id' => $row['project_id'] !== null && $row['project_id'] !== '' ? (string) $row['project_id'] : null,
        'destination' => (string) $row['destination'],
        'start_date' => (string) $row['start_date'],
        'end_date' => (string) $row['end_date'],
        'status' => (string) $row['status'],
        'authorized_by' => odm_normalize_authorized_by($row['authorized_by'] ?? null),
        'self_drive' => $transportType === 'vehicle' ? (!isset($row['self_drive']) || ((int) $row['self_drive']) !== 0) : false,
        'notes' => $row['notes'] !== null && $row['notes'] !== '' ? (string) $row['notes'] : null,
        'created_at' => (string) $row['created_at'],
    ];
}

function odm_hydrate_single_order(PDO $pdo, array $orderRow): array
{
    $order = odm_format_mission_order_base($orderRow);

    $stmtEmp = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
    $stmtEmp->execute([$order['employee_id']]);
    $empRow = $stmtEmp->fetch();
    $order['employee'] = $empRow ? odm_format_employee($empRow) : null;

    if ($order['vehicle_id'] !== null) {
        $stmtVeh = $pdo->prepare('SELECT * FROM vehicles WHERE id = ? LIMIT 1');
        $stmtVeh->execute([$order['vehicle_id']]);
        $vehRow = $stmtVeh->fetch();
        $order['vehicle'] = $vehRow ? odm_format_vehicle($vehRow) : null;
    } else {
        $order['vehicle'] = null;
    }

    if ($order['project_id'] !== null) {
        $stmtProj = $pdo->prepare('SELECT id, name, description, created_at FROM projects WHERE id = ? LIMIT 1');
        $stmtProj->execute([$order['project_id']]);
        $projRow = $stmtProj->fetch();
        $order['project'] = $projRow ? [
            'id' => (string) $projRow['id'],
            'name' => (string) $projRow['name'],
            'description' => $projRow['description'] !== null && $projRow['description'] !== '' ? (string) $projRow['description'] : null,
            'created_at' => (string) $projRow['created_at'],
        ] : null;
    } else {
        $order['project'] = null;
    }

    return $order;
}

function odm_ensure_viewer_columns(PDO $pdo): void
{
    static $checked = false;
    if ($checked) {
        return;
    }
    $checked = true;
    try {
        $cols = $pdo->query('SHOW COLUMNS FROM app_settings')->fetchAll(PDO::FETCH_COLUMN);
        $existing = array_flip(array_map('strval', $cols ?: []));
        if (!isset($existing['viewer_username'])) {
            $pdo->exec('ALTER TABLE app_settings ADD COLUMN `viewer_username` VARCHAR(64) NULL AFTER `admin_password_set_at`');
        }
        if (!isset($existing['viewer_password_hash'])) {
            $pdo->exec('ALTER TABLE app_settings ADD COLUMN `viewer_password_hash` VARCHAR(255) NULL AFTER `viewer_username`');
        }
        if (!isset($existing['viewer_password_set_at'])) {
            $pdo->exec('ALTER TABLE app_settings ADD COLUMN `viewer_password_set_at` VARCHAR(64) NULL AFTER `viewer_password_hash`');
        }
        if (!isset($existing['viewer_token_version'])) {
            $pdo->exec('ALTER TABLE app_settings ADD COLUMN `viewer_token_version` INT UNSIGNED NOT NULL DEFAULT 1 AFTER `viewer_password_set_at`');
        }
    } catch (Throwable $e) {
        // Ignore if database permissions disallow ALTER TABLE; schema handles fresh installs
    }
}

function odm_get_settings(PDO $pdo): array
{
    odm_ensure_viewer_columns($pdo);
    $pdo->exec('INSERT IGNORE INTO app_settings (id, token_version, viewer_token_version) VALUES (1, 1, 1)');
    $stmt = $pdo->query('SELECT admin_password_hash, admin_password_set_at, viewer_username, viewer_password_hash, viewer_password_set_at, viewer_token_version, session_secret, token_version FROM app_settings WHERE id = 1 LIMIT 1');
    $row = $stmt->fetch();
    return $row ?: [
        'admin_password_hash' => null,
        'admin_password_set_at' => null,
        'viewer_username' => null,
        'viewer_password_hash' => null,
        'viewer_password_set_at' => null,
        'viewer_token_version' => 1,
        'session_secret' => null,
        'token_version' => 1,
    ];
}

function odm_get_session_secret(PDO $pdo, array $config): string
{
    $envSecret = trim((string) ($config['ODM_SESSION_SECRET'] ?? ''));
    if ($envSecret !== '') {
        return $envSecret;
    }
    $settings = odm_get_settings($pdo);
    if (!empty($settings['session_secret'])) {
        return (string) $settings['session_secret'];
    }
    $generated = bin2hex(random_bytes(32));
    $stmt = $pdo->prepare('UPDATE app_settings SET session_secret = ? WHERE id = 1');
    $stmt->execute([$generated]);
    return $generated;
}

function odm_ip_hash(PDO $pdo, array $config): string
{
    $ip = odm_resolve_client_ip();
    $secret = odm_get_session_secret($pdo, $config);
    return hash_hmac('sha256', $ip, $secret);
}

function odm_check_rate_limit(PDO $pdo, string $ipHash): void
{
    try {
        $stmt = $pdo->prepare('SELECT attempts, first_attempt_at, blocked_until FROM login_attempts WHERE ip_hash = ? LIMIT 1');
        $stmt->execute([$ipHash]);
        $row = $stmt->fetch();
        if (!$row) {
            return;
        }
        $now = time();
        $blockedUntil = (int) $row['blocked_until'];
        if ($blockedUntil > $now) {
            $retryAfter = max(1, $blockedUntil - $now);
            header('Retry-After: ' . $retryAfter);
            odm_json(429, [
                'error' => 'Too many authentication attempts. Please try again later.',
                'code' => 'RATE_LIMITED',
            ]);
        }
        if ($now - (int) $row['first_attempt_at'] > ODM_RATE_WINDOW_SEC) {
            $del = $pdo->prepare('DELETE FROM login_attempts WHERE ip_hash = ?');
            $del->execute([$ipHash]);
        }
    } catch (Throwable $e) {
        // Ignore if login_attempts table is unavailable on legacy imports
    }
}

function odm_record_auth_failure(PDO $pdo, string $ipHash): void
{
    try {
        $now = time();
        $stmt = $pdo->prepare('SELECT attempts, first_attempt_at FROM login_attempts WHERE ip_hash = ? LIMIT 1');
        $stmt->execute([$ipHash]);
        $row = $stmt->fetch();
        if (!$row || ($now - (int) $row['first_attempt_at']) > ODM_RATE_WINDOW_SEC) {
            $ins = $pdo->prepare(
                'INSERT INTO login_attempts (ip_hash, attempts, first_attempt_at, blocked_until)
                 VALUES (?, 1, ?, 0)
                 ON DUPLICATE KEY UPDATE attempts = 1, first_attempt_at = VALUES(first_attempt_at), blocked_until = 0'
            );
            $ins->execute([$ipHash, $now]);
            return;
        }
        $nextAttempts = ((int) $row['attempts']) + 1;
        $blockedUntil = $nextAttempts >= ODM_MAX_AUTH_FAILURES ? ($now + ODM_RATE_WINDOW_SEC) : 0;
        $upd = $pdo->prepare('UPDATE login_attempts SET attempts = ?, blocked_until = ? WHERE ip_hash = ?');
        $upd->execute([$nextAttempts, $blockedUntil, $ipHash]);
    } catch (Throwable $e) {
        // Ignore if login_attempts table is unavailable on legacy imports
    }
}

function odm_clear_auth_failures(PDO $pdo, string $ipHash): void
{
    try {
        $del = $pdo->prepare('DELETE FROM login_attempts WHERE ip_hash = ?');
        $del->execute([$ipHash]);
    } catch (Throwable $e) {
        // Ignore
    }
}

function odm_verify_admin_password(string $password, array $config, array $settings): bool
{
    $envPass = trim((string) ($config['ODM_ADMIN_PASSWORD'] ?? ''));
    if ($envPass !== '') {
        return hash_equals($envPass, $password);
    }
    $hash = (string) ($settings['admin_password_hash'] ?? '');
    if ($hash === '') {
        return false;
    }
    return password_verify($password, $hash);
}

function odm_get_active_viewer(array $config, array $settings): array
{
    $envPass = trim((string) ($config['ODM_VIEWER_PASSWORD'] ?? ''));
    $envUser = trim((string) ($config['ODM_VIEWER_USERNAME'] ?? 'viewer')) ?: 'viewer';
    if ($envPass !== '' && odm_is_valid_username($envUser)) {
        return [
            'enabled' => true,
            'username' => $envUser,
            'set_at' => null,
            'env_override' => true,
        ];
    }
    $vUser = trim((string) ($settings['viewer_username'] ?? ''));
    $vHash = (string) ($settings['viewer_password_hash'] ?? '');
    if ($vUser !== '' && $vHash !== '') {
        return [
            'enabled' => true,
            'username' => $vUser,
            'set_at' => $settings['viewer_password_set_at'] ?: null,
            'env_override' => false,
        ];
    }
    return [
        'enabled' => false,
        'username' => $vUser !== '' ? $vUser : null,
        'set_at' => null,
        'env_override' => false,
    ];
}

function odm_verify_viewer_credentials(string $username, string $password, array $config, array $settings): bool
{
    $envPass = trim((string) ($config['ODM_VIEWER_PASSWORD'] ?? ''));
    $envUser = trim((string) ($config['ODM_VIEWER_USERNAME'] ?? 'viewer')) ?: 'viewer';
    if ($envPass !== '') {
        return odm_is_valid_username($envUser) && hash_equals($envUser, $username) && hash_equals($envPass, $password);
    }
    $vUser = (string) ($settings['viewer_username'] ?? '');
    $vHash = (string) ($settings['viewer_password_hash'] ?? '');
    if ($vUser === '' || $vHash === '' || !hash_equals($vUser, $username)) {
        return false;
    }
    return password_verify($password, $vHash);
}

function odm_issue_token(PDO $pdo, array $config, string $username, string $role, int $tokenVersion): string
{
    $secret = odm_get_session_secret($pdo, $config);
    $ttlSeconds = ODM_TOKEN_TTL_SEC;
    $payload = odm_base64url_encode((string) json_encode([
        'sub' => $username,
        'role' => $role,
        'jti' => odm_uuid(),
        'ver' => $tokenVersion,
        'exp' => time() + $ttlSeconds,
    ]));
    $sig = odm_base64url_encode(hash_hmac('sha256', $payload, $secret, true));
    return $payload . '.' . $sig;
}

function odm_verify_token(PDO $pdo, array $config, string $token, array $settings): ?array
{
    $dotIdx = strpos($token, '.');
    if ($dotIdx === false || $dotIdx <= 0) {
        return null;
    }
    $payload = substr($token, 0, $dotIdx);
    $sig = substr($token, $dotIdx + 1);
    $secret = odm_get_session_secret($pdo, $config);
    $expectedSig = odm_base64url_encode(hash_hmac('sha256', $payload, $secret, true));
    if (!hash_equals($expectedSig, $sig)) {
        return null;
    }
    $json = odm_base64url_decode($payload);
    if ($json === null) {
        return null;
    }
    $parsed = json_decode($json, true);
    if (!is_array($parsed)) {
        return null;
    }
    $role = $parsed['role'] ?? 'admin';
    if ($role !== 'admin' && $role !== 'viewer') {
        return null;
    }
    $sub = $parsed['sub'] ?? null;
    if (
        !is_string($sub) ||
        $sub === '' ||
        !is_string($parsed['jti'] ?? null) ||
        !isset($parsed['ver']) ||
        !is_int($parsed['ver']) ||
        !isset($parsed['exp']) ||
        !is_int($parsed['exp']) ||
        $parsed['exp'] < time()
    ) {
        return null;
    }

    if ($role === 'admin') {
        $expectedVersion = max(1, (int) ($settings['token_version'] ?? 1));
        if ($sub !== 'admin' || $parsed['ver'] !== $expectedVersion) {
            return null;
        }
    } else {
        $viewer = odm_get_active_viewer($config, $settings);
        $expectedViewerVer = max(1, (int) ($settings['viewer_token_version'] ?? 1));
        if (!$viewer['enabled'] || $viewer['username'] !== $sub || $parsed['ver'] !== $expectedViewerVer) {
            return null;
        }
    }

    $stmt = $pdo->prepare('SELECT jti FROM revoked_tokens WHERE jti = ? LIMIT 1');
    $stmt->execute([$parsed['jti']]);
    if ($stmt->fetch()) {
        return null;
    }

    $parsed['role'] = $role;
    return $parsed;
}

function odm_require_auth(PDO $pdo, array $config): array
{
    $auth = odm_extract_auth_token();
    if ($auth === null) {
        odm_json(401, ['error' => 'Unauthorized']);
    }
    $settings = odm_get_settings($pdo);
    $claims = odm_verify_token($pdo, $config, $auth['token'], $settings);
    if ($claims === null) {
        if ($auth['source'] === 'cookie') {
            odm_clear_session_cookie();
        }
        odm_json(401, ['error' => 'Unauthorized']);
    }
    $method = strtoupper($_SERVER['REQUEST_METHOD'] ?? 'GET');
    if ($auth['source'] === 'cookie' && $method !== 'GET' && $method !== 'HEAD' && $method !== 'OPTIONS') {
        if (!odm_verify_csrf_for_cookie_mutation()) {
            odm_json(403, ['error' => 'CSRF check failed']);
        }
    }
    $claims['_source'] = $auth['source'];
    return $claims;
}

function odm_require_admin(array $claims): void
{
    if (($claims['role'] ?? '') !== 'admin') {
        odm_json(403, [
            'error' => 'Read-only access: administrator privileges required',
            'code' => 'READ_ONLY',
        ]);
    }
}

$route = odm_get_route();
$segments = $route === '' ? [] : array_values(array_filter(explode('/', $route), static fn ($s) => $s !== ''));

if ($method === 'GET' && $route === 'health') {
    try {
        $config = odm_load_config();
        $pdo = odm_get_pdo($config);
        $pdo->query('SELECT 1');
        odm_json(200, ['ok' => true, 'backend' => 'xampp-php-mysql']);
    } catch (Throwable $e) {
        odm_json(500, ['ok' => false, 'error' => 'Database connection failed']);
    }
}

try {
    $config = odm_load_config();
    $pdo = odm_get_pdo($config);
} catch (Throwable $e) {
    odm_json(500, ['error' => 'Database connection failed. Ensure MySQL is running and database.sql is imported.']);
}

$envOverride = trim((string) ($config['ODM_ADMIN_PASSWORD'] ?? '')) !== '';

// Public Auth Routes
if ($method === 'GET' && $route === 'auth/status') {
    $settings = odm_get_settings($pdo);
    $needsSetup = !$envOverride && empty($settings['admin_password_hash']);
    odm_json(200, [
        'needsSetup' => $needsSetup,
        'envOverride' => $envOverride,
        'passwordSetAt' => $settings['admin_password_set_at'] ?: null,
    ]);
}

if ($method === 'POST' && $route === 'auth/setup') {
    $ipHash = odm_ip_hash($pdo, $config);
    odm_check_rate_limit($pdo, $ipHash);

    $settings = odm_get_settings($pdo);
    if ($envOverride || !empty($settings['admin_password_hash'])) {
        odm_json(409, ['error' => 'Admin password is already configured']);
    }
    $body = odm_get_json_body();
    $password = is_string($body['password'] ?? null) ? $body['password'] : '';
    $policyErr = odm_validate_password_policy($password);
    if ($policyErr !== null) {
        odm_record_auth_failure($pdo, $ipHash);
        odm_json(400, ['error' => $policyErr]);
    }
    $now = odm_now_iso();
    $hash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
    $nextVersion = max(1, (int) ($settings['token_version'] ?? 1)) + 1;
    $stmt = $pdo->prepare('UPDATE app_settings SET admin_password_hash = ?, admin_password_set_at = ?, token_version = ? WHERE id = 1');
    $stmt->execute([$hash, $now, $nextVersion]);
    odm_clear_auth_failures($pdo, $ipHash);

    $token = odm_issue_token($pdo, $config, 'admin', 'admin', $nextVersion);
    odm_set_session_cookie($token);
    odm_add_log($pdo, 'setup', 'auth', null, 'admin', 'Admin password configured', 'admin');
    odm_json(201, [
        'token' => $token,
        'passwordSetAt' => $now,
        'user' => ['username' => 'admin', 'role' => 'admin'],
    ]);
}

if ($method === 'POST' && $route === 'auth/login') {
    $ipHash = odm_ip_hash($pdo, $config);
    odm_check_rate_limit($pdo, $ipHash);

    $settings = odm_get_settings($pdo);
    $body = odm_get_json_body();
    $username = odm_clean_text($body['username'] ?? '', 64);
    $password = is_string($body['password'] ?? null) ? $body['password'] : '';
    if ($username === 'admin' && $password !== '' && odm_verify_admin_password($password, $config, $settings)) {
        odm_clear_auth_failures($pdo, $ipHash);
        $tokenVersion = max(1, (int) ($settings['token_version'] ?? 1));
        $token = odm_issue_token($pdo, $config, 'admin', 'admin', $tokenVersion);
        odm_set_session_cookie($token);
        odm_add_log($pdo, 'login', 'auth', null, 'admin', 'Admin signed in', 'admin');
        odm_json(200, [
            'token' => $token,
            'passwordSetAt' => $settings['admin_password_set_at'] ?: null,
            'user' => ['username' => 'admin', 'role' => 'admin'],
        ]);
    }
    if ($username !== '' && $username !== 'admin' && $password !== '' && odm_verify_viewer_credentials($username, $password, $config, $settings)) {
        odm_clear_auth_failures($pdo, $ipHash);
        $viewerVer = max(1, (int) ($settings['viewer_token_version'] ?? 1));
        $token = odm_issue_token($pdo, $config, $username, 'viewer', $viewerVer);
        odm_set_session_cookie($token);
        odm_add_log($pdo, 'login', 'auth', null, $username, 'Viewer signed in (read-only)', $username);
        odm_json(200, [
            'token' => $token,
            'passwordSetAt' => null,
            'user' => ['username' => $username, 'role' => 'viewer'],
        ]);
    }
    odm_record_auth_failure($pdo, $ipHash);
    odm_json(401, ['error' => 'Invalid username or password']);
}

if ($method === 'POST' && $route === 'auth/logout') {
    $auth = odm_extract_auth_token();
    if ($auth !== null) {
        if ($auth['source'] === 'cookie' && !odm_verify_csrf_for_cookie_mutation()) {
            odm_json(403, ['error' => 'CSRF check failed']);
        }
        $settings = odm_get_settings($pdo);
        $claims = odm_verify_token($pdo, $config, $auth['token'], $settings);
        if ($claims !== null) {
            $stmt = $pdo->prepare('INSERT IGNORE INTO revoked_tokens (jti, expires_at) VALUES (?, ?)');
            $stmt->execute([$claims['jti'], $claims['exp']]);
            $cleanup = $pdo->prepare('DELETE FROM revoked_tokens WHERE expires_at < ?');
            $cleanup->execute([time()]);
        }
    }
    odm_clear_session_cookie();
    odm_json(200, ['ok' => true]);
}

// Protected Routes
$authClaims = odm_require_auth($pdo, $config);

// Read-only defense-in-depth guard: viewers can only issue GET requests
if ($method !== 'GET' && $method !== 'HEAD') {
    odm_require_admin($authClaims);
}

if ($method === 'GET' && $route === 'auth/me') {
    if (($authClaims['_source'] ?? '') === 'cookie' && (((int) ($authClaims['exp'] ?? 0)) - time()) < (int) (ODM_TOKEN_TTL_SEC / 2)) {
        $settings = odm_get_settings($pdo);
        $ver = $authClaims['role'] === 'admin'
            ? max(1, (int) ($settings['token_version'] ?? 1))
            : max(1, (int) ($settings['viewer_token_version'] ?? 1));
        $fresh = odm_issue_token($pdo, $config, (string) $authClaims['sub'], (string) $authClaims['role'], $ver);
        odm_set_session_cookie($fresh);
    }
    odm_json(200, [
        'username' => (string) $authClaims['sub'],
        'role' => (string) $authClaims['role'],
    ]);
}

// Settings
if ($method === 'GET' && $route === 'settings') {
    $settings = odm_get_settings($pdo);
    $viewer = odm_get_active_viewer($config, $settings);
    $isAdmin = ($authClaims['role'] ?? '') === 'admin';
    odm_json(200, [
        'role' => (string) $authClaims['role'],
        'username' => (string) $authClaims['sub'],
        'admin_password_set_at' => $settings['admin_password_set_at'] ?: null,
        'envOverride' => $envOverride,
        'viewer' => $isAdmin ? [
            'enabled' => $viewer['enabled'],
            'username' => $viewer['username'],
            'password_set_at' => $viewer['set_at'],
            'envOverride' => $viewer['env_override'],
        ] : null,
    ]);
}

if ($method === 'PUT' && $route === 'settings/password') {
    odm_require_admin($authClaims);
    if ($envOverride) {
        odm_json(400, [
            'error' => 'Admin password is managed by server environment configuration',
            'code' => 'ENV_MANAGED',
        ]);
    }
    $ipHash = odm_ip_hash($pdo, $config);
    odm_check_rate_limit($pdo, $ipHash);

    $settings = odm_get_settings($pdo);
    $body = odm_get_json_body();
    $currentPassword = is_string($body['currentPassword'] ?? null) ? $body['currentPassword'] : '';
    $newPassword = is_string($body['newPassword'] ?? null) ? $body['newPassword'] : '';
    if (!odm_verify_admin_password($currentPassword, $config, $settings)) {
        odm_record_auth_failure($pdo, $ipHash);
        odm_json(400, [
            'error' => 'Current password is incorrect',
            'code' => 'WRONG_PASSWORD',
        ]);
    }
    $policyErr = odm_validate_password_policy($newPassword);
    if ($policyErr !== null) {
        odm_json(400, ['error' => $policyErr]);
    }
    odm_clear_auth_failures($pdo, $ipHash);

    $now = odm_now_iso();
    $hash = password_hash($newPassword, PASSWORD_BCRYPT, ['cost' => 12]);
    $nextVersion = max(1, (int) ($settings['token_version'] ?? 1)) + 1;
    $stmt = $pdo->prepare('UPDATE app_settings SET admin_password_hash = ?, admin_password_set_at = ?, token_version = ? WHERE id = 1');
    $stmt->execute([$hash, $now, $nextVersion]);

    $token = odm_issue_token($pdo, $config, 'admin', 'admin', $nextVersion);
    odm_set_session_cookie($token);
    odm_add_log($pdo, 'update', 'settings', null, 'Admin password', 'Password updated');
    odm_json(200, [
        'admin_password_set_at' => $now,
        'token' => $token,
        'user' => ['username' => 'admin', 'role' => 'admin'],
    ]);
}

if ($method === 'PUT' && $route === 'settings/viewer') {
    odm_require_admin($authClaims);
    $settings = odm_get_settings($pdo);
    $viewerEnv = trim((string) ($config['ODM_VIEWER_PASSWORD'] ?? '')) !== '';
    if ($viewerEnv) {
        odm_json(400, [
            'error' => 'Viewer account is managed by server environment configuration',
            'code' => 'ENV_MANAGED',
        ]);
    }
    $body = odm_get_json_body();
    $username = odm_clean_text($body['username'] ?? '', 32);
    $password = is_string($body['password'] ?? null) ? $body['password'] : '';
    if (!odm_is_valid_username($username)) {
        odm_json(400, [
            'error' => 'Username must be 2-32 characters (letters, numbers, ., _, -) and cannot be admin',
            'code' => 'INVALID_USERNAME',
        ]);
    }
    $alreadyExists = !empty($settings['viewer_username']) && !empty($settings['viewer_password_hash']);
    if (!$alreadyExists && $password === '') {
        odm_json(400, ['error' => 'Password must be at least 8 characters']);
    }
    $nextHash = (string) ($settings['viewer_password_hash'] ?? '');
    $nextSetAt = $settings['viewer_password_set_at'] ?: null;
    if ($password !== '') {
        $policyErr = odm_validate_password_policy($password);
        if ($policyErr !== null) {
            odm_json(400, ['error' => $policyErr]);
        }
        $nextHash = password_hash($password, PASSWORD_BCRYPT, ['cost' => 12]);
        $nextSetAt = odm_now_iso();
    }
    $nextViewerVer = max(1, (int) ($settings['viewer_token_version'] ?? 1)) + 1;
    $stmt = $pdo->prepare('UPDATE app_settings SET viewer_username = ?, viewer_password_hash = ?, viewer_password_set_at = ?, viewer_token_version = ? WHERE id = 1');
    $stmt->execute([$username, $nextHash, $nextSetAt, $nextViewerVer]);

    odm_add_log(
        $pdo,
        $alreadyExists ? 'update' : 'create',
        'settings',
        $username,
        'Viewer (' . $username . ')',
        $password !== '' ? 'Read-only account credentials saved' : 'Read-only username updated'
    );
    odm_json(200, [
        'enabled' => true,
        'username' => $username,
        'password_set_at' => $nextSetAt,
        'envOverride' => false,
    ]);
}

if ($method === 'DELETE' && $route === 'settings/viewer') {
    odm_require_admin($authClaims);
    $settings = odm_get_settings($pdo);
    $viewerEnv = trim((string) ($config['ODM_VIEWER_PASSWORD'] ?? '')) !== '';
    if ($viewerEnv) {
        odm_json(400, [
            'error' => 'Viewer account is managed by server environment configuration',
            'code' => 'ENV_MANAGED',
        ]);
    }
    $prevUsername = (string) ($settings['viewer_username'] ?: 'viewer');
    $nextViewerVer = max(1, (int) ($settings['viewer_token_version'] ?? 1)) + 1;
    $stmt = $pdo->prepare('UPDATE app_settings SET viewer_username = NULL, viewer_password_hash = NULL, viewer_password_set_at = NULL, viewer_token_version = ? WHERE id = 1');
    $stmt->execute([$nextViewerVer]);

    odm_add_log($pdo, 'delete', 'settings', $prevUsername, 'Viewer (' . $prevUsername . ')', 'Read-only account disabled');
    odm_json(200, [
        'enabled' => false,
        'username' => null,
        'password_set_at' => null,
        'envOverride' => false,
    ]);
}

if ($method === 'GET' && $route === 'settings/signatures') {
    odm_json(200, odm_get_signatures($pdo));
}

if ($method === 'PUT' && $route === 'settings/signatures') {
    odm_require_admin($authClaims);
    $body = odm_get_json_body();
    $key = $body['key'] ?? null;
    if (!odm_is_valid_signature_key($key)) {
        odm_json(400, ['error' => 'Invalid signature direction key']);
    }
    $parsed = odm_parse_signature_image_data($body['image_data'] ?? null);
    if (!$parsed['ok']) {
        odm_json(400, ['error' => $parsed['error']]);
    }
    odm_ensure_signatures_table($pdo);
    $now = odm_now_iso();
    $stmt = $pdo->prepare(
        'INSERT INTO app_signatures (direction_key, image_data, updated_at) VALUES (?, ?, ?) ' .
        'ON DUPLICATE KEY UPDATE image_data = VALUES(image_data), updated_at = VALUES(updated_at)'
    );
    $stmt->execute([$key, $parsed['value'], $now]);
    odm_add_log($pdo, 'update', 'settings', (string) $key, 'Signature (' . $key . ')', $parsed['value'] !== null ? 'Signature uploaded' : 'Signature removed');
    odm_json(200, odm_get_signatures($pdo));
}

if ($method === 'GET' && $route === 'settings/header') {
    odm_json(200, odm_get_header($pdo));
}

if ($method === 'PUT' && $route === 'settings/header') {
    odm_require_admin($authClaims);
    $body = odm_get_json_body();
    if (array_key_exists('enabled', $body) && !is_bool($body['enabled'])) {
        odm_json(400, ['error' => 'enabled must be a boolean']);
    }
    $enabled = ($body['enabled'] ?? false) === true;
    $parsedImg = odm_parse_header_image_data($body['image_data'] ?? null);
    if (!$parsedImg['ok']) {
        odm_json(400, ['error' => $parsedImg['error']]);
    }
    $parsedFooterImg = odm_parse_header_image_data($body['footer_image_data'] ?? null);
    if (!$parsedFooterImg['ok']) {
        odm_json(400, ['error' => $parsedFooterImg['error']]);
    }
    $sourceName = odm_clean_optional_text($body['source_name'] ?? null, 120);
    $footerSourceName = odm_clean_optional_text($body['footer_source_name'] ?? null, 120);
    $hasHeader = $parsedImg['value'] !== null;
    $hasFooter = $parsedFooterImg['value'] !== null;
    $effectiveEnabled = $enabled && ($hasHeader || $hasFooter);
    odm_ensure_header_table($pdo);
    $now = odm_now_iso();
    $stmt = $pdo->prepare(
        'INSERT INTO app_header (id, enabled, image_data, footer_image_data, source_name, footer_source_name, updated_at) VALUES (1, ?, ?, ?, ?, ?, ?) ' .
        'ON DUPLICATE KEY UPDATE enabled = VALUES(enabled), image_data = VALUES(image_data), footer_image_data = VALUES(footer_image_data), source_name = VALUES(source_name), footer_source_name = VALUES(footer_source_name), updated_at = VALUES(updated_at)'
    );
    $stmt->execute([
        $effectiveEnabled ? 1 : 0,
        ($effectiveEnabled && $hasHeader) ? $parsedImg['value'] : null,
        ($effectiveEnabled && $hasFooter) ? $parsedFooterImg['value'] : null,
        ($effectiveEnabled && $hasHeader) ? $sourceName : null,
        ($effectiveEnabled && $hasFooter) ? $footerSourceName : null,
        $now,
    ]);
    $labels = array_values(array_filter([$sourceName, $footerSourceName]));
    odm_add_log(
        $pdo,
        'update',
        'settings',
        'header',
        'Mission Order Header & Footer',
        $effectiveEnabled ? ('Custom branding saved (' . (count($labels) > 0 ? implode(', ', $labels) : 'image') . ')') : 'Reset to default header'
    );
    odm_json(200, odm_get_header($pdo));
}

// Logs
if ($route === 'logs') {
    odm_require_admin($authClaims);
    odm_ensure_logs_table($pdo);
    if ($method === 'GET') {
        $entityFilter = is_string($_GET['entity'] ?? null) ? trim($_GET['entity']) : 'all';
        $actionFilter = is_string($_GET['action'] ?? null) ? trim($_GET['action']) : 'all';
        $limit = isset($_GET['limit']) && is_numeric($_GET['limit']) ? (int) $_GET['limit'] : 200;
        $limit = max(1, min(500, $limit));

        $where = [];
        $params = [];
        if ($entityFilter !== '' && $entityFilter !== 'all') {
            $where[] = 'entity = ?';
            $params[] = $entityFilter;
        }
        if ($actionFilter !== '' && $actionFilter !== 'all') {
            $where[] = 'action = ?';
            $params[] = $actionFilter;
        }
        $sql = 'SELECT id, action, entity, entity_id, target_label, details, actor, created_at FROM audit_logs';
        if (count($where) > 0) {
            $sql .= ' WHERE ' . implode(' AND ', $where);
        }
        $sql .= ' ORDER BY created_at DESC LIMIT ' . $limit;
        $stmt = $pdo->prepare($sql);
        $stmt->execute($params);
        odm_json(200, $stmt->fetchAll());
    }
    if ($method === 'DELETE') {
        $pdo->exec('DELETE FROM audit_logs');
        odm_json(200, ['ok' => true]);
    }
}

// Employees
if (($segments[0] ?? '') === 'employees') {
    $count = count($segments);

    if ($count === 1 && $method === 'GET') {
        $stmt = $pdo->query('SELECT * FROM employees ORDER BY last_name ASC, first_name ASC');
        $rows = $stmt->fetchAll();
        $result = array_map('odm_format_employee', $rows);
        odm_json(200, $result);
    }

    if ($count === 1 && $method === 'POST') {
        $body = odm_get_json_body();
        $firstName = odm_clean_text($body['first_name'] ?? '');
        $lastName = odm_clean_text($body['last_name'] ?? '');
        $position = odm_clean_text($body['position'] ?? '');
        if ($firstName === '' || $lastName === '' || $position === '') {
            odm_json(400, ['error' => 'First name, last name, and position are required']);
        }
        $entryDate = odm_clean_optional_text($body['entry_date'] ?? null, 10);
        if ($entryDate !== null && !odm_is_valid_date($entryDate)) {
            odm_json(400, ['error' => 'Invalid entry date']);
        }
        $congeDays = odm_parse_non_negative_days($body['conge_days'] ?? null, 0.0);
        $recupDays = odm_parse_non_negative_days($body['recuperation_days'] ?? null, 0.0);
        if ($congeDays === null || $recupDays === null) {
            odm_json(400, ['error' => 'Leave balances must be non-negative numbers']);
        }
        $activeLeaveParsed = odm_parse_active_leave($body['active_leave'] ?? null);
        if (!$activeLeaveParsed['ok']) {
            odm_json(400, ['error' => $activeLeaveParsed['error']]);
        }
        $departureParsed = odm_parse_departure($body['departure'] ?? null);
        if (!$departureParsed['ok']) {
            odm_json(400, ['error' => $departureParsed['error']]);
        }

        $activeLeaveVal = $departureParsed['value'] ? null : $activeLeaveParsed['value'];
        $id = odm_uuid();
        $createdAt = odm_now_iso();

        $stmt = $pdo->prepare(
            'INSERT INTO employees (id, first_name, last_name, position, entry_date, conge_days, recuperation_days, active_leave, leave_history, departure, created_at)
             VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
        );
        $stmt->execute([
            $id,
            $firstName,
            $lastName,
            $position,
            $entryDate,
            $congeDays,
            $recupDays,
            $activeLeaveVal !== null ? json_encode($activeLeaveVal, JSON_UNESCAPED_UNICODE) : null,
            '[]',
            $departureParsed['value'] !== null ? json_encode($departureParsed['value'], JSON_UNESCAPED_UNICODE) : null,
            $createdAt,
        ]);

        odm_add_log($pdo, 'create', 'employee', $id, $firstName . ' ' . $lastName, $position);
        odm_json(201, [
            'id' => $id,
            'first_name' => $firstName,
            'last_name' => $lastName,
            'position' => $position,
            'entry_date' => $entryDate,
            'conge_days' => $congeDays,
            'recuperation_days' => $recupDays,
            'active_leave' => $activeLeaveVal,
            'leave_history' => [],
            'departure' => $departureParsed['value'],
            'created_at' => $createdAt,
        ]);
    }

    if ($count === 2 && $method === 'PUT') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $body = odm_get_json_body();
        $firstName = odm_clean_text($body['first_name'] ?? '');
        $lastName = odm_clean_text($body['last_name'] ?? '');
        $position = odm_clean_text($body['position'] ?? '');
        if ($firstName === '' || $lastName === '' || $position === '') {
            odm_json(400, ['error' => 'First name, last name, and position are required']);
        }

        $stmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            odm_json(404, ['error' => 'Employee not found']);
        }
        $existing = odm_format_employee($row);

        $nextEntryDate = $existing['entry_date'];
        if (array_key_exists('entry_date', $body)) {
            $parsedEntryDate = odm_clean_optional_text($body['entry_date'], 10);
            if ($parsedEntryDate !== null && !odm_is_valid_date($parsedEntryDate)) {
                odm_json(400, ['error' => 'Invalid entry date']);
            }
            $nextEntryDate = $parsedEntryDate;
        }

        $congeDays = array_key_exists('conge_days', $body)
            ? odm_parse_non_negative_days($body['conge_days'], $existing['conge_days'])
            : $existing['conge_days'];
        $recupDays = array_key_exists('recuperation_days', $body)
            ? odm_parse_non_negative_days($body['recuperation_days'], $existing['recuperation_days'])
            : $existing['recuperation_days'];
        if ($congeDays === null || $recupDays === null) {
            odm_json(400, ['error' => 'Leave balances must be non-negative numbers']);
        }

        $nextActiveLeave = $existing['active_leave'];
        if (array_key_exists('active_leave', $body)) {
            $parsedLeave = odm_parse_active_leave($body['active_leave']);
            if (!$parsedLeave['ok']) {
                odm_json(400, ['error' => $parsedLeave['error']]);
            }
            $nextActiveLeave = $parsedLeave['value'];
        }

        $nextDeparture = $existing['departure'];
        if (array_key_exists('departure', $body)) {
            $parsedDeparture = odm_parse_departure($body['departure']);
            if (!$parsedDeparture['ok']) {
                odm_json(400, ['error' => $parsedDeparture['error']]);
            }
            if ($parsedDeparture['value'] !== null) {
                $nextDeparture = $parsedDeparture['value'];
                if (!empty($existing['departure']['recorded_at'])) {
                    $nextDeparture['recorded_at'] = $existing['departure']['recorded_at'];
                }
            } else {
                $nextDeparture = null;
            }
        }

        if ($nextDeparture !== null) {
            $nextActiveLeave = null;
        }

        $upd = $pdo->prepare(
            'UPDATE employees SET first_name = ?, last_name = ?, position = ?, entry_date = ?, conge_days = ?, recuperation_days = ?, active_leave = ?, departure = ? WHERE id = ?'
        );
        $upd->execute([
            $firstName,
            $lastName,
            $position,
            $nextEntryDate,
            $congeDays,
            $recupDays,
            $nextActiveLeave !== null ? json_encode($nextActiveLeave, JSON_UNESCAPED_UNICODE) : null,
            $nextDeparture !== null ? json_encode($nextDeparture, JSON_UNESCAPED_UNICODE) : null,
            $id,
        ]);

        $empDetail = $nextDeparture !== null
            ? 'Departure recorded (' . $nextDeparture['date'] . ')'
            : ($nextActiveLeave !== null
                ? $nextActiveLeave['type'] . ' (' . $nextActiveLeave['start_date'] . ' -> ' . $nextActiveLeave['end_date'] . ')'
                : $position);
        odm_add_log($pdo, 'update', 'employee', $id, $firstName . ' ' . $lastName, $empDetail);

        odm_json(200, [
            'id' => $existing['id'],
            'first_name' => $firstName,
            'last_name' => $lastName,
            'position' => $position,
            'entry_date' => $nextEntryDate,
            'conge_days' => $congeDays,
            'recuperation_days' => $recupDays,
            'active_leave' => $nextActiveLeave,
            'leave_history' => $existing['leave_history'],
            'departure' => $nextDeparture,
            'created_at' => $existing['created_at'],
        ]);
    }

    if ($count === 4 && $segments[2] === 'leave' && $segments[3] === 'complete' && $method === 'POST') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $stmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            odm_json(404, ['error' => 'Employee not found']);
        }
        $existing = odm_format_employee($row);
        if ($existing['active_leave'] === null) {
            odm_json(400, ['error' => 'Employee has no active leave to complete']);
        }

        $leave = $existing['active_leave'];
        $nextConge = $leave['type'] === 'conge'
            ? max(0.0, odm_round_days($existing['conge_days'] - (float) $leave['days']))
            : $existing['conge_days'];
        $nextRecup = $leave['type'] === 'recuperation'
            ? max(0.0, odm_round_days($existing['recuperation_days'] - (float) $leave['days']))
            : $existing['recuperation_days'];

        $historyEntry = [
            'id' => odm_uuid(),
            'type' => $leave['type'],
            'days' => $leave['days'],
            'start_date' => $leave['start_date'],
            'end_date' => $leave['end_date'],
            'address' => $leave['address'] ?? null,
            'interim' => $leave['interim'] ?? null,
            'notes' => $leave['notes'],
            'completed_at' => odm_now_iso(),
        ];

        $nextHistory = array_merge([$historyEntry], $existing['leave_history']);

        $upd = $pdo->prepare(
            'UPDATE employees SET conge_days = ?, recuperation_days = ?, active_leave = NULL, leave_history = ? WHERE id = ?'
        );
        $upd->execute([
            $nextConge,
            $nextRecup,
            json_encode(array_values($nextHistory), JSON_UNESCAPED_UNICODE),
            $id,
        ]);

        odm_add_log($pdo, 'complete', 'employee', $id, $existing['first_name'] . ' ' . $existing['last_name'], $leave['type'] . ' (' . $leave['days'] . 'd)');
        odm_json(200, array_merge($existing, [
            'conge_days' => $nextConge,
            'recuperation_days' => $nextRecup,
            'active_leave' => null,
            'leave_history' => array_values($nextHistory),
        ]));
    }

    if ($count === 4 && $segments[2] === 'leave' && $segments[3] === 'cancel' && $method === 'POST') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $stmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            odm_json(404, ['error' => 'Employee not found']);
        }
        $existing = odm_format_employee($row);
        $prevType = $existing['active_leave']['type'] ?? 'leave';

        $upd = $pdo->prepare('UPDATE employees SET active_leave = NULL WHERE id = ?');
        $upd->execute([$id]);

        odm_add_log($pdo, 'cancel', 'employee', $id, $existing['first_name'] . ' ' . $existing['last_name'], 'Cancelled ' . $prevType);
        odm_json(200, array_merge($existing, [
            'active_leave' => null,
        ]));
    }

    if ($count === 5 && $segments[2] === 'leave' && $segments[3] === 'history' && $method === 'DELETE') {
        $id = $segments[1];
        $entryId = $segments[4];
        if (!odm_is_valid_id($id) || !odm_is_valid_id($entryId)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $stmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $stmt->execute([$id]);
        $row = $stmt->fetch();
        if (!$row) {
            odm_json(404, ['error' => 'Employee not found']);
        }
        $existing = odm_format_employee($row);

        $nextHistory = array_values(array_filter(
            $existing['leave_history'],
            static fn ($h) => ($h['id'] ?? '') !== $entryId
        ));
        if (count($nextHistory) === count($existing['leave_history'])) {
            odm_json(404, ['error' => 'Leave history entry not found']);
        }

        $upd = $pdo->prepare('UPDATE employees SET leave_history = ? WHERE id = ?');
        $upd->execute([json_encode($nextHistory, JSON_UNESCAPED_UNICODE), $id]);

        odm_add_log($pdo, 'delete', 'employee', $id, $existing['first_name'] . ' ' . $existing['last_name'], 'Leave history entry deleted');
        odm_json(200, array_merge($existing, [
            'leave_history' => $nextHistory,
        ]));
    }

    if ($count === 2 && $method === 'DELETE') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $inUseStmt = $pdo->prepare('SELECT 1 FROM mission_orders WHERE employee_id = ? LIMIT 1');
        $inUseStmt->execute([$id]);
        if ($inUseStmt->fetch()) {
            odm_json(409, ['error' => 'Employee is referenced by existing mission orders']);
        }
        $selEmp = $pdo->prepare('SELECT first_name, last_name, position FROM employees WHERE id = ? LIMIT 1');
        $selEmp->execute([$id]);
        $empRow = $selEmp->fetch();
        if (!$empRow) {
            odm_json(404, ['error' => 'Employee not found']);
        }
        $del = $pdo->prepare('DELETE FROM employees WHERE id = ?');
        $del->execute([$id]);
        odm_add_log($pdo, 'delete', 'employee', $id, $empRow['first_name'] . ' ' . $empRow['last_name'], (string) $empRow['position']);
        odm_json(200, ['ok' => true]);
    }
}

// Vehicles
if (($segments[0] ?? '') === 'vehicles') {
    $count = count($segments);

    if ($count === 1 && $method === 'GET') {
        $stmt = $pdo->query('SELECT * FROM vehicles ORDER BY model ASC');
        $rows = $stmt->fetchAll();
        odm_json(200, array_map('odm_format_vehicle', $rows));
    }

    if ($count === 1 && $method === 'POST') {
        $body = odm_get_json_body();
        $model = odm_clean_text($body['model'] ?? '');
        $plate = odm_clean_text($body['registration_plate'] ?? '', 64);
        if ($model === '' || $plate === '') {
            odm_json(400, ['error' => 'Vehicle model and registration plate are required']);
        }
        $id = odm_uuid();
        $createdAt = odm_now_iso();
        $stmt = $pdo->prepare('INSERT INTO vehicles (id, model, registration_plate, created_at) VALUES (?, ?, ?, ?)');
        $stmt->execute([$id, $model, $plate, $createdAt]);
        odm_add_log($pdo, 'create', 'vehicle', $id, $model . ' (' . $plate . ')', null);
        odm_json(201, [
            'id' => $id,
            'model' => $model,
            'registration_plate' => $plate,
            'created_at' => $createdAt,
        ]);
    }

    if ($count === 2 && $method === 'PUT') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $body = odm_get_json_body();
        $model = odm_clean_text($body['model'] ?? '');
        $plate = odm_clean_text($body['registration_plate'] ?? '', 64);
        if ($model === '' || $plate === '') {
            odm_json(400, ['error' => 'Vehicle model and registration plate are required']);
        }
        $check = $pdo->prepare('SELECT * FROM vehicles WHERE id = ? LIMIT 1');
        $check->execute([$id]);
        $existing = $check->fetch();
        if (!$existing) {
            odm_json(404, ['error' => 'Vehicle not found']);
        }
        $upd = $pdo->prepare('UPDATE vehicles SET model = ?, registration_plate = ? WHERE id = ?');
        $upd->execute([$model, $plate, $id]);
        odm_add_log($pdo, 'update', 'vehicle', $id, $model . ' (' . $plate . ')', null);
        odm_json(200, [
            'id' => (string) $existing['id'],
            'model' => $model,
            'registration_plate' => $plate,
            'created_at' => (string) $existing['created_at'],
        ]);
    }

    if ($count === 2 && $method === 'DELETE') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $inUseStmt = $pdo->prepare('SELECT 1 FROM mission_orders WHERE vehicle_id = ? LIMIT 1');
        $inUseStmt->execute([$id]);
        if ($inUseStmt->fetch()) {
            odm_json(409, ['error' => 'Vehicle is referenced by existing mission orders']);
        }
        $selVeh = $pdo->prepare('SELECT model, registration_plate FROM vehicles WHERE id = ? LIMIT 1');
        $selVeh->execute([$id]);
        $vehRow = $selVeh->fetch();
        if (!$vehRow) {
            odm_json(404, ['error' => 'Vehicle not found']);
        }
        $del = $pdo->prepare('DELETE FROM vehicles WHERE id = ?');
        $del->execute([$id]);
        odm_add_log($pdo, 'delete', 'vehicle', $id, $vehRow['model'] . ' (' . $vehRow['registration_plate'] . ')', null);
        odm_json(200, ['ok' => true]);
    }
}

// Projects
if (($segments[0] ?? '') === 'projects') {
    $count = count($segments);

    if ($count === 1 && $method === 'GET') {
        $stmt = $pdo->query(
            'SELECT p.id, p.name, p.description, p.created_at, COUNT(mo.id) AS mission_count
             FROM projects p
             LEFT JOIN mission_orders mo ON mo.project_id = p.id
             GROUP BY p.id, p.name, p.description, p.created_at
             ORDER BY p.name ASC'
        );
        $rows = $stmt->fetchAll();
        odm_json(200, array_map('odm_format_project', $rows));
    }

    if ($count === 1 && $method === 'POST') {
        $body = odm_get_json_body();
        $name = odm_clean_text($body['name'] ?? '');
        $description = odm_clean_optional_text($body['description'] ?? null);
        if ($name === '') {
            odm_json(400, ['error' => 'Project name is required']);
        }
        $id = odm_uuid();
        $createdAt = odm_now_iso();
        $stmt = $pdo->prepare('INSERT INTO projects (id, name, description, created_at) VALUES (?, ?, ?, ?)');
        $stmt->execute([$id, $name, $description, $createdAt]);
        odm_add_log($pdo, 'create', 'project', $id, $name, $description);
        odm_json(201, [
            'id' => $id,
            'name' => $name,
            'description' => $description,
            'created_at' => $createdAt,
            'mission_count' => 0,
        ]);
    }

    if ($count === 2 && $method === 'PUT') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $body = odm_get_json_body();
        $name = odm_clean_text($body['name'] ?? '');
        $description = odm_clean_optional_text($body['description'] ?? null);
        if ($name === '') {
            odm_json(400, ['error' => 'Project name is required']);
        }
        $check = $pdo->prepare('SELECT * FROM projects WHERE id = ? LIMIT 1');
        $check->execute([$id]);
        $existing = $check->fetch();
        if (!$existing) {
            odm_json(404, ['error' => 'Project not found']);
        }
        $upd = $pdo->prepare('UPDATE projects SET name = ?, description = ? WHERE id = ?');
        $upd->execute([$name, $description, $id]);

        $cntStmt = $pdo->prepare('SELECT COUNT(*) AS cnt FROM mission_orders WHERE project_id = ?');
        $cntStmt->execute([$id]);
        $cntRow = $cntStmt->fetch();

        odm_add_log($pdo, 'update', 'project', $id, $name, $description);
        odm_json(200, [
            'id' => (string) $existing['id'],
            'name' => $name,
            'description' => $description,
            'created_at' => (string) $existing['created_at'],
            'mission_count' => (int) ($cntRow['cnt'] ?? 0),
        ]);
    }

    if ($count === 2 && $method === 'DELETE') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $check = $pdo->prepare('SELECT id, name, description FROM projects WHERE id = ? LIMIT 1');
        $check->execute([$id]);
        $projRow = $check->fetch();
        if (!$projRow) {
            odm_json(404, ['error' => 'Project not found']);
        }
        $pdo->beginTransaction();
        try {
            $clearOrders = $pdo->prepare('UPDATE mission_orders SET project_id = NULL WHERE project_id = ?');
            $clearOrders->execute([$id]);
            $del = $pdo->prepare('DELETE FROM projects WHERE id = ?');
            $del->execute([$id]);
            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            odm_json(500, ['error' => 'Failed to delete project']);
        }
        odm_add_log($pdo, 'delete', 'project', $id, (string) $projRow['name'], $projRow['description'] !== null ? (string) $projRow['description'] : null);
        odm_json(200, ['ok' => true]);
    }
}

// Mission Orders
if (($segments[0] ?? '') === 'mission-orders') {
    odm_ensure_mission_order_columns($pdo);
    $count = count($segments);

    if ($count === 1 && $method === 'GET') {
        $orderByCol = ($_GET['orderBy'] ?? '') === 'start_date' ? 'start_date' : 'created_at';
        $stmt = $pdo->query("SELECT * FROM mission_orders ORDER BY {$orderByCol} DESC, created_at DESC");
        $orderRows = $stmt->fetchAll();

        $empRows = $pdo->query('SELECT * FROM employees')->fetchAll();
        $empMap = [];
        foreach ($empRows as $r) {
            $empMap[$r['id']] = odm_format_employee($r);
        }

        $vehRows = $pdo->query('SELECT * FROM vehicles')->fetchAll();
        $vehMap = [];
        foreach ($vehRows as $r) {
            $vehMap[$r['id']] = odm_format_vehicle($r);
        }

        $projRows = $pdo->query('SELECT id, name, description, created_at FROM projects')->fetchAll();
        $projMap = [];
        foreach ($projRows as $r) {
            $projMap[$r['id']] = [
                'id' => (string) $r['id'],
                'name' => (string) $r['name'],
                'description' => $r['description'] !== null && $r['description'] !== '' ? (string) $r['description'] : null,
                'created_at' => (string) $r['created_at'],
            ];
        }

        $hydrated = [];
        foreach ($orderRows as $r) {
            $base = odm_format_mission_order_base($r);
            $base['employee'] = $empMap[$base['employee_id']] ?? null;
            $base['vehicle'] = $base['vehicle_id'] !== null ? ($vehMap[$base['vehicle_id']] ?? null) : null;
            $base['project'] = $base['project_id'] !== null ? ($projMap[$base['project_id']] ?? null) : null;
            $hydrated[] = $base;
        }
        odm_json(200, $hydrated);
    }

    if ($count === 1 && $method === 'POST') {
        $body = odm_get_json_body();
        $employeeId = odm_clean_text($body['employee_id'] ?? '', 64);
        $rawTransportType = $body['transport_type'] ?? 'vehicle';
        $transportType = odm_is_valid_transport_type($rawTransportType) ? $rawTransportType : null;
        $rawVehicleId = odm_clean_optional_text($body['vehicle_id'] ?? null, 64);
        $vehicleId = $transportType === 'vehicle' ? $rawVehicleId : null;
        $transportCustom = $transportType === 'other' ? odm_clean_optional_text($body['transport_custom'] ?? null, 160) : null;
        $projectId = odm_clean_optional_text($body['project_id'] ?? null, 64);
        $destination = odm_clean_text($body['destination'] ?? '', 200);
        $startDate = odm_clean_text($body['start_date'] ?? '', 10);
        $endDate = odm_clean_text($body['end_date'] ?? '', 10);
        $status = $body['status'] ?? 'issued';
        $authorizedBy = $body['authorized_by'] ?? null;
        $selfDriveParsed = odm_parse_self_drive($body['self_drive'] ?? null, true);
        $notes = odm_clean_optional_text($body['notes'] ?? null);

        if (
            !odm_is_valid_id($employeeId) ||
            $transportType === null ||
            ($transportType === 'vehicle' && ($vehicleId === null || !odm_is_valid_id($vehicleId))) ||
            ($transportType === 'other' && $transportCustom === null) ||
            ($projectId !== null && !odm_is_valid_id($projectId)) ||
            $destination === '' ||
            !odm_is_valid_date($startDate) ||
            !odm_is_valid_date($endDate) ||
            $endDate < $startDate ||
            !odm_is_valid_status($status) ||
            !odm_is_valid_authorized_by($authorizedBy) ||
            !$selfDriveParsed['ok']
        ) {
            odm_json(400, ['error' => 'Invalid mission order payload']);
        }

        $empStmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $empStmt->execute([$employeeId]);
        $empRow = $empStmt->fetch();
        if (!$empRow) {
            odm_json(400, ['error' => 'Invalid employee']);
        }
        $emp = odm_format_employee($empRow);
        if ($emp['departure'] !== null) {
            odm_json(400, ['error' => 'Cannot create a mission order for an employee who has left the company']);
        }

        if ($transportType === 'vehicle') {
            $vehStmt = $pdo->prepare('SELECT id FROM vehicles WHERE id = ? LIMIT 1');
            $vehStmt->execute([$vehicleId]);
            if (!$vehStmt->fetch()) {
                odm_json(400, ['error' => 'Invalid vehicle']);
            }
        }

        if ($projectId !== null) {
            $projStmt = $pdo->prepare('SELECT id FROM projects WHERE id = ? LIMIT 1');
            $projStmt->execute([$projectId]);
            if (!$projStmt->fetch()) {
                odm_json(400, ['error' => 'Invalid project']);
            }
        }

        $yearStr = (new DateTimeImmutable('now', new DateTimeZone('UTC')))->format('Y');
        $id = odm_uuid();
        $createdAt = odm_now_iso();
        $normAuthBy = odm_normalize_authorized_by($authorizedBy);

        $pdo->beginTransaction();
        try {
            $initSeq = $pdo->prepare('INSERT IGNORE INTO order_sequences (year_key, last_seq) VALUES (?, 0)');
            $initSeq->execute([$yearStr]);

            $lockSeq = $pdo->prepare('SELECT last_seq FROM order_sequences WHERE year_key = ? FOR UPDATE');
            $lockSeq->execute([$yearStr]);
            $seqRow = $lockSeq->fetch();
            $nextSeq = ((int) ($seqRow['last_seq'] ?? 0)) + 1;

            $updSeq = $pdo->prepare('UPDATE order_sequences SET last_seq = ? WHERE year_key = ?');
            $updSeq->execute([$nextSeq, $yearStr]);

            $orderNumber = sprintf('Ref N°/%03d/DAF/OPTISERVE/%s', $nextSeq, $yearStr);

            $ins = $pdo->prepare(
                'INSERT INTO mission_orders (id, order_number, employee_id, vehicle_id, transport_type, transport_custom, project_id, destination, start_date, end_date, status, authorized_by, self_drive, notes, created_at)
                 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)'
            );
            $ins->execute([
                $id,
                $orderNumber,
                $employeeId,
                $vehicleId,
                $transportType,
                $transportCustom,
                $projectId,
                $destination,
                $startDate,
                $endDate,
                $status,
                $normAuthBy,
                $transportType === 'vehicle' ? ($selfDriveParsed['value'] ? 1 : 0) : 0,
                $notes,
                $createdAt,
            ]);

            $pdo->commit();
        } catch (Throwable $e) {
            $pdo->rollBack();
            odm_json(500, ['error' => 'Failed to create mission order']);
        }

        $sel = $pdo->prepare('SELECT * FROM mission_orders WHERE id = ? LIMIT 1');
        $sel->execute([$id]);
        $createdRow = $sel->fetch();
        odm_add_log($pdo, 'create', 'mission_order', $id, $orderNumber, $emp['first_name'] . ' ' . $emp['last_name'] . ' -> ' . $destination);
        odm_json(201, odm_hydrate_single_order($pdo, $createdRow));
    }

    if ($count === 2 && $method === 'PUT') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $curStmt = $pdo->prepare('SELECT * FROM mission_orders WHERE id = ? LIMIT 1');
        $curStmt->execute([$id]);
        $existingOrder = $curStmt->fetch();
        if (!$existingOrder) {
            odm_json(404, ['error' => 'Mission order not found']);
        }

        $body = odm_get_json_body();
        $employeeId = odm_clean_text($body['employee_id'] ?? '', 64);
        $rawTransportType = $body['transport_type'] ?? ($existingOrder['transport_type'] ?? 'vehicle');
        $transportType = odm_is_valid_transport_type($rawTransportType) ? $rawTransportType : null;
        $rawVehicleId = odm_clean_optional_text($body['vehicle_id'] ?? null, 64);
        $vehicleId = $transportType === 'vehicle' ? $rawVehicleId : null;
        $transportCustom = $transportType === 'other' ? odm_clean_optional_text($body['transport_custom'] ?? null, 160) : null;
        $projectId = odm_clean_optional_text($body['project_id'] ?? null, 64);
        $destination = odm_clean_text($body['destination'] ?? '', 200);
        $startDate = odm_clean_text($body['start_date'] ?? '', 10);
        $endDate = odm_clean_text($body['end_date'] ?? '', 10);
        $status = $body['status'] ?? 'issued';
        $authorizedBy = $body['authorized_by'] ?? null;
        $notes = odm_clean_optional_text($body['notes'] ?? null);

        if (
            !odm_is_valid_id($employeeId) ||
            $transportType === null ||
            ($transportType === 'vehicle' && ($vehicleId === null || !odm_is_valid_id($vehicleId))) ||
            ($transportType === 'other' && $transportCustom === null) ||
            ($projectId !== null && !odm_is_valid_id($projectId)) ||
            $destination === '' ||
            !odm_is_valid_date($startDate) ||
            !odm_is_valid_date($endDate) ||
            $endDate < $startDate ||
            !odm_is_valid_status($status) ||
            !odm_is_valid_authorized_by($authorizedBy)
        ) {
            odm_json(400, ['error' => 'Invalid mission order payload']);
        }

        $existingSelfDrive = !isset($existingOrder['self_drive']) || ((int) $existingOrder['self_drive']) !== 0;
        $selfDriveParsed = odm_parse_self_drive($body['self_drive'] ?? null, $existingSelfDrive);
        if (!$selfDriveParsed['ok']) {
            odm_json(400, ['error' => 'Invalid mission order payload']);
        }

        $empStmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $empStmt->execute([$employeeId]);
        $empRow = $empStmt->fetch();
        if (!$empRow) {
            odm_json(400, ['error' => 'Invalid employee']);
        }
        $emp = odm_format_employee($empRow);
        if ($employeeId !== $existingOrder['employee_id'] && $emp['departure'] !== null) {
            odm_json(400, ['error' => 'Cannot assign a mission order to an employee who has left the company']);
        }

        if ($transportType === 'vehicle') {
            $vehStmt = $pdo->prepare('SELECT id FROM vehicles WHERE id = ? LIMIT 1');
            $vehStmt->execute([$vehicleId]);
            if (!$vehStmt->fetch()) {
                odm_json(400, ['error' => 'Invalid vehicle']);
            }
        }

        if ($projectId !== null) {
            $projStmt = $pdo->prepare('SELECT id FROM projects WHERE id = ? LIMIT 1');
            $projStmt->execute([$projectId]);
            if (!$projStmt->fetch()) {
                odm_json(400, ['error' => 'Invalid project']);
            }
        }

        $upd = $pdo->prepare(
            'UPDATE mission_orders
             SET employee_id = ?, vehicle_id = ?, transport_type = ?, transport_custom = ?, project_id = ?, destination = ?, start_date = ?, end_date = ?, status = ?, authorized_by = ?, self_drive = ?, notes = ?
             WHERE id = ?'
        );
        $upd->execute([
            $employeeId,
            $vehicleId,
            $transportType,
            $transportCustom,
            $projectId,
            $destination,
            $startDate,
            $endDate,
            $status,
            odm_normalize_authorized_by($authorizedBy),
            $transportType === 'vehicle' ? ($selfDriveParsed['value'] ? 1 : 0) : 0,
            $notes,
            $id,
        ]);

        $sel = $pdo->prepare('SELECT * FROM mission_orders WHERE id = ? LIMIT 1');
        $sel->execute([$id]);
        $updatedRow = $sel->fetch();
        odm_add_log($pdo, 'update', 'mission_order', $id, odm_normalize_order_number((string) $updatedRow['order_number']), $emp['first_name'] . ' ' . $emp['last_name'] . ' -> ' . $destination . ' (' . $status . ')');
        odm_json(200, odm_hydrate_single_order($pdo, $updatedRow));
    }

    if ($count === 2 && $method === 'DELETE') {
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $selOrder = $pdo->prepare('SELECT order_number, employee_id, destination FROM mission_orders WHERE id = ? LIMIT 1');
        $selOrder->execute([$id]);
        $orderRow = $selOrder->fetch();
        if (!$orderRow) {
            odm_json(404, ['error' => 'Mission order not found']);
        }
        $empLabel = (string) $orderRow['employee_id'];
        $empStmt = $pdo->prepare('SELECT first_name, last_name FROM employees WHERE id = ? LIMIT 1');
        $empStmt->execute([$orderRow['employee_id']]);
        $empRow = $empStmt->fetch();
        if ($empRow) {
            $empLabel = $empRow['first_name'] . ' ' . $empRow['last_name'];
        }
        $del = $pdo->prepare('DELETE FROM mission_orders WHERE id = ?');
        $del->execute([$id]);
        odm_add_log($pdo, 'delete', 'mission_order', $id, odm_normalize_order_number((string) $orderRow['order_number']), $empLabel . ' -> ' . $orderRow['destination']);
        odm_json(200, ['ok' => true]);
    }
}

if (($segments[0] ?? '') === 'contracts') {
    odm_ensure_contracts_table($pdo);
    $count = count($segments);

    if ($count === 1 && $method === 'GET') {
        $empRows = $pdo->query('SELECT * FROM employees')->fetchAll();
        $empMap = [];
        foreach ($empRows as $empRow) {
            $empMap[$empRow['id']] = odm_format_employee($empRow);
        }
        $rows = $pdo->query('SELECT * FROM employee_contracts ORDER BY (end_date IS NULL) ASC, end_date ASC, start_date DESC, created_at DESC')->fetchAll();
        $out = [];
        foreach ($rows as $row) {
            $out[] = [
                'id' => (string) $row['id'],
                'employee_id' => (string) $row['employee_id'],
                'contract_type' => (string) $row['contract_type'],
                'start_date' => (string) $row['start_date'],
                'end_date' => $row['end_date'] !== null && $row['end_date'] !== '' ? (string) $row['end_date'] : null,
                'notes' => $row['notes'] !== null ? (string) $row['notes'] : null,
                'created_at' => (string) $row['created_at'],
                'employee' => $empMap[$row['employee_id']] ?? null,
            ];
        }
        odm_json(200, $out);
    }

    if ($count === 1 && $method === 'POST') {
        odm_require_admin($authClaims);
        $body = odm_read_json_body();
        $employeeId = $body['employee_id'] ?? null;
        $contractType = odm_clean_text($body['contract_type'] ?? '', 64);
        $startDate = odm_clean_text($body['start_date'] ?? '', 10);
        $endDateRaw = odm_clean_text($body['end_date'] ?? '', 10);
        $notes = odm_clean_optional_text($body['notes'] ?? null);

        if (!odm_is_valid_id($employeeId)) {
            odm_json(400, ['error' => 'Invalid employee identifier']);
        }
        $empStmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $empStmt->execute([$employeeId]);
        $empRow = $empStmt->fetch();
        if (!$empRow) {
            odm_json(400, ['error' => 'Employee not found']);
        }
        $emp = odm_format_employee($empRow);
        if ($contractType === '') {
            odm_json(400, ['error' => 'Contract type is required']);
        }
        $isCdi = strtoupper($contractType) === 'CDI';
        if (!odm_is_valid_date($startDate)) {
            odm_json(400, ['error' => 'Start date must use YYYY-MM-DD format']);
        }
        $endDate = null;
        if (!$isCdi || $endDateRaw !== '') {
            if (!odm_is_valid_date($endDateRaw)) {
                odm_json(400, ['error' => 'Start and end dates must use YYYY-MM-DD format']);
            }
            if ($endDateRaw < $startDate) {
                odm_json(400, ['error' => 'End date must be on or after start date']);
            }
            $endDate = $endDateRaw;
        }

        $id = odm_uuid();
        $createdAt = odm_now_iso();
        $ins = $pdo->prepare(
            'INSERT INTO employee_contracts (id, employee_id, contract_type, start_date, end_date, notes, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)'
        );
        $ins->execute([
            $id,
            $employeeId,
            $contractType,
            $startDate,
            $endDate,
            $notes,
            $createdAt,
        ]);

        odm_add_log($pdo, 'create', 'contract', $id, $emp['first_name'] . ' ' . $emp['last_name'] . ' (' . $contractType . ')', $endDate !== null ? ($startDate . ' -> ' . $endDate) : ($startDate . ' (CDI)'), (string) ($authClaims['sub'] ?? 'admin'));

        odm_json(201, [
            'id' => $id,
            'employee_id' => $employeeId,
            'contract_type' => $contractType,
            'start_date' => $startDate,
            'end_date' => $endDate,
            'notes' => $notes,
            'created_at' => $createdAt,
            'employee' => $emp,
        ]);
    }

    if ($count === 2 && $method === 'PUT') {
        odm_require_admin($authClaims);
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $sel = $pdo->prepare('SELECT * FROM employee_contracts WHERE id = ? LIMIT 1');
        $sel->execute([$id]);
        $existing = $sel->fetch();
        if (!$existing) {
            odm_json(404, ['error' => 'Contract not found']);
        }

        $body = odm_read_json_body();
        $employeeId = $body['employee_id'] ?? null;
        $contractType = odm_clean_text($body['contract_type'] ?? '', 64);
        $startDate = odm_clean_text($body['start_date'] ?? '', 10);
        $endDateRaw = odm_clean_text($body['end_date'] ?? '', 10);
        $notes = odm_clean_optional_text($body['notes'] ?? null);

        if (!odm_is_valid_id($employeeId)) {
            odm_json(400, ['error' => 'Invalid employee identifier']);
        }
        $empStmt = $pdo->prepare('SELECT * FROM employees WHERE id = ? LIMIT 1');
        $empStmt->execute([$employeeId]);
        $empRow = $empStmt->fetch();
        if (!$empRow) {
            odm_json(400, ['error' => 'Employee not found']);
        }
        $emp = odm_format_employee($empRow);
        if ($contractType === '') {
            odm_json(400, ['error' => 'Contract type is required']);
        }
        $isCdi = strtoupper($contractType) === 'CDI';
        if (!odm_is_valid_date($startDate)) {
            odm_json(400, ['error' => 'Start date must use YYYY-MM-DD format']);
        }
        $endDate = null;
        if (!$isCdi || $endDateRaw !== '') {
            if (!odm_is_valid_date($endDateRaw)) {
                odm_json(400, ['error' => 'Start and end dates must use YYYY-MM-DD format']);
            }
            if ($endDateRaw < $startDate) {
                odm_json(400, ['error' => 'End date must be on or after start date']);
            }
            $endDate = $endDateRaw;
        }

        $upd = $pdo->prepare(
            'UPDATE employee_contracts SET employee_id = ?, contract_type = ?, start_date = ?, end_date = ?, notes = ? WHERE id = ?'
        );
        $upd->execute([
            $employeeId,
            $contractType,
            $startDate,
            $endDate,
            $notes,
            $id,
        ]);

        odm_add_log($pdo, 'update', 'contract', $id, $emp['first_name'] . ' ' . $emp['last_name'] . ' (' . $contractType . ')', $endDate !== null ? ($startDate . ' -> ' . $endDate) : ($startDate . ' (CDI)'), (string) ($authClaims['sub'] ?? 'admin'));

        odm_json(200, [
            'id' => (string) $existing['id'],
            'employee_id' => $employeeId,
            'contract_type' => $contractType,
            'start_date' => $startDate,
            'end_date' => $endDate,
            'notes' => $notes,
            'created_at' => (string) $existing['created_at'],
            'employee' => $emp,
        ]);
    }

    if ($count === 2 && $method === 'DELETE') {
        odm_require_admin($authClaims);
        $id = $segments[1];
        if (!odm_is_valid_id($id)) {
            odm_json(400, ['error' => 'Invalid identifier']);
        }
        $sel = $pdo->prepare('SELECT * FROM employee_contracts WHERE id = ? LIMIT 1');
        $sel->execute([$id]);
        $existing = $sel->fetch();
        if (!$existing) {
            odm_json(404, ['error' => 'Contract not found']);
        }
        $empLabel = (string) $existing['employee_id'];
        $empStmt = $pdo->prepare('SELECT first_name, last_name FROM employees WHERE id = ? LIMIT 1');
        $empStmt->execute([$existing['employee_id']]);
        $empRow = $empStmt->fetch();
        if ($empRow) {
            $empLabel = $empRow['first_name'] . ' ' . $empRow['last_name'];
        }
        $del = $pdo->prepare('DELETE FROM employee_contracts WHERE id = ?');
        $del->execute([$id]);
        $delDetail = ($existing['end_date'] !== null && $existing['end_date'] !== '') ? ($existing['start_date'] . ' -> ' . $existing['end_date']) : ($existing['start_date'] . ' (CDI)');
        odm_add_log($pdo, 'delete', 'contract', $id, $empLabel . ' (' . $existing['contract_type'] . ')', $delDetail, (string) ($authClaims['sub'] ?? 'admin'));
        odm_json(200, ['ok' => true]);
    }
}

odm_json(404, ['error' => 'Not found']);

