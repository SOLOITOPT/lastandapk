<?php
declare(strict_types=1);

if (basename($_SERVER['SCRIPT_FILENAME'] ?? '') === 'config.php') {
    http_response_code(403);
    exit('Forbidden');
}

function odm_load_config(): array
{
    $envPass = getenv('ODM_DB_PASS');
    if ($envPass === false) {
        $envPass = '';
    }

    $config = [
        'ODM_DB_HOST' => getenv('ODM_DB_HOST') ?: '127.0.0.1',
        'ODM_DB_PORT' => getenv('ODM_DB_PORT') ?: '3306',
        'ODM_DB_NAME' => getenv('ODM_DB_NAME') ?: 'odm_db',
        'ODM_DB_USER' => getenv('ODM_DB_USER') ?: 'root',
        'ODM_DB_PASS' => $envPass,
        'ODM_ADMIN_PASSWORD' => getenv('ADMIN_PASSWORD') ?: '',
        'ODM_VIEWER_USERNAME' => getenv('VIEWER_USERNAME') ?: 'viewer',
        'ODM_VIEWER_PASSWORD' => getenv('VIEWER_PASSWORD') ?: '',
        'ODM_SESSION_SECRET' => getenv('SESSION_SECRET') ?: '',
    ];

    $localFile = __DIR__ . '/config.local.php';
    if (is_file($localFile)) {
        $local = require $localFile;
        if (is_array($local)) {
            $config = array_merge($config, $local);
        }
    }

    return $config;
}

function odm_get_pdo(array $config): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }

    $host = (string) ($config['ODM_DB_HOST'] ?? '127.0.0.1');
    $port = (string) ($config['ODM_DB_PORT'] ?? '3306');
    $name = (string) ($config['ODM_DB_NAME'] ?? 'odm_db');
    $user = (string) ($config['ODM_DB_USER'] ?? 'root');
    $pass = (string) ($config['ODM_DB_PASS'] ?? '');

    $dsn = sprintf('mysql:host=%s;port=%s;dbname=%s;charset=utf8mb4', $host, $port, $name);

    $pdo = new PDO($dsn, $user, $pass, [
        PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES => false,
    ]);

    return $pdo;
}
