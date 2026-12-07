<?php
/**
 * ChunkCrate - Self-Hosted Multi-User PHP Web File Manager
 * Compatible with PHP 7.4 - 8.3+ and Apache / Nginx / LiteSpeed / Imunify360 / ModSecurity
 */

declare(strict_types=1);

@ini_set('memory_limit', '128M');
@set_time_limit(180);

// --- CONFIGURATION ---
define('FM_VERSION', '1.3');
define('FM_APP_TITLE', 'ChunkCrate');
define('FM_BASE_DIR', __DIR__ . DIRECTORY_SEPARATOR . 'storage');
define('FM_TMP_DIR', FM_BASE_DIR . DIRECTORY_SEPARATOR . '.fm_tmp');
define('FM_AUTH_FILE', FM_BASE_DIR . DIRECTORY_SEPARATOR . '.fm_auth.json');
define('FM_CHUNK_SIZE', 2 * 1024 * 1024); // 2 MB
define('FM_DEFAULT_USER', 'admin');
define('FM_DEFAULT_PASS', 'admin123');

// --- PHP 7.4 COMPATIBILITY POLYFILLS ---
function fm_starts_with(string $haystack, string $needle): bool {
    return $needle === '' || strpos($haystack, $needle) === 0;
}

function fm_ends_with(string $haystack, string $needle): bool {
    if ($needle === '') return true;
    $len = strlen($needle);
    return strlen($haystack) >= $len && substr($haystack, -$len) === $needle;
}

function fm_contains(string $haystack, string $needle): bool {
    return $needle === '' || strpos($haystack, $needle) !== false;
}

// --- SESSION & SECURITY BOOTSTRAP ---
if (session_status() === PHP_SESSION_NONE) {
    session_name('FM_SESSID');
    @session_start([
        'cookie_httponly' => true,
        'cookie_samesite' => 'Lax',
        'cookie_secure' => isset($_SERVER['HTTPS']) && $_SERVER['HTTPS'] === 'on',
    ]);
}

if (empty($_SESSION['fm_csrf'])) {
    $_SESSION['fm_csrf'] = bin2hex(random_bytes(24));
}

// Initialize storage & internal protection files (hidden from UI)
if (!is_dir(FM_BASE_DIR)) {
    @mkdir(FM_BASE_DIR, 0755, true);
}
if (!file_exists(FM_BASE_DIR . DIRECTORY_SEPARATOR . 'index.html')) {
    @file_put_contents(
        FM_BASE_DIR . DIRECTORY_SEPARATOR . 'index.html',
        '<!DOCTYPE html><html><head><title>Access Denied</title></head><body><h1>Forbidden</h1></body></html>'
    );
}
if (!file_exists(FM_BASE_DIR . DIRECTORY_SEPARATOR . '.htaccess')) {
    $baseHtaccess = "<FilesMatch \"^\\.fm_\">\n"
        . "    <IfModule mod_authz_core.c>\n        Require all denied\n    </IfModule>\n"
        . "    <IfModule !mod_authz_core.c>\n        Deny from all\n    </IfModule>\n"
        . "</FilesMatch>\n";
    @file_put_contents(FM_BASE_DIR . DIRECTORY_SEPARATOR . '.htaccess', $baseHtaccess);
}
if (!is_dir(FM_TMP_DIR)) {
    @mkdir(FM_TMP_DIR, 0755, true);
    $tmpHtaccess = "# Chunk Upload Quarantine\n"
        . "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n"
        . "<IfModule !mod_authz_core.c>\n    Deny from all\n</IfModule>\n"
        . "php_flag engine off\n";
    @file_put_contents(FM_TMP_DIR . DIRECTORY_SEPARATOR . '.htaccess', $tmpHtaccess);
    @file_put_contents(FM_TMP_DIR . DIRECTORY_SEPARATOR . 'index.html', 'Forbidden');
}

// --- MULTI-USER AUTHENTICATION & STORE ---

function fm_default_auth_store(): array {
    $now = date('Y-m-d H:i:s');
    return [
        'version' => 2,
        'allow_registration' => true,
        'users' => [
            [
                'username' => FM_DEFAULT_USER,
                'display_name' => 'Administrator',
                'email' => '',
                'role' => 'admin',
                'password_hash' => password_hash(FM_DEFAULT_PASS, PASSWORD_BCRYPT),
                'active' => true,
                'created_at' => $now,
                'updated_at' => $now,
            ],
        ],
    ];
}

function fm_normalize_store(array $data): array {
    // Migrate legacy single-user v1 .fm_auth.json automatically
    if (!isset($data['users']) && !empty($data['username']) && !empty($data['password_hash'])) {
        $now = date('Y-m-d H:i:s');
        return [
            'version' => 2,
            'allow_registration' => true,
            'users' => [
                [
                    'username' => (string)$data['username'],
                    'display_name' => (string)$data['username'],
                    'email' => '',
                    'role' => 'admin',
                    'password_hash' => (string)$data['password_hash'],
                    'active' => true,
                    'created_at' => $data['updated_at'] ?? $now,
                    'updated_at' => $data['updated_at'] ?? $now,
                ],
            ],
        ];
    }

    if (!isset($data['users']) || !is_array($data['users']) || empty($data['users'])) {
        return fm_default_auth_store();
    }

    $users = [];
    foreach ($data['users'] as $u) {
        if (!is_array($u) || empty($u['username']) || empty($u['password_hash'])) continue;
        $users[] = [
            'username' => (string)$u['username'],
            'display_name' => (string)($u['display_name'] ?? $u['username']),
            'email' => (string)($u['email'] ?? ''),
            'role' => (($u['role'] ?? 'user') === 'admin') ? 'admin' : 'user',
            'password_hash' => (string)$u['password_hash'],
            'active' => isset($u['active']) ? (bool)$u['active'] : true,
            'created_at' => (string)($u['created_at'] ?? date('Y-m-d H:i:s')),
            'updated_at' => (string)($u['updated_at'] ?? date('Y-m-d H:i:s')),
        ];
    }

    if (empty($users)) {
        return fm_default_auth_store();
    }

    return [
        'version' => 2,
        'allow_registration' => isset($data['allow_registration']) ? (bool)$data['allow_registration'] : true,
        'users' => $users,
    ];
}

function fm_load_auth_store(): array {
    if (!file_exists(FM_AUTH_FILE)) {
        return fm_default_auth_store();
    }
    $fp = @fopen(FM_AUTH_FILE, 'rb');
    if (!$fp) {
        return fm_default_auth_store();
    }
    @flock($fp, LOCK_SH);
    $content = stream_get_contents($fp);
    @flock($fp, LOCK_UN);
    fclose($fp);

    if (!$content) {
        return fm_default_auth_store();
    }
    $decoded = json_decode($content, true);
    if (!is_array($decoded)) {
        return fm_default_auth_store();
    }
    return fm_normalize_store($decoded);
}

/**
 * Atomically mutate the auth store inside an exclusive file lock.
 * Callback receives &$store and returns ['ok' => bool, 'error' => string, 'result' => mixed].
 */
function fm_mutate_auth_store(callable $mutator): array {
    $fp = @fopen(FM_AUTH_FILE, 'c+b');
    if (!$fp) {
        return ['ok' => false, 'error' => 'Failed to open authentication store. Check storage permissions.'];
    }
    if (!@flock($fp, LOCK_EX)) {
        fclose($fp);
        return ['ok' => false, 'error' => 'Could not acquire lock on authentication store.'];
    }

    rewind($fp);
    $raw = stream_get_contents($fp);
    $decoded = ($raw !== false && trim($raw) !== '') ? json_decode($raw, true) : null;
    $store = is_array($decoded) ? fm_normalize_store($decoded) : fm_default_auth_store();

    $outcome = $mutator($store);
    if (empty($outcome['ok'])) {
        @flock($fp, LOCK_UN);
        fclose($fp);
        return $outcome;
    }

    $encoded = json_encode($store, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    if ($encoded === false) {
        @flock($fp, LOCK_UN);
        fclose($fp);
        return ['ok' => false, 'error' => 'Failed to encode authentication data.'];
    }

    rewind($fp);
    ftruncate($fp, 0);
    $written = fwrite($fp, $encoded);
    fflush($fp);
    @flock($fp, LOCK_UN);
    fclose($fp);
    @chmod(FM_AUTH_FILE, 0600);

    if ($written === false) {
        return ['ok' => false, 'error' => 'Failed to write authentication store.'];
    }

    return $outcome;
}

function fm_find_user_index(array $store, string $username): int {
    $needle = strtolower(trim($username));
    if ($needle === '') return -1;
    foreach ($store['users'] as $idx => $u) {
        if (strtolower((string)$u['username']) === $needle) {
            return (int)$idx;
        }
    }
    return -1;
}

function fm_validate_username(string $username): ?string {
    $username = trim($username);
    if (strlen($username) < 3 || strlen($username) > 32) {
        return 'Username must be between 3 and 32 characters.';
    }
    if (!preg_match('/^[a-zA-Z0-9][a-zA-Z0-9._-]{1,30}[a-zA-Z0-9]$/', $username)) {
        return 'Username may only use letters, numbers, dots, hyphens, or underscores, and must start and end with a letter or number.';
    }
    if (fm_contains($username, '..')) {
        return 'Username cannot contain consecutive dots.';
    }
    $reserved = [
        '.fm_tmp', '.fm_auth.json', '.htaccess', 'index.html', 'storage',
        'root', 'system', 'con', 'prn', 'aux', 'nul', 'com1', 'lpt1',
    ];
    if (in_array(strtolower($username), $reserved, true)) {
        return 'This username is reserved.';
    }
    return null;
}

function fm_ensure_user_folder(string $username): bool {
    $dir = FM_BASE_DIR . DIRECTORY_SEPARATOR . $username;
    if (is_dir($dir)) return true;
    if (file_exists($dir)) return false;
    return @mkdir($dir, 0755, true);
}

function fm_current_user(): ?array {
    if (empty($_SESSION['fm_auth']) || $_SESSION['fm_auth'] !== true || empty($_SESSION['fm_user'])) {
        return null;
    }
    $store = fm_load_auth_store();
    $idx = fm_find_user_index($store, (string)$_SESSION['fm_user']);
    if ($idx < 0) {
        unset($_SESSION['fm_auth'], $_SESSION['fm_user']);
        return null;
    }
    $user = $store['users'][$idx];
    if (empty($user['active'])) {
        unset($_SESSION['fm_auth'], $_SESSION['fm_user']);
        return null;
    }
    return $user;
}

function fm_is_logged_in(): bool {
    return fm_current_user() !== null;
}

function fm_is_admin(?array $user = null): bool {
    $user = $user ?? fm_current_user();
    return $user !== null && ($user['role'] ?? 'user') === 'admin';
}

function fm_require_auth(): array {
    $user = fm_current_user();
    if ($user === null) {
        fm_json(['success' => false, 'error' => 'Session expired or unauthorized. Please sign in again.'], 401);
    }
    return $user;
}

function fm_require_admin(): array {
    $user = fm_require_auth();
    if (!fm_is_admin($user)) {
        fm_json(['success' => false, 'error' => 'Administrator privileges required.'], 403);
    }
    return $user;
}

function fm_get_user_root(?array $user = null): ?string {
    $user = $user ?? fm_current_user();
    if ($user === null) return null;

    if (($user['role'] ?? 'user') === 'admin') {
        return realpath(FM_BASE_DIR) ?: FM_BASE_DIR;
    }

    $username = (string)$user['username'];
    if (fm_validate_username($username) !== null) {
        return null;
    }
    fm_ensure_user_folder($username);
    $userDir = FM_BASE_DIR . DIRECTORY_SEPARATOR . $username;
    return realpath($userDir) ?: null;
}

function fm_is_hidden_system_entry(string $name, string $parentReal): bool {
    $lower = strtolower($name);
    if ($name === '.' || $name === '..') return true;
    if ($lower === '.fm_tmp' || $lower === '.fm_auth.json' || $lower === '.htaccess') return true;

    $baseReal = realpath(FM_BASE_DIR);
    if ($baseReal && $parentReal === $baseReal && $lower === 'index.html') {
        return true;
    }
    return false;
}

// --- SECURITY & PATH HELPERS ---

function fm_json(array $data, int $code = 200): void {
    http_response_code($code);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode($data, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

function fm_verify_csrf(): void {
    $token = $_SERVER['HTTP_X_CSRF_TOKEN'] ?? $_POST['csrf_token'] ?? '';
    if (!is_string($token) || !hash_equals($_SESSION['fm_csrf'] ?? '', $token)) {
        fm_json(['success' => false, 'error' => 'Security token expired or invalid. Reload the page and try again.'], 403);
    }
}

function fm_sanitize_filename(string $filename): string {
    $filename = trim(str_replace(["\0", "\r", "\n", "\t"], '', $filename));
    $filename = str_replace(['/', '\\'], '', $filename);
    $filename = basename($filename);
    $filename = preg_replace('/[^\w\s\.\-\(\)\[\]\p{L}]/u', '_', $filename);
    $filename = trim((string)$filename, '. ');
    return $filename !== '' ? $filename : 'file_' . time();
}

function fm_is_protected_name(string $name, string $parentReal): bool {
    return fm_is_hidden_system_entry($name, $parentReal);
}

/**
 * Strict path containment inside the authenticated user's root directory.
 * Admin root = storage/, Standard user root = storage/<username>/.
 */
function fm_resolve_path(string $rel_path, bool $must_exist = true, ?array $user = null): ?string {
    $root_real = fm_get_user_root($user);
    if (!$root_real) return null;

    $rel_path = str_replace(["\0", "\\"], ['', '/'], $rel_path);
    $parts = explode('/', $rel_path);
    $safe_parts = [];

    foreach ($parts as $part) {
        $part = trim($part);
        if ($part === '' || $part === '.') continue;
        if ($part === '..') return null;
        $lower = strtolower($part);
        if ($lower === '.fm_tmp' || $lower === '.fm_auth.json' || $lower === '.htaccess') return null;
        $safe_parts[] = $part;
    }

    // Block access to storage/index.html stub at storage root
    $baseReal = realpath(FM_BASE_DIR);
    if ($baseReal && $root_real === $baseReal && count($safe_parts) === 1 && strtolower($safe_parts[0]) === 'index.html') {
        return null;
    }

    $target = $root_real . (empty($safe_parts) ? '' : DIRECTORY_SEPARATOR . implode(DIRECTORY_SEPARATOR, $safe_parts));

    if ($must_exist) {
        $target_real = realpath($target);
        if (!$target_real) return null;
        if ($target_real !== $root_real && !fm_starts_with($target_real, $root_real . DIRECTORY_SEPARATOR)) {
            return null;
        }
        return $target_real;
    }

    $parent = dirname($target);
    $parent_real = realpath($parent);
    if (!$parent_real) return null;
    if ($parent_real !== $root_real && !fm_starts_with($parent_real, $root_real . DIRECTORY_SEPARATOR)) {
        return null;
    }
    return $target;
}

function fm_get_relative_path(string $full_path, ?array $user = null): string {
    $root_real = fm_get_user_root($user);
    if (!$root_real || $full_path === $root_real) return '';
    if (fm_starts_with($full_path, $root_real . DIRECTORY_SEPARATOR)) {
        $rel = substr($full_path, strlen($root_real));
        return ltrim(str_replace(DIRECTORY_SEPARATOR, '/', $rel), '/');
    }
    return '';
}

function fm_format_size(int $bytes): string {
    if ($bytes < 1024) return $bytes . ' B';
    $units = ['KB', 'MB', 'GB', 'TB'];
    $val = $bytes / 1024;
    $idx = 0;
    while ($val >= 1024 && $idx < count($units) - 1) {
        $val /= 1024;
        $idx++;
    }
    return sprintf('%.2f %s', $val, $units[$idx]);
}

function fm_format_perms(int $perms): string {
    return substr(sprintf('%o', $perms), -4);
}

function fm_delete_recursive(string $path): bool {
    if (!file_exists($path)) return true;
    if (is_file($path) || is_link($path)) return @unlink($path);
    $files = array_diff(scandir($path) ?: [], ['.', '..']);
    foreach ($files as $file) {
        $sub = $path . DIRECTORY_SEPARATOR . $file;
        if (is_dir($sub) && !is_link($sub)) {
            fm_delete_recursive($sub);
        } else {
            @unlink($sub);
        }
    }
    return @rmdir($path);
}

function fm_dir_stats(string $dir): array {
    $files = 0;
    $bytes = 0;
    if (!is_dir($dir)) return ['files' => 0, 'bytes' => 0];
    try {
        $iterator = new RecursiveIteratorIterator(
            new RecursiveDirectoryIterator($dir, FilesystemIterator::SKIP_DOTS),
            RecursiveIteratorIterator::LEAVES_ONLY
        );
        foreach ($iterator as $file) {
            if ($file->isFile()) {
                $files++;
                $bytes += $file->getSize();
            }
        }
    } catch (Throwable $e) {
        return ['files' => $files, 'bytes' => $bytes];
    }
    return ['files' => $files, 'bytes' => $bytes];
}

function fm_clean_old_temp_chunks(): void {
    if (!is_dir(FM_TMP_DIR)) return;
    $now = time();
    $items = scandir(FM_TMP_DIR) ?: [];
    foreach ($items as $item) {
        if ($item === '.' || $item === '..' || $item === '.htaccess' || $item === 'index.html') continue;
        $folder = FM_TMP_DIR . DIRECTORY_SEPARATOR . $item;
        if (is_dir($folder) && ($now - @filemtime($folder) > 86400)) {
            fm_delete_recursive($folder);
        }
    }
}

if (mt_rand(1, 20) === 1) {
    fm_clean_old_temp_chunks();
}

// --- BACKEND API HANDLERS ---
$action = $_GET['action'] ?? $_POST['action'] ?? '';
$login_error = '';

// 1. LOGIN
if ($action === 'login') {
    $user = trim((string)($_POST['username'] ?? ''));
    $pass = (string)($_POST['password'] ?? '');
    $is_ajax = !empty($_SERVER['HTTP_X_REQUESTED_WITH'])
        || (isset($_SERVER['HTTP_ACCEPT']) && fm_contains($_SERVER['HTTP_ACCEPT'], 'application/json'))
        || isset($_POST['ajax']);

    if ($is_ajax) {
        fm_verify_csrf();
    }

    $store = fm_load_auth_store();
    $idx = fm_find_user_index($store, $user);
    if ($idx >= 0) {
        $account = $store['users'][$idx];
        if (password_verify($pass, $account['password_hash'])) {
            if (empty($account['active'])) {
                $login_error = 'This account is currently disabled. Contact an administrator.';
                if ($is_ajax) fm_json(['success' => false, 'error' => $login_error], 403);
            } else {
                @session_regenerate_id(true);
                $_SESSION['fm_auth'] = true;
                $_SESSION['fm_user'] = $account['username'];
                if ($account['role'] !== 'admin') {
                    fm_ensure_user_folder($account['username']);
                }
                if ($is_ajax) {
                    fm_json([
                        'success' => true,
                        'message' => 'Signed in.',
                        'user' => [
                            'username' => $account['username'],
                            'display_name' => $account['display_name'],
                            'role' => $account['role'],
                        ],
                    ]);
                }
                $redirectUrl = strtok($_SERVER['REQUEST_URI'], '?');
                header('Location: ' . ($redirectUrl ?: '/'));
                exit;
            }
        }
    }

    if ($login_error === '') {
        $login_error = 'Invalid username or password.';
    }
    if ($is_ajax) {
        fm_json(['success' => false, 'error' => $login_error], 401);
    }
    $action = '';
}

// 2. REGISTER NEW USER PROFILE
if ($action === 'register') {
    fm_verify_csrf();

    $username = trim((string)($_POST['username'] ?? ''));
    $displayName = trim((string)($_POST['display_name'] ?? ''));
    $email = trim((string)($_POST['email'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $confirmPassword = (string)($_POST['confirm_password'] ?? '');

    $usernameErr = fm_validate_username($username);
    if ($usernameErr !== null) {
        fm_json(['success' => false, 'error' => $usernameErr], 400);
    }
    if ($displayName === '') {
        $displayName = $username;
    }
    if (strlen($displayName) > 64) {
        fm_json(['success' => false, 'error' => 'Display name must be 64 characters or fewer.'], 400);
    }
    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        fm_json(['success' => false, 'error' => 'Enter a valid email address or leave it blank.'], 400);
    }
    if (strlen($password) < 6) {
        fm_json(['success' => false, 'error' => 'Password must be at least 6 characters.'], 400);
    }
    if ($password !== $confirmPassword) {
        fm_json(['success' => false, 'error' => 'Passwords do not match.'], 400);
    }

    $result = fm_mutate_auth_store(function (array &$store) use ($username, $displayName, $email, $password) {
        if (empty($store['allow_registration'])) {
            return ['ok' => false, 'error' => 'Public account registration is disabled by the administrator.'];
        }
        if (fm_find_user_index($store, $username) >= 0) {
            return ['ok' => false, 'error' => 'That username is already taken. Choose another one.'];
        }
        // Check case-insensitive folder collision on disk
        if (is_dir(FM_BASE_DIR)) {
            $existingDirs = @scandir(FM_BASE_DIR) ?: [];
            foreach ($existingDirs as $entry) {
                if ($entry !== '.' && $entry !== '..' && strtolower($entry) === strtolower($username)) {
                    return ['ok' => false, 'error' => 'A folder with that username already exists. Choose another username.'];
                }
            }
        }
        if (!fm_ensure_user_folder($username)) {
            return ['ok' => false, 'error' => 'Failed to create personal workspace folder.'];
        }

        $now = date('Y-m-d H:i:s');
        $store['users'][] = [
            'username' => $username,
            'display_name' => $displayName,
            'email' => $email,
            'role' => 'user',
            'password_hash' => password_hash($password, PASSWORD_BCRYPT),
            'active' => true,
            'created_at' => $now,
            'updated_at' => $now,
        ];
        return ['ok' => true];
    });

    if (empty($result['ok'])) {
        fm_json(['success' => false, 'error' => $result['error'] ?? 'Registration failed.'], 400);
    }

    @session_regenerate_id(true);
    $_SESSION['fm_auth'] = true;
    $_SESSION['fm_user'] = $username;

    fm_json([
        'success' => true,
        'message' => 'Account created. Your workspace folder is ready.',
        'username' => $username,
    ]);
}

// 3. LOGOUT
if ($action === 'logout') {
    $_SESSION['fm_auth'] = false;
    unset($_SESSION['fm_auth'], $_SESSION['fm_user']);
    @session_destroy();
    fm_json(['success' => true]);
}

// All subsequent endpoints require active authentication
if ($action !== '' && $action !== 'login' && $action !== 'register' && $action !== 'logout') {
    $currentUser = fm_require_auth();
} else {
    $currentUser = fm_current_user();
}

// 4. LIST FILES & FOLDERS
if ($action === 'list') {
    $rel_path = (string)($_GET['path'] ?? '');
    $full_path = fm_resolve_path($rel_path, true, $currentUser);

    if (!$full_path || !is_dir($full_path)) {
        fm_json(['success' => false, 'error' => 'Directory not found or access denied.'], 404);
    }

    $raw_items = @scandir($full_path);
    if ($raw_items === false) {
        fm_json(['success' => false, 'error' => 'Unable to read directory contents.'], 500);
    }

    $store = fm_load_auth_store();
    $userMap = [];
    foreach ($store['users'] as $u) {
        if ($u['role'] !== 'admin') {
            $userMap[strtolower($u['username'])] = $u;
        }
    }
    $baseReal = realpath(FM_BASE_DIR);
    $isAdminAtStorageRoot = fm_is_admin($currentUser) && $baseReal && $full_path === $baseReal;

    $folders = [];
    $files = [];

    foreach ($raw_items as $item) {
        if (fm_is_hidden_system_entry($item, $full_path)) continue;

        $item_path = $full_path . DIRECTORY_SEPARATOR . $item;
        $is_dir = is_dir($item_path);
        $mtime = @filemtime($item_path) ?: 0;
        $size = $is_dir ? 0 : (@filesize($item_path) ?: 0);
        $ext = $is_dir ? '' : strtolower(pathinfo($item, PATHINFO_EXTENSION));
        $perms = @fileperms($item_path) ?: 0;

        $ownerInfo = null;
        if ($isAdminAtStorageRoot && $is_dir && isset($userMap[strtolower($item)])) {
            $owner = $userMap[strtolower($item)];
            $ownerInfo = [
                'username' => $owner['username'],
                'display_name' => $owner['display_name'],
                'active' => $owner['active'],
            ];
        }

        $item_info = [
            'name' => $item,
            'is_dir' => $is_dir,
            'size' => $size,
            'size_formatted' => $is_dir ? '—' : fm_format_size($size),
            'mtime' => $mtime,
            'date_formatted' => date('M j, Y H:i', $mtime),
            'extension' => $ext,
            'perms' => fm_format_perms($perms),
            'owner' => $ownerInfo,
            'is_editable' => !$is_dir && in_array($ext, ['txt', 'html', 'htm', 'php', 'css', 'js', 'json', 'sql', 'xml', 'md', 'env', 'ini', 'sh', 'yml', 'yaml', 'log', 'py', 'conf', 'csv'], true),
            'is_image' => !$is_dir && in_array($ext, ['png', 'jpg', 'jpeg', 'gif', 'svg', 'webp', 'bmp', 'ico'], true),
            'is_video' => !$is_dir && in_array($ext, ['mp4', 'webm', 'ogg'], true),
            'is_audio' => !$is_dir && in_array($ext, ['mp3', 'wav', 'ogg', 'aac', 'm4a'], true),
            'is_pdf' => !$is_dir && ($ext === 'pdf'),
            'is_zip' => !$is_dir && ($ext === 'zip'),
        ];

        if ($is_dir) {
            $folders[] = $item_info;
        } else {
            $files[] = $item_info;
        }
    }

    usort($folders, function ($a, $b) { return strcasecmp($a['name'], $b['name']); });
    usort($files, function ($a, $b) { return strcasecmp($a['name'], $b['name']); });

    $userRoot = fm_get_user_root($currentUser) ?: FM_BASE_DIR;
    $free_space = @disk_free_space($userRoot);
    $total_space = @disk_total_space($userRoot);
    $used_stats = fm_is_admin($currentUser) ? null : fm_dir_stats($userRoot);

    fm_json([
        'success' => true,
        'current_path' => fm_get_relative_path($full_path, $currentUser),
        'items' => array_merge($folders, $files),
        'stats' => [
            'free_space' => $free_space ? fm_format_size((int)$free_space) : 'N/A',
            'total_space' => $total_space ? fm_format_size((int)$total_space) : 'N/A',
            'used_space' => $used_stats ? fm_format_size($used_stats['bytes']) : null,
            'folder_count' => count($folders),
            'file_count' => count($files),
        ],
        'current_user' => [
            'username' => $currentUser['username'],
            'display_name' => $currentUser['display_name'],
            'email' => $currentUser['email'],
            'role' => $currentUser['role'],
            'workspace' => $currentUser['role'] === 'admin' ? '/' : '/' . $currentUser['username'],
        ],
    ]);
}

// 5. CREATE NEW FOLDER
if ($action === 'mkdir') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $folder_name = fm_sanitize_filename((string)($_POST['name'] ?? ''));

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found or access denied.'], 404);
    }
    if ($folder_name === '' || fm_is_protected_name($folder_name, $parent_dir)) {
        fm_json(['success' => false, 'error' => 'Invalid or reserved folder name.'], 400);
    }

    $new_dir = $parent_dir . DIRECTORY_SEPARATOR . $folder_name;
    if (file_exists($new_dir)) {
        fm_json(['success' => false, 'error' => 'A file or folder with this name already exists.'], 409);
    }
    if (!@mkdir($new_dir, 0755)) {
        fm_json(['success' => false, 'error' => 'Failed to create folder. Check server permissions.'], 500);
    }

    fm_json(['success' => true, 'message' => "Folder '{$folder_name}' created."]);
}

// 6. CREATE NEW FILE
if ($action === 'new_file') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $filename = fm_sanitize_filename((string)($_POST['name'] ?? ''));

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found.'], 404);
    }
    if ($filename === '' || fm_is_protected_name($filename, $parent_dir)) {
        fm_json(['success' => false, 'error' => 'Invalid or reserved file name.'], 400);
    }

    $new_file = $parent_dir . DIRECTORY_SEPARATOR . $filename;
    if (file_exists($new_file)) {
        fm_json(['success' => false, 'error' => 'A file with this name already exists.'], 409);
    }
    if (@file_put_contents($new_file, '') === false) {
        fm_json(['success' => false, 'error' => 'Failed to create file. Check folder write permissions.'], 500);
    }
    @chmod($new_file, 0644);

    fm_json(['success' => true, 'message' => "File '{$filename}' created."]);
}

// 7. RENAME ITEM
if ($action === 'rename') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $old_name = basename((string)($_POST['old_name'] ?? ''));
    $new_name = fm_sanitize_filename((string)($_POST['new_name'] ?? ''));

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found.'], 404);
    }
    if ($old_name === '' || $new_name === '' || fm_is_protected_name($old_name, $parent_dir) || fm_is_protected_name($new_name, $parent_dir)) {
        fm_json(['success' => false, 'error' => 'Invalid or reserved name.'], 400);
    }

    $old_target = $parent_dir . DIRECTORY_SEPARATOR . $old_name;
    $new_target = $parent_dir . DIRECTORY_SEPARATOR . $new_name;

    if (!file_exists($old_target)) {
        fm_json(['success' => false, 'error' => 'Source item not found.'], 404);
    }
    if (file_exists($new_target)) {
        fm_json(['success' => false, 'error' => 'An item with that name already exists.'], 409);
    }
    if (!@rename($old_target, $new_target)) {
        fm_json(['success' => false, 'error' => 'Failed to rename item.'], 500);
    }

    fm_json(['success' => true, 'message' => "Renamed to '{$new_name}'."]);
}

// 7b. MOVE ITEM(S) TO ANOTHER DIRECTORY
if ($action === 'move') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $dest_rel = trim((string)($_POST['destination'] ?? ''), "/\\ \t\r\n");
    $items = $_POST['items'] ?? [$_POST['name'] ?? ''];
    if (!is_array($items)) $items = [$items];

    $src_dir = fm_resolve_path($rel_path, true, $currentUser);
    $dst_dir = fm_resolve_path($dest_rel, true, $currentUser);
    if (!$src_dir || !is_dir($src_dir)) {
        fm_json(['success' => false, 'error' => 'Source directory not found.'], 404);
    }
    if (!$dst_dir || !is_dir($dst_dir)) {
        fm_json(['success' => false, 'error' => 'Destination folder does not exist.'], 404);
    }
    if ($src_dir === $dst_dir) {
        fm_json(['success' => false, 'error' => 'Source and destination folders are the same.'], 400);
    }

    $movedCount = 0;
    foreach ($items as $item) {
        $item = basename((string)$item);
        if ($item === '' || fm_is_protected_name($item, $src_dir) || fm_is_protected_name($item, $dst_dir)) continue;

        $src = $src_dir . DIRECTORY_SEPARATOR . $item;
        $dst = $dst_dir . DIRECTORY_SEPARATOR . $item;
        if (!file_exists($src)) continue;

        if (is_dir($src)) {
            $srcReal = realpath($src);
            if ($srcReal && ($dst_dir === $srcReal || fm_starts_with($dst_dir, $srcReal . DIRECTORY_SEPARATOR))) {
                fm_json(['success' => false, 'error' => "Cannot move folder '{$item}' into itself."], 400);
            }
        }
        if (file_exists($dst)) {
            fm_json(['success' => false, 'error' => "'{$item}' already exists in destination."], 409);
        }
        if (@rename($src, $dst)) {
            $movedCount++;
        }
    }

    fm_json(['success' => true, 'message' => "Moved {$movedCount} item(s)."]);
}

// 8. DUPLICATE ITEM
if ($action === 'duplicate') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $name = basename((string)($_POST['name'] ?? ''));

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Directory not found.'], 404);
    }
    if ($name === '' || fm_is_protected_name($name, $parent_dir)) {
        fm_json(['success' => false, 'error' => 'Invalid or protected item.'], 400);
    }

    $source = $parent_dir . DIRECTORY_SEPARATOR . $name;
    if (!file_exists($source)) {
        fm_json(['success' => false, 'error' => 'Source item not found.'], 404);
    }

    $pathInfo = pathinfo($name);
    $ext = isset($pathInfo['extension']) && $pathInfo['extension'] !== '' ? '.' . $pathInfo['extension'] : '';
    $base = $pathInfo['filename'];

    $counter = 1;
    do {
        $copyName = "{$base}_copy" . ($counter > 1 ? "_{$counter}" : '') . $ext;
        $dest = $parent_dir . DIRECTORY_SEPARATOR . $copyName;
        $counter++;
    } while (file_exists($dest));

    if (is_dir($source)) {
        $copyDir = function ($src, $dst) use (&$copyDir) {
            @mkdir($dst, 0755, true);
            foreach (scandir($src) ?: [] as $file) {
                if ($file !== '.' && $file !== '..') {
                    if (is_dir($src . DIRECTORY_SEPARATOR . $file)) {
                        $copyDir($src . DIRECTORY_SEPARATOR . $file, $dst . DIRECTORY_SEPARATOR . $file);
                    } else {
                        @copy($src . DIRECTORY_SEPARATOR . $file, $dst . DIRECTORY_SEPARATOR . $file);
                    }
                }
            }
        };
        $copyDir($source, $dest);
    } else {
        if (!@copy($source, $dest)) {
            fm_json(['success' => false, 'error' => 'Failed to duplicate item.'], 500);
        }
    }

    fm_json(['success' => true, 'message' => "Duplicated as '{$copyName}'."]);
}

// 9. DELETE ITEM(S)
if ($action === 'delete') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $items = $_POST['items'] ?? [$_POST['name'] ?? ''];
    if (!is_array($items)) $items = [$items];

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found.'], 404);
    }

    $deletedCount = 0;
    foreach ($items as $item) {
        $item = basename((string)$item);
        if ($item === '' || fm_is_protected_name($item, $parent_dir)) continue;
        $target = $parent_dir . DIRECTORY_SEPARATOR . $item;
        if (file_exists($target) && fm_delete_recursive($target)) {
            $deletedCount++;
        }
    }

    fm_json(['success' => true, 'message' => "Deleted {$deletedCount} item(s)."]);
}

// 10. CHANGE PERMISSIONS (chmod)
if ($action === 'chmod') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $name = basename((string)($_POST['name'] ?? ''));
    $modeStr = trim((string)($_POST['mode'] ?? '0644'));

    if (!preg_match('/^[0-7]{3,4}$/', $modeStr)) {
        fm_json(['success' => false, 'error' => 'Enter a valid octal mode such as 0644 or 0755.'], 400);
    }

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found.'], 404);
    }
    if ($name === '' || fm_is_protected_name($name, $parent_dir)) {
        fm_json(['success' => false, 'error' => 'Invalid or protected item.'], 400);
    }

    $target = $parent_dir . DIRECTORY_SEPARATOR . $name;
    if (!file_exists($target)) {
        fm_json(['success' => false, 'error' => 'Item not found.'], 404);
    }
    if (!@chmod($target, (int)octdec($modeStr))) {
        fm_json(['success' => false, 'error' => 'Failed to update permissions.'], 500);
    }

    fm_json(['success' => true, 'message' => "Updated '{$name}' permissions to {$modeStr}."]);
}

// 11. READ FILE CONTENT
if ($action === 'read_file') {
    $rel_path = (string)($_GET['path'] ?? '');
    $file_path = fm_resolve_path($rel_path, true, $currentUser);

    if (!$file_path || !is_file($file_path)) {
        fm_json(['success' => false, 'error' => 'File not found or access denied.'], 404);
    }
    if (filesize($file_path) > 5 * 1024 * 1024) {
        fm_json(['success' => false, 'error' => 'File exceeds the 5 MB editor limit.'], 400);
    }

    $content = @file_get_contents($file_path);
    if ($content === false) {
        fm_json(['success' => false, 'error' => 'Could not read file.'], 500);
    }

    fm_json([
        'success' => true,
        'filename' => basename($file_path),
        'content' => $content,
        'size' => filesize($file_path),
        'perms' => fm_format_perms(@fileperms($file_path) ?: 0),
    ]);
}

// 12. SAVE FILE CONTENT
if ($action === 'save_file') {
    fm_verify_csrf();
    $rel_path = (string)($_POST['path'] ?? '');
    $content = (string)($_POST['content'] ?? '');
    $file_path = fm_resolve_path($rel_path, true, $currentUser);

    if (!$file_path || !is_file($file_path)) {
        fm_json(['success' => false, 'error' => 'File not found or access denied.'], 404);
    }
    if (@file_put_contents($file_path, $content) === false) {
        fm_json(['success' => false, 'error' => 'Failed to save file. Check write permissions.'], 500);
    }

    fm_json(['success' => true, 'message' => "Saved '" . basename($file_path) . "'."]);
}

// 13. STREAM RAW MEDIA FOR PREVIEW
if ($action === 'raw') {
    $rel_path = (string)($_GET['path'] ?? '');
    $file_path = fm_resolve_path($rel_path, true, $currentUser);

    if (!$file_path || !is_file($file_path)) {
        http_response_code(404);
        exit('File not found');
    }

    $ext = strtolower(pathinfo($file_path, PATHINFO_EXTENSION));
    $mimeMap = [
        'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif',
        'webp' => 'image/webp', 'svg' => 'image/svg+xml', 'bmp' => 'image/bmp', 'ico' => 'image/x-icon',
        'mp4' => 'video/mp4', 'webm' => 'video/webm', 'ogg' => 'video/ogg',
        'mp3' => 'audio/mpeg', 'wav' => 'audio/wav',
        'pdf' => 'application/pdf', 'txt' => 'text/plain', 'json' => 'application/json',
    ];
    $contentType = $mimeMap[$ext] ?? 'application/octet-stream';

    while (ob_get_level()) ob_end_clean();
    header("Content-Type: {$contentType}");
    header('Content-Length: ' . filesize($file_path));
    header('Cache-Control: private, max-age=3600');
    readfile($file_path);
    exit;
}

// 14. ZIP COMPRESSION
if ($action === 'zip') {
    fm_verify_csrf();
    if (!class_exists('ZipArchive')) {
        fm_json(['success' => false, 'error' => 'PHP ZipArchive extension is not enabled on this server.'], 500);
    }

    $rel_path = (string)($_POST['path'] ?? '');
    $items = $_POST['items'] ?? [$_POST['name'] ?? ''];
    if (!is_array($items)) $items = [$items];

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found.'], 404);
    }

    $zipName = fm_sanitize_filename((string)($_POST['archive_name'] ?? 'archive_' . date('Ymd_His') . '.zip'));
    if (!fm_ends_with(strtolower($zipName), '.zip')) $zipName .= '.zip';
    $zipPath = $parent_dir . DIRECTORY_SEPARATOR . $zipName;

    $zip = new ZipArchive();
    if ($zip->open($zipPath, ZipArchive::CREATE | ZipArchive::OVERWRITE) !== true) {
        fm_json(['success' => false, 'error' => 'Could not create zip archive.'], 500);
    }

    $addFolderToZip = function ($dir, $localPrefix = '') use (&$addFolderToZip, $zip) {
        $files = scandir($dir) ?: [];
        foreach ($files as $file) {
            if (fm_is_hidden_system_entry($file, $dir)) continue;
            $full = $dir . DIRECTORY_SEPARATOR . $file;
            $local = $localPrefix ? $localPrefix . '/' . $file : $file;
            if (is_dir($full)) {
                $zip->addEmptyDir($local);
                $addFolderToZip($full, $local);
            } else {
                $zip->addFile($full, $local);
            }
        }
    };

    foreach ($items as $item) {
        $item = basename((string)$item);
        if ($item === '' || fm_is_protected_name($item, $parent_dir)) continue;
        $target = $parent_dir . DIRECTORY_SEPARATOR . $item;
        if (file_exists($target)) {
            if (is_dir($target)) {
                $zip->addEmptyDir($item);
                $addFolderToZip($target, $item);
            } else {
                $zip->addFile($target, $item);
            }
        }
    }

    $zip->close();
    fm_json(['success' => true, 'message' => "Created archive '{$zipName}'."]);
}

// 15. UNZIP ARCHIVE (Zip Slip Hardened)
if ($action === 'unzip') {
    fm_verify_csrf();
    if (!class_exists('ZipArchive')) {
        fm_json(['success' => false, 'error' => 'PHP ZipArchive extension is not enabled.'], 500);
    }

    $rel_path = (string)($_POST['path'] ?? '');
    $zip_file = basename((string)($_POST['name'] ?? ''));

    $parent_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$parent_dir || !is_dir($parent_dir)) {
        fm_json(['success' => false, 'error' => 'Parent directory not found.'], 404);
    }

    $zip_path = $parent_dir . DIRECTORY_SEPARATOR . $zip_file;
    if (!file_exists($zip_path)) {
        fm_json(['success' => false, 'error' => 'Archive not found.'], 404);
    }

    $zip = new ZipArchive();
    if ($zip->open($zip_path) !== true) {
        fm_json(['success' => false, 'error' => 'Failed to open zip archive.'], 400);
    }

    for ($i = 0; $i < $zip->numFiles; $i++) {
        $entryName = $zip->getNameIndex($i);
        if (
            fm_contains($entryName, '..') ||
            fm_contains($entryName, "\0") ||
            fm_starts_with($entryName, '/') ||
            fm_starts_with($entryName, '\\')
        ) {
            $zip->close();
            fm_json(['success' => false, 'error' => 'Archive contains unsafe paths. Extraction aborted.'], 400);
        }
    }

    if (!$zip->extractTo($parent_dir)) {
        $zip->close();
        fm_json(['success' => false, 'error' => 'Extraction failed.'], 500);
    }

    $extractedCount = $zip->numFiles;
    $zip->close();
    fm_json(['success' => true, 'message' => "Extracted {$extractedCount} entry(s)."]);
}

// 16. DOWNLOAD FILE (64KB Streaming)
if ($action === 'download') {
    $rel_path = (string)($_GET['path'] ?? '');
    $file_path = fm_resolve_path($rel_path, true, $currentUser);

    if (!$file_path || !is_file($file_path)) {
        http_response_code(404);
        exit('File not found or access denied.');
    }

    $file_size = @filesize($file_path);
    $file_name = basename($file_path);
    $ext = strtolower(pathinfo($file_name, PATHINFO_EXTENSION));
    $mimeMap = [
        'pdf' => 'application/pdf', 'zip' => 'application/zip', 'tar' => 'application/x-tar',
        'gz' => 'application/gzip', 'rar' => 'application/x-rar-compressed', '7z' => 'application/x-7z-compressed',
        'jpg' => 'image/jpeg', 'jpeg' => 'image/jpeg', 'png' => 'image/png', 'gif' => 'image/gif',
        'webp' => 'image/webp', 'svg' => 'image/svg+xml', 'mp4' => 'video/mp4', 'webm' => 'video/webm',
        'mp3' => 'audio/mpeg', 'wav' => 'audio/wav', 'json' => 'application/json', 'txt' => 'text/plain',
        'csv' => 'text/csv', 'html' => 'text/html',
    ];
    $contentType = $mimeMap[$ext] ?? 'application/octet-stream';

    $safe_ascii = preg_replace('/[^\x20-\x7e]/', '', $file_name);
    $safe_ascii = str_replace(['"', '\\', ';', '/', ':'], '_', (string)$safe_ascii);
    if (trim($safe_ascii) === '') {
        $safe_ascii = 'download_file' . ($ext ? '.' . $ext : '');
    }
    $encoded_name = rawurlencode($file_name);

    while (ob_get_level()) ob_end_clean();
    header('Content-Description: File Transfer');
    header('Content-Type: ' . $contentType);
    header('Content-Disposition: attachment; filename="' . $safe_ascii . '"; filename*=UTF-8\'\'' . $encoded_name);
    header('Content-Transfer-Encoding: binary');
    header('X-Content-Type-Options: nosniff');
    header('Cache-Control: private, no-cache, no-store, must-revalidate');
    header('Pragma: no-cache');
    header('Expires: 0');
    if ($file_size !== false) {
        header('Content-Length: ' . $file_size);
    }

    $handle = fopen($file_path, 'rb');
    if ($handle !== false) {
        while (!feof($handle)) {
            echo fread($handle, 65536);
            flush();
        }
        fclose($handle);
    }
    exit;
}

// 17. CHUNKED UPLOAD - RECEIVE CHUNK
if ($action === 'upload_chunk') {
    fm_verify_csrf();

    $upload_id = preg_replace('/[^a-zA-Z0-9_\-]/', '', (string)($_POST['upload_id'] ?? ''));
    $chunk_index = filter_var($_POST['chunk_index'] ?? null, FILTER_VALIDATE_INT);
    $total_chunks = filter_var($_POST['total_chunks'] ?? null, FILTER_VALIDATE_INT);

    if (!$upload_id || $chunk_index === false || $total_chunks === false || $chunk_index < 0 || $total_chunks < 1) {
        fm_json(['success' => false, 'error' => 'Invalid chunk upload parameters.'], 400);
    }

    if (!isset($_FILES['chunk_data']) || $_FILES['chunk_data']['error'] !== UPLOAD_ERR_OK) {
        $errCode = $_FILES['chunk_data']['error'] ?? 'MISSING_FILE';
        fm_json(['success' => false, 'error' => "Chunk upload failed with code: {$errCode}."], 400);
    }

    $userScope = preg_replace('/[^a-zA-Z0-9._-]/', '_', (string)$currentUser['username']);
    $session_tmp = FM_TMP_DIR . DIRECTORY_SEPARATOR . $userScope . '_' . $upload_id;
    if (!is_dir($session_tmp) && !@mkdir($session_tmp, 0755, true)) {
        fm_json(['success' => false, 'error' => 'Failed to initialize temporary chunk directory.'], 500);
    }

    $chunk_file = $session_tmp . DIRECTORY_SEPARATOR . 'chunk_' . $chunk_index;
    if (!@move_uploaded_file($_FILES['chunk_data']['tmp_name'], $chunk_file)) {
        fm_json(['success' => false, 'error' => "Failed to store chunk {$chunk_index}."], 500);
    }

    fm_json([
        'success' => true,
        'upload_id' => $upload_id,
        'chunk_index' => $chunk_index,
    ]);
}

// 18. CHUNKED UPLOAD - ASSEMBLE FILE
if ($action === 'assemble_file') {
    fm_verify_csrf();

    $upload_id = preg_replace('/[^a-zA-Z0-9_\-]/', '', (string)($_POST['upload_id'] ?? ''));
    $total_chunks = filter_var($_POST['total_chunks'] ?? null, FILTER_VALIDATE_INT);
    $raw_filename = (string)($_POST['filename'] ?? '');
    $rel_path = (string)($_POST['target_dir'] ?? '');
    $sub_rel_path = str_replace('\\', '/', (string)($_POST['relative_path'] ?? ''));
    $expected_size = filter_var($_POST['expected_size'] ?? null, FILTER_VALIDATE_INT);

    $filename = fm_sanitize_filename($raw_filename);
    if (!$upload_id || $total_chunks === false || $total_chunks < 1 || $filename === '') {
        fm_json(['success' => false, 'error' => 'Invalid assembly parameters.'], 400);
    }

    $target_dir = fm_resolve_path($rel_path, true, $currentUser);
    if (!$target_dir || !is_dir($target_dir)) {
        fm_json(['success' => false, 'error' => 'Target directory not found or access denied.'], 404);
    }

    // Create nested subdirectories if uploading a folder
    if ($sub_rel_path !== '' && fm_contains($sub_rel_path, '/')) {
        $dirPart = dirname($sub_rel_path);
        if ($dirPart !== '.' && $dirPart !== '') {
            $segments = array_filter(explode('/', $dirPart), function ($s) { return $s !== '' && $s !== '.'; });
            $walkDir = $target_dir;
            foreach ($segments as $seg) {
                if ($seg === '..') {
                    fm_json(['success' => false, 'error' => 'Invalid folder path.'], 400);
                }
                $safeSeg = fm_sanitize_filename($seg);
                if (fm_is_protected_name($safeSeg, $walkDir)) {
                    fm_json(['success' => false, 'error' => 'Reserved folder name in upload path.'], 403);
                }
                $walkDir .= DIRECTORY_SEPARATOR . $safeSeg;
                if (!is_dir($walkDir) && !@mkdir($walkDir, 0755, true)) {
                    fm_json(['success' => false, 'error' => 'Failed to create upload subdirectory.'], 500);
                }
            }
            $rootReal = fm_get_user_root($currentUser);
            $walkReal = realpath($walkDir);
            if (!$walkReal || !$rootReal || ($walkReal !== $rootReal && !fm_starts_with($walkReal, $rootReal . DIRECTORY_SEPARATOR))) {
                fm_json(['success' => false, 'error' => 'Upload path escaped workspace.'], 403);
            }
            $target_dir = $walkReal;
        }
    }

    if (fm_is_protected_name($filename, $target_dir)) {
        fm_json(['success' => false, 'error' => 'Cannot overwrite system control files.'], 403);
    }

    $userScope = preg_replace('/[^a-zA-Z0-9._-]/', '_', (string)$currentUser['username']);
    $session_tmp = FM_TMP_DIR . DIRECTORY_SEPARATOR . $userScope . '_' . $upload_id;
    if (!is_dir($session_tmp)) {
        fm_json(['success' => false, 'error' => 'Chunk session data was not found.'], 404);
    }

    for ($i = 0; $i < $total_chunks; $i++) {
        if (!file_exists($session_tmp . DIRECTORY_SEPARATOR . 'chunk_' . $i)) {
            fm_json(['success' => false, 'error' => "Chunk {$i} is missing. Please retry."], 400);
        }
    }

    $dest_file = $target_dir . DIRECTORY_SEPARATOR . $filename;
    $out_handle = @fopen($dest_file, 'wb');
    if (!$out_handle) {
        fm_json(['success' => false, 'error' => 'Cannot create destination file.'], 500);
    }

    for ($i = 0; $i < $total_chunks; $i++) {
        $c_path = $session_tmp . DIRECTORY_SEPARATOR . 'chunk_' . $i;
        $in_handle = @fopen($c_path, 'rb');
        if ($in_handle) {
            stream_copy_to_stream($in_handle, $out_handle);
            fclose($in_handle);
            @unlink($c_path);
        }
    }
    fclose($out_handle);
    @rmdir($session_tmp);

    $final_size = @filesize($dest_file);
    if ($expected_size !== false && $expected_size > 0 && $final_size !== $expected_size) {
        @unlink($dest_file);
        fm_json(['success' => false, 'error' => "File size mismatch ({$final_size} vs {$expected_size}). Upload aborted."], 400);
    }

    @chmod($dest_file, 0644);
    fm_json([
        'success' => true,
        'message' => "Uploaded '{$filename}'.",
        'filename' => $filename,
        'size' => $final_size,
        'size_formatted' => fm_format_size($final_size ?: 0),
    ]);
}

// 19. UPDATE OWN PROFILE & PASSWORD
if ($action === 'update_profile') {
    fm_verify_csrf();

    $displayName = trim((string)($_POST['display_name'] ?? ''));
    $email = trim((string)($_POST['email'] ?? ''));
    $currentPass = (string)($_POST['current_password'] ?? '');
    $newPass = (string)($_POST['new_password'] ?? '');
    $newUsername = trim((string)($_POST['new_username'] ?? ''));

    if ($displayName === '') {
        $displayName = $currentUser['username'];
    }
    if (strlen($displayName) > 64) {
        fm_json(['success' => false, 'error' => 'Display name must be 64 characters or fewer.'], 400);
    }
    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        fm_json(['success' => false, 'error' => 'Enter a valid email address or leave it blank.'], 400);
    }

    $wantsPasswordChange = $newPass !== '';
    $wantsUsernameChange = fm_is_admin($currentUser) && $newUsername !== '' && $newUsername !== $currentUser['username'];

    if ($wantsUsernameChange) {
        $uErr = fm_validate_username($newUsername);
        if ($uErr !== null) {
            fm_json(['success' => false, 'error' => $uErr], 400);
        }
    }
    if ($wantsPasswordChange && strlen($newPass) < 6) {
        fm_json(['success' => false, 'error' => 'New password must be at least 6 characters.'], 400);
    }

    $res = fm_mutate_auth_store(function (array &$store) use (
        $currentUser, $displayName, $email, $currentPass, $newPass, $newUsername, $wantsPasswordChange, $wantsUsernameChange
    ) {
        $idx = fm_find_user_index($store, $currentUser['username']);
        if ($idx < 0) {
            return ['ok' => false, 'error' => 'Account not found.'];
        }
        if (($wantsPasswordChange || $wantsUsernameChange) && !password_verify($currentPass, $store['users'][$idx]['password_hash'])) {
            return ['ok' => false, 'error' => 'Current password verification failed.'];
        }
        if ($wantsUsernameChange && fm_find_user_index($store, $newUsername) >= 0) {
            return ['ok' => false, 'error' => 'That username is already taken.'];
        }

        $store['users'][$idx]['display_name'] = $displayName;
        $store['users'][$idx]['email'] = $email;
        if ($wantsPasswordChange) {
            $store['users'][$idx]['password_hash'] = password_hash($newPass, PASSWORD_BCRYPT);
        }
        if ($wantsUsernameChange) {
            $store['users'][$idx]['username'] = $newUsername;
        }
        $store['users'][$idx]['updated_at'] = date('Y-m-d H:i:s');

        return ['ok' => true, 'user' => $store['users'][$idx]];
    });

    if (empty($res['ok'])) {
        fm_json(['success' => false, 'error' => $res['error'] ?? 'Could not update profile.'], 400);
    }

    $_SESSION['fm_user'] = $res['user']['username'];
    fm_json([
        'success' => true,
        'message' => 'Profile updated.',
        'user' => [
            'username' => $res['user']['username'],
            'display_name' => $res['user']['display_name'],
            'email' => $res['user']['email'],
            'role' => $res['user']['role'],
        ],
    ]);
}

// 20. ADMIN: LIST USERS
if ($action === 'list_users') {
    fm_require_admin();
    $store = fm_load_auth_store();
    $usersOut = [];
    foreach ($store['users'] as $u) {
        $folderExists = false;
        $folderStats = ['files' => 0, 'bytes' => 0];
        if ($u['role'] !== 'admin') {
            $uDir = FM_BASE_DIR . DIRECTORY_SEPARATOR . $u['username'];
            $folderExists = is_dir($uDir);
            if ($folderExists) {
                $folderStats = fm_dir_stats($uDir);
            }
        }
        $usersOut[] = [
            'username' => $u['username'],
            'display_name' => $u['display_name'],
            'email' => $u['email'],
            'role' => $u['role'],
            'active' => $u['active'],
            'created_at' => $u['created_at'],
            'folder' => $u['role'] === 'admin' ? '/' : '/' . $u['username'],
            'folder_exists' => $folderExists,
            'file_count' => $folderStats['files'],
            'used_formatted' => $u['role'] === 'admin' ? 'All storage' : fm_format_size($folderStats['bytes']),
        ];
    }

    fm_json([
        'success' => true,
        'allow_registration' => $store['allow_registration'],
        'users' => $usersOut,
    ]);
}

// 21. ADMIN: CREATE USER
if ($action === 'create_user') {
    fm_require_admin();
    fm_verify_csrf();

    $username = trim((string)($_POST['username'] ?? ''));
    $displayName = trim((string)($_POST['display_name'] ?? ''));
    $email = trim((string)($_POST['email'] ?? ''));
    $password = (string)($_POST['password'] ?? '');
    $role = (($_POST['role'] ?? 'user') === 'admin') ? 'admin' : 'user';

    $uErr = fm_validate_username($username);
    if ($uErr !== null) {
        fm_json(['success' => false, 'error' => $uErr], 400);
    }
    if ($displayName === '') $displayName = $username;
    if ($email !== '' && !filter_var($email, FILTER_VALIDATE_EMAIL)) {
        fm_json(['success' => false, 'error' => 'Invalid email address.'], 400);
    }
    if (strlen($password) < 6) {
        fm_json(['success' => false, 'error' => 'Password must be at least 6 characters.'], 400);
    }

    $res = fm_mutate_auth_store(function (array &$store) use ($username, $displayName, $email, $password, $role) {
        if (fm_find_user_index($store, $username) >= 0) {
            return ['ok' => false, 'error' => 'That username already exists.'];
        }
        if ($role !== 'admin') {
            if (is_dir(FM_BASE_DIR)) {
                foreach (scandir(FM_BASE_DIR) ?: [] as $entry) {
                    if ($entry !== '.' && $entry !== '..' && strtolower($entry) === strtolower($username) && $entry !== $username) {
                        return ['ok' => false, 'error' => 'A folder with that name (different case) already exists.'];
                    }
                }
            }
            if (!fm_ensure_user_folder($username)) {
                return ['ok' => false, 'error' => 'Failed to create user workspace folder.'];
            }
        }

        $now = date('Y-m-d H:i:s');
        $store['users'][] = [
            'username' => $username,
            'display_name' => $displayName,
            'email' => $email,
            'role' => $role,
            'password_hash' => password_hash($password, PASSWORD_BCRYPT),
            'active' => true,
            'created_at' => $now,
            'updated_at' => $now,
        ];
        return ['ok' => true];
    });

    if (empty($res['ok'])) {
        fm_json(['success' => false, 'error' => $res['error'] ?? 'Could not create user.'], 400);
    }

    fm_json(['success' => true, 'message' => "Created account '{$username}'."]);
}

// 22. ADMIN: UPDATE USER
if ($action === 'update_user') {
    $admin = fm_require_admin();
    fm_verify_csrf();

    $targetUsername = trim((string)($_POST['username'] ?? ''));
    $newPassword = (string)($_POST['new_password'] ?? '');
    $role = isset($_POST['role']) ? (($_POST['role'] === 'admin') ? 'admin' : 'user') : null;
    $active = isset($_POST['active']) ? ($_POST['active'] === '1' || $_POST['active'] === 'true') : null;

    if ($newPassword !== '' && strlen($newPassword) < 6) {
        fm_json(['success' => false, 'error' => 'New password must be at least 6 characters.'], 400);
    }

    $res = fm_mutate_auth_store(function (array &$store) use ($admin, $targetUsername, $newPassword, $role, $active) {
        $idx = fm_find_user_index($store, $targetUsername);
        if ($idx < 0) {
            return ['ok' => false, 'error' => 'User not found.'];
        }

        $isSelf = strtolower($store['users'][$idx]['username']) === strtolower($admin['username']);
        if ($isSelf && $active === false) {
            return ['ok' => false, 'error' => 'You cannot disable your own account.'];
        }
        if ($isSelf && $role === 'user') {
            return ['ok' => false, 'error' => 'You cannot demote your own admin role.'];
        }

        // Ensure at least one active admin remains
        $activeAdmins = 0;
        foreach ($store['users'] as $i => $u) {
            $effRole = ($i === $idx && $role !== null) ? $role : $u['role'];
            $effActive = ($i === $idx && $active !== null) ? $active : $u['active'];
            if ($effRole === 'admin' && $effActive) $activeAdmins++;
        }
        if ($activeAdmins < 1) {
            return ['ok' => false, 'error' => 'At least one active administrator is required.'];
        }

        if ($role !== null) {
            $store['users'][$idx]['role'] = $role;
            if ($role === 'user') {
                fm_ensure_user_folder($store['users'][$idx]['username']);
            }
        }
        if ($active !== null) {
            $store['users'][$idx]['active'] = $active;
        }
        if ($newPassword !== '') {
            $store['users'][$idx]['password_hash'] = password_hash($newPassword, PASSWORD_BCRYPT);
        }
        $store['users'][$idx]['updated_at'] = date('Y-m-d H:i:s');
        return ['ok' => true];
    });

    if (empty($res['ok'])) {
        fm_json(['success' => false, 'error' => $res['error'] ?? 'Could not update user.'], 400);
    }

    fm_json(['success' => true, 'message' => "Updated user '{$targetUsername}'."]);
}

// 23. ADMIN: DELETE USER
if ($action === 'delete_user') {
    $admin = fm_require_admin();
    fm_verify_csrf();

    $targetUsername = trim((string)($_POST['username'] ?? ''));
    $deleteFolder = ($_POST['delete_folder'] ?? '0') === '1';

    if (strtolower($targetUsername) === strtolower($admin['username'])) {
        fm_json(['success' => false, 'error' => 'You cannot delete your own account.'], 400);
    }

    $res = fm_mutate_auth_store(function (array &$store) use ($targetUsername) {
        $idx = fm_find_user_index($store, $targetUsername);
        if ($idx < 0) {
            return ['ok' => false, 'error' => 'User not found.'];
        }
        $removed = $store['users'][$idx];
        array_splice($store['users'], $idx, 1);

        $activeAdmins = 0;
        foreach ($store['users'] as $u) {
            if ($u['role'] === 'admin' && !empty($u['active'])) $activeAdmins++;
        }
        if ($activeAdmins < 1) {
            return ['ok' => false, 'error' => 'At least one active administrator is required.'];
        }
        return ['ok' => true, 'removed' => $removed];
    });

    if (empty($res['ok'])) {
        fm_json(['success' => false, 'error' => $res['error'] ?? 'Could not delete user.'], 400);
    }

    if ($deleteFolder && ($res['removed']['role'] ?? 'user') !== 'admin') {
        $uDir = FM_BASE_DIR . DIRECTORY_SEPARATOR . $res['removed']['username'];
        if (is_dir($uDir)) {
            fm_delete_recursive($uDir);
        }
    }

    fm_json(['success' => true, 'message' => "Deleted user '{$targetUsername}'."]);
}

// 24. ADMIN: SAVE GLOBAL SETTINGS
if ($action === 'save_settings') {
    fm_require_admin();
    fm_verify_csrf();

    $allowReg = ($_POST['allow_registration'] ?? '1') === '1';
    $res = fm_mutate_auth_store(function (array &$store) use ($allowReg) {
        $store['allow_registration'] = $allowReg;
        return ['ok' => true];
    });

    if (empty($res['ok'])) {
        fm_json(['success' => false, 'error' => $res['error'] ?? 'Failed to save settings.'], 500);
    }
    fm_json(['success' => true, 'message' => $allowReg ? 'Public sign-ups enabled.' : 'Public sign-ups disabled.', 'allow_registration' => $allowReg]);
}

if ($action !== '') {
    fm_json(['success' => false, 'error' => 'Unknown action requested.'], 400);
}

// --- FRONTEND STATE ---
$authStore = fm_load_auth_store();
$allowRegistration = !empty($authStore['allow_registration']);
$is_authenticated = ($currentUser !== null);
$is_admin = fm_is_admin($currentUser);
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0, viewport-fit=cover">
    <title><?= htmlspecialchars(FM_APP_TITLE) ?> — File Manager</title>
    <meta name="description" content="ChunkCrate multi-user web file manager with 2 MB chunked uploads.">
    <link rel="manifest" href="manifest.json">
    <meta name="theme-color" content="#0f172a">
    <link rel="apple-touch-icon" sizes="180x180" href="assets/icons/apple-touch-icon.png">
    <link rel="icon" type="image/png" sizes="32x32" href="assets/icons/favicon-32x32.png">
    <link rel="icon" type="image/png" sizes="16x16" href="assets/icons/favicon-16x16.png">
    <link rel="shortcut icon" href="assets/icons/favicon.ico">
    <style>
        :root {
            --bg-canvas: #f8fafc;
            --bg-surface: #ffffff;
            --bg-subtle: #f1f5f9;
            --bg-hover: #f8fafc;

            --ink: #0f172a;
            --ink-muted: #475569;
            --ink-dim: #64748b;

            --line: #e2e8f0;
            --line-strong: #cbd5e1;

            --accent: #2563eb;
            --accent-hover: #1d4ed8;
            --accent-soft: #eff6ff;
            --accent-ink: #1e40af;

            --success: #059669;
            --success-soft: #ecfdf5;
            --danger: #dc2626;
            --danger-soft: #fef2f2;
            --warning: #d97706;
            --warning-soft: #fffbeb;

            --folder: #d97706;
            --radius-sm: 6px;
            --radius-md: 8px;
            --radius-lg: 12px;

            --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace;
        }

        *, *::before, *::after {
            box-sizing: border-box;
        }

        html, body {
            margin: 0;
            padding: 0;
        }

        body {
            font-family: var(--font-sans);
            font-size: 15px;
            line-height: 1.5;
            color: var(--ink);
            background-color: var(--bg-canvas);
            min-height: 100vh;
            display: flex;
            flex-direction: column;
            -webkit-font-smoothing: antialiased;
        }

        .svg-icon {
            display: inline-block;
            width: 16px;
            height: 16px;
            stroke-width: 1.85;
            stroke: currentColor;
            fill: none;
            stroke-linecap: round;
            stroke-linejoin: round;
            vertical-align: middle;
            flex-shrink: 0;
        }

        /* Header */
        .app-header {
            height: 56px;
            background: var(--bg-surface);
            border-bottom: 1px solid var(--line);
            position: sticky;
            top: 0;
            z-index: 40;
            padding: 0 24px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 16px;
        }

        .header-inner {
            max-width: 1240px;
            width: 100%;
            margin: 0 auto;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }

        .brand {
            display: inline-flex;
            align-items: center;
            gap: 10px;
            font-size: 16px;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: var(--ink);
            text-decoration: none;
        }

        .brand-mark {
            width: 26px;
            height: 26px;
            flex-shrink: 0;
            display: block;
        }

        .workspace-pill {
            font-size: 12px;
            font-family: var(--font-mono);
            font-weight: 500;
            color: var(--ink-muted);
            background: var(--bg-subtle);
            border: 1px solid var(--line);
            padding: 2px 8px;
            border-radius: 4px;
        }

        .header-actions {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        /* Buttons */
        .btn {
            display: inline-flex;
            align-items: center;
            justify-content: center;
            gap: 6px;
            height: 36px;
            padding: 0 12px;
            font-family: inherit;
            font-size: 13.5px;
            font-weight: 500;
            border-radius: var(--radius-sm);
            border: 1px solid var(--line-strong);
            background: var(--bg-surface);
            color: var(--ink);
            cursor: pointer;
            text-decoration: none;
            white-space: nowrap;
            transition: background-color 0.14s ease, border-color 0.14s ease, transform 0.09s ease;
            user-select: none;
        }

        .btn:hover:not(:disabled) {
            background: var(--bg-subtle);
            border-color: #94a3b8;
        }

        .btn:active:not(:disabled) {
            transform: scale(0.985);
        }

        .btn:focus-visible,
        .form-control:focus-visible,
        .search-input:focus-visible {
            outline: 2px solid var(--accent);
            outline-offset: 2px;
        }

        .btn:disabled {
            opacity: 0.55;
            cursor: not-allowed;
        }

        .btn-primary {
            background: var(--accent);
            border-color: var(--accent);
            color: #ffffff;
        }

        .btn-primary:hover:not(:disabled) {
            background: var(--accent-hover);
            border-color: var(--accent-hover);
        }

        .btn-danger {
            background: var(--bg-surface);
            border-color: #fecaca;
            color: var(--danger);
        }

        .btn-danger:hover:not(:disabled) {
            background: var(--danger);
            border-color: var(--danger);
            color: #ffffff;
        }

        .btn-sm {
            height: 30px;
            padding: 0 10px;
            font-size: 13px;
        }

        .btn-icon {
            width: 32px;
            height: 32px;
            padding: 0;
        }

        .btn-icon.btn-sm {
            width: 28px;
            height: 28px;
        }

        /* Layout Container */
        .container {
            max-width: 1240px;
            width: 100%;
            margin: 0 auto;
            padding: 20px 24px 40px;
            flex: 1;
            display: flex;
            flex-direction: column;
            gap: 14px;
        }

        /* Auth View */
        .auth-shell {
            flex: 1;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 32px 16px;
        }

        .auth-card {
            width: 100%;
            max-width: 410px;
            background: var(--bg-surface);
            border: 1px solid var(--line);
            border-radius: var(--radius-lg);
            padding: 28px;
        }

        .auth-head {
            display: flex;
            align-items: center;
            gap: 12px;
            margin-bottom: 20px;
        }

        .auth-head h1 {
            margin: 0;
            font-size: 18px;
            font-weight: 700;
            letter-spacing: -0.02em;
            color: var(--ink);
        }

        .auth-head p {
            margin: 2px 0 0;
            font-size: 13px;
            color: var(--ink-muted);
        }

        .auth-tabs {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 4px;
            background: var(--bg-subtle);
            border: 1px solid var(--line);
            border-radius: var(--radius-sm);
            padding: 3px;
            margin-bottom: 20px;
        }

        .auth-tab {
            height: 32px;
            border: none;
            background: transparent;
            border-radius: 4px;
            font-family: inherit;
            font-size: 13px;
            font-weight: 600;
            color: var(--ink-muted);
            cursor: pointer;
            transition: background-color 0.14s ease, color 0.14s ease;
        }

        .auth-tab.active {
            background: var(--bg-surface);
            color: var(--ink);
            box-shadow: 0 1px 2px rgba(15, 23, 42, 0.06);
        }

        .auth-error {
            background: var(--danger-soft);
            border: 1px solid #fecaca;
            color: var(--danger);
            border-radius: var(--radius-sm);
            padding: 10px 12px;
            font-size: 13px;
            margin-bottom: 16px;
        }

        /* Forms */
        .form-stack {
            display: flex;
            flex-direction: column;
            gap: 14px;
        }

        .form-group {
            display: flex;
            flex-direction: column;
            gap: 5px;
        }

        .form-label {
            font-size: 13px;
            font-weight: 500;
            color: var(--ink);
        }

        .form-hint {
            font-size: 12px;
            color: var(--ink-dim);
        }

        .form-control {
            width: 100%;
            height: 40px;
            padding: 0 11px;
            background: var(--bg-surface);
            border: 1px solid var(--line-strong);
            border-radius: var(--radius-sm);
            font-family: inherit;
            font-size: 14px;
            color: var(--ink);
            transition: border-color 0.14s ease;
        }

        .form-control:focus {
            border-color: var(--accent);
        }

        /* Nav & Breadcrumbs */
        .nav-bar {
            background: var(--bg-surface);
            border: 1px solid var(--line);
            border-radius: var(--radius-md);
            padding: 10px 14px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            flex-wrap: wrap;
            gap: 10px;
        }

        .breadcrumbs {
            display: flex;
            align-items: center;
            gap: 4px;
            flex-wrap: wrap;
            font-size: 13.5px;
        }

        .crumb-item {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            color: var(--ink-muted);
            padding: 3px 8px;
            border-radius: 4px;
            cursor: pointer;
            border: none;
            background: transparent;
            font-family: inherit;
            font-size: 13.5px;
        }

        .crumb-item:hover:not(.active) {
            background: var(--bg-subtle);
            color: var(--ink);
        }

        .crumb-item.active {
            color: var(--ink);
            font-weight: 600;
            cursor: default;
        }

        .crumb-sep {
            color: var(--ink-dim);
            font-size: 12px;
        }

        .disk-info {
            font-size: 12.5px;
            font-variant-numeric: tabular-nums;
            color: var(--ink-muted);
        }

        /* Toolbar */
        .toolbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            flex-wrap: wrap;
        }

        .toolbar-group {
            display: flex;
            align-items: center;
            gap: 8px;
            flex-wrap: wrap;
        }

        .search-box {
            position: relative;
            width: 240px;
        }

        .search-input {
            width: 100%;
            height: 36px;
            padding: 0 12px 0 34px;
            background: var(--bg-surface);
            border: 1px solid var(--line-strong);
            border-radius: var(--radius-sm);
            font-family: inherit;
            font-size: 13.5px;
            color: var(--ink);
        }

        .search-icon {
            position: absolute;
            left: 10px;
            top: 50%;
            transform: translateY(-50%);
            color: var(--ink-dim);
            pointer-events: none;
        }

        /* Drop Zone */
        .drop-zone {
            border: 1.5px dashed var(--line-strong);
            border-radius: var(--radius-md);
            padding: 28px 20px;
            background: var(--bg-surface);
            display: flex;
            flex-direction: column;
            align-items: center;
            justify-content: center;
            text-align: center;
            gap: 6px;
            cursor: pointer;
            transition: border-color 0.14s ease, background-color 0.14s ease;
        }

        .drop-zone:hover,
        .drop-zone.dragover {
            border-color: var(--accent);
            background: var(--accent-soft);
        }

        .drop-zone-left {
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 8px;
            pointer-events: none;
        }

        .drop-zone-left .svg-icon {
            color: var(--accent);
            width: 24px;
            height: 24px;
        }

        .drop-zone-title {
            font-size: 14px;
            font-weight: 600;
            color: var(--ink);
        }

        .drop-zone-meta {
            font-size: 12.5px;
            color: var(--ink-dim);
            pointer-events: none;
        }

        /* Batch Bar */
        .batch-bar {
            background: var(--ink);
            color: #ffffff;
            border-radius: var(--radius-md);
            padding: 8px 14px;
            display: none;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
        }

        .batch-bar.active {
            display: flex;
        }

        .batch-bar-count {
            font-size: 13.5px;
            font-weight: 500;
            font-variant-numeric: tabular-nums;
        }

        .batch-bar-actions {
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .btn-ghost-dark {
            background: rgba(255, 255, 255, 0.12);
            border-color: rgba(255, 255, 255, 0.22);
            color: #ffffff;
        }

        .btn-ghost-dark:hover:not(:disabled) {
            background: rgba(255, 255, 255, 0.2);
            border-color: rgba(255, 255, 255, 0.35);
        }

        /* File Table */
        .table-card {
            background: var(--bg-surface);
            border: 1px solid var(--line);
            border-radius: var(--radius-md);
            overflow: hidden;
        }

        .table-scroll {
            overflow-x: auto;
        }

        .file-table {
            width: 100%;
            border-collapse: collapse;
            text-align: left;
            font-size: 13.5px;
        }

        .file-table th {
            background: var(--bg-subtle);
            padding: 9px 12px;
            font-size: 12px;
            font-weight: 600;
            color: var(--ink-muted);
            border-bottom: 1px solid var(--line);
            user-select: none;
        }

        .file-table td {
            padding: 9px 12px;
            border-bottom: 1px solid var(--line);
            vertical-align: middle;
        }

        .file-table tbody tr:last-child td {
            border-bottom: none;
        }

        .file-table tbody tr:hover {
            background: var(--bg-hover);
        }

        .file-table tr.selected {
            background: var(--accent-soft);
        }

        .file-name-cell {
            display: flex;
            align-items: center;
            gap: 10px;
            cursor: pointer;
            font-weight: 500;
            color: var(--ink);
            min-width: 0;
        }

        .file-title {
            overflow: hidden;
            text-overflow: ellipsis;
            white-space: nowrap;
        }

        .file-table tr.is-dir .file-name-cell:hover .file-title {
            color: var(--accent);
        }

        .owner-tag {
            font-size: 11px;
            font-family: var(--font-mono);
            color: var(--accent-ink);
            background: var(--accent-soft);
            border: 1px solid #bfdbfe;
            padding: 1px 6px;
            border-radius: 4px;
            flex-shrink: 0;
        }

        .owner-tag.disabled {
            color: var(--danger);
            background: var(--danger-soft);
            border-color: #fecaca;
        }

        .icon-folder { color: var(--folder); }
        .icon-file { color: var(--ink-dim); }
        .icon-image { color: #0284c7; }
        .icon-archive { color: #dc2626; }
        .icon-code { color: #059669; }
        .icon-video { color: #0369a1; }
        .icon-audio { color: #be185d; }

        .num-cell {
            color: var(--ink-muted);
            font-size: 12.5px;
            font-variant-numeric: tabular-nums;
            white-space: nowrap;
        }

        .badge-perm {
            font-family: var(--font-mono);
            font-size: 12px;
            padding: 2px 6px;
            background: var(--bg-subtle);
            border: 1px solid var(--line);
            border-radius: 4px;
            color: var(--ink-muted);
            cursor: pointer;
        }

        .badge-perm:hover {
            background: #e2e8f0;
            color: var(--ink);
        }

        .actions-cell {
            display: flex;
            align-items: center;
            justify-content: flex-end;
            gap: 4px;
            position: relative;
        }

        .sort-btn {
            display: inline-flex;
            align-items: center;
            gap: 4px;
            border: none;
            background: transparent;
            padding: 0;
            font-family: inherit;
            font-size: inherit;
            font-weight: inherit;
            color: inherit;
            cursor: pointer;
        }

        .sort-btn:hover {
            color: var(--ink);
        }

        .sort-indicator {
            font-size: 11px;
            color: var(--accent);
        }

        .mobile-more-wrap {
            display: none;
            position: relative;
        }

        .row-dropdown {
            position: absolute;
            right: 0;
            top: calc(100% + 4px);
            min-width: 150px;
            background: var(--bg-surface);
            border: 1px solid var(--line-strong);
            border-radius: var(--radius-sm);
            box-shadow: 0 8px 20px rgba(15, 23, 42, 0.12);
            padding: 4px;
            z-index: 50;
            display: none;
            flex-direction: column;
        }

        .row-dropdown.open {
            display: flex;
        }

        .row-dropdown button,
        .row-dropdown a {
            display: flex;
            align-items: center;
            gap: 8px;
            width: 100%;
            padding: 7px 10px;
            border: none;
            background: transparent;
            color: var(--ink);
            font-family: inherit;
            font-size: 13px;
            text-align: left;
            text-decoration: none;
            border-radius: 4px;
            cursor: pointer;
        }

        .row-dropdown button:hover,
        .row-dropdown a:hover {
            background: var(--bg-subtle);
        }

        .row-dropdown button.danger {
            color: var(--danger);
        }

        .empty-state {
            padding: 48px 16px;
            text-align: center;
            color: var(--ink-muted);
            display: flex;
            flex-direction: column;
            align-items: center;
            gap: 6px;
        }

        .status-bar {
            padding: 9px 14px;
            font-size: 12.5px;
            color: var(--ink-muted);
            display: flex;
            justify-content: space-between;
            align-items: center;
            background: var(--bg-subtle);
            border-top: 1px solid var(--line);
            font-variant-numeric: tabular-nums;
        }

        /* Upload Progress Drawer */
        .upload-widget {
            position: fixed;
            bottom: 20px;
            right: 20px;
            width: 380px;
            max-width: calc(100vw - 32px);
            background: var(--bg-surface);
            border: 1px solid var(--line-strong);
            border-radius: var(--radius-lg);
            box-shadow: 0 10px 25px rgba(15, 23, 42, 0.1);
            z-index: 60;
            overflow: hidden;
            display: none;
        }

        .upload-widget.active {
            display: block;
        }

        .upload-widget-header {
            padding: 10px 14px;
            background: var(--bg-subtle);
            border-bottom: 1px solid var(--line);
            display: flex;
            align-items: center;
            justify-content: space-between;
        }

        .upload-widget-title {
            font-size: 13px;
            font-weight: 600;
            display: flex;
            align-items: center;
            gap: 8px;
        }

        .upload-widget-body {
            padding: 14px;
            display: flex;
            flex-direction: column;
            gap: 10px;
        }

        .upload-current-file {
            font-size: 13.5px;
            font-weight: 600;
            white-space: nowrap;
            overflow: hidden;
            text-overflow: ellipsis;
        }

        .progress-track {
            width: 100%;
            height: 6px;
            background: var(--line);
            border-radius: 999px;
            overflow: hidden;
        }

        .progress-fill {
            height: 100%;
            width: 0%;
            background: var(--accent);
            border-radius: 999px;
            transition: width 0.2s ease;
        }

        .upload-meta {
            display: flex;
            justify-content: space-between;
            font-size: 12px;
            font-variant-numeric: tabular-nums;
            color: var(--ink-muted);
        }

        .upload-status-badge {
            font-size: 12px;
            padding: 3px 8px;
            border-radius: 4px;
            background: var(--accent-soft);
            color: var(--accent-ink);
        }

        .upload-status-badge.error {
            background: var(--danger-soft);
            color: var(--danger);
        }

        .upload-status-badge.success {
            background: var(--success-soft);
            color: var(--success);
        }

        /* Modals */
        .modal-overlay {
            position: fixed;
            inset: 0;
            background: rgba(15, 23, 42, 0.45);
            display: none;
            align-items: center;
            justify-content: center;
            z-index: 100;
            padding: 16px;
        }

        .modal-overlay.active {
            display: flex;
        }

        .modal-card {
            background: var(--bg-surface);
            border: 1px solid var(--line);
            border-radius: var(--radius-lg);
            width: 100%;
            max-width: 440px;
            box-shadow: 0 18px 40px rgba(15, 23, 42, 0.16);
            overflow: hidden;
        }

        .modal-card.modal-lg {
            max-width: 860px;
        }

        .modal-header {
            padding: 12px 18px;
            border-bottom: 1px solid var(--line);
            display: flex;
            align-items: center;
            justify-content: space-between;
            background: var(--bg-surface);
        }

        .modal-title {
            margin: 0;
            font-size: 15px;
            font-weight: 600;
            color: var(--ink);
        }

        .modal-body {
            padding: 18px;
            display: flex;
            flex-direction: column;
            gap: 14px;
            max-height: 75vh;
            overflow-y: auto;
        }

        .modal-footer {
            padding: 12px 18px;
            background: var(--bg-subtle);
            border-top: 1px solid var(--line);
            display: flex;
            justify-content: flex-end;
            align-items: center;
            gap: 8px;
        }

        .code-editor-textarea {
            width: 100%;
            height: 460px;
            font-family: var(--font-mono);
            font-size: 13px;
            line-height: 1.55;
            background: #0f172a;
            color: #f8fafc;
            border: 1px solid var(--line);
            border-radius: var(--radius-sm);
            padding: 12px;
            outline: none;
            resize: vertical;
            white-space: pre;
            tab-size: 4;
        }

        /* Admin Users Table inside Modal */
        .users-toolbar {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            flex-wrap: wrap;
            padding-bottom: 12px;
            border-bottom: 1px solid var(--line);
        }

        .toggle-row {
            display: flex;
            align-items: center;
            gap: 8px;
            font-size: 13px;
            color: var(--ink);
            cursor: pointer;
        }

        .users-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
        }

        .users-table th {
            text-align: left;
            padding: 8px 10px;
            font-size: 11.5px;
            font-weight: 600;
            color: var(--ink-muted);
            background: var(--bg-subtle);
            border-bottom: 1px solid var(--line);
        }

        .users-table td {
            padding: 9px 10px;
            border-bottom: 1px solid var(--line);
            vertical-align: middle;
        }

        .users-table tr:last-child td {
            border-bottom: none;
        }

        .role-badge {
            display: inline-block;
            font-size: 11.5px;
            font-weight: 600;
            padding: 2px 7px;
            border-radius: 4px;
            background: var(--bg-subtle);
            color: var(--ink-muted);
            border: 1px solid var(--line);
        }

        .role-badge.admin {
            background: var(--ink);
            color: #ffffff;
            border-color: var(--ink);
        }

        .status-dot {
            display: inline-block;
            width: 7px;
            height: 7px;
            border-radius: 50%;
            margin-right: 5px;
            background: var(--success);
        }

        .status-dot.off {
            background: var(--danger);
        }

        .inline-grid-2 {
            display: grid;
            grid-template-columns: 1fr 1fr;
            gap: 10px;
        }

        /* Toasts */
        .toast-container {
            position: fixed;
            top: 68px;
            right: 20px;
            z-index: 120;
            display: flex;
            flex-direction: column;
            gap: 8px;
            pointer-events: none;
        }

        .toast {
            pointer-events: auto;
            min-width: 260px;
            max-width: 360px;
            background: var(--bg-surface);
            border: 1px solid var(--line-strong);
            border-left: 3px solid var(--accent);
            border-radius: var(--radius-sm);
            padding: 10px 12px;
            font-size: 13px;
            color: var(--ink);
            display: flex;
            align-items: center;
            gap: 8px;
            box-shadow: 0 8px 20px rgba(15, 23, 42, 0.1);
        }

        .toast.success { border-left-color: var(--success); }
        .toast.error { border-left-color: var(--danger); }

        .spinner {
            border: 2px solid var(--line);
            border-top-color: currentColor;
            border-radius: 50%;
            width: 14px;
            height: 14px;
            animation: spin 0.75s linear infinite;
            display: inline-block;
        }

        @keyframes spin {
            to { transform: rotate(360deg); }
        }

        .col-check { width: 36px; text-align: center; }
        .col-size { width: 96px; }
        .col-perms { width: 85px; }
        .col-date { width: 155px; }
        .col-actions { width: 220px; text-align: right; }

        @media (max-width: 768px) {
            .app-header { padding: 0 12px; }
            .container { padding: 12px; }
            .workspace-pill { display: none; }
            .hide-mobile { display: none; }
            #current-user-label {
                max-width: 78px;
                overflow: hidden;
                text-overflow: ellipsis;
                white-space: nowrap;
            }
            .header-actions { gap: 6px; }
            .toolbar { flex-direction: column; align-items: stretch; }
            .toolbar-group { gap: 6px; }
            .search-box { width: 100%; }
            .drop-zone { padding: 22px 16px; }
            .inline-grid-2 { grid-template-columns: 1fr; }
            .form-control, .search-input { font-size: 16px; }
            .table-card, .table-scroll { overflow: visible; }
            .file-table { table-layout: fixed; }
            .file-table th, .file-table td { padding: 8px 6px; }
            .col-check { width: 30px; }
            .col-size { width: 68px; }
            .col-actions { width: 74px; }
            .file-name-cell { gap: 6px; }
            .owner-tag { display: none; }
            .actions-desktop-only { display: none !important; }
            .mobile-more-wrap { display: inline-flex; gap: 4px; align-items: center; }
        }
    </style>
</head>
<body>

    <header class="app-header">
        <div class="header-inner">
            <div style="display: flex; align-items: center; gap: 10px;">
                <a href="?" class="brand">
                    <svg class="brand-mark" viewBox="0 0 32 32" aria-hidden="true">
                        <rect width="32" height="32" rx="7" fill="#0f172a"/>
                        <rect x="7" y="7" width="8" height="8" rx="2" fill="#f8fafc"/>
                        <rect x="17" y="7" width="8" height="8" rx="2" fill="#2563eb"/>
                        <rect x="7" y="17" width="8" height="8" rx="2" fill="#cbd5e1"/>
                        <rect x="17" y="17" width="8" height="8" rx="2" fill="#f8fafc"/>
                    </svg>
                    <span><?= htmlspecialchars(FM_APP_TITLE) ?></span>
                </a>
                <?php if ($is_authenticated): ?>
                <span class="workspace-pill" id="header-workspace-pill">
                    <?= $is_admin ? 'admin · /storage' : htmlspecialchars('/' . $currentUser['username']) ?>
                </span>
                <?php endif; ?>
            </div>

            <?php if ($is_authenticated): ?>
            <div class="header-actions">
                <?php if ($is_admin): ?>
                <button type="button" class="btn btn-sm" id="btn-open-users" title="Manage users">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M16 21v-2a4 4 0 0 0-4-4H6a4 4 0 0 0-4 4v2"/><circle cx="9" cy="7" r="4"/><path d="M22 21v-2a4 4 0 0 0-3-3.87"/><path d="M16 3.13a4 4 0 0 1 0 7.75"/></svg>
                    <span class="hide-mobile">Users</span>
                </button>
                <?php endif; ?>

                <button type="button" class="btn btn-sm" id="btn-open-profile" title="Profile & Password">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M20 21v-2a4 4 0 0 0-4-4H8a4 4 0 0 0-4 4v2"/><circle cx="12" cy="7" r="4"/></svg>
                    <span id="current-user-label"><?= htmlspecialchars($currentUser['display_name'] ?: $currentUser['username']) ?></span>
                </button>

                <button type="button" class="btn btn-sm btn-danger" id="btn-logout" title="Sign out">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M9 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h4"/><polyline points="16 17 21 12 16 7"/><line x1="21" y1="12" x2="9" y2="12"/></svg>
                    <span class="hide-mobile">Sign out</span>
                </button>
            </div>
            <?php endif; ?>
        </div>
    </header>

    <?php if (!$is_authenticated): ?>
    <main class="auth-shell">
        <div class="auth-card" id="auth-card">
            <div class="auth-head">
                <svg class="brand-mark" style="width: 34px; height: 34px;" viewBox="0 0 32 32" aria-hidden="true">
                    <rect width="32" height="32" rx="7" fill="#0f172a"/>
                    <rect x="7" y="7" width="8" height="8" rx="2" fill="#f8fafc"/>
                    <rect x="17" y="7" width="8" height="8" rx="2" fill="#2563eb"/>
                    <rect x="7" y="17" width="8" height="8" rx="2" fill="#cbd5e1"/>
                    <rect x="17" y="17" width="8" height="8" rx="2" fill="#f8fafc"/>
                </svg>
                <div>
                    <h1 id="auth-heading">Sign in to ChunkCrate</h1>
                    <p id="auth-subheading">Access your private storage workspace</p>
                </div>
            </div>

            <?php if ($allowRegistration): ?>
            <div class="auth-tabs" role="tablist">
                <button type="button" class="auth-tab active" data-auth-tab="login" role="tab" aria-selected="true">Sign in</button>
                <button type="button" class="auth-tab" data-auth-tab="register" role="tab" aria-selected="false">Create account</button>
            </div>
            <?php endif; ?>

            <?php if (!empty($login_error)): ?>
            <div class="auth-error"><?= htmlspecialchars($login_error) ?></div>
            <?php endif; ?>

            <form id="login-form" class="form-stack" method="POST" action="?action=login">
                <input type="hidden" name="action" value="login">
                <div class="form-group">
                    <label class="form-label" for="login-username">Username</label>
                    <input type="text" id="login-username" name="username" class="form-control" required autofocus autocomplete="username">
                </div>
                <div class="form-group">
                    <label class="form-label" for="login-password">Password</label>
                    <input type="password" id="login-password" name="password" class="form-control" required autocomplete="current-password">
                </div>
                <button type="submit" id="btn-submit-login" class="btn btn-primary" style="width: 100%; height: 40px;">
                    <span>Sign in</span>
                </button>
            </form>

            <?php if ($allowRegistration): ?>
            <form id="register-form" class="form-stack" style="display: none;">
                <div class="form-group">
                    <label class="form-label" for="reg-display-name">Display name</label>
                    <input type="text" id="reg-display-name" name="display_name" class="form-control" placeholder="e.g. Alex Rivera" maxlength="64" required>
                </div>
                <div class="form-group">
                    <label class="form-label" for="reg-username">Username</label>
                    <input type="text" id="reg-username" name="username" class="form-control" placeholder="e.g. alex" minlength="3" maxlength="32" pattern="[a-zA-Z0-9][a-zA-Z0-9._-]{1,30}[a-zA-Z0-9]" required autocomplete="username">
                    <span class="form-hint" id="reg-folder-preview">Creates a private folder named after your username.</span>
                </div>
                <div class="form-group">
                    <label class="form-label" for="reg-email">Email (optional)</label>
                    <input type="email" id="reg-email" name="email" class="form-control" placeholder="name@example.com" autocomplete="email">
                </div>
                <div class="inline-grid-2">
                    <div class="form-group">
                        <label class="form-label" for="reg-password">Password</label>
                        <input type="password" id="reg-password" name="password" class="form-control" minlength="6" required autocomplete="new-password">
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="reg-confirm">Confirm password</label>
                        <input type="password" id="reg-confirm" name="confirm_password" class="form-control" minlength="6" required autocomplete="new-password">
                    </div>
                </div>
                <button type="submit" id="btn-submit-register" class="btn btn-primary" style="width: 100%; height: 40px;">
                    <span>Create account</span>
                </button>
            </form>
            <?php endif; ?>
        </div>
    </main>
    <?php else: ?>
    <main class="container">
        <nav class="nav-bar" aria-label="Breadcrumb">
            <div class="breadcrumbs" id="breadcrumb-container"></div>
            <div class="disk-info" id="disk-info">Loading storage...</div>
        </nav>

        <div class="batch-bar" id="batch-bar">
            <span class="batch-bar-count" id="batch-selected-count">0 selected</span>
            <div class="batch-bar-actions">
                <button type="button" class="btn btn-sm btn-ghost-dark" id="btn-batch-move">Move</button>
                <button type="button" class="btn btn-sm btn-primary" id="btn-batch-zip">Zip</button>
                <button type="button" class="btn btn-sm btn-danger" id="btn-batch-delete">Delete</button>
                <button type="button" class="btn btn-sm btn-ghost-dark" id="btn-batch-clear">Clear</button>
            </div>
        </div>

        <div class="toolbar">
            <div class="toolbar-group">
                <button type="button" class="btn btn-primary" id="btn-trigger-upload">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="17 8 12 3 7 8"/><line x1="12" y1="3" x2="12" y2="15"/></svg>
                    <span>Upload files</span>
                </button>
                <input type="file" id="file-input" multiple style="display: none;">
                <input type="file" id="folder-input" webkitdirectory multiple style="display: none;">

                <button type="button" class="btn" id="btn-trigger-folder" title="Upload an entire folder">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/><polyline points="12 10 12 16"/><polyline points="9 13 12 10 15 13"/></svg>
                    <span class="hide-mobile">Upload folder</span>
                </button>

                <button type="button" class="btn" id="btn-new-folder">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/><line x1="12" y1="10" x2="12" y2="16"/><line x1="9" y1="13" x2="15" y2="13"/></svg>
                    <span>New folder</span>
                </button>

                <button type="button" class="btn" id="btn-new-file">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><line x1="12" y1="11" x2="12" y2="17"/><line x1="9" y1="14" x2="15" y2="14"/></svg>
                    <span>New file</span>
                </button>

                <button type="button" class="btn btn-icon" id="btn-refresh" title="Refresh" aria-label="Refresh file list">
                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M3 12a9 9 0 0 1 9-9 9.75 9.75 0 0 1 6.74 2.74L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-9 9 9.75 9.75 0 0 1-6.74-2.74L3 16"/><path d="M8 16H3v5"/></svg>
                </button>
            </div>

            <div class="search-box">
                <svg class="svg-icon search-icon" viewBox="0 0 24 24"><circle cx="11" cy="11" r="8"/><line x1="21" y1="21" x2="16.65" y2="16.65"/></svg>
                <input type="text" id="search-input" class="search-input" placeholder="Filter files (press /)..." aria-label="Filter files">
            </div>
        </div>

        <div class="drop-zone" id="drop-zone">
            <div class="drop-zone-left">
                <svg class="svg-icon" viewBox="0 0 24 24"><path d="M4 14.899A7 7 0 1 1 15.71 8h1.79a4.5 4.5 0 0 1 2.5 8.242"/><path d="M12 12v9"/><path d="m16 16-4-4-4 4"/></svg>
                <span class="drop-zone-title">Drop files or folders here, or click to upload</span>
            </div>
            <span class="drop-zone-meta">2 MB chunked transfer</span>
        </div>

        <div class="table-card">
            <div class="table-scroll">
                <table class="file-table">
                    <thead>
                        <tr>
                            <th class="col-check">
                                <input type="checkbox" id="select-all-checkbox" aria-label="Select all items">
                            </th>
                            <th>
                                <button type="button" class="sort-btn" data-sort="name">Name <span class="sort-indicator" id="sort-ind-name">↑</span></button>
                            </th>
                            <th class="col-size">
                                <button type="button" class="sort-btn" data-sort="size">Size <span class="sort-indicator" id="sort-ind-size"></span></button>
                            </th>
                            <th class="col-perms hide-mobile">Perms</th>
                            <th class="col-date hide-mobile">
                                <button type="button" class="sort-btn" data-sort="mtime">Modified <span class="sort-indicator" id="sort-ind-mtime"></span></button>
                            </th>
                            <th class="col-actions">Actions</th>
                        </tr>
                    </thead>
                    <tbody id="file-list-body"></tbody>
                </table>
            </div>
            <div class="status-bar">
                <span id="items-count">0 items</span>
                <span id="status-bar-right">2 MB chunk size · auto-retry enabled</span>
            </div>
        </div>
    </main>

    <!-- Upload Drawer -->
    <div class="upload-widget" id="upload-widget">
        <div class="upload-widget-header">
            <div class="upload-widget-title">
                <span class="spinner" id="upload-spinner"></span>
                <span id="upload-widget-header-title">Uploading</span>
            </div>
            <button type="button" class="btn btn-icon btn-sm" id="btn-close-upload-widget" aria-label="Close upload progress">
                <svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg>
            </button>
        </div>
        <div class="upload-widget-body">
            <div class="upload-current-file" id="upload-current-filename">Preparing...</div>
            <div class="progress-track">
                <div class="progress-fill" id="upload-progress-bar"></div>
            </div>
            <div class="upload-meta">
                <span id="upload-bytes-stats">0 B / 0 B (0%)</span>
                <span id="upload-speed-eta">0 B/s</span>
            </div>
            <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px;">
                <div id="upload-status-badge" class="upload-status-badge">
                    <span id="upload-status-text">Initializing</span>
                </div>
                <button type="button" class="btn btn-sm" id="btn-dismiss-upload" style="display: none;">Dismiss</button>
            </div>
        </div>
    </div>

    <!-- Modal: New Folder -->
    <div class="modal-overlay" id="modal-new-folder">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">New folder</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-new-folder">
                <div class="modal-body">
                    <div class="form-group">
                        <label class="form-label" for="folder-name-input">Folder name</label>
                        <input type="text" id="folder-name-input" class="form-control" placeholder="documents" required>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Create folder</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal: New File -->
    <div class="modal-overlay" id="modal-new-file">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">New file</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-new-file">
                <div class="modal-body">
                    <div class="form-group">
                        <label class="form-label" for="new-file-name-input">File name</label>
                        <input type="text" id="new-file-name-input" class="form-control" placeholder="notes.txt" required>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Create file</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal: Rename -->
    <div class="modal-overlay" id="modal-rename">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">Rename item</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-rename">
                <input type="hidden" id="rename-old-name">
                <div class="modal-body">
                    <div class="form-group">
                        <label class="form-label" for="rename-new-name">New name</label>
                        <input type="text" id="rename-new-name" class="form-control" required>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Save name</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal: Chmod -->
    <div class="modal-overlay" id="modal-chmod">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">Permissions</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-chmod">
                <input type="hidden" id="chmod-item-name">
                <div class="modal-body">
                    <div style="font-size: 13px; color: var(--ink-muted);">
                        Item: <strong id="chmod-display-name" style="color: var(--ink);"></strong>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="chmod-mode-input">Octal mode</label>
                        <input type="text" id="chmod-mode-input" class="form-control" placeholder="0644" required maxlength="4">
                        <span class="form-hint">Common values: 0644 for files, 0755 for directories</span>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Apply permissions</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal: Move Item(s) -->
    <div class="modal-overlay" id="modal-move">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">Move item(s)</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-move">
                <div class="modal-body">
                    <div style="font-size: 13px; color: var(--ink-muted);">
                        Moving: <strong id="move-items-summary" style="color: var(--ink);"></strong>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="move-destination-input">Destination folder path</label>
                        <input type="text" id="move-destination-input" class="form-control" placeholder="Leave blank for Home root, or e.g. docs/archive">
                        <span class="form-hint">Relative to your workspace root. Leave empty for Home.</span>
                    </div>
                    <div id="move-quick-folders" style="display: flex; flex-wrap: wrap; gap: 6px;"></div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Move here</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal: Zip Selected -->
    <div class="modal-overlay" id="modal-zip">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">Create zip archive</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-zip">
                <div class="modal-body">
                    <div class="form-group">
                        <label class="form-label" for="zip-archive-name">Archive filename</label>
                        <input type="text" id="zip-archive-name" class="form-control" required>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Create zip</button>
                </div>
            </form>
        </div>
    </div>

    <!-- Modal: Confirm Action / Delete -->
    <div class="modal-overlay" id="modal-confirm">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title" id="confirm-title">Confirm action</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <div class="modal-body">
                <p id="confirm-message" style="margin: 0; font-size: 14px; color: var(--ink);"></p>
                <p id="confirm-subtext" style="margin: 0; font-size: 13px; color: var(--ink-muted);"></p>
                <label class="toggle-row" id="confirm-extra-check-wrap" style="display: none;">
                    <input type="checkbox" id="confirm-extra-check">
                    <span id="confirm-extra-check-label"></span>
                </label>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn modal-close">Cancel</button>
                <button type="button" class="btn btn-danger" id="btn-confirm-accept">Confirm</button>
            </div>
        </div>
    </div>

    <!-- Modal: Code Editor -->
    <div class="modal-overlay" id="modal-editor">
        <div class="modal-card modal-lg">
            <div class="modal-header">
                <h3 class="modal-title" id="editor-title">Edit file</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <div class="modal-body" style="padding: 12px 18px;">
                <textarea id="editor-textarea" class="code-editor-textarea" spellcheck="false"></textarea>
            </div>
            <div class="modal-footer" style="justify-content: space-between;">
                <span id="editor-meta" style="font-size: 12px; color: var(--ink-dim); font-variant-numeric: tabular-nums;">Ctrl+S to save</span>
                <div style="display: flex; gap: 8px;">
                    <button type="button" class="btn modal-close">Close</button>
                    <button type="button" class="btn btn-primary" id="btn-save-editor">Save file</button>
                </div>
            </div>
        </div>
    </div>

    <!-- Modal: Media Viewer -->
    <div class="modal-overlay" id="modal-viewer">
        <div class="modal-card modal-lg">
            <div class="modal-header">
                <h3 class="modal-title" id="viewer-title">Preview</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <div class="modal-body" id="viewer-content" style="text-align: center; align-items: center; justify-content: center;"></div>
            <div class="modal-footer">
                <a href="#" class="btn btn-primary" id="viewer-download-link" download>Download file</a>
                <button type="button" class="btn modal-close">Close</button>
            </div>
        </div>
    </div>

    <!-- Modal: Profile & Security -->
    <div class="modal-overlay" id="modal-profile">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">Account profile</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-profile">
                <div class="modal-body">
                    <div style="display: flex; align-items: center; justify-content: space-between; background: var(--bg-subtle); border: 1px solid var(--line); border-radius: var(--radius-sm); padding: 10px 12px; font-size: 13px;">
                        <span>Workspace: <strong style="font-family: var(--font-mono);" id="profile-workspace-val"></strong></span>
                        <span class="role-badge <?= $is_admin ? 'admin' : '' ?>" id="profile-role-badge"><?= htmlspecialchars($currentUser['role']) ?></span>
                    </div>

                    <?php if ($is_admin): ?>
                    <div class="form-group">
                        <label class="form-label" for="profile-username">Admin username</label>
                        <input type="text" id="profile-username" class="form-control" value="<?= htmlspecialchars($currentUser['username']) ?>" required>
                    </div>
                    <?php endif; ?>

                    <div class="form-group">
                        <label class="form-label" for="profile-display-name">Display name</label>
                        <input type="text" id="profile-display-name" class="form-control" value="<?= htmlspecialchars($currentUser['display_name']) ?>" maxlength="64" required>
                    </div>

                    <div class="form-group">
                        <label class="form-label" for="profile-email">Email</label>
                        <input type="email" id="profile-email" class="form-control" value="<?= htmlspecialchars($currentUser['email']) ?>" placeholder="name@example.com">
                    </div>

                    <div style="border-top: 1px solid var(--line); padding-top: 12px; display: flex; flex-direction: column; gap: 12px;">
                        <div class="form-group">
                            <label class="form-label" for="profile-current-pass">Current password</label>
                            <input type="password" id="profile-current-pass" class="form-control" placeholder="Required only when changing password or username">
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="profile-new-pass">New password</label>
                            <input type="password" id="profile-new-pass" class="form-control" placeholder="Leave blank to keep current password" minlength="6">
                        </div>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Save profile</button>
                </div>
            </form>
        </div>
    </div>

    <?php if ($is_admin): ?>
    <!-- Modal: Admin User Management -->
    <div class="modal-overlay" id="modal-users">
        <div class="modal-card modal-lg">
            <div class="modal-header">
                <h3 class="modal-title">Manage users</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <div class="modal-body">
                <div class="users-toolbar">
                    <label class="toggle-row">
                        <input type="checkbox" id="toggle-allow-reg">
                        <span>Allow public account sign-up</span>
                    </label>
                    <button type="button" class="btn btn-sm btn-primary" id="btn-toggle-create-user">Add user</button>
                </div>

                <form id="form-admin-create-user" style="display: none; background: var(--bg-subtle); border: 1px solid var(--line); border-radius: var(--radius-md); padding: 14px;" class="form-stack">
                    <div class="inline-grid-2">
                        <div class="form-group">
                            <label class="form-label" for="admin-new-username">Username</label>
                            <input type="text" id="admin-new-username" class="form-control" placeholder="alice" minlength="3" maxlength="32" required>
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="admin-new-display">Display name</label>
                            <input type="text" id="admin-new-display" class="form-control" placeholder="Alice" maxlength="64">
                        </div>
                    </div>
                    <div class="inline-grid-2">
                        <div class="form-group">
                            <label class="form-label" for="admin-new-password">Password</label>
                            <input type="password" id="admin-new-password" class="form-control" minlength="6" required>
                        </div>
                        <div class="form-group">
                            <label class="form-label" for="admin-new-role">Role</label>
                            <select id="admin-new-role" class="form-control">
                                <option value="user">User (isolated folder)</option>
                                <option value="admin">Admin (all folders)</option>
                            </select>
                        </div>
                    </div>
                    <div style="display: flex; justify-content: flex-end; gap: 8px;">
                        <button type="button" class="btn btn-sm" id="btn-cancel-create-user">Cancel</button>
                        <button type="submit" class="btn btn-sm btn-primary">Create user</button>
                    </div>
                </form>

                <div class="table-scroll" style="border: 1px solid var(--line); border-radius: var(--radius-sm);">
                    <table class="users-table">
                        <thead>
                            <tr>
                                <th>User</th>
                                <th>Role</th>
                                <th>Folder</th>
                                <th>Usage</th>
                                <th>Status</th>
                                <th style="text-align: right;">Actions</th>
                            </tr>
                        </thead>
                        <tbody id="users-table-body"></tbody>
                    </table>
                </div>
            </div>
            <div class="modal-footer">
                <button type="button" class="btn modal-close">Close</button>
            </div>
        </div>
    </div>

    <!-- Modal: Admin Reset Password -->
    <div class="modal-overlay" id="modal-reset-pass">
        <div class="modal-card">
            <div class="modal-header">
                <h3 class="modal-title">Reset user password</h3>
                <button type="button" class="btn btn-icon btn-sm modal-close" aria-label="Close"><svg class="svg-icon" viewBox="0 0 24 24"><line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/></svg></button>
            </div>
            <form id="form-reset-pass">
                <input type="hidden" id="reset-pass-username">
                <div class="modal-body">
                    <div style="font-size: 13px; color: var(--ink-muted);">
                        Account: <strong id="reset-pass-label" style="color: var(--ink);"></strong>
                    </div>
                    <div class="form-group">
                        <label class="form-label" for="reset-pass-input">New password</label>
                        <input type="password" id="reset-pass-input" class="form-control" minlength="6" placeholder="Min. 6 characters" required>
                    </div>
                </div>
                <div class="modal-footer">
                    <button type="button" class="btn modal-close">Cancel</button>
                    <button type="submit" class="btn btn-primary">Update password</button>
                </div>
            </form>
        </div>
    </div>
    <?php endif; ?>
    <?php endif; ?>

    <div class="toast-container" id="toast-container"></div>

    <script src="assets/js/gsap.min.js"></script>
    <script>
    (function () {
        'use strict';

        const CSRF_TOKEN = '<?= $_SESSION['fm_csrf'] ?? '' ?>';
        const CHUNK_SIZE = <?= FM_CHUNK_SIZE ?>;
        const MAX_RETRIES = 3;
        const IS_ADMIN = <?= $is_admin ? 'true' : 'false' ?>;
        const HAS_GSAP = typeof window.gsap !== 'undefined';

        let motionEnabled = false;
        if (HAS_GSAP) {
            const mm = window.gsap.matchMedia();
            mm.add('(prefers-reduced-motion: no-preference)', () => {
                motionEnabled = true;
                return () => { motionEnabled = false; };
            });
        }

        function escapeHtml(text) {
            const div = document.createElement('div');
            div.textContent = String(text);
            return div.innerHTML;
        }

        function showToast(message, type = 'info') {
            const container = document.getElementById('toast-container');
            if (!container) return;
            const toast = document.createElement('div');
            toast.className = `toast ${type}`;
            toast.innerHTML = `<span>${escapeHtml(message)}</span>`;
            container.appendChild(toast);

            if (HAS_GSAP && motionEnabled) {
                window.gsap.fromTo(toast, { autoAlpha: 0, x: 18 }, { autoAlpha: 1, x: 0, duration: 0.22, ease: 'power2.out' });
            }

            setTimeout(() => {
                if (HAS_GSAP && motionEnabled) {
                    window.gsap.to(toast, {
                        autoAlpha: 0,
                        x: 18,
                        duration: 0.18,
                        ease: 'power2.in',
                        onComplete: () => toast.remove()
                    });
                } else {
                    toast.remove();
                }
            }, 3400);
        }

        function openModal(modal) {
            if (!modal) return;
            modal.classList.add('active');
            if (HAS_GSAP && motionEnabled) {
                const card = modal.querySelector('.modal-card');
                window.gsap.fromTo(modal, { autoAlpha: 0 }, { autoAlpha: 1, duration: 0.16, ease: 'power1.out', clearProps: 'opacity,visibility' });
                if (card) {
                    window.gsap.fromTo(card, { y: 10, scale: 0.98 }, { y: 0, scale: 1, duration: 0.2, ease: 'power2.out', clearProps: 'transform' });
                }
            }
        }

        function closeModal(modal) {
            if (!modal) return;
            modal.classList.remove('active');
        }

        document.querySelectorAll('.modal-close').forEach(btn => {
            btn.addEventListener('click', () => {
                const overlay = btn.closest('.modal-overlay');
                if (overlay) closeModal(overlay);
            });
        });

        document.querySelectorAll('.modal-overlay').forEach(overlay => {
            overlay.addEventListener('click', (e) => {
                if (e.target === overlay) closeModal(overlay);
            });
        });

        window.addEventListener('keydown', (e) => {
            if (e.key === 'Escape') {
                document.querySelectorAll('.modal-overlay.active').forEach(closeModal);
            }
        });

        if ('serviceWorker' in navigator) {
            window.addEventListener('load', () => {
                navigator.serviceWorker.register('sw.js').catch(() => {});
            });
        }

        // --- AUTH SCREEN ---
        const loginForm = document.getElementById('login-form');
        if (loginForm) {
            const authCard = document.getElementById('auth-card');
            if (HAS_GSAP && motionEnabled && authCard) {
                window.gsap.fromTo(authCard, { autoAlpha: 0, y: 12 }, { autoAlpha: 1, y: 0, duration: 0.32, ease: 'power2.out' });
            }

            const registerForm = document.getElementById('register-form');
            const authTabs = document.querySelectorAll('[data-auth-tab]');
            const authHeading = document.getElementById('auth-heading');
            const authSubheading = document.getElementById('auth-subheading');
            const regUsernameInput = document.getElementById('reg-username');
            const regFolderPreview = document.getElementById('reg-folder-preview');

            authTabs.forEach(tab => {
                tab.addEventListener('click', () => {
                    const target = tab.getAttribute('data-auth-tab');
                    authTabs.forEach(t => {
                        const active = t === tab;
                        t.classList.toggle('active', active);
                        t.setAttribute('aria-selected', active ? 'true' : 'false');
                    });

                    if (target === 'register' && registerForm) {
                        loginForm.style.display = 'none';
                        registerForm.style.display = 'flex';
                        authHeading.textContent = 'Create your account';
                        authSubheading.textContent = 'Get a private folder for your files';
                        if (HAS_GSAP && motionEnabled) {
                            window.gsap.fromTo(registerForm, { autoAlpha: 0, y: 6 }, { autoAlpha: 1, y: 0, duration: 0.2, ease: 'power2.out' });
                        }
                        const first = document.getElementById('reg-display-name');
                        if (first) first.focus();
                    } else {
                        if (registerForm) registerForm.style.display = 'none';
                        loginForm.style.display = 'flex';
                        authHeading.textContent = 'Sign in to ChunkCrate';
                        authSubheading.textContent = 'Access your private storage workspace';
                        if (HAS_GSAP && motionEnabled) {
                            window.gsap.fromTo(loginForm, { autoAlpha: 0, y: 6 }, { autoAlpha: 1, y: 0, duration: 0.2, ease: 'power2.out' });
                        }
                        document.getElementById('login-username').focus();
                    }
                });
            });

            if (regUsernameInput && regFolderPreview) {
                regUsernameInput.addEventListener('input', () => {
                    const val = regUsernameInput.value.trim();
                    regFolderPreview.textContent = val
                        ? `Private workspace folder: /storage/${val}`
                        : 'Creates a private folder named after your username.';
                });
            }

            loginForm.addEventListener('submit', async (e) => {
                e.preventDefault();
                const btn = document.getElementById('btn-submit-login');
                const origHtml = btn.innerHTML;
                btn.disabled = true;
                btn.innerHTML = '<span class="spinner"></span><span>Signing in...</span>';

                const fd = new FormData();
                fd.append('action', 'login');
                fd.append('ajax', '1');
                fd.append('csrf_token', CSRF_TOKEN);
                fd.append('username', document.getElementById('login-username').value.trim());
                fd.append('password', document.getElementById('login-password').value);

                try {
                    const res = await fetch('?action=login', {
                        method: 'POST',
                        headers: { 'Accept': 'application/json' },
                        body: fd
                    });
                    const data = await res.json();
                    if (data.success) {
                        window.location.href = window.location.pathname;
                    } else {
                        showToast(data.error || 'Sign in failed', 'error');
                        btn.disabled = false;
                        btn.innerHTML = origHtml;
                    }
                } catch (err) {
                    loginForm.submit();
                }
            });

            if (registerForm) {
                registerForm.addEventListener('submit', async (e) => {
                    e.preventDefault();
                    const btn = document.getElementById('btn-submit-register');
                    const origHtml = btn.innerHTML;
                    btn.disabled = true;
                    btn.innerHTML = '<span class="spinner"></span><span>Creating account...</span>';

                    const fd = new FormData();
                    fd.append('display_name', document.getElementById('reg-display-name').value.trim());
                    fd.append('username', document.getElementById('reg-username').value.trim());
                    fd.append('email', document.getElementById('reg-email').value.trim());
                    fd.append('password', document.getElementById('reg-password').value);
                    fd.append('confirm_password', document.getElementById('reg-confirm').value);
                    fd.append('csrf_token', CSRF_TOKEN);

                    try {
                        const res = await fetch('?action=register', { method: 'POST', body: fd });
                        const data = await res.json();
                        if (data.success) {
                            window.location.href = window.location.pathname;
                        } else {
                            showToast(data.error || 'Could not create account', 'error');
                            btn.disabled = false;
                            btn.innerHTML = origHtml;
                        }
                    } catch (err) {
                        showToast('Network error while creating account.', 'error');
                        btn.disabled = false;
                        btn.innerHTML = origHtml;
                    }
                });
            }
            return;
        }

        // --- AUTHENTICATED WORKSPACE ---
        let currentPath = '';
        let itemsList = [];
        let selectedItems = new Set();
        let uploadQueue = [];
        let isUploading = false;
        let activeEditorPath = '';
        let confirmCallback = null;

        const breadcrumbContainer = document.getElementById('breadcrumb-container');
        const fileListBody = document.getElementById('file-list-body');
        const searchInput = document.getElementById('search-input');
        const itemsCountSpan = document.getElementById('items-count');
        const diskInfoSpan = document.getElementById('disk-info');
        const dropZone = document.getElementById('drop-zone');
        const fileInput = document.getElementById('file-input');
        const selectAllCheckbox = document.getElementById('select-all-checkbox');

        const batchBar = document.getElementById('batch-bar');
        const batchSelectedCount = document.getElementById('batch-selected-count');

        const uploadWidget = document.getElementById('upload-widget');
        const uploadWidgetHeaderTitle = document.getElementById('upload-widget-header-title');
        const uploadCurrentFilename = document.getElementById('upload-current-filename');
        const uploadProgressBar = document.getElementById('upload-progress-bar');
        const uploadBytesStats = document.getElementById('upload-bytes-stats');
        const uploadSpeedEta = document.getElementById('upload-speed-eta');
        const uploadStatusBadge = document.getElementById('upload-status-badge');
        const uploadStatusText = document.getElementById('upload-status-text');
        const uploadSpinner = document.getElementById('upload-spinner');
        const btnDismissUpload = document.getElementById('btn-dismiss-upload');

        // Confirm modal
        const modalConfirm = document.getElementById('modal-confirm');
        const confirmTitle = document.getElementById('confirm-title');
        const confirmMessage = document.getElementById('confirm-message');
        const confirmSubtext = document.getElementById('confirm-subtext');
        const confirmExtraWrap = document.getElementById('confirm-extra-check-wrap');
        const confirmExtraCheck = document.getElementById('confirm-extra-check');
        const confirmExtraLabel = document.getElementById('confirm-extra-check-label');
        const btnConfirmAccept = document.getElementById('btn-confirm-accept');

        function askConfirm({ title, message, subtext = '', buttonText = 'Confirm', danger = true, checkboxLabel = '' }, onAccept) {
            confirmTitle.textContent = title;
            confirmMessage.textContent = message;
            confirmSubtext.textContent = subtext;
            confirmSubtext.style.display = subtext ? 'block' : 'none';
            btnConfirmAccept.textContent = buttonText;
            btnConfirmAccept.className = danger ? 'btn btn-danger' : 'btn btn-primary';
            if (checkboxLabel) {
                confirmExtraWrap.style.display = 'flex';
                confirmExtraCheck.checked = false;
                confirmExtraLabel.textContent = checkboxLabel;
            } else {
                confirmExtraWrap.style.display = 'none';
            }
            confirmCallback = onAccept;
            openModal(modalConfirm);
        }

        btnConfirmAccept.addEventListener('click', async () => {
            const cb = confirmCallback;
            const checked = confirmExtraCheck.checked;
            closeModal(modalConfirm);
            confirmCallback = null;
            if (cb) await cb(checked);
        });

        function formatBytes(bytes) {
            if (bytes === 0) return '0 B';
            const k = 1024;
            const sizes = ['B', 'KB', 'MB', 'GB', 'TB'];
            const i = Math.floor(Math.log(bytes) / Math.log(k));
            return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
        }

        function hideUploadWidget() {
            uploadWidget.classList.remove('active');
            uploadWidget.style.display = 'none';
        }

        document.getElementById('btn-close-upload-widget').addEventListener('click', hideUploadWidget);
        btnDismissUpload.addEventListener('click', hideUploadWidget);

        document.getElementById('btn-logout').addEventListener('click', async () => {
            try {
                await fetch('?action=logout', { method: 'POST' });
            } finally {
                window.location.reload();
            }
        });

        // --- PROFILE MODAL ---
        const modalProfile = document.getElementById('modal-profile');
        const formProfile = document.getElementById('form-profile');
        const profileWorkspaceVal = document.getElementById('profile-workspace-val');
        const currentUserLabel = document.getElementById('current-user-label');

        document.getElementById('btn-open-profile').addEventListener('click', () => {
            document.getElementById('profile-current-pass').value = '';
            document.getElementById('profile-new-pass').value = '';
            const pill = document.getElementById('header-workspace-pill');
            profileWorkspaceVal.textContent = pill ? pill.textContent.trim() : '/';
            openModal(modalProfile);
        });

        formProfile.addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData();
            fd.append('display_name', document.getElementById('profile-display-name').value.trim());
            fd.append('email', document.getElementById('profile-email').value.trim());
            fd.append('current_password', document.getElementById('profile-current-pass').value);
            fd.append('new_password', document.getElementById('profile-new-pass').value);
            const usernameEl = document.getElementById('profile-username');
            if (usernameEl) {
                fd.append('new_username', usernameEl.value.trim());
            }
            fd.append('csrf_token', CSRF_TOKEN);

            try {
                const res = await fetch('?action=update_profile', { method: 'POST', body: fd });
                const data = await res.json();
                if (data.success) {
                    showToast(data.message, 'success');
                    currentUserLabel.textContent = data.user.display_name || data.user.username;
                    closeModal(modalProfile);
                } else {
                    showToast(data.error || 'Could not update profile', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        });

        // --- ADMIN: USER MANAGEMENT ---
        if (IS_ADMIN) {
            const modalUsers = document.getElementById('modal-users');
            const usersTableBody = document.getElementById('users-table-body');
            const toggleAllowReg = document.getElementById('toggle-allow-reg');
            const formAdminCreateUser = document.getElementById('form-admin-create-user');
            const modalResetPass = document.getElementById('modal-reset-pass');
            const formResetPass = document.getElementById('form-reset-pass');

            async function loadUsers() {
                usersTableBody.innerHTML = '<tr><td colspan="6" style="text-align:center; padding: 20px; color: var(--ink-muted);">Loading users...</td></tr>';
                try {
                    const res = await fetch('?action=list_users');
                    const data = await res.json();
                    if (!data.success) {
                        showToast(data.error || 'Failed to load users', 'error');
                        return;
                    }
                    toggleAllowReg.checked = !!data.allow_registration;
                    renderUsersTable(data.users || []);
                } catch (err) {
                    showToast('Error loading users: ' + err.message, 'error');
                }
            }

            function renderUsersTable(users) {
                usersTableBody.innerHTML = '';
                users.forEach(u => {
                    const tr = document.createElement('tr');
                    tr.innerHTML = `
                        <td>
                            <div style="font-weight: 600;">${escapeHtml(u.display_name)}</div>
                            <div style="font-size: 12px; color: var(--ink-dim); font-family: var(--font-mono);">@${escapeHtml(u.username)}</div>
                        </td>
                        <td><span class="role-badge ${u.role === 'admin' ? 'admin' : ''}">${escapeHtml(u.role)}</span></td>
                        <td style="font-family: var(--font-mono); font-size: 12px;">${escapeHtml(u.folder)}</td>
                        <td class="num-cell">${escapeHtml(u.used_formatted)}</td>
                        <td>
                            <span class="status-dot ${u.active ? '' : 'off'}"></span>
                            <span>${u.active ? 'Active' : 'Disabled'}</span>
                        </td>
                        <td>
                            <div class="actions-cell">
                                ${u.role !== 'admin' ? `<button type="button" class="btn btn-sm user-open-folder" data-folder="${escapeHtml(u.username)}">Open folder</button>` : ''}
                                <button type="button" class="btn btn-sm user-reset-pass" data-user="${escapeHtml(u.username)}">Password</button>
                                <button type="button" class="btn btn-sm user-toggle-active" data-user="${escapeHtml(u.username)}" data-active="${u.active ? '1' : '0'}">${u.active ? 'Disable' : 'Enable'}</button>
                                <button type="button" class="btn btn-sm btn-danger user-delete" data-user="${escapeHtml(u.username)}" data-role="${escapeHtml(u.role)}">Delete</button>
                            </div>
                        </td>
                    `;

                    const openBtn = tr.querySelector('.user-open-folder');
                    if (openBtn) {
                        openBtn.addEventListener('click', () => {
                            closeModal(modalUsers);
                            loadDirectory(openBtn.getAttribute('data-folder'));
                        });
                    }

                    tr.querySelector('.user-reset-pass').addEventListener('click', () => {
                        document.getElementById('reset-pass-username').value = u.username;
                        document.getElementById('reset-pass-label').textContent = `${u.display_name} (@${u.username})`;
                        document.getElementById('reset-pass-input').value = '';
                        openModal(modalResetPass);
                        setTimeout(() => document.getElementById('reset-pass-input').focus(), 40);
                    });

                    tr.querySelector('.user-toggle-active').addEventListener('click', async () => {
                        const fd = new FormData();
                        fd.append('username', u.username);
                        fd.append('active', u.active ? '0' : '1');
                        fd.append('csrf_token', CSRF_TOKEN);
                        const res = await fetch('?action=update_user', { method: 'POST', body: fd });
                        const d = await res.json();
                        if (d.success) {
                            showToast(d.message, 'success');
                            loadUsers();
                            loadDirectory(currentPath);
                        } else {
                            showToast(d.error || 'Update failed', 'error');
                        }
                    });

                    tr.querySelector('.user-delete').addEventListener('click', () => {
                        askConfirm({
                            title: 'Delete user',
                            message: `Delete user account "${u.username}"?`,
                            subtext: 'This removes login access for this user.',
                            buttonText: 'Delete user',
                            danger: true,
                            checkboxLabel: u.role !== 'admin' ? `Also delete /storage/${u.username} and all files inside it` : ''
                        }, async (deleteFolder) => {
                            const fd = new FormData();
                            fd.append('username', u.username);
                            fd.append('delete_folder', deleteFolder ? '1' : '0');
                            fd.append('csrf_token', CSRF_TOKEN);
                            const res = await fetch('?action=delete_user', { method: 'POST', body: fd });
                            const d = await res.json();
                            if (d.success) {
                                showToast(d.message, 'success');
                                loadUsers();
                                loadDirectory(currentPath);
                            } else {
                                showToast(d.error || 'Delete failed', 'error');
                            }
                        });
                    });

                    usersTableBody.appendChild(tr);
                });
            }

            document.getElementById('btn-open-users').addEventListener('click', () => {
                formAdminCreateUser.style.display = 'none';
                openModal(modalUsers);
                loadUsers();
            });

            document.getElementById('btn-toggle-create-user').addEventListener('click', () => {
                const visible = formAdminCreateUser.style.display !== 'none';
                formAdminCreateUser.style.display = visible ? 'none' : 'flex';
                if (!visible) document.getElementById('admin-new-username').focus();
            });

            document.getElementById('btn-cancel-create-user').addEventListener('click', () => {
                formAdminCreateUser.style.display = 'none';
            });

            toggleAllowReg.addEventListener('change', async () => {
                const fd = new FormData();
                fd.append('allow_registration', toggleAllowReg.checked ? '1' : '0');
                fd.append('csrf_token', CSRF_TOKEN);
                const res = await fetch('?action=save_settings', { method: 'POST', body: fd });
                const d = await res.json();
                if (d.success) {
                    showToast(d.message, 'success');
                } else {
                    showToast(d.error || 'Failed to update setting', 'error');
                    toggleAllowReg.checked = !toggleAllowReg.checked;
                }
            });

            formAdminCreateUser.addEventListener('submit', async (e) => {
                e.preventDefault();
                const fd = new FormData();
                fd.append('username', document.getElementById('admin-new-username').value.trim());
                fd.append('display_name', document.getElementById('admin-new-display').value.trim());
                fd.append('password', document.getElementById('admin-new-password').value);
                fd.append('role', document.getElementById('admin-new-role').value);
                fd.append('csrf_token', CSRF_TOKEN);

                const res = await fetch('?action=create_user', { method: 'POST', body: fd });
                const d = await res.json();
                if (d.success) {
                    showToast(d.message, 'success');
                    formAdminCreateUser.reset();
                    formAdminCreateUser.style.display = 'none';
                    loadUsers();
                    loadDirectory(currentPath);
                } else {
                    showToast(d.error || 'Could not create user', 'error');
                }
            });

            formResetPass.addEventListener('submit', async (e) => {
                e.preventDefault();
                const fd = new FormData();
                fd.append('username', document.getElementById('reset-pass-username').value);
                fd.append('new_password', document.getElementById('reset-pass-input').value);
                fd.append('csrf_token', CSRF_TOKEN);
                const res = await fetch('?action=update_user', { method: 'POST', body: fd });
                const d = await res.json();
                if (d.success) {
                    showToast(d.message, 'success');
                    closeModal(modalResetPass);
                } else {
                    showToast(d.error || 'Failed to update password', 'error');
                }
            });
        }

        // --- ICONS ---
        function getFileIcon(item) {
            if (item.is_dir) {
                return `<svg class="svg-icon icon-folder" viewBox="0 0 24 24"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z" fill="currentColor" fill-opacity="0.14"/></svg>`;
            }
            if (item.is_image) {
                return `<svg class="svg-icon icon-image" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2"/><circle cx="9" cy="9" r="2"/><path d="m21 15-3.086-3.086a2 2 0 0 0-2.828 0L6 21"/></svg>`;
            }
            if (item.is_video) {
                return `<svg class="svg-icon icon-video" viewBox="0 0 24 24"><polygon points="23 7 16 12 23 17 23 7"/><rect width="14" height="14" x="1" y="5" rx="2"/></svg>`;
            }
            if (item.is_audio) {
                return `<svg class="svg-icon icon-audio" viewBox="0 0 24 24"><path d="M9 18V5l12-2v13"/><circle cx="6" cy="18" r="3"/><circle cx="18" cy="16" r="3"/></svg>`;
            }
            if (item.is_zip) {
                return `<svg class="svg-icon icon-archive" viewBox="0 0 24 24"><rect width="18" height="18" x="3" y="3" rx="2"/><line x1="12" y1="3" x2="12" y2="21"/><line x1="3" y1="12" x2="21" y2="12"/></svg>`;
            }
            if (item.is_editable) {
                return `<svg class="svg-icon icon-code" viewBox="0 0 24 24"><polyline points="16 18 22 12 16 6"/><polyline points="8 6 2 12 8 18"/></svg>`;
            }
            return `<svg class="svg-icon icon-file" viewBox="0 0 24 24"><path d="M14.5 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7.5L14.5 2z"/><polyline points="14 2 14 8 20 8"/></svg>`;
        }

        // --- DIRECTORY LOADING ---
        async function loadDirectory(path = '') {
            try {
                fileListBody.innerHTML = `<tr><td colspan="6" style="text-align:center; padding: 32px; color: var(--ink-muted);"><span class="spinner" style="margin-right: 8px; vertical-align: -2px;"></span>Loading files...</td></tr>`;
                const res = await fetch(`?action=list&path=${encodeURIComponent(path)}`);
                const data = await res.json();

                if (!data.success) {
                    showToast(data.error || 'Failed to load directory', 'error');
                    return;
                }

                currentPath = data.current_path;
                itemsList = data.items || [];
                selectedItems.clear();
                updateBatchBar();

                renderBreadcrumbs(currentPath);
                renderItems(getSortedFilteredItems());

                if (data.stats) {
                    diskInfoSpan.textContent = data.stats.used_space
                        ? `Used: ${data.stats.used_space} · Free: ${data.stats.free_space}`
                        : `Free: ${data.stats.free_space} / ${data.stats.total_space}`;
                }
            } catch (err) {
                showToast('Error loading directory: ' + err.message, 'error');
            }
        }

        function renderBreadcrumbs(path) {
            breadcrumbContainer.innerHTML = '';
            const homeBtn = document.createElement('button');
            homeBtn.type = 'button';
            homeBtn.className = 'crumb-item' + (path === '' ? ' active' : '');
            homeBtn.innerHTML = `<svg class="svg-icon" viewBox="0 0 24 24"><path d="m3 9 9-7 9 7v11a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z"/><polyline points="9 22 9 12 15 12 15 22"/></svg><span>Home</span>`;
            if (path !== '') {
                homeBtn.addEventListener('click', () => loadDirectory(''));
            }
            breadcrumbContainer.appendChild(homeBtn);

            if (path === '') return;

            const segments = path.split('/').filter(Boolean);
            let acc = '';
            segments.forEach((seg, idx) => {
                acc += (acc ? '/' : '') + seg;
                const targetPath = acc;
                const isLast = idx === segments.length - 1;

                const sep = document.createElement('span');
                sep.className = 'crumb-sep';
                sep.textContent = '/';
                breadcrumbContainer.appendChild(sep);

                const crumb = document.createElement('button');
                crumb.type = 'button';
                crumb.className = 'crumb-item' + (isLast ? ' active' : '');
                crumb.textContent = seg;
                if (!isLast) {
                    crumb.addEventListener('click', () => loadDirectory(targetPath));
                }
                breadcrumbContainer.appendChild(crumb);
            });
        }

        let sortBy = 'name';
        let sortDir = 'asc';

        function getSortedFilteredItems() {
            const q = searchInput.value.toLowerCase().trim();
            const list = q ? itemsList.filter(i => i.name.toLowerCase().includes(q)) : itemsList.slice();
            list.sort((a, b) => {
                if (a.is_dir !== b.is_dir) return a.is_dir ? -1 : 1;
                let cmp = 0;
                if (sortBy === 'size') cmp = (a.size || 0) - (b.size || 0);
                else if (sortBy === 'mtime') cmp = (a.mtime || 0) - (b.mtime || 0);
                else cmp = a.name.localeCompare(b.name, undefined, { sensitivity: 'base' });
                return sortDir === 'asc' ? cmp : -cmp;
            });
            return list;
        }

        function updateSortIndicators() {
            ['name', 'size', 'mtime'].forEach(col => {
                const el = document.getElementById('sort-ind-' + col);
                if (el) el.textContent = sortBy === col ? (sortDir === 'asc' ? '↑' : '↓') : '';
            });
        }

        document.querySelectorAll('.sort-btn').forEach(btn => {
            btn.addEventListener('click', () => {
                const col = btn.getAttribute('data-sort');
                if (sortBy === col) {
                    sortDir = sortDir === 'asc' ? 'desc' : 'asc';
                } else {
                    sortBy = col;
                    sortDir = col === 'name' ? 'asc' : 'desc';
                }
                updateSortIndicators();
                renderItems(getSortedFilteredItems());
            });
        });

        document.addEventListener('click', () => {
            document.querySelectorAll('.row-dropdown.open').forEach(m => m.classList.remove('open'));
        });

        function renderItems(items) {
            fileListBody.innerHTML = '';
            selectAllCheckbox.checked = false;

            if (items.length === 0) {
                fileListBody.innerHTML = `
                    <tr>
                        <td colspan="6">
                            <div class="empty-state">
                                <svg class="svg-icon" style="width: 32px; height: 32px; color: var(--ink-dim);" viewBox="0 0 24 24"><path d="M4 20h16a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.93a2 2 0 0 1-1.66-.9l-.82-1.2A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13c0 1.1.9 2 2 2Z"/></svg>
                                <div style="font-weight: 600; color: var(--ink);">This folder is empty</div>
                                <div style="font-size: 13px;">Drop files or folders above to upload.</div>
                            </div>
                        </td>
                    </tr>`;
                itemsCountSpan.textContent = '0 items';
                return;
            }

            itemsCountSpan.textContent = `${items.length} item${items.length === 1 ? '' : 's'}`;
            const rowsToAnimate = [];

            items.forEach((item, index) => {
                const tr = document.createElement('tr');
                if (item.is_dir) tr.classList.add('is-dir');
                if (selectedItems.has(item.name)) tr.classList.add('selected');

                const icon = getFileIcon(item);
                const itemPath = currentPath ? `${currentPath}/${item.name}` : item.name;
                const downloadUrl = `?action=download&path=${encodeURIComponent(itemPath)}`;
                const ownerBadge = item.owner
                    ? `<span class="owner-tag ${item.owner.active ? '' : 'disabled'}" title="User folder">${escapeHtml(item.owner.display_name || item.owner.username)}${item.owner.active ? '' : ' (disabled)'}</span>`
                    : '';

                tr.innerHTML = `
                    <td style="text-align: center;">
                        <input type="checkbox" class="row-checkbox" data-name="${escapeHtml(item.name)}" aria-label="Select ${escapeHtml(item.name)}" ${selectedItems.has(item.name) ? 'checked' : ''}>
                    </td>
                    <td>
                        <div class="file-name-cell">
                            ${icon}
                            <span class="file-title">${escapeHtml(item.name)}</span>
                            ${ownerBadge}
                        </div>
                    </td>
                    <td class="num-cell">${escapeHtml(item.size_formatted)}</td>
                    <td class="hide-mobile">
                        <button type="button" class="badge-perm action-chmod" title="Change permissions" data-name="${escapeHtml(item.name)}">${escapeHtml(item.perms)}</button>
                    </td>
                    <td class="num-cell hide-mobile">${escapeHtml(item.date_formatted)}</td>
                    <td>
                        <div class="actions-cell">
                            <span class="actions-desktop-only" style="display: inline-flex; gap: 4px;">
                                ${item.is_editable ? `
                                <button type="button" class="btn btn-icon btn-sm action-edit" title="Edit file" aria-label="Edit ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M12 20h9"/><path d="M16.5 3.5a2.121 2.121 0 0 1 3 3L7 19l-4 1 1-4L16.5 3.5z"/></svg>
                                </button>` : ''}
                                ${(item.is_image || item.is_video || item.is_audio || item.is_pdf) ? `
                                <button type="button" class="btn btn-icon btn-sm action-view" title="Preview" aria-label="Preview ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/><circle cx="12" cy="12" r="3"/></svg>
                                </button>` : ''}
                                ${item.is_zip ? `
                                <button type="button" class="btn btn-icon btn-sm action-unzip" title="Extract zip" aria-label="Extract ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><polyline points="21 8 21 21 3 21 3 8"/><line x1="1" y1="3" x2="23" y2="3"/><path d="M10 12h4"/></svg>
                                </button>` : ''}
                                ${!item.is_dir ? `
                                <a href="${downloadUrl}" download="${escapeHtml(item.name)}" class="btn btn-icon btn-sm action-download" title="Download" aria-label="Download ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                                </a>` : ''}
                                <button type="button" class="btn btn-icon btn-sm action-move" title="Move" aria-label="Move ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M5 12h14"/><path d="m12 5 7 7-7 7"/></svg>
                                </button>
                                <button type="button" class="btn btn-icon btn-sm action-duplicate" title="Duplicate" aria-label="Duplicate ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><rect width="13" height="13" x="9" y="9" rx="2"/><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"/></svg>
                                </button>
                                <button type="button" class="btn btn-icon btn-sm action-rename" title="Rename" aria-label="Rename ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M17 3a2.828 2.828 0 1 1 4 4L7.5 20.5 2 22l1.5-5.5L17 3z"/></svg>
                                </button>
                                <button type="button" class="btn btn-icon btn-sm btn-danger action-delete" title="Delete" aria-label="Delete ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><polyline points="3 6 5 6 21 6"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>
                                </button>
                            </span>
                            <div class="mobile-more-wrap">
                                ${!item.is_dir ? `
                                <a href="${downloadUrl}" download="${escapeHtml(item.name)}" class="btn btn-icon btn-sm action-download-m" title="Download" aria-label="Download ${escapeHtml(item.name)}">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"/><polyline points="7 10 12 15 17 10"/><line x1="12" y1="15" x2="12" y2="3"/></svg>
                                </a>` : ''}
                                <button type="button" class="btn btn-icon btn-sm action-more-toggle" aria-label="More actions">
                                    <svg class="svg-icon" viewBox="0 0 24 24"><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/><circle cx="5" cy="12" r="1"/></svg>
                                </button>
                                <div class="row-dropdown">
                                    ${item.is_editable ? `<button type="button" class="m-edit">Edit</button>` : ''}
                                    ${(item.is_image || item.is_video || item.is_audio || item.is_pdf) ? `<button type="button" class="m-view">Preview</button>` : ''}
                                    ${item.is_zip ? `<button type="button" class="m-unzip">Extract zip</button>` : ''}
                                    <button type="button" class="m-move">Move</button>
                                    <button type="button" class="m-duplicate">Duplicate</button>
                                    <button type="button" class="m-rename">Rename</button>
                                    <button type="button" class="m-chmod">Permissions (${escapeHtml(item.perms)})</button>
                                    <button type="button" class="m-delete danger">Delete</button>
                                </div>
                            </div>
                        </div>
                    </td>
                `;

                tr.querySelector('.file-name-cell').addEventListener('click', () => {
                    if (item.is_dir) {
                        loadDirectory(currentPath ? `${currentPath}/${item.name}` : item.name);
                    } else if (item.is_editable) {
                        openEditor(item.name);
                    } else if (item.is_image || item.is_video || item.is_audio || item.is_pdf) {
                        openViewer(item);
                    } else {
                        downloadFile(item.name);
                    }
                });

                const cb = tr.querySelector('.row-checkbox');
                cb.addEventListener('change', (e) => {
                    if (e.target.checked) selectedItems.add(item.name);
                    else selectedItems.delete(item.name);
                    tr.classList.toggle('selected', e.target.checked);
                    updateBatchBar();
                });

                const triggerDelete = () => {
                    askConfirm({
                        title: 'Delete item',
                        message: `Permanently delete "${item.name}"?`,
                        subtext: item.is_dir ? 'All files and subfolders inside it will be deleted.' : 'This action cannot be undone.',
                        buttonText: 'Delete',
                        danger: true
                    }, () => deleteItems([item.name]));
                };

                const btnEdit = tr.querySelector('.action-edit');
                if (btnEdit) btnEdit.addEventListener('click', (e) => { e.stopPropagation(); openEditor(item.name); });

                const btnView = tr.querySelector('.action-view');
                if (btnView) btnView.addEventListener('click', (e) => { e.stopPropagation(); openViewer(item); });

                const btnUnzip = tr.querySelector('.action-unzip');
                if (btnUnzip) btnUnzip.addEventListener('click', (e) => { e.stopPropagation(); extractZip(item.name); });

                const btnDownload = tr.querySelector('.action-download');
                if (btnDownload) btnDownload.addEventListener('click', (e) => e.stopPropagation());
                const btnDownloadM = tr.querySelector('.action-download-m');
                if (btnDownloadM) btnDownloadM.addEventListener('click', (e) => e.stopPropagation());

                tr.querySelector('.action-move').addEventListener('click', (e) => { e.stopPropagation(); openMoveModal([item.name]); });
                tr.querySelector('.action-duplicate').addEventListener('click', (e) => { e.stopPropagation(); duplicateItem(item.name); });
                tr.querySelector('.action-rename').addEventListener('click', (e) => { e.stopPropagation(); openRenameModal(item.name); });
                tr.querySelector('.action-delete').addEventListener('click', (e) => { e.stopPropagation(); triggerDelete(); });
                tr.querySelector('.action-chmod').addEventListener('click', (e) => {
                    e.stopPropagation();
                    openChmodModal(item.name, item.perms);
                });

                // Mobile overflow menu wiring
                const moreBtn = tr.querySelector('.action-more-toggle');
                const dropdown = tr.querySelector('.row-dropdown');
                moreBtn.addEventListener('click', (e) => {
                    e.stopPropagation();
                    const isOpen = dropdown.classList.contains('open');
                    document.querySelectorAll('.row-dropdown.open').forEach(m => m.classList.remove('open'));
                    if (!isOpen) dropdown.classList.add('open');
                });
                const mEdit = dropdown.querySelector('.m-edit');
                if (mEdit) mEdit.addEventListener('click', () => openEditor(item.name));
                const mView = dropdown.querySelector('.m-view');
                if (mView) mView.addEventListener('click', () => openViewer(item));
                const mUnzip = dropdown.querySelector('.m-unzip');
                if (mUnzip) mUnzip.addEventListener('click', () => extractZip(item.name));
                dropdown.querySelector('.m-move').addEventListener('click', () => openMoveModal([item.name]));
                dropdown.querySelector('.m-duplicate').addEventListener('click', () => duplicateItem(item.name));
                dropdown.querySelector('.m-rename').addEventListener('click', () => openRenameModal(item.name));
                dropdown.querySelector('.m-chmod').addEventListener('click', () => openChmodModal(item.name, item.perms));
                dropdown.querySelector('.m-delete').addEventListener('click', triggerDelete);

                fileListBody.appendChild(tr);
                if (index < 20) rowsToAnimate.push(tr);
            });

            if (HAS_GSAP && motionEnabled && rowsToAnimate.length > 0) {
                window.gsap.fromTo(rowsToAnimate, { autoAlpha: 0, y: 4 }, {
                    autoAlpha: 1,
                    y: 0,
                    duration: 0.18,
                    stagger: 0.015,
                    ease: 'power1.out',
                    clearProps: 'transform,opacity,visibility'
                });
            }
        }

        // --- BATCH ACTIONS ---
        selectAllCheckbox.addEventListener('change', () => {
            selectedItems.clear();
            fileListBody.querySelectorAll('.row-checkbox').forEach(cb => {
                cb.checked = selectAllCheckbox.checked;
                const name = cb.getAttribute('data-name');
                if (selectAllCheckbox.checked) selectedItems.add(name);
                cb.closest('tr').classList.toggle('selected', selectAllCheckbox.checked);
            });
            updateBatchBar();
        });

        function updateBatchBar() {
            if (selectedItems.size > 0) {
                batchBar.classList.add('active');
                batchSelectedCount.textContent = `${selectedItems.size} selected`;
            } else {
                batchBar.classList.remove('active');
            }
        }

        document.getElementById('btn-batch-clear').addEventListener('click', () => {
            selectedItems.clear();
            selectAllCheckbox.checked = false;
            fileListBody.querySelectorAll('.row-checkbox').forEach(cb => {
                cb.checked = false;
                cb.closest('tr').classList.remove('selected');
            });
            updateBatchBar();
        });

        async function deleteItems(names) {
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('csrf_token', CSRF_TOKEN);
            names.forEach(item => fd.append('items[]', item));

            try {
                const res = await fetch('?action=delete', { method: 'POST', body: fd });
                const data = await res.json();
                if (data.success) {
                    showToast(data.message, 'success');
                    loadDirectory(currentPath);
                } else {
                    showToast(data.error || 'Delete failed', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        }

        document.getElementById('btn-batch-delete').addEventListener('click', () => {
            if (selectedItems.size === 0) return;
            const list = Array.from(selectedItems);
            askConfirm({
                title: 'Delete selected items',
                message: `Permanently delete ${list.length} selected item(s)?`,
                subtext: 'Folders and their contents will be removed permanently.',
                buttonText: 'Delete all',
                danger: true
            }, () => deleteItems(list));
        });

        const modalZip = document.getElementById('modal-zip');
        const zipArchiveInput = document.getElementById('zip-archive-name');
        document.getElementById('btn-batch-zip').addEventListener('click', () => {
            if (selectedItems.size === 0) return;
            zipArchiveInput.value = 'archive_' + new Date().toISOString().slice(0, 10) + '.zip';
            openModal(modalZip);
            setTimeout(() => zipArchiveInput.focus(), 40);
        });

        document.getElementById('form-zip').addEventListener('submit', async (e) => {
            e.preventDefault();
            const archiveName = zipArchiveInput.value.trim();
            if (!archiveName || selectedItems.size === 0) return;

            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('archive_name', archiveName);
            fd.append('csrf_token', CSRF_TOKEN);
            selectedItems.forEach(item => fd.append('items[]', item));

            closeModal(modalZip);
            showToast('Creating zip archive...', 'info');
            try {
                const res = await fetch('?action=zip', { method: 'POST', body: fd });
                const data = await res.json();
                if (data.success) {
                    showToast(data.message, 'success');
                    loadDirectory(currentPath);
                } else {
                    showToast(data.error || 'Zip failed', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        });

        // --- MOVE ---
        const modalMove = document.getElementById('modal-move');
        const moveItemsSummary = document.getElementById('move-items-summary');
        const moveDestInput = document.getElementById('move-destination-input');
        const moveQuickFolders = document.getElementById('move-quick-folders');
        let pendingMoveItems = [];

        function openMoveModal(names) {
            pendingMoveItems = names.slice();
            moveItemsSummary.textContent = names.length === 1 ? names[0] : `${names.length} items`;
            moveDestInput.value = '';
            moveQuickFolders.innerHTML = '';

            const addQuickChip = (label, dest) => {
                const b = document.createElement('button');
                b.type = 'button';
                b.className = 'btn btn-sm';
                b.textContent = label;
                b.addEventListener('click', () => { moveDestInput.value = dest; });
                moveQuickFolders.appendChild(b);
            };
            if (currentPath !== '') {
                addQuickChip('Home (/)', '');
                const parts = currentPath.split('/');
                if (parts.length > 1) {
                    addQuickChip('Parent (..)', parts.slice(0, -1).join('/'));
                }
            }
            itemsList.filter(i => i.is_dir && !pendingMoveItems.includes(i.name)).slice(0, 8).forEach(dir => {
                const dest = currentPath ? `${currentPath}/${dir.name}` : dir.name;
                addQuickChip(dir.name + '/', dest);
            });

            openModal(modalMove);
            setTimeout(() => moveDestInput.focus(), 40);
        }

        document.getElementById('btn-batch-move').addEventListener('click', () => {
            if (selectedItems.size === 0) return;
            openMoveModal(Array.from(selectedItems));
        });

        document.getElementById('form-move').addEventListener('submit', async (e) => {
            e.preventDefault();
            if (pendingMoveItems.length === 0) return;
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('destination', moveDestInput.value.trim());
            fd.append('csrf_token', CSRF_TOKEN);
            pendingMoveItems.forEach(item => fd.append('items[]', item));

            try {
                const res = await fetch('?action=move', { method: 'POST', body: fd });
                const d = await res.json();
                if (d.success) {
                    showToast(d.message, 'success');
                    closeModal(modalMove);
                    loadDirectory(currentPath);
                } else {
                    showToast(d.error || 'Move failed', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        });

        // --- SEARCH ---
        searchInput.addEventListener('input', () => {
            renderItems(getSortedFilteredItems());
        });

        window.addEventListener('keydown', (e) => {
            if (e.key === '/' && document.activeElement.tagName !== 'INPUT' && document.activeElement.tagName !== 'TEXTAREA') {
                e.preventDefault();
                searchInput.focus();
            }
        });

        // --- FILE OPERATIONS ---
        function downloadFile(name) {
            const filePath = currentPath ? `${currentPath}/${name}` : name;
            const a = document.createElement('a');
            a.href = `?action=download&path=${encodeURIComponent(filePath)}`;
            a.setAttribute('download', name);
            a.style.display = 'none';
            document.body.appendChild(a);
            a.click();
            setTimeout(() => a.remove(), 500);
        }

        async function duplicateItem(name) {
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('name', name);
            fd.append('csrf_token', CSRF_TOKEN);

            try {
                const res = await fetch('?action=duplicate', { method: 'POST', body: fd });
                const data = await res.json();
                if (data.success) {
                    showToast(data.message, 'success');
                    loadDirectory(currentPath);
                } else {
                    showToast(data.error || 'Duplicate failed', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            }
        }

        function extractZip(name) {
            askConfirm({
                title: 'Extract archive',
                message: `Extract "${name}" into the current folder?`,
                subtext: 'Existing files with the same name may be overwritten.',
                buttonText: 'Extract here',
                danger: false
            }, async () => {
                const fd = new FormData();
                fd.append('path', currentPath);
                fd.append('name', name);
                fd.append('csrf_token', CSRF_TOKEN);
                showToast('Extracting archive...', 'info');
                try {
                    const res = await fetch('?action=unzip', { method: 'POST', body: fd });
                    const data = await res.json();
                    if (data.success) {
                        showToast(data.message, 'success');
                        loadDirectory(currentPath);
                    } else {
                        showToast(data.error || 'Extraction failed', 'error');
                    }
                } catch (err) {
                    showToast('Error: ' + err.message, 'error');
                }
            });
        }

        // --- EDITOR ---
        const modalEditor = document.getElementById('modal-editor');
        const editorTitle = document.getElementById('editor-title');
        const editorTextarea = document.getElementById('editor-textarea');
        const editorMeta = document.getElementById('editor-meta');
        const btnSaveEditor = document.getElementById('btn-save-editor');
        let editorBaseName = '';
        let editorDirty = false;

        function updateEditorMeta() {
            const val = editorTextarea.value;
            const lines = val === '' ? 1 : val.split('\n').length;
            if (editorMeta) {
                editorMeta.textContent = `${lines} lines · ${val.length} chars · Ctrl+S to save`;
            }
            editorTitle.textContent = `Edit: ${editorBaseName}${editorDirty ? ' *' : ''}`;
        }

        editorTextarea.addEventListener('input', () => {
            editorDirty = true;
            updateEditorMeta();
        });

        editorTextarea.addEventListener('keydown', (e) => {
            if (e.key === 'Tab') {
                e.preventDefault();
                const start = editorTextarea.selectionStart;
                const end = editorTextarea.selectionEnd;
                editorTextarea.value = editorTextarea.value.substring(0, start) + '    ' + editorTextarea.value.substring(end);
                editorTextarea.selectionStart = editorTextarea.selectionEnd = start + 4;
                editorDirty = true;
                updateEditorMeta();
            }
        });

        async function openEditor(name) {
            activeEditorPath = currentPath ? `${currentPath}/${name}` : name;
            editorBaseName = name;
            editorDirty = false;
            editorTitle.textContent = `Edit: ${name}`;
            editorTextarea.value = 'Loading...';
            openModal(modalEditor);

            try {
                const res = await fetch(`?action=read_file&path=${encodeURIComponent(activeEditorPath)}`);
                const data = await res.json();
                if (data.success) {
                    editorTextarea.value = data.content;
                    editorDirty = false;
                    updateEditorMeta();
                    setTimeout(() => editorTextarea.focus(), 40);
                } else {
                    showToast(data.error || 'Failed to read file', 'error');
                    closeModal(modalEditor);
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
                closeModal(modalEditor);
            }
        }

        async function saveEditorContent() {
            if (!activeEditorPath) return;
            const fd = new FormData();
            fd.append('path', activeEditorPath);
            fd.append('content', editorTextarea.value);
            fd.append('csrf_token', CSRF_TOKEN);
            btnSaveEditor.textContent = 'Saving...';

            try {
                const res = await fetch('?action=save_file', { method: 'POST', body: fd });
                const data = await res.json();
                if (data.success) {
                    editorDirty = false;
                    updateEditorMeta();
                    showToast(data.message, 'success');
                } else {
                    showToast(data.error || 'Save failed', 'error');
                }
            } catch (err) {
                showToast('Error: ' + err.message, 'error');
            } finally {
                btnSaveEditor.textContent = 'Save file';
            }
        }

        btnSaveEditor.addEventListener('click', saveEditorContent);
        window.addEventListener('keydown', (e) => {
            if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 's' && modalEditor.classList.contains('active')) {
                e.preventDefault();
                saveEditorContent();
            }
        });

        // --- VIEWER ---
        const modalViewer = document.getElementById('modal-viewer');
        const viewerTitle = document.getElementById('viewer-title');
        const viewerContent = document.getElementById('viewer-content');
        const viewerDownloadLink = document.getElementById('viewer-download-link');

        function openViewer(item) {
            const filePath = currentPath ? `${currentPath}/${item.name}` : item.name;
            const rawUrl = `?action=raw&path=${encodeURIComponent(filePath)}`;
            const downloadUrl = `?action=download&path=${encodeURIComponent(filePath)}`;
            viewerTitle.textContent = item.name;
            viewerDownloadLink.href = downloadUrl;
            viewerDownloadLink.setAttribute('download', item.name);
            viewerContent.innerHTML = '';

            if (item.is_image) {
                viewerContent.innerHTML = `<img src="${rawUrl}" alt="${escapeHtml(item.name)}" style="max-width: 100%; max-height: 70vh; border-radius: 6px;">`;
            } else if (item.is_video) {
                viewerContent.innerHTML = `<video controls autoplay style="max-width: 100%; max-height: 70vh; border-radius: 6px;"><source src="${rawUrl}"></video>`;
            } else if (item.is_audio) {
                viewerContent.innerHTML = `<div style="padding: 24px; width: 100%;"><audio controls autoplay style="width: 100%;"><source src="${rawUrl}"></audio></div>`;
            } else if (item.is_pdf) {
                viewerContent.innerHTML = `<iframe src="${rawUrl}" style="width: 100%; height: 70vh; border: none; border-radius: 6px;"></iframe>`;
            }
            openModal(modalViewer);
        }

        // --- NEW FOLDER / FILE / RENAME / CHMOD ---
        const modalNewFolder = document.getElementById('modal-new-folder');
        const folderNameInput = document.getElementById('folder-name-input');
        document.getElementById('btn-new-folder').addEventListener('click', () => {
            folderNameInput.value = '';
            openModal(modalNewFolder);
            setTimeout(() => folderNameInput.focus(), 40);
        });
        document.getElementById('form-new-folder').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('name', folderNameInput.value.trim());
            fd.append('csrf_token', CSRF_TOKEN);
            const res = await fetch('?action=mkdir', { method: 'POST', body: fd });
            const d = await res.json();
            if (d.success) {
                showToast(d.message, 'success');
                closeModal(modalNewFolder);
                loadDirectory(currentPath);
            } else {
                showToast(d.error || 'Failed to create folder', 'error');
            }
        });

        const modalNewFile = document.getElementById('modal-new-file');
        const newFileNameInput = document.getElementById('new-file-name-input');
        document.getElementById('btn-new-file').addEventListener('click', () => {
            newFileNameInput.value = '';
            openModal(modalNewFile);
            setTimeout(() => newFileNameInput.focus(), 40);
        });
        document.getElementById('form-new-file').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('name', newFileNameInput.value.trim());
            fd.append('csrf_token', CSRF_TOKEN);
            const res = await fetch('?action=new_file', { method: 'POST', body: fd });
            const d = await res.json();
            if (d.success) {
                showToast(d.message, 'success');
                closeModal(modalNewFile);
                loadDirectory(currentPath);
            } else {
                showToast(d.error || 'Failed to create file', 'error');
            }
        });

        const modalRename = document.getElementById('modal-rename');
        const renameOldName = document.getElementById('rename-old-name');
        const renameNewName = document.getElementById('rename-new-name');
        function openRenameModal(name) {
            renameOldName.value = name;
            renameNewName.value = name;
            openModal(modalRename);
            setTimeout(() => {
                renameNewName.focus();
                const dot = name.lastIndexOf('.');
                if (dot > 0) renameNewName.setSelectionRange(0, dot);
                else renameNewName.select();
            }, 40);
        }
        document.getElementById('form-rename').addEventListener('submit', async (e) => {
            e.preventDefault();
            const oldName = renameOldName.value;
            const newName = renameNewName.value.trim();
            if (!newName || newName === oldName) {
                closeModal(modalRename);
                return;
            }
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('old_name', oldName);
            fd.append('new_name', newName);
            fd.append('csrf_token', CSRF_TOKEN);
            const res = await fetch('?action=rename', { method: 'POST', body: fd });
            const d = await res.json();
            if (d.success) {
                showToast(d.message, 'success');
                closeModal(modalRename);
                loadDirectory(currentPath);
            } else {
                showToast(d.error || 'Rename failed', 'error');
            }
        });

        const modalChmod = document.getElementById('modal-chmod');
        const chmodItemName = document.getElementById('chmod-item-name');
        const chmodDisplayName = document.getElementById('chmod-display-name');
        const chmodModeInput = document.getElementById('chmod-mode-input');
        function openChmodModal(name, perms) {
            chmodItemName.value = name;
            chmodDisplayName.textContent = name;
            chmodModeInput.value = perms || '0644';
            openModal(modalChmod);
            setTimeout(() => chmodModeInput.focus(), 40);
        }
        document.getElementById('form-chmod').addEventListener('submit', async (e) => {
            e.preventDefault();
            const fd = new FormData();
            fd.append('path', currentPath);
            fd.append('name', chmodItemName.value);
            fd.append('mode', chmodModeInput.value.trim());
            fd.append('csrf_token', CSRF_TOKEN);
            const res = await fetch('?action=chmod', { method: 'POST', body: fd });
            const d = await res.json();
            if (d.success) {
                showToast(d.message, 'success');
                closeModal(modalChmod);
                loadDirectory(currentPath);
            } else {
                showToast(d.error || 'Failed to update permissions', 'error');
            }
        });

        document.getElementById('btn-refresh').addEventListener('click', () => loadDirectory(currentPath));

        // --- CHUNKED UPLOAD ENGINE (FILES & FOLDERS) ---
        const folderInput = document.getElementById('folder-input');
        document.getElementById('btn-trigger-upload').addEventListener('click', () => fileInput.click());
        document.getElementById('btn-trigger-folder').addEventListener('click', () => folderInput.click());
        dropZone.addEventListener('click', () => fileInput.click());

        fileInput.addEventListener('change', () => {
            if (fileInput.files.length > 0) {
                handleFilesSelected(Array.from(fileInput.files));
                fileInput.value = '';
            }
        });

        folderInput.addEventListener('change', () => {
            if (folderInput.files.length > 0) {
                handleFilesSelected(Array.from(folderInput.files).map(f => ({
                    file: f,
                    relativePath: f.webkitRelativePath || f.name
                })));
                folderInput.value = '';
            }
        });

        ['dragenter', 'dragover'].forEach(evt => {
            dropZone.addEventListener(evt, (e) => {
                e.preventDefault();
                dropZone.classList.add('dragover');
            });
        });
        ['dragleave', 'drop'].forEach(evt => {
            dropZone.addEventListener(evt, (e) => {
                e.preventDefault();
                dropZone.classList.remove('dragover');
            });
        });

        async function collectEntryFiles(entry, prefix = '') {
            if (entry.isFile) {
                return new Promise((resolve) => {
                    entry.file(
                        (file) => resolve([{ file, relativePath: prefix ? `${prefix}/${file.name}` : file.name }]),
                        () => resolve([])
                    );
                });
            }
            if (entry.isDirectory) {
                const reader = entry.createReader();
                const allEntries = [];
                const readBatch = () => new Promise((resolve) => {
                    reader.readEntries(async (batch) => {
                        if (!batch || batch.length === 0) {
                            resolve();
                        } else {
                            allEntries.push(...batch);
                            await readBatch();
                            resolve();
                        }
                    }, () => resolve());
                });
                await readBatch();
                const nestedPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
                const nested = await Promise.all(allEntries.map(child => collectEntryFiles(child, nestedPrefix)));
                return nested.flat();
            }
            return [];
        }

        dropZone.addEventListener('drop', async (e) => {
            const dt = e.dataTransfer;
            if (!dt) return;
            if (dt.items && dt.items.length > 0 && typeof dt.items[0].webkitGetAsEntry === 'function') {
                const entries = Array.from(dt.items).map(i => i.webkitGetAsEntry()).filter(Boolean);
                if (entries.length > 0) {
                    const collected = (await Promise.all(entries.map(ent => collectEntryFiles(ent, '')))).flat();
                    if (collected.length > 0) {
                        handleFilesSelected(collected);
                        return;
                    }
                }
            }
            if (dt.files && dt.files.length > 0) {
                handleFilesSelected(Array.from(dt.files));
            }
        });

        function handleFilesSelected(items) {
            for (const entry of items) {
                const file = entry.file || entry;
                const relativePath = entry.relativePath || file.webkitRelativePath || file.name;
                uploadQueue.push({
                    file,
                    relativePath,
                    targetDir: currentPath,
                    uploadId: 'up_' + Date.now() + '_' + Math.random().toString(36).substring(2, 9)
                });
            }
            if (!isUploading) processNextUpload();
        }

        async function processNextUpload() {
            if (uploadQueue.length === 0) {
                isUploading = false;
                uploadSpinner.style.display = 'none';
                uploadWidgetHeaderTitle.textContent = 'Uploads complete';
                uploadStatusBadge.className = 'upload-status-badge success';
                uploadStatusText.textContent = 'All files uploaded';
                btnDismissUpload.style.display = 'inline-flex';
                loadDirectory(currentPath);
                setTimeout(() => { if (!isUploading) hideUploadWidget(); }, 3500);
                return;
            }

            isUploading = true;
            btnDismissUpload.style.display = 'none';
            uploadWidget.style.display = 'block';
            uploadWidget.classList.add('active');
            if (HAS_GSAP && motionEnabled) {
                window.gsap.fromTo(uploadWidget, { autoAlpha: 0, y: 10 }, { autoAlpha: 1, y: 0, duration: 0.2, ease: 'power2.out' });
            }
            uploadSpinner.style.display = 'inline-block';
            uploadWidgetHeaderTitle.textContent = `Uploading (${uploadQueue.length} queued)`;

            const { file, relativePath, targetDir, uploadId } = uploadQueue.shift();
            uploadCurrentFilename.textContent = relativePath || file.name;
            uploadProgressBar.style.width = '0%';
            uploadBytesStats.textContent = `0 B / ${formatBytes(file.size)} (0%)`;
            uploadStatusBadge.className = 'upload-status-badge';
            uploadStatusText.textContent = 'Preparing chunks';

            const totalChunks = Math.max(1, Math.ceil(file.size / CHUNK_SIZE));
            let bytesUploaded = 0;
            const startTime = Date.now();
            let failed = false;

            for (let chunkIndex = 0; chunkIndex < totalChunks; chunkIndex++) {
                const start = chunkIndex * CHUNK_SIZE;
                const end = Math.min(file.size, start + CHUNK_SIZE);
                const chunkBlob = file.slice(start, end);
                uploadStatusBadge.className = 'upload-status-badge';
                uploadStatusText.textContent = `Chunk ${chunkIndex + 1} of ${totalChunks}`;

                const ok = await uploadChunkWithRetry(uploadId, chunkIndex, totalChunks, chunkBlob);
                if (!ok) {
                    failed = true;
                    showToast(`Upload failed for '${file.name}'.`, 'error');
                    break;
                }

                bytesUploaded += (end - start);
                const pct = file.size === 0 ? 99 : Math.min(99, Math.round((bytesUploaded / file.size) * 100));
                uploadProgressBar.style.width = pct + '%';
                uploadBytesStats.textContent = `${formatBytes(bytesUploaded)} / ${formatBytes(file.size)} (${pct}%)`;

                const elapsed = (Date.now() - startTime) / 1000;
                if (elapsed > 0.4) {
                    const speed = bytesUploaded / elapsed;
                    const eta = speed > 0 ? Math.ceil((file.size - bytesUploaded) / speed) : 0;
                    uploadSpeedEta.textContent = `${formatBytes(speed)}/s · ETA ${eta}s`;
                }
            }

            if (!failed) {
                uploadStatusText.textContent = 'Assembling file';
                const assembled = await assembleFileOnServer(uploadId, file.name, targetDir, relativePath, totalChunks, file.size);
                if (assembled) {
                    uploadProgressBar.style.width = '100%';
                    uploadBytesStats.textContent = `${formatBytes(file.size)} / ${formatBytes(file.size)} (100%)`;
                    uploadStatusText.textContent = `Uploaded ${file.name}`;
                    showToast(`Uploaded '${file.name}'.`, 'success');
                } else {
                    showToast(`Failed to assemble '${file.name}'.`, 'error');
                }
            }

            setTimeout(processNextUpload, 250);
        }

        async function uploadChunkWithRetry(uploadId, chunkIndex, totalChunks, chunkBlob, retry = 0) {
            const fd = new FormData();
            fd.append('action', 'upload_chunk');
            fd.append('upload_id', uploadId);
            fd.append('chunk_index', chunkIndex);
            fd.append('total_chunks', totalChunks);
            fd.append('chunk_data', chunkBlob, 'chunk.bin');

            try {
                const res = await fetch('?action=upload_chunk', {
                    method: 'POST',
                    headers: { 'X-CSRF-Token': CSRF_TOKEN },
                    body: fd
                });
                if (!res.ok) throw new Error(`HTTP ${res.status}`);
                const d = await res.json();
                if (!d.success) throw new Error(d.error || 'Chunk rejected');
                return true;
            } catch (err) {
                if (retry < MAX_RETRIES) {
                    const delay = Math.pow(2, retry) * 1000;
                    uploadStatusBadge.className = 'upload-status-badge error';
                    uploadStatusText.textContent = `Retry ${retry + 1}/${MAX_RETRIES} in ${delay / 1000}s`;
                    await new Promise(r => setTimeout(r, delay));
                    return uploadChunkWithRetry(uploadId, chunkIndex, totalChunks, chunkBlob, retry + 1);
                }
                uploadStatusBadge.className = 'upload-status-badge error';
                uploadStatusText.textContent = `Chunk ${chunkIndex + 1} failed`;
                return false;
            }
        }

        async function assembleFileOnServer(uploadId, filename, targetDir, relativePath, totalChunks, expectedSize) {
            const fd = new FormData();
            fd.append('action', 'assemble_file');
            fd.append('upload_id', uploadId);
            fd.append('filename', filename);
            fd.append('target_dir', targetDir);
            fd.append('relative_path', relativePath || '');
            fd.append('total_chunks', totalChunks);
            fd.append('expected_size', expectedSize);

            try {
                const res = await fetch('?action=assemble_file', {
                    method: 'POST',
                    headers: { 'X-CSRF-Token': CSRF_TOKEN },
                    body: fd
                });
                const d = await res.json();
                return !!d.success;
            } catch (err) {
                return false;
            }
        }

        loadDirectory('');
    })();
    </script>
</body>
</html>
