<?php

declare(strict_types=1);

final class mcpcube_oauth
{
    public const PRM_PATH = '/.well-known/oauth-protected-resource';
    public const AS_PATH = '/.well-known/oauth-authorization-server';

    public const PLUGIN_PATH = '/mcp/abeon';
    public const PLUGIN_SCOPES = ['mail.read'];
    public const CHATGPT_CLIENT_ID = 'https://chatgpt.com/oauth/client.json';
    public const CHATGPT_REDIRECT = 'https://chatgpt.com/connector_platform_oauth_redirect';

    private static function issuer(): string
    {
        return rtrim((string) rcmail::get_instance()->config->get('mcpcube_public_url', ''), '/');
    }

    public static function pluginResource(): string
    {
        return self::issuer() . self::PLUGIN_PATH;
    }

    public static function metadata(bool $resource = false, bool $plugin = false): array
    {
        $base = self::issuer();
        if ($resource) {
            return [
                'resource' => $plugin ? self::pluginResource() : $base . '/mcp',
                'authorization_servers' => [$base],
                'scopes_supported' => self::availableScopes($plugin),
                'bearer_methods_supported' => ['header'],
            ];
        }

        return [
            'issuer' => $base,
            'authorization_response_iss_parameter_supported' => true,
            'client_id_metadata_document_supported' => true,
            'authorization_endpoint' => $base . '/oauth/authorize',
            'token_endpoint' => $base . '/oauth/token',
            'registration_endpoint' => $base . '/oauth/register',
            'response_types_supported' => ['code'],
            'grant_types_supported' => ['authorization_code', 'refresh_token'],
            'code_challenge_methods_supported' => ['S256'],
            'token_endpoint_auth_methods_supported' => ['none'],
            'scopes_supported' => (array) rcmail::get_instance()->config->get('mcpcube_available_scopes', []),
        ];
    }

    private static function availableScopes(bool $plugin): array
    {
        $available = (array) rcmail::get_instance()->config->get('mcpcube_available_scopes', []);
        return $plugin ? array_values(array_intersect(self::PLUGIN_SCOPES, $available)) : $available;
    }

    public static function json(array $body, int $status = 200): never
    {
        http_response_code($status);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode($body, JSON_UNESCAPED_SLASHES);
        exit;
    }

    public static function register(): void
    {
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') self::json(['error' => 'invalid_request'], 405);
        $body = json_decode((string) file_get_contents('php://input'), true);
        if (!is_array($body)) self::json(['error' => 'invalid_client_metadata'], 400);
        $uris = $body['redirect_uris'] ?? [];
        if (!is_array($uris) || $uris === []) self::json(['error' => 'invalid_redirect_uri'], 400);
        foreach ($uris as $uri) {
            if (!is_string($uri) || !self::valid_redirect($uri)) self::json(['error' => 'invalid_redirect_uri'], 400);
        }
        $client = 'mcpcube_' . bin2hex(random_bytes(16));
        $db = rcmail::get_instance()->get_dbh();
        $table = $db->table_name('mcpcube_oauth_clients', true);
        $result = $db->query("INSERT INTO {$table} (`client_id`, `client_name`, `redirect_uris`, `created`) VALUES (?, ?, ?, " . $db->now() . ')',
            $client, mb_substr((string) ($body['client_name'] ?? 'MCP client'), 0, 120), json_encode(array_values($uris)));
        if ($db->is_error($result)) self::json(['error' => 'invalid_client_metadata'], 400);
        self::json(['client_id' => $client, 'client_name' => (string) ($body['client_name'] ?? 'MCP client'), 'redirect_uris' => array_values($uris), 'token_endpoint_auth_method' => 'none', 'grant_types' => ['authorization_code', 'refresh_token']], 201);
    }

    public static function authorize(): void
    {
        if ($_SERVER['REQUEST_METHOD'] !== 'GET') self::json(['error' => 'invalid_request'], 405);
        $base = self::issuer();
        $client = self::client((string) ($_GET['client_id'] ?? ''));
        $redirect = (string) ($_GET['redirect_uri'] ?? '');
        $state = (string) ($_GET['state'] ?? '');
        $challenge = (string) ($_GET['code_challenge'] ?? '');
        if (!self::valid_redirect($redirect) || !in_array($redirect, $client['redirects'], true)) {
            self::json(['error' => 'invalid_request'], 400);
        }
        if (($_GET['response_type'] ?? '') !== 'code' || ($_GET['code_challenge_method'] ?? '') !== 'S256'
            || !preg_match('/^[A-Za-z0-9_-]{43}$/D', $challenge)
        ) {
            self::redirect($redirect, $state, ['error' => 'invalid_request']);
        }
        $resource = $_GET['resource'] ?? $base . '/mcp';
        $plugin = $resource === self::pluginResource();
        if (!$plugin && $resource !== $base . '/mcp') {
            self::redirect($redirect, $state, ['error' => 'invalid_target']);
        }

        $requested = preg_split('/\s+/', trim((string) ($_GET['scope'] ?? '')), -1, PREG_SPLIT_NO_EMPTY) ?: [];
        $available = self::availableScopes($plugin);
        if ($requested === []) $requested = $plugin ? ['mail.read'] : (array) rcmail::get_instance()->config->get('mcpcube_default_scopes', []);
        if (array_diff($requested, $available) !== []) self::redirect($redirect, $state, ['error' => 'invalid_scope']);

        $db = rcmail::get_instance()->get_dbh();
        $table = $db->table_name('mcpcube_oauth_requests', true);
        $request = bin2hex(random_bytes(24));
        $db->query("INSERT INTO {$table} (`request_id`,`client_id`,`redirect_uri`,`state`,`code_challenge`,`scope`,`resource`,`created`,`expires`) VALUES (?, ?, ?, ?, ?, ?, ?, " . $db->now() . ', ?)',
            $request, $client['id'], $redirect, $state, $challenge, implode(',', $requested), $resource, gmdate('Y-m-d H:i:s', time() + 600));
        $devices = $db->table_name('mcpcube_device_codes', true);
        $device = mcpcube_crypto::random_hex(32);
        $userCode = mcpcube_crypto::random_user_code();
        $db->query("INSERT INTO {$devices} (`device_code`,`user_code`,`client_label`,`requested_scopes`,`status`,`created`,`expires`,`poll_interval`,`oauth_request_id`) VALUES (?, ?, ?, ?, 'pending', " . $db->now() . ', ?, 5, ?)',
            $device, $userCode, (string) $client['name'], implode(',', $requested), gmdate('Y-m-d H:i:s', time() + 600), $request);
        header('Location: ' . $base . '/?_task=settings&_action=plugin.mcpcube-pair&user_code=' . rawurlencode($userCode));
        exit;
    }

    public static function token(): void
    {
        if ($_SERVER['REQUEST_METHOD'] !== 'POST') self::json(['error' => 'invalid_request'], 405);
        $input = $_POST;
        if (stripos((string) ($_SERVER['CONTENT_TYPE'] ?? ''), 'application/json') !== false) $input = json_decode((string) file_get_contents('php://input'), true) ?: [];
        $grant = (string) ($input['grant_type'] ?? '');
        $db = rcmail::get_instance()->get_dbh();
        $table = $db->table_name('mcpcube_oauth_codes', true);
        if ($grant === 'refresh_token') {
            self::refresh($input);
        }
        if ($grant === 'authorization_code') {
            $code = (string) ($input['code'] ?? '');
            $verifier = $input['code_verifier'] ?? null;
            if (!is_string($verifier) || !preg_match('/^[A-Za-z0-9._~-]{43,128}$/D', $verifier)) {
                self::json(['error' => 'invalid_grant'], 400);
            }
            $row = self::code_row($db, $table, $code);
            if (!$row || (string) $row['client_id'] !== (string) ($input['client_id'] ?? '') || !hash_equals((string) $row['redirect_uri'], (string) ($input['redirect_uri'] ?? ''))
                || !hash_equals((string) $row['code_challenge'], self::challenge($verifier))) self::json(['error' => 'invalid_grant'], 400);
            $access = mcpcube_crypto::decrypt_secret((string) $row['access_ciphertext'], 'oauth-access:' . $row['request_id'], mcpcube_crypto::config_key());
            if (!is_string($access)) self::json(['error' => 'server_error'], 500);
            $resource = self::isPluginToken($access) ? self::pluginResource() : self::issuer() . '/mcp';
            if (isset($input['resource']) && $input['resource'] !== $resource) {
                self::json(['error' => 'invalid_target'], 400);
            }
            $db->query("UPDATE {$table} SET `used` = 1 WHERE `id` = ? AND `used` = 0", $row['id']);
            if ($db->affected_rows() !== 1) self::json(['error' => 'invalid_grant'], 400);
            $agents = $db->table_name('mcpcube_agents', true);
            $result = $db->query("SELECT * FROM {$agents} WHERE token_hash = ? AND revoked IS NULL AND expires > " . $db->now(),
                mcpcube_crypto::hash_token($access));
            $agent = $db->fetch_assoc($result);
            if (!$agent) self::json(['error' => 'invalid_grant'], 400);
            self::issue($agent, $row['client_id'], $access);
        }
        self::json(['error' => 'unsupported_grant_type'], 400);
    }

    public static function isPluginToken(string $access): bool
    {
        return str_starts_with($access, mcpcube_crypto::PLUGIN_TOKEN_PREFIX);
    }

    private static function context(string $client): string
    {
        $base = rtrim((string) rcmail::get_instance()->config->get('mcpcube_public_url'), '/');
        return 'oauth-refresh:' . $base . '/mcp:' . $client;
    }

    private static function issue(array $agent, string $client, string $access): never
    {
        $expiry = strtotime($agent['expires'] . ' UTC');
        $deadline = explode('.', $access, 2)[1] ?? null;
        $seconds = min($expiry, (int) ($deadline ?? $expiry)) - time();
        if ($seconds <= 0) self::json(['error' => 'invalid_grant'], 400);

        $body = [
            'access_token' => $access,
            'token_type' => 'Bearer',
            'expires_in' => $seconds,
            'scope' => str_replace(',', ' ', $agent['scopes']),
        ];
        if ($deadline !== null) {
            $wrapped = mcpcube_crypto::encrypt_secret(
                $agent['credential_key'] . ':' . mcpcube_crypto::hash_token($access) . (self::isPluginToken($access) ? ':abeon' : ''),
                self::context($client), mcpcube_crypto::config_key()
            );
            $body['refresh_token'] = 'mcpcube_rt_' . rtrim(strtr($wrapped, '+/', '-_'), '=');
        }
        self::json($body);
    }

    private static function refresh(array $input): never
    {
        $client = $input['client_id'] ?? '';
        $token = $input['refresh_token'] ?? '';
        if (!is_string($client) || $client === '' || !is_string($token)
            || !preg_match('/^mcpcube_rt_([A-Za-z0-9_-]{1,256})$/D', $token, $parts)) {
            self::json(['error' => 'invalid_grant'], 400);
        }
        $payload = mcpcube_crypto::decrypt_secret(strtr($parts[1], '-_', '+/'),
            self::context($client), mcpcube_crypto::config_key());
        if ($payload === null) self::json(['error' => 'invalid_grant'], 400);
        [$key, $hash, $audience] = array_pad(explode(':', $payload, 3), 3, null);
        $plugin = $audience === 'abeon';
        $app = rcmail::get_instance();
        $db = $app->get_dbh();
        $table = $db->table_name('mcpcube_agents', true);
        $result = $db->query("SELECT * FROM {$table} WHERE credential_key = ? AND revoked IS NULL AND expires > " . $db->now(), $key);
        $agent = $db->fetch_assoc($result);
        if (!$agent) self::json(['error' => 'invalid_grant'], 400);

        $resource = $plugin ? self::pluginResource() : self::issuer() . '/mcp';
        if (isset($input['resource']) && $input['resource'] !== $resource) {
            self::json(['error' => 'invalid_target'], 400);
        }
        $scopes = explode(',', $agent['scopes']);
        $requested = preg_split('/\s+/', trim((string) ($input['scope'] ?? '')), -1, PREG_SPLIT_NO_EMPTY);
        if ($requested && (array_diff($requested, $scopes) || array_diff($scopes, $requested))) {
            self::json(['error' => 'invalid_scope'], 400);
        }

        $end = min(strtotime($agent['expires'] . ' UTC'), time() + mcpcube_grant::accessLifetime());
        $access = mcpcube_crypto::random_bearer_token($plugin) . '.' . $end;
        $update = $db->query("UPDATE {$table} SET token_hash = ? WHERE credential_key = ? AND token_hash = ?"
            . ' AND revoked IS NULL AND expires > ' . $db->now(), mcpcube_crypto::hash_token($access), $key, $hash);
        if ($db->is_error($update)) self::json(['error' => 'server_error'], 500);
        if ($db->affected_rows($update) !== 1) {
            $db->query("UPDATE {$table} SET revoked = " . $db->now() . " WHERE credential_key = ? AND revoked IS NULL", $key);
            self::json(['error' => 'invalid_grant'], 400);
        }
        self::issue($agent, $client, $access);
    }

    public static function challenge(string $verifier): string
    {
        return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
    }

    private static function code_row(rcube_db $db, string $table, string $code): ?array
    {
        if ($code === '' || strlen($code) > 200) return null;
        $hash = hash('sha256', $code);
        $result = $db->query("SELECT * FROM {$table} WHERE `code_hash` = ? AND `used` = 0 AND `expires` > " . $db->now(), $hash);
        $row = $db->fetch_assoc($result);
        return is_array($row) ? $row : null;
    }

    private static function client(string $id): array
    {
        if ($id === self::CHATGPT_CLIENT_ID) {
            return ['id' => $id, 'name' => 'ChatGPT', 'redirects' => [self::CHATGPT_REDIRECT]];
        }

        $db = rcmail::get_instance()->get_dbh(); $table = $db->table_name('mcpcube_oauth_clients', true);
        $result = $db->query("SELECT * FROM {$table} WHERE `client_id` = ?", $id); $row = $db->fetch_assoc($result);
        if (!is_array($row)) self::json(['error' => 'unauthorized_client'], 400);
        $redirects = json_decode((string) $row['redirect_uris'], true);
        return ['id' => (string) $row['client_id'], 'name' => (string) $row['client_name'], 'redirects' => is_array($redirects) ? $redirects : []];
    }

    private static function valid_redirect(string $uri): bool
    {
        $p = parse_url($uri); return is_array($p) && in_array(strtolower((string) ($p['scheme'] ?? '')), ['https', 'http'], true)
            && (($p['scheme'] === 'http' && in_array(strtolower((string) ($p['host'] ?? '')), ['localhost', '127.0.0.1', '[::1]'], true)) || strtolower((string) ($p['scheme'] ?? '')) === 'https')
            && !empty($p['host']) && !isset($p['user']) && !isset($p['pass']) && !isset($p['fragment']);
    }

    public static function redirect(string $redirect, string $state, array $response): never
    {
        if (!self::valid_redirect($redirect)) self::json(['error' => 'invalid_request'], 400);
        $query = http_build_query(['iss' => self::issuer(), 'state' => $state] + $response);
        header('Cache-Control: no-store');
        header('Referrer-Policy: no-referrer');
        header('Location: ' . $redirect . (str_contains($redirect, '?') ? '&' : '?') . $query);
        exit;
    }
}
