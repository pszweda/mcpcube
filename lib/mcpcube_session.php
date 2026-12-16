<?php

declare(strict_types=1);

final class mcpcube_session
{
    private const PENDING = 'mcpcube_pending_pair';

    public static function rememberPair(array $auth): array
    {
        if (!empty($auth['valid'])) {
            parse_str(rcube_utils::get_input_string('_url', rcube_utils::INPUT_POST), $query);
            if (($query['_task'] ?? '') === 'settings' && ($query['_action'] ?? '') === 'plugin.mcpcube-pair') {
                $code = $query['user_code'] ?? $query['_user_code'] ?? '';
                if (is_string($code) && preg_match('/^[A-Z0-9]{4}-[A-Z0-9]{4}$/D', $code)) {
                    $_SESSION[self::PENDING] = ['code' => $code, 'expires' => time() + 600];
                }
            }
        }

        return $auth;
    }

    public static function resumePair(array $args): array
    {
        $pending = $_SESSION[self::PENDING] ?? null;
        if (!$pending || $_SERVER['REQUEST_METHOD'] !== 'GET' || isset($_GET['_remote']) || isset($_GET['_framed'])) {
            return $args;
        }

        if ($args['task'] === 'settings' && $args['action'] === 'plugin.mcpcube-pair') {
            unset($_SESSION[self::PENDING]);
        } elseif ($args['task'] === 'mail' && empty($args['action']) && self::verified()) {
            unset($_SESSION[self::PENDING]);
            if ($pending['expires'] >= time()) {
                header('Location: ' . rcmail::get_instance()->url([
                    '_task' => 'settings', '_action' => 'plugin.mcpcube-pair', '_user_code' => $pending['code'],
                ], true));
                exit;
            }
        }

        return $args;
    }

    public static function requireVerified(): void
    {
        if (!self::verified()) {
            http_response_code(403);
            header('Cache-Control: no-store');
            header('Content-Type: text/plain; charset=UTF-8');
            exit('MCPcube requires two-factor authentication. Enable 2FA in Roundcube settings, sign in again and reopen the authorization link.');
        }
    }

    public static function factorEnabled(): bool
    {
        $app = rcmail::get_instance();
        $factor = $app->plugins->get_plugin('twofactor_gauthenticator');

        return $factor instanceof twofactor_gauthenticator
            && is_callable([$factor, '__pluginAllowedByConfig'])
            && (is_callable([$factor, 'hasActiveFactor'])
                ? $factor->hasActiveFactor()
                : !empty($app->user->get_prefs()['twofactor_gauthenticator']['activate']))
            && $factor->__pluginAllowedByConfig();
    }

    private static function verified(): bool
    {
        $app = rcmail::get_instance();
        $login = $_SESSION['twofactor_gauthenticator_login'] ?? null;
        $verified = $_SESSION['twofactor_gauthenticator_2FA_login'] ?? null;
        $started = $_SESSION['login_time'] ?? null;

        return !empty($app->user->ID)
            && (int) $app->user->ID === (int) ($_SESSION['user_id'] ?? 0)
            && !empty($_SESSION['password'])
            && self::factorEnabled()
            && is_int($started) && $started > 0
            && is_int($login) && $login >= $started - 1
            && is_int($verified) && $verified >= max($login, $started);
    }
}
