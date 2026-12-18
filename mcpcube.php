<?php

declare(strict_types=1);

// Needed for plugin-only installations; Roundcube's root autoloader already
// loads this when the plugin was installed with Composer.
@include_once __DIR__ . '/vendor/autoload.php';

require_once __DIR__ . '/lib/mcpcube_crypto.php';
require_once __DIR__ . '/lib/mcpcube_mcp_protocol.php';
require_once __DIR__ . '/lib/mcpcube_auth_context.php';
require_once __DIR__ . '/lib/mcpcube_session.php';
require_once __DIR__ . '/lib/mcpcube_grant.php';
require_once __DIR__ . '/lib/mcpcube_device_flow.php';
require_once __DIR__ . '/lib/mcpcube_oauth.php';
require_once __DIR__ . '/lib/mcpcube_plugin_tools.php';
require_once __DIR__ . '/lib/mcpcube_sandbox.php';
require_once __DIR__ . '/lib/mcpcube_api_mail.php';
require_once __DIR__ . '/lib/mcpcube_api_contacts.php';
require_once __DIR__ . '/lib/mcpcube_api_identities.php';

class mcpcube extends rcube_plugin
{
    public $task = 'login|settings|mail|oauth|mcp';

    private const MCP_ACTION = 'plugin.mcpcube';
    private const PAIR_ACTION = 'plugin.mcpcube-pair';
    private const AGENTS_ACTION = 'plugin.mcpcube-agents';
    private const TERM_ACTION = 'plugin.mcpcube-agents-term';
    private const AGENTS_REVOKE_ACTION = 'plugin.mcpcube-agents-revoke';
    private const OAUTH_TOKEN_ACTION = 'plugin.mcpcube-oauth-token';
    private const OAUTH_AUTHORIZE_ACTION = 'plugin.mcpcube-oauth-authorize';
    private const OAUTH_REGISTER_ACTION = 'plugin.mcpcube-oauth-register';

    public function init(): void
    {
        $this->load_config('config.inc.php.dist');
        $this->load_config('config.inc.php');
        if (rcmail::get_instance()->task === 'settings') {
            $this->add_texts('localization/');
            $this->include_stylesheet('assets/access.css');
        }

        // Unauthenticated JSON API, reachable under task=login exactly like
        // this plugin's own MCP bearer-token auth requires - Roundcube's
        // session/login wall is deliberately bypassed here in favor of our
        // own per-request token check in mcpcube_auth_context.
        $this->register_action(self::MCP_ACTION, [$this, 'mcpEndpoint']);
        $this->register_action(self::OAUTH_TOKEN_ACTION, [$this, 'oauthToken']);
        $this->register_action(self::OAUTH_REGISTER_ACTION, [$this, 'oauthRegister']);
        $this->register_action(self::OAUTH_AUTHORIZE_ACTION, [$this, 'oauthAuthorize']);

        // Roundcube renders the login page before normal action dispatch when
        // there is no authenticated web session. Dispatch our independently
        // authenticated machine endpoints from startup so they are actually
        // reachable without weakening the settings/login wall.
        $this->add_hook('startup', [$this, 'startup']);
        $this->add_hook('authenticate', [mcpcube_session::class, 'rememberPair']);
        $this->add_hook('ready', [mcpcube_session::class, 'resumePair']);

        // Human-facing pages, reachable under task=settings so Roundcube's
        // normal auth wall requires a real login first.
        $this->register_action(self::PAIR_ACTION, [$this, 'pair']);
        $this->register_action(self::AGENTS_ACTION, [$this, 'agentsSettings']);
        $this->register_action(self::TERM_ACTION, [$this, 'changeTerm']);
        $this->register_action(self::AGENTS_REVOKE_ACTION, [$this, 'revokeAgent']);

        $this->add_hook('settings_actions', [$this, 'settingsActions']);
    }

    /** @param array<string, mixed> $args @return array<string, mixed> */
    public function startup(array $args): array
    {
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '', PHP_URL_PATH);
        match ($path) {
            '/mcp' => $this->mcpEndpoint(),
            mcpcube_oauth::PLUGIN_PATH => $this->serveMcp(true),
            mcpcube_oauth::PRM_PATH . mcpcube_oauth::PLUGIN_PATH,
            mcpcube_oauth::PLUGIN_PATH . mcpcube_oauth::PRM_PATH => mcpcube_oauth::json(mcpcube_oauth::metadata(true, true)),
            mcpcube_oauth::PLUGIN_PATH . '/.well-known/openid-configuration' => mcpcube_oauth::json(['error' => 'not_found'], 404),
            '/oauth/authorize' => $this->oauthAuthorize(),
            '/oauth/register' => $this->oauthRegister(),
            '/oauth/token' => $this->oauthToken(),
            mcpcube_oauth::PRM_PATH,
            mcpcube_oauth::PRM_PATH . '/mcp',
            '/mcp' . mcpcube_oauth::PRM_PATH => mcpcube_oauth::json(mcpcube_oauth::metadata(true)),
            '/.well-known/openid-configuration',
            '/mcp/.well-known/openid-configuration' => mcpcube_oauth::json(['error' => 'not_found'], 404),
            mcpcube_oauth::AS_PATH => mcpcube_oauth::json(mcpcube_oauth::metadata()),
            default => null,
        };

        if (($args['task'] ?? '') !== 'login') {
            return $args;
        }

        match ($args['action'] ?? '') {
            self::MCP_ACTION => $this->mcpEndpoint(),
            self::OAUTH_TOKEN_ACTION => $this->oauthToken(),
            self::OAUTH_REGISTER_ACTION => $this->oauthRegister(),
            self::OAUTH_AUTHORIZE_ACTION => $this->oauthAuthorize(),
            default => null,
        };

        return $args;
    }

    public function oauthToken(): void { mcpcube_oauth::token(); }
    public function oauthRegister(): void { mcpcube_oauth::register(); }
    public function oauthAuthorize(): void { mcpcube_oauth::authorize(); }

    public function pair(): void
    {
        mcpcube_session::requireVerified();
        $this->include_stylesheet('assets/consent.css');
        (new mcpcube_device_flow())->consent();
    }

    /** @param array<string, mixed> $args @return array<string, mixed> */
    public function settingsActions(array $args): array
    {
        $args['actions'][] = [
            'action' => self::AGENTS_ACTION,
            'type' => 'link',
            'class' => 'mcpcube-access',
            'label' => 'mcpcube.module',
            'title' => 'mcpcube.module',
        ];

        return $args;
    }

    // -----------------------------------------------------------
    // The MCP JSON-RPC endpoint itself
    // -----------------------------------------------------------

    public function mcpEndpoint(): void
    {
        $this->serveMcp(false);
    }

    private function serveMcp(bool $plugin): void
    {
        $method = strtoupper((string) ($_SERVER['REQUEST_METHOD'] ?? 'GET'));
        if ($method !== 'POST') {
            header('Allow: POST');
            $this->json_out(405, ['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32600, 'message' => 'Use POST']]);
        }

        $this->validate_origin();

        $token = mcpcube_auth_context::bearer_token_from_request();
        $base = rtrim((string) rcmail::get_instance()->config->get('mcpcube_public_url', ''), '/');
        $metadata = $base . mcpcube_oauth::PRM_PATH . ($plugin ? mcpcube_oauth::PLUGIN_PATH : '');
        if ($token === null) {
            header('WWW-Authenticate: Bearer resource_metadata="' . $metadata . '", scope="mail.read"');
            $this->json_out(401, ['jsonrpc' => '2.0', 'id' => null, 'error' => [
                'code' => -32001,
                'message' => 'Missing bearer token. Use MCP OAuth authorization with PKCE.',
            ]]);
        }

        try {
            if ($plugin !== mcpcube_oauth::isPluginToken($token)) {
                throw new mcpcube_auth_error('invalid_token', 'Token belongs to another resource.');
            }
            $ctx = mcpcube_auth_context::from_bearer_token($token);
        } catch (mcpcube_auth_error $e) {
            if ($e->httpStatus === 401) {
                header('WWW-Authenticate: Bearer error="invalid_token", resource_metadata="' . $metadata . '"');
            }
            $this->json_out($e->httpStatus, ['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32001, 'message' => $e->getMessage()]]);
        }

        $contentType = strtolower(trim(explode(';', (string) ($_SERVER['CONTENT_TYPE'] ?? ''))[0]));
        if ($contentType !== 'application/json') {
            $this->json_out(415, ['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32600, 'message' => 'Content-Type must be application/json']]);
        }

        if ((int) ($_SERVER['CONTENT_LENGTH'] ?? 0) > 1048576) {
            $this->json_out(413, ['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32600, 'message' => 'Request body is too large']]);
        }

        $raw = file_get_contents('php://input', false, null, 0, 1048577);
        $decoded = is_string($raw) ? json_decode($raw, true) : null;
        if (!is_array($decoded) || array_is_list($decoded)) {
            $this->json_out(400, ['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32700, 'message' => 'Invalid JSON']]);
        }

        $this->validate_protocol_header($decoded);

        $server = $plugin ? mcpcube_plugin_tools::server() : $this->build_mcp_server();
        $response = $server->handle($decoded, $ctx);
        if ($response === null) {
            $ctx->close();
            http_response_code(202);
            header('Cache-Control: no-store');
            exit;
        }

        $ctx->close();
        $this->json_out(200, $response);
    }

    private function validate_origin(): void
    {
        $origin = (string) ($_SERVER['HTTP_ORIGIN'] ?? '');
        if ($origin === '') {
            return;
        }

        $publicUrl = (string) rcmail::get_instance()->config->get('mcpcube_public_url', '');
        $parts = parse_url($publicUrl);
        $expected = is_array($parts) && isset($parts['scheme'], $parts['host'])
            ? strtolower($parts['scheme']) . '://' . strtolower($parts['host'])
                . (isset($parts['port']) ? ':' . (int) $parts['port'] : '')
            : '';

        if ($expected === '' || !hash_equals($expected, strtolower(rtrim($origin, '/')))) {
            $this->json_out(403, ['jsonrpc' => '2.0', 'id' => null, 'error' => ['code' => -32000, 'message' => 'Forbidden Origin']]);
        }
    }

    /** @param array<string, mixed> $request */
    private function validate_protocol_header(array $request): void
    {
        if (($request['method'] ?? null) === 'initialize') {
            return;
        }

        $version = (string) ($_SERVER['HTTP_MCP_PROTOCOL_VERSION'] ?? '2025-03-26');
        if (!in_array($version, mcpcube_mcp_server::SUPPORTED_PROTOCOL_VERSIONS, true)) {
            $this->json_out(400, ['jsonrpc' => '2.0', 'id' => $request['id'] ?? null, 'error' => [
                'code' => -32600,
                'message' => 'Unsupported MCP-Protocol-Version',
            ]]);
        }
    }

    private function build_mcp_server(): mcpcube_mcp_server
    {
        $server = new mcpcube_mcp_server();

        $server->register_tool(
            'execute_script',
            $this->execute_script_description(),
            [
                'type' => 'object',
                'properties' => [
                    'script' => [
                        'type' => 'string',
                        'description' => 'PHP-subset source. Do not include an opening <?php tag.',
                    ],
                ],
                'required' => ['script'],
            ],
            null, // no single blanket scope - each $mail/$contacts/$identities call checks its own
            function (array $args, mcpcube_auth_context $ctx): array {
                $script = (string) ($args['script'] ?? '');
                if (trim($script) === '') {
                    throw new mcpcube_tool_error('script must not be empty.');
                }

                $api = [
                    'mail' => new mcpcube_api_mail($ctx),
                    'contacts' => new mcpcube_api_contacts($ctx),
                    'identities' => new mcpcube_api_identities($ctx),
                ];

                try {
                    $result = mcpcube_sandbox::run($script, $api);
                } catch (mcpcube_sandbox_error | mcpcube_sandbox_runtime_error $e) {
                    // Surface the exact, actionable message (syntax error and
                    // line number, disallowed construct, budget exceeded,
                    // unknown API call, ...) back to the agent so it can fix
                    // and retry, rather than a generic failure.
                    throw new mcpcube_tool_error($e->getMessage());
                }

                return mcpcube_mcp_server::json_result([
                    'return' => $result['return'],
                    'echo' => $result['output'],
                ]);
            }
        );

        return $server;
    }

    private function execute_script_description(): string
    {
        return <<<'DESC'
            Run a short PHP-subset script and return its result. This is the ONLY tool: every mailbox action (read folders/mail, send mail, manage contacts, manage identities) happens by writing a script that calls methods on three pre-defined objects: $mail, $contacts, $identities. There is no separate "list_messages" or "send_message" tool - call $mail->listMessages(...) etc. from inside a script instead. Prefer writing one script that does several steps (loops, conditionals, multiple calls) over calling execute_script many times.

            Language: a safe subset of PHP. Supported: variables, arrays (incl. nested, associative), string interpolation, if/elseif/else, foreach/for/while/do-while, break/continue, try/catch/finally (catch (Exception $e) catches any error from the API; $e is an array with a "message" key, not a real exception object), return, echo, arithmetic/comparison/boolean operators, ternary, ??, isset/empty, (int)/(string)/(bool)/(array)/(float) casts. NOT supported: function/class declarations, closures, `new`, plain function calls like count()/strtoupper() (none exist in this sandbox - use loops/operators instead), include/require, eval, globals, static/superglobals, dynamic ($$x) or by-reference variables. A script using anything unsupported is rejected before it runs, with a line number, instead of partially executing. Scripts have a step count and a few-second wall-clock budget; keep loops bounded. Use `return $value;` to send a result back - it becomes this tool's JSON result (under the "return" key, alongside any "echo" output for debugging).

            Every call below only succeeds if this agent was granted the matching OAuth scope when the user approved it (mail.read/mail.write/mail.delete, contacts.read/write/delete, settings.read/write/delete); otherwise it throws a catchable error naming the missing scope.

            $mail:
              listFolders(): [{name, unread, total, delimiter}]
              listMessages(folder = 'INBOX', limit = 100, offset = 0): [{uid, folder, subject, from, to, date, size, seen, flagged, answered}], newest first
              getMessage(uid, folder = 'INBOX'): {uid, folder, subject, from, to, cc, date, message_id, body_text, attachments: [{filename, mimetype, size, part_id}]}
              searchMessages(query, folder = 'INBOX', limit = 50): same shape as listMessages
              sendMessage(['to' => ..., 'subject' => ..., 'cc' => ?, 'bcc' => ?, 'body_text' => ?, 'body_html' => ?, 'in_reply_to' => ?, 'references' => ?]): {status, to, subject, message_id}
              moveMessage(uid, folder, targetFolder): {status, uid, from, to}
              flagMessage(uid, folder, flag, set = true): flag is one of SEEN|FLAGGED|ANSWERED|DRAFT
              createFolder(name, parent = null): {status, name}
              deleteMessage(uid, folder = 'INBOX', confirm = false, confirmationToken = null): call once WITHOUT confirm to get {status: 'confirmation_required', preview, confirmation_token}; a separate execute_script call with confirm: true and that exact token performs the deletion. uid may be a single int or an array of ints.
              emptyFolder(folder, confirm = false, confirmationToken = null): same two-step pattern; permanently removes every message in the folder.
              deleteFolder(name, confirm = false, confirmationToken = null): same two-step pattern.

            $contacts:
              listContacts(search = null, limit = 50, offset = 0): [{id, name, email}]
              getContact(id): {id, name, email, firstname, surname, organization, phone, notes}
              createContact(['name' => ?, 'firstname' => ?, 'surname' => ?, 'organization' => ?, 'email' => ..., 'phone' => ?, 'notes' => ?]): {status, id}
              updateContact(id, fields): same fields as createContact, {status, id}
              deleteContact(id, confirm = false, confirmationToken = null): two-step pattern like deleteMessage; id may be a single id or an array of ids.

            $identities:
              whoami(): {username, primary_email, agent_id, agent_label, scopes, server} - always available, no scope required.
              listIdentities(): [{id, name, email, is_default}]
              getIdentity(id): {id, name, email, is_default, organization, reply_to, bcc, signature}
              createIdentity(['name' => ..., 'email' => ..., 'organization' => ?, 'reply_to' => ?, 'bcc' => ?, 'signature' => ?]): {status, id}
              updateIdentity(id, fields): same fields as createIdentity, {status, id}
              deleteIdentity(id, confirm = false, confirmationToken = null): two-step pattern like deleteMessage.

            Example - collect unread subjects from the inbox in one round trip:

              $unread = [];
              foreach ($mail->listMessages('INBOX', 100) as $m) {
                  if (!$m['seen']) {
                      $unread[] = $m['subject'];
                  }
              }
              return $unread;

            Example - two-step delete (call execute_script twice):

              // call 1:
              return $mail->deleteMessage(12345, 'INBOX');
              // inspect the returned preview + confirmation_token, then call 2:
              return $mail->deleteMessage(12345, 'INBOX', true, '<confirmation_token from call 1>');
            DESC;
    }

    /** @param array<int|string, mixed>|object $body */
    private function json_out(int $status, array|object $body): never
    {
        http_response_code($status);
        header('Content-Type: application/json');
        header('Cache-Control: no-store');
        echo json_encode($body, JSON_UNESCAPED_SLASHES);
        exit;
    }

    // -----------------------------------------------------------
    // Settings: list / revoke authorized agents
    // -----------------------------------------------------------

    public function agentsSettings(): void
    {
        $rcmail = rcmail::get_instance();
        if (isset($_SESSION['mcpcube_action_result'])) {
            [$message, $success] = $_SESSION['mcpcube_action_result'];
            $rcmail->session->remove('mcpcube_action_result');
            $rcmail->output->show_message(
                $this->gettext($message),
                $success ? 'confirmation' : 'error'
            );
        }
        $this->include_stylesheet('assets/settings.css');
        $this->include_script('assets/settings.js');
        $this->register_output_handler('plugin.body', [$this, 'agentsSettingsBody']);
        $rcmail->output->set_pagetitle($this->gettext('module'));
        $rcmail->output->send('plugin');
    }

    public function agentsSettingsBody(): string
    {
        require_once __DIR__ . '/lib/mcpcube_settings.php';
        if (!mcpcube_session::verified()) {
            return mcpcube_settings::render([], false);
        }

        $rcmail = rcmail::get_instance();
        $db = $rcmail->get_dbh();
        $table = $db->table_name('mcpcube_agents', true);
        $result = $db->query(
            "SELECT `id`, `label`, `scopes`, `created`, `expires`, `last_used`, `revoked` FROM {$table}"
                . ' WHERE `user_id` = ? ORDER BY `created` DESC',
            (int) $rcmail->user->ID
        );

        $agents = [];
        while (is_array($agent = $db->fetch_assoc($result))) {
            $agents[] = $agent;
        }

        return mcpcube_settings::render($agents, true);
    }

    public function changeTerm(): void
    {
        $this->updateAgent(true);
    }

    public function revokeAgent(): void
    {
        $this->updateAgent(false);
    }

    private function updateAgent(bool $changeTerm): void
    {
        mcpcube_session::requireVerified();
        $rcmail = rcmail::get_instance();

        if ($_SERVER['REQUEST_METHOD'] !== 'POST' || !$rcmail->check_request(rcube_utils::INPUT_POST)) {
            $rcmail->output->show_message($this->gettext('invalidrequest'), 'error');
            $this->agentsSettings();
            return;
        }

        $id = (int) rcube_utils::get_input_value('_id', rcube_utils::INPUT_POST);
        $db = $rcmail->get_dbh();
        $table = $db->table_name('mcpcube_agents', true);
        $user = (int) $rcmail->user->ID;
        $active = 'id = ? AND user_id = ? AND revoked IS NULL AND expires > ' . $db->now();
        $success = false;
        if ($changeTerm) {
            $agent = $db->fetch_assoc($db->query("SELECT created, expires FROM {$table} WHERE {$active}", $id, $user));
            $months = $_POST['_months'] ?? null;
            if ($agent && is_string($months)) {
                $terms = mcpcube_grant::editableTerms($agent);
                if (isset($terms[$months])) {
                    $result = $db->query("UPDATE {$table} SET expires = ? WHERE {$active} AND expires = ?",
                        gmdate('Y-m-d H:i:s', $terms[$months]), $id, $user, $agent['expires']);
                    $success = !$db->is_error($result) && $db->affected_rows($result) === 1;
                }
            }
            $message = $success ? 'termnotice' : 'termerror';
        } else {
            $result = $db->query("UPDATE {$table} SET revoked = " . $db->now() . " WHERE {$active}", $id, $user);
            $success = !$db->is_error($result) && $db->affected_rows($result) === 1;
            $message = $success ? 'revokednotice' : 'revokeerror';
        }

        $_SESSION['mcpcube_action_result'] = [$message, $success];
        $rcmail->output->redirect(['_task' => 'settings', '_action' => self::AGENTS_ACTION]);
    }

    private function register_output_handler(string $name, callable $callback): void
    {
        rcmail::get_instance()->output->add_handler($name, $callback);
    }
}
