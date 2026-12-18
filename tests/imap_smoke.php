<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli' || !is_file('/tmp/mcp-test.db')) {
    exit(1);
}

require 'plugins/twofactor_gauthenticator/PHPGangsta/GoogleAuthenticator.php';

function check(bool $ok, string $step): void
{
    if (!$ok) {
        throw new RuntimeException($step);
    }
    echo "OK $step\n";
}

function request(string $path, ?array $form = null, ?string $bearer = null, bool $json = false): array
{
    $ch = curl_init('http://127.0.0.1:8800' . $path);
    $headers = ['Host: mail.example.test'];
    if ($json) {
        $headers[] = 'Content-Type: application/json';
    }
    if ($bearer !== null) {
        $headers[] = "Authorization: Bearer $bearer";
    }
    $jar = in_array($path, ['/oauth/register', '/oauth/token', '/mcp', '/mcp/abeon'], true) ? '/tmp/agent' : '/tmp/browser';
    curl_setopt_array($ch, [
        CURLOPT_COOKIEFILE => $jar, CURLOPT_COOKIEJAR => $jar, CURLOPT_HTTPHEADER => $headers,
        CURLOPT_RETURNTRANSFER => true, CURLOPT_HEADER => true, CURLOPT_TIMEOUT => 15,
    ]);
    if ($form !== null) {
        curl_setopt($ch, CURLOPT_POSTFIELDS, $json ? json_encode($form) : http_build_query($form));
    }
    $result = curl_exec($ch);
    if ($result === false) {
        throw new RuntimeException(curl_error($ch));
    }
    $body = substr($result, curl_getinfo($ch, CURLINFO_HEADER_SIZE));
    return [curl_getinfo($ch, CURLINFO_RESPONSE_CODE), $body, (string) curl_getinfo($ch, CURLINFO_REDIRECT_URL)];
}

function field(string $body, string $name): string
{
    $doc = new DOMDocument();
    @$doc->loadHTML($body);
    $element = (new DOMXPath($doc))->query("//input[@name='$name']")->item(0);
    if (!$element) {
        throw new RuntimeException("Missing form input $name");
    }
    return $element->getAttribute('value');
}

function localPath(string $url): string
{
    return (parse_url($url, PHP_URL_PATH) ?: '/') . '?' . parse_url($url, PHP_URL_QUERY);
}

function login(string $path): array
{
    @unlink('/tmp/browser');
    [, $page] = request($path);
    return request('/?_task=login', [
        '_task' => 'login', '_action' => 'login', '_user' => 'test', '_pass' => 'example',
        '_token' => field($page, '_token'), '_url' => field($page, '_url'),
    ]);
}

$db = new PDO('sqlite:/tmp/mcp-test.db');
$db->exec(file_get_contents('/plugin/SQL/sqlite.initial.sql'));
$callback = 'https://client.example.test/oauth/test/callback';
$verifier = bin2hex(random_bytes(32));
$base = 'https://mail.example.test';
foreach (['/.well-known/oauth-protected-resource/mcp', '/.well-known/oauth-protected-resource', '/mcp/.well-known/oauth-protected-resource'] as $path) {
    [$status, $body] = request($path);
    $resource = json_decode($body, true);
    check($status === 200 && ($resource['resource'] ?? null) === $base . '/mcp'
        && $resource['authorization_servers'] === [$base], "MCP resource metadata at $path");
}
foreach (['/.well-known/openid-configuration', '/mcp/.well-known/openid-configuration'] as $path) {
    [$status, $body] = request($path);
    check($status === 404 && is_array(json_decode($body, true)), "No OpenID provider at $path");
}
[, $metadata] = request('/.well-known/oauth-authorization-server');
$server = json_decode($metadata, true);
check($server['issuer'] === $base && $server['authorization_endpoint'] === $base . '/oauth/authorize'
    && $server['token_endpoint'] === $base . '/oauth/token' && $server['registration_endpoint'] === $base . '/oauth/register'
    && $server['scopes_supported'] === $resource['scopes_supported'] && in_array('S256', $server['code_challenge_methods_supported'], true),
    'OAuth discovery with dynamic registration and PKCE');
check(($server['client_id_metadata_document_supported'] ?? false) === true
    && ($server['authorization_response_iss_parameter_supported'] ?? false) === true
    && $server['token_endpoint_auth_methods_supported'] === ['none'], 'CIMD discovery with issuer identification');
[$status, $response] = request('/oauth/register', ['redirect_uris' => [$callback], 'client_name' => 'Test agent'], null, true);
check($status === 201, 'Client registration');
$client = json_decode($response, true)['client_id'];
$authorization = [
    'response_type' => 'code', 'client_id' => $client, 'redirect_uri' => $callback,
    'code_challenge_method' => 'S256', 'state' => 'test-state', 'scope' => 'mail.read',
    'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
];
$authorize = '/oauth/authorize?' . http_build_query($authorization);
$chat = [
    'client_id' => 'https://chatgpt.com/oauth/client.json',
    'redirect_uri' => 'https://chatgpt.com/connector_platform_oauth_redirect',
    'resource' => $base . '/mcp',
];
$chatRequest = fn(array $overrides = []) => request('/oauth/authorize?' . http_build_query($overrides + $chat + $authorization));
foreach ([
    ['client_id' => 'https://other.example.test/oauth/client.json'],
    ['client_id' => $chat['client_id'] . '?extra=1'],
    ['redirect_uri' => $chat['redirect_uri'] . '/'],
    ['redirect_uri' => $callback],
] as $override) {
    [$status, , $redirect] = $chatRequest($override);
    check($status === 400 && $redirect === '', 'Reject untrusted CIMD or redirect locally');
}
foreach (['code_challenge_method' => 'plain', 'scope' => 'other', 'resource' => $base . '/other'] as $key => $value) {
    [$status, , $redirect] = $chatRequest([$key => $value]);
    parse_str(parse_url($redirect, PHP_URL_QUERY) ?? '', $error);
    check($status === 302 && str_starts_with($redirect, $chat['redirect_uri'] . '?')
        && $error['iss'] === $base && $error['state'] === 'test-state' && isset($error['error']) && !isset($error['code']),
        "ChatGPT rejects invalid $key with issuer and state");
}
[$status, , $redirect] = request($authorize . '&redirect_uri=https%3A%2F%2Fother.example.test');
check($status === 400 && $redirect === '', 'Unregistered redirect rejected locally');
[, , $location] = request($authorize);
$pair = localPath($location);
check(str_contains($pair, 'plugin.mcpcube-pair'), 'OAuth redirects to Roundcube');
[, , $mail] = login('/');
[, $inbox] = request(localPath($mail));
check(str_contains($inbox, 'id="messagelist"'), 'Normal IMAP login without 2FA');
check(request($pair)[0] === 403, 'Cannot pair without 2FA');
check(request('/mcp', ['jsonrpc' => '2.0'], null, true)[0] === 401, 'MCP requires a bearer token');
$secret = (new PHPGangsta_GoogleAuthenticator())->createSecret();
$prefs = ['twofactor_gauthenticator' => ['activate' => true, 'secret' => $secret, 'recovery_codes' => []]];
$db->prepare("UPDATE users SET preferences = ? WHERE username = 'test'")->execute([serialize($prefs)]);
[, $challenge] = login($pair);
check(str_contains($challenge, 'twofactor_gauthenticator_form.js'), 'Roundcube requests second factor');
$token = field($challenge, '_token');
parse_str(parse_url($pair, PHP_URL_QUERY), $params);
$approve = ['_months' => '1', '_token' => $token, '_decision' => 'approve', '_user_code' => $params['user_code']];
check(request($pair, $approve)[0] === 403 && !$db->query('SELECT count(*) FROM mcpcube_agents')->fetchColumn(), 'No approval before 2FA');
[, , $mail] = request('/', [
    '_task' => 'mail', '_token' => $token, '_code_2FA' => (new PHPGangsta_GoogleAuthenticator())->getCode($secret),
]);
[, , $resume] = request(localPath($mail));
check(str_contains($resume, 'plugin.mcpcube-pair'), 'Resume approval after 2FA');
[, $consent] = request(localPath($resume));
check(str_contains($consent, 'Abeon Mail') && str_contains($consent, 'Test agent') && field($consent, '_user_code') === $params['user_code'], 'Correct consent form');
$approve['_token'] = field($consent, '_token');
request($pair, ['_months' => '12'] + $approve);
check((int) $db->query('SELECT count(*) FROM mcpcube_agents')->fetchColumn() === 0, 'Login alone grants no access');
[, , $result] = request('/?_task=settings&_action=plugin.mcpcube-pair', $approve);
parse_str(parse_url($result, PHP_URL_QUERY) ?? '', $response);
check(str_starts_with($result, $callback . '?') && ($response['state'] ?? '') === 'test-state' && isset($response['code']) && $response['iss'] === $base, 'Authorization code and issuer returned');
$grant = ['grant_type' => 'authorization_code', 'code' => $response['code'], 'redirect_uri' => $callback, 'client_id' => $client, 'code_verifier' => $verifier];
check(request('/oauth/token', ['code_verifier' => str_repeat('a', 64)] + $grant)[0] === 400, 'Wrong PKCE verifier rejected');
[$status, $response] = request('/oauth/token', $grant);
$access = json_decode($response, true)['access_token'] ?? '';
check($status === 200 && $access !== '', 'PKCE exchange');
$expiry = $db->query("SELECT expires FROM mcpcube_agents")->fetchColumn();
$tokens = json_decode($response, true);
check($tokens['expires_in'] <= 3600 && $tokens['expires_in'] >= 3590 && isset($tokens['refresh_token']), 'Short-lived access and refresh token');
check(abs(strtotime($expiry . ' UTC') - time() - 30 * 86400) < 3 * 86400, 'Month-long grant');
$refresh = ['grant_type' => 'refresh_token', 'client_id' => $client, 'refresh_token' => $tokens['refresh_token']];
check(request('/oauth/token', ['client_id' => 'other'] + $refresh)[0] === 400, 'Refresh bound to original client');
check(request('/oauth/token', ['scope' => 'mail.write'] + $refresh)[0] === 400, 'Cannot expand scope on refresh');
check(request('/oauth/token', ['resource' => 'https://other.example.test/mcp'] + $refresh)[0] === 400, 'Cannot change resource');
[$status, $response] = request('/oauth/token', $refresh);
$renewed = json_decode($response, true);
check($status === 200 && $renewed['refresh_token'] !== $refresh['refresh_token'] && $renewed['scope'] === 'mail.read', 'Rotated refresh token');
check($db->query("SELECT expires FROM mcpcube_agents")->fetchColumn() === $expiry, 'Refresh preserves expiry');
check(request('/mcp', ['jsonrpc' => '2.0'], $access, true)[0] === 401, 'Old access token rejected');
$access = $renewed['access_token'];
$refresh['refresh_token'] = $renewed['refresh_token'];
check(request('/oauth/token', $grant)[0] === 400, 'Code is single use');
check($db->query("SELECT imap_host FROM mcpcube_agents")->fetchColumn() === 'ssl://127.0.0.1:3993', 'Bound to configured IMAP endpoint');
$rpc = ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => [
    'name' => 'execute_script', 'arguments' => ['script' => 'return $mail->listMessages("INBOX");'],
]];
[$status, $response] = request('/mcp', $rpc, $access, true);
check($status === 200 && (json_decode($response, true)['result']['structuredContent']['return'][0]['subject'] ?? null) === 'MCPcube test', 'Agent reads test mailbox');
function executeTool(string $access, string $script, ?string $denied = null): array
{
    [$status, $response] = request('/mcp', [
        'jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call',
        'params' => ['name' => 'execute_script', 'arguments' => ['script' => $script]],
    ], $access, true);
    $result = json_decode($response, true)['result'] ?? [];
    if ($denied !== null) {
        check(!empty($result['isError']) && str_contains($response, $denied), 'Read-only grant rejects ' . $denied);
        return [];
    }
    if ($status !== 200 || !isset($result['structuredContent']['return'])) {
        throw new RuntimeException('Unexpected tool response ' . substr($response, 0, 400));
    }
    return $result['structuredContent']['return'];
}

foreach ([
    'mail.write' => '$mail->createFolder("Denied")',
    'mail.delete' => '$mail->deleteFolder("Denied")',
    'contacts.write' => '$contacts->createContact([])',
    'contacts.delete' => '$contacts->deleteContact("1")',
    'settings.write' => '$identities->createIdentity([])',
    'settings.delete' => '$identities->deleteIdentity(1)',
] as $scope => $operation) {
    executeTool($access, "return {$operation};", $scope);
}

$db->exec("UPDATE mcpcube_agents SET expires = '2000-01-01 00:00:00'");
check(request('/mcp', $rpc, $access, true)[0] === 401, 'Expired bearer rejected');
check(request('/oauth/token', $refresh)[0] === 400, 'Expired grant cannot be refreshed');
$db->prepare("UPDATE mcpcube_agents SET expires = ?")->execute([$expiry]);
$setPrefs = $db->prepare("UPDATE users SET preferences = ? WHERE username = 'test'");
$setPrefs->execute([serialize([])]);
check(request('/mcp', $rpc, $access, true)[0] === 401, 'Access suspended while 2FA is disabled');
$setPrefs->execute([serialize($prefs)]);
check(request('/mcp', $rpc, $access, true)[0] === 200, 'Subsequent call uses only the bearer token');
[, , $next] = request($authorize);
check(str_contains($next, 'plugin.mcpcube-pair'), 'Authorize while signed in');
[, $nextConsent] = request(localPath($next));
check(str_contains($nextConsent, 'Test agent'), 'Signed-in session can review another request');
request('/?_task=settings&_action=plugin.mcpcube-pair', [
    '_token' => field($nextConsent, '_token'), '_user_code' => field($nextConsent, '_user_code'), '_decision' => 'deny',
]);
check($db->query("SELECT count(*) FROM mcpcube_device_codes WHERE status='denied'")->fetchColumn() === 1
    && $db->query('SELECT count(*) FROM mcpcube_agents')->fetchColumn() === 1, 'Denied request has no token');
[, $agents] = request('/?_task=settings&_action=plugin.mcpcube-agents');
check(str_contains($agents, 'AI assistant access') && str_contains($agents, 'Read mail folders and messages')
    && str_contains($agents, 'CIMD') && str_contains($agents, 'Open ChatGPT Plugins') && str_contains($agents, 'https://mail.example.test/mcp')
    && !str_contains($agents, '[mcpcube.'), 'Localized English agent list after bearer request');
[, , $back] = request('/?_task=settings&_action=plugin.mcpcube-agents-revoke', ['_id' => field($agents, '_id'), '_token' => field($agents, '_token')]);
[, $revoked] = request(localPath($back));
check(str_contains($revoked, 'Revoked') && !str_contains($revoked, 'name="_id"'), 'Revoked connection has no action');
check(request('/mcp', $rpc, $access, true)[0] === 401, 'Revoked token rejected');
check(request('/oauth/token', $refresh)[0] === 400, 'Revoked grant cannot be refreshed');

[, , $defaultLink] = request(str_replace('&scope=mail.read', '', $authorize));
[, $defaultConsent] = request(localPath($defaultLink));
check(str_contains($defaultConsent, 'Read contacts') && !str_contains($defaultConsent, 'Permanently delete')
    && !str_contains($defaultConsent, 'Send and organize'), 'Default OAuth request stays read-only');
$fullScope = 'mail.read contacts.read settings.read mail.write contacts.write settings.write mail.delete contacts.delete settings.delete';
[, , $fullLink] = request(str_replace('scope=mail.read', 'scope=' . urlencode($fullScope), $authorize));
[, $fullConsent] = request(localPath($fullLink));
check(str_contains($fullConsent, 'assistant can confirm deletion') && str_contains($fullConsent, 'Send and organize') && str_contains($fullConsent, 'Permanently delete'), 'Explicit write and delete consent');
[, , $redirect] = request('/?_task=settings&_action=plugin.mcpcube-pair', [
    '_months' => '6', '_token' => field($fullConsent, '_token'), '_decision' => 'approve', '_user_code' => field($fullConsent, '_user_code'),
]);
parse_str(parse_url($redirect, PHP_URL_QUERY), $params);
[, $response] = request('/oauth/token', ['code' => $params['code']] + $grant);
$fullToken = json_decode($response, true);
check($fullToken['scope'] === $fullScope, 'All nine scopes granted only on approval');
$full = $fullToken['access_token'];
$folder = executeTool($full, 'return $mail->createFolder("MCPTest");');
check($folder['status'] === 'created', 'Create test folder');
$contact = executeTool($full, 'return $contacts->createContact(["name"=>"Test","email"=>"test@example.test"]);');
check($contact['status'] === 'created', 'Create test contact');
$identity = executeTool($full, 'return $identities->createIdentity(["name"=>"Second","email"=>"second@example.test"]);');
check($identity['status'] === 'created', 'Create test identity');
foreach ([
    '$mail->deleteFolder("MCPTest"',
    '$contacts->deleteContact("' . $contact['id'] . '"',
    '$identities->deleteIdentity(' . $identity['id'],
] as $call) {
    $preview = executeTool($full, 'return ' . $call . ');');
    check($preview['status'] === 'confirmation_required', 'Deletion requires confirmation');
    $done = executeTool($full, 'return ' . $call . ', true, "' . $preview['confirmation_token'] . '");');
    check($done['status'] === 'deleted', 'Confirmed deletion of test data');
}
$sent = executeTool($full, 'return $mail->sendMessage(["to"=>"test@test.local","subject"=>"Delivery test","body_text"=>"Test"]);');
check($sent['status'] === 'sent', 'Deliver message to isolated GreenMail');
$messages = executeTool($full, 'return $mail->listMessages("INBOX");');
check(in_array('Delivery test', array_column($messages, 'subject'), true), 'Test recipient received the message');
$preview = executeTool($full, 'return $mail->emptyFolder("INBOX");');
check($preview['status'] === 'confirmation_required' && $preview['message_count'] === count($messages), 'Folder preview counts messages accurately');

$refresh['refresh_token'] = $fullToken['refresh_token'];
[$status, $response] = request('/oauth/token', $refresh);
check($status === 200, 'Full grant refreshed');
$rotated = json_decode($response, true);
check(request('/oauth/token', $refresh)[0] === 400, 'Replay of rotated refresh token rejected');
check(request('/mcp', $rpc, $rotated['access_token'], true)[0] === 401, 'Replay revokes current access');
check(request('/oauth/token', ['refresh_token' => $rotated['refresh_token']] + $refresh)[0] === 400, 'Replay revokes rotation chain');

$registrations = $db->query('SELECT count(*) FROM mcpcube_oauth_clients')->fetchColumn();
[, , $chatLink] = $chatRequest();
[, $chatConsent] = request(localPath($chatLink));
check(str_contains($chatConsent, 'ChatGPT') && $registrations === $db->query('SELECT count(*) FROM mcpcube_oauth_clients')->fetchColumn(),
    'ChatGPT reaches consent without dynamic registration');
[, , $redirect] = request('/?_task=settings&_action=plugin.mcpcube-pair', [
    '_months' => '1', '_token' => field($chatConsent, '_token'), '_decision' => 'approve', '_user_code' => field($chatConsent, '_user_code'),
]);
parse_str(parse_url($redirect, PHP_URL_QUERY) ?? '', $params);
check(str_starts_with($redirect, $chat['redirect_uri'] . '?') && $params['iss'] === $base
    && $params['state'] === 'test-state' && isset($params['code']), 'ChatGPT callback includes code, state and issuer');
$exchange = $chat + ['code' => $params['code']] + $grant;
foreach (['client_id' => $client, 'resource' => $base . '/other', 'redirect_uri' => $callback, 'code_verifier' => str_repeat('b', 64)] as $key => $value) {
    check(request('/oauth/token', [$key => $value] + $exchange)[0] === 400, "ChatGPT code bound to $key");
}
[$status, $response] = request('/oauth/token', $exchange);
$chatTokens = json_decode($response, true);
check($status === 200 && $chatTokens['scope'] === 'mail.read' && request('/mcp', $rpc, $chatTokens['access_token'], true)[0] === 200,
    'ChatGPT public client exchanges code and uses MCP');
check(request('/oauth/token', ['grant_type' => 'refresh_token', 'refresh_token' => $chatTokens['refresh_token']] + $chat)[0] === 200,
    'ChatGPT can renew its own read-only grant');

touch('/tmp/short-token-test');
[, , $shortLink] = request($authorize);
[, $shortConsent] = request(localPath($shortLink));
[, , $redirect] = request('/?_task=settings&_action=plugin.mcpcube-pair', [
    '_months' => '1', '_token' => field($shortConsent, '_token'), '_decision' => 'approve', '_user_code' => field($shortConsent, '_user_code'),
]);
parse_str(parse_url($redirect, PHP_URL_QUERY), $params);
[, $response] = request('/oauth/token', ['code' => $params['code']] + $grant);
$short = json_decode($response, true);
check($short['expires_in'] > 0 && $short['expires_in'] <= 3, 'Short test deadline');
sleep(4);
check(request('/mcp', $rpc, $short['access_token'], true)[0] === 401, 'Access expires before the grant');
[, $response] = request('/oauth/token', ['refresh_token' => $short['refresh_token']] + $refresh);
$legacyToken = json_decode($response, true)['access_token'];
check(request('/mcp', $rpc, $legacyToken, true)[0] === 200, 'Automatic renewal after access expiry');

unlink('/tmp/short-token-test');
$pluginPath = '/mcp/abeon';
$target = $base . $pluginPath;
[, $body] = request('/.well-known/oauth-protected-resource' . $pluginPath);
$metadata = json_decode($body, true);
check($metadata['resource'] === $target && $metadata['scopes_supported'] === ['mail.read'], 'Plugin metadata is read-only');
[, , $bad] = $chatRequest(['resource' => $target, 'scope' => 'mail.write']);
check(str_contains($bad, 'error=invalid_scope'), 'Plugin rejects write grants');
[, , $link] = $chatRequest(['resource' => $target, 'scope' => '']);
[, $consent] = request(localPath($link));
check(str_contains($consent, 'Read mail folders') && !str_contains($consent, 'Read contacts'), 'Plugin defaults to mail.read');
[, , $redirect] = request('/?_task=settings&_action=plugin.mcpcube-pair', [
    '_months' => '1', '_token' => field($consent, '_token'), '_decision' => 'approve', '_user_code' => field($consent, '_user_code'),
]);
parse_str(parse_url($redirect, PHP_URL_QUERY) ?? '', $params);
$pluginGrant = ['code' => $params['code'], 'resource' => $target] + $exchange;
check(request('/oauth/token', ['resource' => $base . '/mcp'] + $pluginGrant)[0] === 400, 'Plugin code cannot switch resource');
[, $body] = request('/oauth/token', $pluginGrant);
$pluginTokens = json_decode($body, true);
check($pluginTokens['scope'] === 'mail.read', 'Plugin gets only mail.read');
$bearer = $pluginTokens['access_token'];
check(request('/mcp', $rpc, $bearer, true)[0] === 401, 'Plugin cannot use script endpoint');
check(request($pluginPath, $rpc, $legacyToken, true)[0] === 401, 'Legacy token cannot use plugin endpoint');
$list = ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/list'];
check(request($pluginPath, $list, $bearer, true)[0] === 200, 'Plugin token accepted');
$renew = ['resource' => $target, 'grant_type' => 'refresh_token', 'refresh_token' => $pluginTokens['refresh_token']] + $chat;
check(request('/oauth/token', ['resource' => $base . '/mcp'] + $renew)[0] === 400, 'Refresh cannot change resource');
unset($renew['resource']);
[, $body] = request('/oauth/token', $renew);
$bearer = json_decode($body, true)['access_token'];
check(request('/mcp', $rpc, $bearer, true)[0] === 401, 'Renewed token stays restricted to plugin');
[, $body] = request($pluginPath, $list, $bearer, true);
$tools = json_decode($body, true)['result']['tools'];
check(array_column($tools, 'name') === ['list_mail_folders', 'list_messages', 'search_messages', 'read_message'], 'Only typed tools are exposed');
foreach ($tools as $tool) {
    check($tool['annotations'] === ['readOnlyHint' => true, 'destructiveHint' => false, 'openWorldHint' => false]
        && $tool['securitySchemes'] === [['type' => 'oauth2', 'scopes' => ['mail.read']]]
        && $tool['_meta']['securitySchemes'] === $tool['securitySchemes']
        && $tool['inputSchema']['additionalProperties'] === false, $tool['name'] . ' annotations and schema');
}
$invoke = static function (string $name, array $arguments = []) use ($pluginPath, $bearer): array {
    [, $body] = request($pluginPath, ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call',
        'params' => compact('name', 'arguments')], $bearer, true);
    return json_decode($body, true);
};
check(($invoke('execute_script')['error']['code'] ?? null) === -32602, 'No script execution through plugin');
foreach ([['list_messages', ['limit' => 51]], ['read_message', ['uid' => '1']], ['search_messages', ['query' => "a\nb"]],
    ['list_mail_folders', ['script' => 'x']], ['read_message', []]] as [$tool, $args]) {
    check(!empty($invoke($tool, $args)['result']['isError']), "Reject invalid $tool input");
}
$folders = $invoke('list_mail_folders')['result']['structuredContent']['folders'];
check(in_array('INBOX', array_column($folders, 'name'), true), 'Plugin finds inbox');
$recent = $invoke('list_messages', ['limit' => 2])['result']['structuredContent']['messages'];
check(count($recent) === 2 && !isset($recent[0]['body_text']) && $recent[0]['subject'] === 'Delivery test' && $recent[1]['subject'] === 'MCPcube test', 'List is limited to headers');
$matches = $invoke('search_messages', ['query' => 'ORBIT-741'])['result']['structuredContent']['messages'];
check(count($matches) === 1 && $matches[0]['subject'] === 'ORBIT-741 delivery window' && str_contains($matches[0]['from'], 'Mira Novak'), 'Find one matching message');
$message = $invoke('read_message', ['uid' => $matches[0]['uid']])['result']['structuredContent']['message'];
check(str_contains($message['body_text'], 'Tuesday between 10:00 and 12:00') && str_contains($message['body_text'], 'loading bay by Monday') && $message['next_offset'] === null, 'Read selected message');
$after = $invoke('search_messages', ['query' => 'ORBIT-741'])['result']['structuredContent']['messages'];
check($matches === $after, 'Reading preserves message flags');
check($invoke('search_messages', ['query' => 'QUARTZ-88941'])['result']['structuredContent']['messages'] === [], 'No matches returns an empty list');

foreach (['send_message', 'empty_folder', 'create_contact'] as $name) {
    check(($invoke($name)['error']['code'] ?? null) === -32602, "Plugin does not provide $name");
}
