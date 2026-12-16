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
    $jar = in_array($path, ['/oauth/register', '/oauth/token', '/mcp'], true) ? '/tmp/agent' : '/tmp/browser';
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
$callback = 'https://client.example.test/callback';
$verifier = bin2hex(random_bytes(32));
[, $metadata] = request('/.well-known/oauth-authorization-server');
check(json_decode($metadata, true)['authorization_endpoint'] === 'https://mail.example.test/oauth/authorize', 'OAuth discovery');
[$status, $response] = request('/oauth/register', ['redirect_uris' => [$callback], 'client_name' => 'Test agent'], null, true);
check($status === 201, 'Client registration');
$client = json_decode($response, true)['client_id'];
$authorize = '/oauth/authorize?' . http_build_query([
    'response_type' => 'code', 'client_id' => $client, 'redirect_uri' => $callback,
    'code_challenge_method' => 'S256', 'state' => 'test-state', 'scope' => 'mail.read',
    'code_challenge' => rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '='),
]);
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
$approve = ['_token' => $token, '_decision' => 'approve', '_user_code' => $params['user_code']];
check(request($pair, $approve)[0] === 403 && !$db->query('SELECT count(*) FROM mcpcube_agents')->fetchColumn(), 'No approval before 2FA');
[, , $mail] = request('/', [
    '_task' => 'mail', '_token' => $token, '_code_2FA' => (new PHPGangsta_GoogleAuthenticator())->getCode($secret),
]);
[, , $resume] = request(localPath($mail));
check(str_contains($resume, 'plugin.mcpcube-pair'), 'Resume approval after 2FA');
[, $consent] = request(localPath($resume));
check(str_contains($consent, 'Test agent') && field($consent, '_user_code') === $params['user_code'], 'Correct consent form');
$approve['_token'] = field($consent, '_token');
check((int) $db->query('SELECT count(*) FROM mcpcube_agents')->fetchColumn() === 0, 'Login alone grants no access');
[, , $result] = request('/?_task=settings&_action=plugin.mcpcube-pair', $approve);
parse_str(parse_url($result, PHP_URL_QUERY) ?? '', $response);
check(str_starts_with($result, $callback . '?') && ($response['state'] ?? '') === 'test-state' && isset($response['code']), 'Authorization code returned');
$grant = ['grant_type' => 'authorization_code', 'code' => $response['code'], 'redirect_uri' => $callback, 'client_id' => $client, 'code_verifier' => $verifier];
check(request('/oauth/token', ['code_verifier' => str_repeat('a', 64)] + $grant)[0] === 400, 'Wrong PKCE verifier rejected');
[$status, $response] = request('/oauth/token', $grant);
$access = json_decode($response, true)['access_token'] ?? '';
check($status === 200 && $access !== '', 'PKCE exchange');
$expiry = $db->query("SELECT expires FROM mcpcube_agents")->fetchColumn();
check(abs(strtotime($expiry . ' UTC') - time() - json_decode($response, true)['expires_in']) < 5, 'Bearer lifetime matches OAuth response');
check(request('/oauth/token', $grant)[0] === 400, 'Code is single use');
check($db->query("SELECT imap_host FROM mcpcube_agents")->fetchColumn() === 'ssl://127.0.0.1:3993', 'Bound to configured IMAP endpoint');
$rpc = ['jsonrpc' => '2.0', 'id' => 1, 'method' => 'tools/call', 'params' => [
    'name' => 'execute_script', 'arguments' => ['script' => 'return $mail->listMessages("INBOX");'],
]];
[$status, $response] = request('/mcp', $rpc, $access, true);
check($status === 200 && (json_decode($response, true)['result']['structuredContent']['return'][0]['subject'] ?? null) === 'MCPcube test', 'Agent reads test mailbox');
$db->exec("UPDATE mcpcube_agents SET expires = '2000-01-01 00:00:00'");
check(request('/mcp', $rpc, $access, true)[0] === 401, 'Expired bearer rejected');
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
    && !str_contains($agents, '[mcpcube.'), 'Localized English agent list after bearer request');
[, , $back] = request('/?_task=settings&_action=plugin.mcpcube-agents-revoke', ['_id' => field($agents, '_id'), '_token' => field($agents, '_token')]);
[, $revoked] = request(localPath($back));
check(str_contains($revoked, 'Revoked') && !str_contains($revoked, 'name="_id"'), 'Revoked connection has no action');
check(request('/mcp', $rpc, $access, true)[0] === 401, 'Revoked token rejected');
