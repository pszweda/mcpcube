<?php

declare(strict_types=1);

if (PHP_SAPI !== 'cli') exit(1);

require dirname(__DIR__) . '/lib/mcpcube_oauth.php';

$document = json_decode(stream_get_contents(STDIN, 16384), true, 16, JSON_THROW_ON_ERROR);
$methods = $document['token_endpoint_auth_methods_supported'] ?? [$document['token_endpoint_auth_method'] ?? null];

if (($document['client_id'] ?? null) !== mcpcube_oauth::CHATGPT_CLIENT_ID
    || ($document['client_name'] ?? null) !== 'ChatGPT'
    || !in_array(mcpcube_oauth::CHATGPT_REDIRECT, $document['redirect_uris'] ?? [], true)
    || !in_array('none', $methods, true)
    || !in_array('code', $document['response_types'] ?? [], true)
    || array_diff(['authorization_code', 'refresh_token'], $document['grant_types'] ?? [])
    || array_key_exists('client_secret', $document)
) {
    throw new RuntimeException('Review the pinned ChatGPT client metadata before deploying');
}

echo "OK ChatGPT client ID, redirect URI, PKCE public client and grants\n";
