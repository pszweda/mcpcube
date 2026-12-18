<?php

declare(strict_types=1);

final class mcpcube_plugin_tools
{
    public static function server(): mcpcube_mcp_server
    {
        $server = new mcpcube_mcp_server();
        $folder = ['type' => 'string', 'minLength' => 1, 'maxLength' => 512, 'default' => 'INBOX',
            'description' => 'Exact mailbox folder name. Message UIDs are local to this folder.'];
        $limit = ['type' => 'integer', 'minimum' => 1, 'maximum' => 50, 'default' => 10];
        $offset = ['type' => 'integer', 'minimum' => 0, 'maximum' => 1000000, 'default' => 0];
        $page = ['folder' => $folder, 'limit' => $limit];
        self::register($server, 'list_mail_folders', 'List subscribed folders in the connected Abeon Mail account with total and unread message counts.',
            [], [], fn($mail, $args) => ['folders' => $mail->listFolders()]);
        self::register($server, 'list_messages', 'List message headers and flags in one folder, newest first. Offset counts messages to skip. No message bodies are included.',
            $page + ['offset' => $offset], [], fn($mail, $args) => ['messages' => $mail->listMessages($args['folder'], $args['limit'], $args['offset'])]);
        self::register($server, 'search_messages', 'Find messages by a literal phrase in headers or body in one folder. Returns matching headers, newest first. No search operators.',
            $page + ['query' => ['type' => 'string', 'minLength' => 1, 'maxLength' => 256]], ['query'],
            fn($mail, $args) => ['messages' => $mail->searchMessages($args['query'], $args['folder'], $args['limit'])]);
        self::register($server, 'read_message', 'Read a message by folder and UID. Returns text in pages of 12000 characters and attachment names, types and sizes. Use next_offset for more text. Attachment contents are unavailable.',
            ['folder' => $folder, 'uid' => ['type' => 'integer', 'minimum' => 1, 'maximum' => 4294967295], 'offset' => ['maximum' => 2147483647] + $offset], ['uid'],
            static function ($mail, $args) {
                $message = $mail->getMessage($args['uid'], $args['folder']);
                $text = $message['body_text'];
                $message['body_text'] = mb_substr($text, $args['offset'], 12000);
                $end = $args['offset'] + mb_strlen($message['body_text']);
                $message['next_offset'] = $end < mb_strlen($text) ? $end : null;
                unset($message['message_id']);
                return ['message' => $message];
            });

        return $server;
    }

    private static function register(mcpcube_mcp_server $server, string $name, string $description, array $fields, array $required, callable $call): void
    {
        $schema = ['type' => 'object', 'properties' => (object) $fields, 'required' => $required, 'additionalProperties' => false];
        $server->register_tool($name, $description, $schema, 'mail.read',
            static function (array $args, mcpcube_auth_context $ctx) use ($fields, $required, $call): array {
                if (array_diff_key($args, $fields) || array_diff($required, array_keys($args))) {
                    throw new mcpcube_tool_error('Provide the required arguments only, plus any supported optional fields.');
                }
                foreach ($fields as $key => $field) {
                    if (!array_key_exists($key, $args)) $args[$key] = $field['default'];
                    $value = $args[$key];
                    $valid = $field['type'] === 'integer'
                        ? is_int($value) && $value >= $field['minimum'] && $value <= $field['maximum']
                        : is_string($value) && trim($value) !== '' && !preg_match('/[[:cntrl:]]/', $value) && mb_strlen($value) <= $field['maxLength'];
                    if (!$valid) throw new mcpcube_tool_error("Invalid argument: $key");
                }
                return mcpcube_mcp_server::json_result($call(new mcpcube_api_mail($ctx), $args));
            }, true);
    }
}
