<p align="center">
  <h1 align="center">MCPcube</h1>
  <p align="center"><i>A Model Context Protocol server for Roundcube 1.7.7</i></p>
</p>

---

MCPcube is a self-contained Roundcube plugin that exposes mailbox, contacts, and identity management through the [Model Context Protocol](https://modelcontextprotocol.io). It runs inside Roundcube and uses OAuth 2.1 Authorization Code with PKCE to authorize MCP clients.

This fork adapts [MCPcube](https://github.com/imrasalghul/mcpcube) by [Ra's al Ghul](https://alghul.com) to Roundcube's native IMAP login and two-factor authentication.

## Features

- Streamable HTTP MCP endpoint at `/mcp`
- OAuth 2.1 Authorization Code flow with mandatory PKCE `S256`
- Protected Resource Metadata, authorization-server metadata, and dynamic client registration
- Scope-based authorization for mail, contacts, and identities
- Encrypted IMAP credential binding to authorized agents
- Read, write, and delete operations through a constrained PHP-subset execution environment
- Two-step, time-limited confirmation for destructive operations
- Agent revocation from Roundcube settings

## Requirements

- Roundcube 1.7.7
- One fixed Roundcube `imap_host` including the transport and port, for example `tls://imap.example.com:143`
- The `twofactor_gauthenticator` plugin enabled in Roundcube, with 2FA active for each account that pairs an agent
- PHP 8.2 or newer with cURL, JSON, OpenSSL, and mbstring
- MySQL/MariaDB, PostgreSQL, or SQLite
- HTTPS for the Roundcube origin

## ChatGPT on the web

Choose **OAuth → Client ID Metadata Document (CIMD)** in the advanced settings. Start with `mail.read`. ChatGPT can use the stable callback because MCPcube identifies its issuer in every OAuth callback, including errors, as described in [OpenAI’s authentication guide](https://developers.openai.com/plugins/build/auth).

The CIMD allowlist pins the public client ID and redirect URI from the official ChatGPT metadata document. Only this document is supported. The server never fetches a URL supplied in a login request. Other clients can still use dynamic registration. Before deploying, check the pinned values against the live document and review any changes before updating the allowlist.

```sh
curl -fsS --max-time 10 https://chatgpt.com/oauth/client.json | php tests/chatgpt_metadata.php
```

## Abeon Mail directory plugin

Use `/mcp/abeon` as the resource for the read-only directory plugin. It exposes `list_mail_folders`, `list_messages`, `search_messages` and `read_message`. The resource metadata lives at `/.well-known/oauth-protected-resource/mcp/abeon`. Pass the exact HTTPS resource URL at authorization. Only `mail.read` is available. The access token hash binds its resource marker and the encrypted refresh payload retains the audience when rotating tokens.

The existing `/mcp` resource keeps its script tool and its own grants. Tokens for these two resources are not interchangeable. Both use the same issuer, account sign-in, two-factor policy, consent and revocation controls.

## Sign-in and approval

Roundcube handles the mailbox password and the second factor. A user who opens an authorization link while signed out returns to the consent screen after login. A signed-in user can approve access from a session already verified by `twofactor_gauthenticator`. The plugin's trusted-device policy still applies. Accounts without 2FA can use regular webmail.

MCPcube checks the active account and the two login timestamps recorded by `twofactor_gauthenticator` in the current session. It also checks the plugin's user policy through `__pluginAllowedByConfig()`. With the passkey extension, `hasActiveFactor()` accepts a registered passkey or active TOTP. Earlier plugin versions use the TOTP activation flag. After first enrollment, sign in again before pairing. Verify this contract when updating the 2FA plugin.

The user reviews the requested scopes and explicitly approves or denies the agent. The MCP client receives a bearer token. MCPcube encrypts a copy of the session's IMAP password in the Roundcube database using a separate key. Each tool request reconnects to the configured mailbox. Use a separate HTTP client for MCP requests so browser cookies stay in the browser.

Users select one, three or six calendar months when authorizing each client. The default is one month. In **Settings → AI assistant access**, they can change the end date of an active connection within six months of its original approval. Expired and revoked connections require new consent. Existing hourly tokens retain their original expiry.

Set `mcpcube_token_ttl` to `184 * 86400` to allow all three durations. The server offers only periods within this limit. Access tokens last up to `mcpcube_oauth_access_ttl` (one hour by default). Clients use the OAuth refresh grant with their client ID and store the replacement refresh token after each exchange. Refreshing preserves the approved permissions and expiry. Reusing an old refresh token revokes the connection. Clients without automatic refresh must sign in again when their access token expires.

Disabling 2FA suspends access while it is disabled. To permanently revoke an agent, use **Settings → AI assistant access** before disabling 2FA. Changing the IMAP endpoint or mailbox password requires pairing again.

## Installation

Install MCPcube at `plugins/mcpcube` and install production dependencies:

```sh
composer install --no-dev
```

Create the tables once using the schema for your Roundcube database. Run these commands from the Roundcube root.

```sh
mysql roundcube < plugins/mcpcube/SQL/mysql.initial.sql
psql roundcube < plugins/mcpcube/SQL/postgres.initial.sql
sqlite3 /path/to/roundcube.db < plugins/mcpcube/SQL/sqlite.initial.sql
```

SQL table names must include the configured Roundcube `db_prefix`, when applicable.

## Configuration

Copy `config.inc.php.dist` to `config.inc.php`. Set `mcpcube_public_url` to the exact public HTTPS origin and generate an independent encryption key:

```sh
openssl rand -base64 32
```

Store the generated value in `mcpcube_encryption_key`. The key must remain outside the database and receive the same protection as other application secrets. Key loss or rotation invalidates existing agent credentials.

Enable `mcpcube` after `twofactor_gauthenticator` in Roundcube's plugin list. Serve the Roundcube `public_html` directory and route `/mcp`, `/oauth/authorize`, `/oauth/register`, `/oauth/token` and both OAuth metadata paths under `/.well-known/` to `index.php`. Preserve the original request URI, query string and Authorization header.

## MCP connection

Open **Settings → AI assistant access** (**Ustawienia → Dostęp asystentów AI** in Polish) for setup commands for Codex, Claude Code and Gemini CLI. Include the `assets`, `localization` and `lib` directories when packaging the plugin. The guide uses the configured public URL, OAuth lifetime and available scopes. The Codex guide separates its read-only login command from the optional command for additional permissions. Changing the available scopes does not expand existing grants. Use a new OAuth login to approve a different set of scopes.

Configure an MCP client with the Streamable HTTP endpoint.

```text
https://mail.example.com/mcp
```

The endpoint publishes OAuth protected-resource and authorization-server metadata. MCP clients discover the endpoints, register public clients, complete PKCE authorization, and exchange authorization codes automatically.

## Scopes

| Resource | Read | Write | Delete |
| --- | --- | --- | --- |
| Mail | `mail.read` | `mail.write` | `mail.delete` |
| Contacts | `contacts.read` | `contacts.write` | `contacts.delete` |
| Identities | `settings.read` | `settings.write` | `settings.delete` |

The default grant includes `mail.read contacts.read settings.read`. To allow only mail reading, set both `mcpcube_available_scopes` and `mcpcube_default_scopes` to `['mail.read']`.

## Security

MCPcube requires HTTPS, exact redirect URI matching, PKCE `S256`, and encrypted credential storage. The executable MCP interface parses a restricted PHP subset into an allow-listed AST and evaluates it with a constrained interpreter; arbitrary PHP execution, includes, functions, classes, and dynamic method names are rejected.

Deletion requires a preview followed by the operation-bound confirmation token, which expires after five minutes. The assistant can supply this token itself without a separate human confirmation. Agent access can be revoked from **Settings → AI assistant access**.

## Integration tests

After installing Composer dependencies, run the following from the plugin directory with Docker and OpenSSL installed. Pass the path to the same `twofactor_gauthenticator` plugin used by your Roundcube installation.

```sh
sh tests/imap_smoke.sh /path/to/roundcube/plugins/twofactor_gauthenticator
```

The test uses disposable Roundcube 1.7.7 and GreenMail containers with an isolated network, a temporary TLS certificate, SQLite and a synthetic email. It exercises IMAP login, 2FA, consent, PKCE, reading a message, expiry and revocation. No production mailbox or database is needed.

## License

MCPcube is released under the [MIT License](LICENSE).

## Attribution

MCPcube uses [nikic/php-parser](https://github.com/nikic/PHP-Parser) for AST parsing.

### Passkey integration test

Install the locked Composer dependencies in both plugins. The browser test requires Node.js, `playwright-core` and Chrome. Set `BROWSER_PATH` if Chrome is outside `/usr/bin/google-chrome`.

```sh
sh tests/imap_smoke.sh /path/to/roundcube/plugins/twofactor_gauthenticator --passkey
```

This variant exposes the disposable test webmail on a random loopback port. Chrome uses virtual WebAuthn authenticators. The test covers enrollment, multiple passkeys, rejection of an unexpected origin and replayed responses, access restrictions before 2FA, OAuth consent, TOTP, recovery codes and MCP suspension after removing the last factor.
