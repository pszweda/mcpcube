set -eu
plugin=$(cd "$(dirname "$0")/.." && pwd)
factor=$(cd "${1:?Pass the twofactor_gauthenticator directory}" && pwd)
test -f "$plugin/vendor/autoload.php"
test -f "$factor/twofactor_gauthenticator.php"
tls=$(mktemp -d)
cleanup() {
    if [ -n "${web:-}" ]; then
        docker rm -f "$web" >/dev/null 2>&1 || true
    fi
    if [ -n "${mail:-}" ]; then
        docker rm -f "$mail" >/dev/null
    fi
    rm -rf "$tls"
}
mail=
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj '/CN=localhost' \
    -addext 'subjectAltName=IP:127.0.0.1' -keyout "$tls/key" -out "$tls/cert.pem" 2>/dev/null
openssl pkcs12 -export -in "$tls/cert.pem" -inkey "$tls/key" -out "$tls/test.p12" -passout pass:temporary
chmod 644 "$tls/test.p12"
if [ "${2:-}" = --passkey ]; then
    test -f "$factor/vendor/autoload.php"
    set -- -p 127.0.0.1::8800
    browser=yes
else
    set -- --network none
    browser=no
fi
mail=$(docker run --rm -d "$@" -v "$tls/test.p12:/tmp/test.p12:ro" \
    -e 'GREENMAIL_OPTS=-Dgreenmail.setup.test.all -Dgreenmail.hostname=127.0.0.1 -Dgreenmail.users=test:example@test.local -Dgreenmail.tls.keystore.file=/tmp/test.p12 -Dgreenmail.tls.keystore.password=temporary' \
    greenmail/standalone:2.1.3)
cat > "$tls/setup.sh" <<'SETUP'
cd /usr/src/roundcubemail
mkdir plugins/mcpcube
cp -R /plugin/mcpcube.php /plugin/lib /plugin/localization /plugin/assets /plugin/vendor /plugin/config.inc.php.dist plugins/mcpcube/
cp -R /factor plugins/twofactor_gauthenticator
rm -f plugins/twofactor_gauthenticator/config.inc.php
cat > config/config.inc.php <<'PHP'
<?php
$config['db_dsnw'] = 'sqlite:////tmp/mcp-test.db';
$config['imap_host'] = 'ssl://127.0.0.1:3993';
$config['smtp_host'] = '127.0.0.1:3025';
$config['smtp_user'] = '';
$config['smtp_pass'] = '';
$config['imap_conn_options'] = ['ssl' => ['cafile' => '/tmp/cert.pem']];
$config['des_key'] = getenv('TEST_SESSION_KEY');
$config['plugins'] = ['twofactor_gauthenticator', 'mcpcube'];
$config['assets_path'] = '/';
$config['twofactor_passkey_origin'] = getenv('TEST_ORIGIN');
$config['dont_override'] = ['twofactor_passkey_origin'];
PHP
cat > plugins/mcpcube/config.inc.php <<'PHP'
<?php
$config['mcpcube_public_url'] = 'https://mail.example.test';
$config['mcpcube_consent_brand'] = 'Abeon Mail';
if (is_file('/tmp/short-token-test')) { $config['mcpcube_oauth_access_ttl'] = 3; }
$config['mcpcube_encryption_key'] = getenv('TEST_AGENT_KEY');
$config['mcpcube_default_scopes'] = ['mail.read', 'contacts.read', 'settings.read'];
PHP
export TEST_SESSION_KEY=$(php -r 'echo bin2hex(random_bytes(12));')
export TEST_AGENT_KEY=$(php -r 'echo base64_encode(random_bytes(32));')
bin/initdb.sh --dir="$PWD/SQL" --update
if [ -n "$TEST_ORIGIN" ]; then
    php -r '$db = new PDO("sqlite:/tmp/mcp-test.db"); $db->exec(file_get_contents("/plugin/SQL/sqlite.initial.sql"));'
    cat > router.php <<'PHP'
<?php
$path = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH);
if (preg_match('~^/(skins|program|plugins|public_html)/~', $path)) {
    $_SERVER['PATH_INFO'] = $path;
    require __DIR__ . '/public_html/static.php';
    return;
}
$_SERVER['SCRIPT_NAME'] = '/index.php';
$_SERVER['SCRIPT_FILENAME'] = __DIR__ . '/public_html/index.php';
unset($_SERVER['PATH_INFO']);
require __DIR__ . '/public_html/index.php';
PHP
    exec php -S 0.0.0.0:8800 -t public_html router.php
fi
php -S 127.0.0.1:8800 -t public_html public_html/index.php >/tmp/http.log 2>&1 &
for fixture in /plugin/tests/fixtures/*.eml; do
    curl -fsS --retry 5 --retry-connrefused --retry-delay 1 --cacert /tmp/cert.pem \
        --user test:example -T "$fixture" imaps://127.0.0.1:3993/INBOX
done
printf 'From: sender@example.test\r\nTo: test@example.test\r\nSubject: MCPcube test\r\n\r\nHello\r\n' > /tmp/message
curl -fsS --retry 5 --retry-connrefused --retry-delay 1 --cacert /tmp/cert.pem \
    --user test:example -T /tmp/message imaps://127.0.0.1:3993/INBOX
php /plugin/tests/imap_smoke.php || { grep -Ei "warning|fatal|error" /tmp/http.log || true; if test -f logs/errors.log; then tail -10 logs/errors.log; fi; exit 1; }
SETUP

set -- --rm --network "container:$mail" -v "$tls/setup.sh:/setup.sh:ro" \
    -v "$tls/cert.pem:/tmp/cert.pem:ro" -v "$plugin:/plugin:ro" -v "$factor:/factor:ro" --entrypoint sh
if [ "$browser" = yes ]; then
    port=$(docker port "$mail" 8800/tcp | cut -d: -f2)
    origin="http://localhost:$port"
    web=$(docker run -d "$@" -e TEST_ORIGIN="$origin" roundcube/roundcubemail:1.7.7-fpm-alpine -e /setup.sh)
    curl --silent --fail --retry 8 --retry-all-errors --retry-delay 1 "$origin/" >/dev/null
    node "$plugin/tests/passkey_smoke.cjs" "$origin" || {
        docker logs "$web" 2>&1 | grep -Ei 'fatal|warning|error' | tail -10
        docker exec "$web" sh -c 'tail -10 /usr/src/roundcubemail/logs/errors.log 2>/dev/null' || true
        exit 1
    }
else
    docker run "$@" roundcube/roundcubemail:1.7.7-fpm-alpine -e /setup.sh
fi
