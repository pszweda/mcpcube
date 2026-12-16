set -eu
plugin=$(cd "$(dirname "$0")/.." && pwd)
factor=$(cd "${1:?Pass the twofactor_gauthenticator directory}" && pwd)
test -f "$plugin/vendor/autoload.php"
test -f "$factor/twofactor_gauthenticator.php"
tls=$(mktemp -d)
cleanup() {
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
mail=$(docker run --rm -d --network none -v "$tls/test.p12:/tmp/test.p12:ro" \
    -e 'GREENMAIL_OPTS=-Dgreenmail.setup.test.all -Dgreenmail.hostname=127.0.0.1 -Dgreenmail.users=test:example@test.local -Dgreenmail.tls.keystore.file=/tmp/test.p12 -Dgreenmail.tls.keystore.password=temporary' \
    greenmail/standalone:2.1.3)
docker run --rm -i --network "container:$mail" \
    -v "$tls/cert.pem:/tmp/cert.pem:ro" -v "$plugin:/plugin:ro" -v "$factor:/factor:ro" \
    --entrypoint sh roundcube/roundcubemail:1.7.7-fpm-alpine -es <<'SETUP'
cd /usr/src/roundcubemail
mkdir plugins/mcpcube
cp -R /plugin/mcpcube.php /plugin/lib /plugin/vendor /plugin/config.inc.php.dist plugins/mcpcube/
cp -R /factor plugins/twofactor_gauthenticator
rm -f plugins/twofactor_gauthenticator/config.inc.php
cat > config/config.inc.php <<'PHP'
<?php
$config['db_dsnw'] = 'sqlite:////tmp/mcp-test.db';
$config['imap_host'] = 'ssl://127.0.0.1:3993';
$config['imap_conn_options'] = ['ssl' => ['cafile' => '/tmp/cert.pem']];
$config['des_key'] = getenv('TEST_SESSION_KEY');
$config['plugins'] = ['twofactor_gauthenticator', 'mcpcube'];
$config['assets_path'] = '/';
PHP
cat > plugins/mcpcube/config.inc.php <<'PHP'
<?php
$config['mcpcube_public_url'] = 'https://mail.example.test';
$config['mcpcube_encryption_key'] = getenv('TEST_AGENT_KEY');
PHP
export TEST_SESSION_KEY=$(php -r 'echo bin2hex(random_bytes(12));')
export TEST_AGENT_KEY=$(php -r 'echo base64_encode(random_bytes(32));')
bin/initdb.sh --dir="$PWD/SQL" --update
php -S 127.0.0.1:8800 -t public_html public_html/index.php >/tmp/http.log 2>&1 &
printf 'From: sender@example.test\r\nTo: test@example.test\r\nSubject: MCPcube test\r\n\r\nHello\r\n' > /tmp/message
curl -fsS --retry 5 --retry-connrefused --retry-delay 1 --cacert /tmp/cert.pem \
    --user test:example -T /tmp/message imaps://127.0.0.1:3993/INBOX
php /plugin/tests/imap_smoke.php || { grep -Ei "warning|fatal|error" /tmp/http.log || true; if test -f logs/errors.log; then tail -10 logs/errors.log; fi; exit 1; }
SETUP
