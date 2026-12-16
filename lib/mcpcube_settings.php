<?php

declare(strict_types=1);

final class mcpcube_settings
{
    public static function render(array $agents, bool $verified): string
    {
        $app = rcmail::get_instance();
        $t = static fn (string $key, string ...$values): string =>
            html::quote(sprintf($app->gettext($key, 'mcpcube'), ...$values));
        $origin = rtrim((string) $app->config->get('mcpcube_public_url'), '/');
        $url = preg_match('~^https://[a-z0-9.-]+(:[0-9]+)?$~iD', $origin) ? $origin . '/mcp' : '';
        $scopes = (array) $app->config->get('mcpcube_available_scopes', []);
        $read = array_intersect(['mail.read', 'contacts.read', 'settings.read'], $scopes);
        $additional = array_intersect([
            'mail.write', 'contacts.write', 'settings.write', 'mail.delete', 'contacts.delete', 'settings.delete',
        ], $scopes);
        $readOnly = $read && !array_diff($scopes, $read);
        $terms = mcpcube_grant::terms(time());
        $clients = [
            'codex' => ['Codex (ChatGPT)', "codex mcp add mcpcube --url $url",
                'codex mcp login mcpcube' . ($read ? ' --scopes ' . implode(',', $read) : ''),
                'https://developers.openai.com/codex/mcp/'],
            'chatgpt' => ['ChatGPT', $url, null, 'https://help.openai.com/en/articles/12584461-connecting-custom-mcp-servers-in-chatgpt'],
            'claude' => ['Claude Code', "claude mcp add --transport http --scope user mcpcube $url",
                'claude mcp login mcpcube', 'https://code.claude.com/docs/en/mcp'],
            'gemini' => ['Google Gemini CLI', "gemini mcp add --transport http --scope user mcpcube $url",
                '/mcp auth mcpcube', 'https://geminicli.com/docs/tools/mcp-server/'],
        ];
        $command = static fn (string $text): string => html::div(['class' => 'mcp-command'],
            html::tag('code', [], html::quote($text))
            . html::tag('button', ['type' => 'button', 'class' => 'mcp-copy', 'aria-live' => 'polite'], $t('copy')));
        $date = static fn (string $value): string => html::quote($app->format_date($value . ' UTC', 'Y-m-d H:i'));
        ob_start();
        ?>
<div class="boxcontent formcontent mcp-settings">
  <div class="mcp-content">
    <h2><?= $t('module') ?></h2>
    <p><?= $t('intro') ?></p>
    <?php if (!$verified): ?>
      <div class="mcp-note">
        <p><?= $t('factor') ?></p>
        <a href="<?= html::quote($app->url(['_task' => 'settings', '_action' => 'plugin.twofactor_gauthenticator'])) ?>"><?= $t('configure') ?></a>
      </div>
    <?php else: ?>
      <h3><?= $t('connections') ?></h3>
      <?php if (!$agents): ?>
        <p class="mcp-note"><?= $t('empty') ?></p>
      <?php else: ?>
        <div class="mcp-scroll">
          <table class="records-table">
            <thead><tr>
              <?php foreach (['agent', 'scopes', 'authorized', 'expires', 'lastused', 'status'] as $key): ?>
                <th scope="col"><?= $t($key) ?></th>
              <?php endforeach ?>
              <th scope="col"></th>
            </tr></thead>
            <tbody>
              <?php foreach ($agents as $agent):
                  $status = $agent['revoked'] !== null ? 'revoked'
                      : (strtotime($agent['expires'] . ' UTC') <= time() ? 'expired' : 'active');
                  ?>
                <tr>
                  <td data-label="<?= $t('agent') ?>"><?= html::quote($agent['label']) ?></td>
                  <td data-label="<?= $t('scopes') ?>"><span><?= implode('<br>', array_map($t, explode(',', $agent['scopes']))) ?></span></td>
                  <td data-label="<?= $t('authorized') ?>"><?= $date($agent['created']) ?></td>
                  <td data-label="<?= $t('expires') ?>">
                    <div>
                      <?= $date($agent['expires']) ?>
                      <?php if ($status === 'active' && count($choices = mcpcube_grant::editableTerms($agent)) > 1): ?>
                        <details class="mcp-edit">
                          <summary><?= $t('edit') ?></summary>
                          <form method="post" action="<?= html::quote($app->url(['_task' => 'settings', '_action' => 'plugin.mcpcube-agents-term'])) ?>">
                            <input type="hidden" name="_token" value="<?= html::quote($app->get_request_token()) ?>">
                            <input type="hidden" name="_id" value="<?= (int) $agent['id'] ?>">
                            <?= mcpcube_grant::selector($choices, strtotime($agent['expires'] . ' UTC'), true) ?>
                            <button type="submit" class="btn btn-primary btn-sm"><?= $t('save') ?></button>
                          </form>
                        </details>
                      <?php endif ?>
                    </div>
                  </td>
                  <td data-label="<?= $t('lastused') ?>"><?= $agent['last_used'] ? $date($agent['last_used']) : $t('never') ?></td>
                  <td data-label="<?= $t('status') ?>"><?= $t($status) ?></td>
                  <td class="mcp-action">
                    <?php if ($status === 'active'): ?>
                      <form method="post" action="<?= html::quote($app->url(['_task' => 'settings', '_action' => 'plugin.mcpcube-agents-revoke'])) ?>">
                        <input type="hidden" name="_token" value="<?= html::quote($app->get_request_token()) ?>">
                        <input type="hidden" name="_id" value="<?= (int) $agent['id'] ?>">
                        <button class="btn btn-outline-danger btn-sm" type="submit"><?= $t('revoke') ?></button>
                      </form>
                    <?php endif ?>
                  </td>
                </tr>
              <?php endforeach ?>
            </tbody>
          </table>
        </div>
        <p class="mcp-hint"><?= $t('manage') ?></p>
      <?php endif ?>
    <?php endif ?>
    <?php if ($url): ?>
      <section class="mcp-guide" data-copied="<?= $t('copied') ?>" data-manual="<?= $t('manual') ?>">
        <h3><?= $t('setup') ?></h3>
        <div class="mcp-tabs" role="group" aria-label="<?= $t('setup') ?>">
          <?php foreach ($clients as $id => [$name]): ?>
            <button type="button" aria-controls="mcp-<?= $id ?>" aria-pressed="<?= $id === 'codex' ? 'true' : 'false' ?>"><?= $name ?></button>
          <?php endforeach ?>
        </div>
        <?php foreach ($clients as $id => [$name, $add, $login, $docs]): ?>
          <div class="mcp-panel" id="mcp-<?= $id ?>" <?= $id === 'codex' ? '' : 'hidden' ?>>
            <?php if ($id === 'chatgpt'): ?>
              <p><?= $t('chatgptintro') ?></p>
              <ol>
                <li><a href="https://chatgpt.com/plugins" target="_blank" rel="noopener noreferrer"><?= $t('chatgptopen') ?> ↗</a>
                  <?= $t('chatgptadd') ?>
                </li>
                <li><?= $t('chatgpturl') ?><?= $command($add) ?></li>
                <li><?= $t('chatgptauth') ?></li>
                <li><?= $t('consent') ?></li>
                <li><?= $t('chatgpttry') ?><div class="mcp-example"><?= $t('chatgptexample') ?></div></li>
              </ol>
            <?php else: ?>
              <?php if ($id === 'codex'): ?>
                <p><?= $t('codexaccount') ?></p>
              <?php endif ?>
              <ol>
                <li><?= $t('add') ?><?= $command($add) ?>
                  <div class="mcp-hint"><?= $t('visibility') ?></div>
                </li>
                <li><?= $t($id . 'login') ?><?= $command($login) ?>
                  <?php if ($id === 'codex' && count($read) === 3): ?>
                    <div class="mcp-hint"><?= $t('codexextra') ?></div>
                  <?php endif ?>
                  <?php if ($id === 'codex' && $additional): ?>
                    <details class="mcp-extra">
                      <summary><?= $t('extended') ?></summary>
                      <p><?= $t('extendedhelp') ?></p>
                      <?= $command('codex mcp login mcpcube --scopes ' . implode(',', array_merge($read, $additional))) ?>
                    </details>
                  <?php endif ?>
                </li>
                <li><?= $t('consent') ?></li>
                <li><?= $t('try') ?><div class="mcp-example"><?= $t('example') ?></div></li>
              </ol>
            <?php endif ?>
            <a href="<?= $docs ?>" target="_blank" rel="noopener noreferrer"><?= $t('docs', $name) ?> ↗</a>
          </div>
        <?php endforeach ?>
        <div class="mcp-footer">
          <?php if ($readOnly): ?><strong><?= $t('readonly') ?></strong> · <?php endif ?>
          <?php if (count($terms) > 1): ?><?= $t('lifetime') ?><?php endif ?> <?= $t('renew') ?>
        </div>
      </section>
    <?php endif ?>
  </div>
</div>
        <?php
        return (string) ob_get_clean();
    }
}
