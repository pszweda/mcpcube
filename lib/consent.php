<?php defined('RCUBE_INSTALL_PATH') or exit; ?>
<div class="formcontent mcp-consent">
  <section class="mcp-sheet" aria-labelledby="mcp-title">
    <div class="mcp-brand">
      <?php if ($logo): ?><img src="<?= html::quote($app->output->asset_url($logo)) ?>" alt="" width="32" height="32"><?php endif ?>
      <?= html::quote($brand) ?>
    </div>
    <h2 id="mcp-title"><?= $t($row || $enterCode ? 'authorize' : 'module') ?></h2>
    <?php if (!$row): ?>
      <p><?= html::quote($message) ?></p>
      <?php if ($enterCode): ?>
        <form class="mcp-code" method="get" action="<?= html::quote($app->url(['_task' => 'settings'])) ?>">
          <input type="hidden" name="_task" value="settings">
          <input type="hidden" name="_action" value="plugin.mcpcube-pair">
          <label for="mcp-code"><?= $t('code') ?></label>
          <input id="mcp-code" class="form-control" name="user_code" placeholder="XXXX-XXXX" autocapitalize="characters" required>
          <button type="submit" class="btn btn-primary"><?= $t('continue') ?></button>
        </form>
      <?php else: ?>
        <a href="<?= html::quote($app->url(['_task' => 'settings', '_action' => 'plugin.mcpcube-agents'])) ?>"><?= $t('connectionslink') ?></a>
      <?php endif ?>
    <?php else: ?>
      <dl class="mcp-parties">
        <div><dt><?= $t('agent') ?></dt><dd><bdi><?= html::quote($row['client_label']) ?></bdi></dd></div>
        <div><dt><?= $t('mailbox') ?></dt><dd><bdi><?= html::quote($app->user->get_username()) ?></bdi></dd></div>
      </dl>
      <h3><?= $t('scopes') ?><?php if ($readOnly): ?><span class="mcp-read"><?= $t('readonly') ?></span><?php endif ?></h3>
      <ul class="mcp-permissions">
        <?php foreach ($scopes as $scope): ?>
          <li>
            <svg viewBox="0 0 24 24" aria-hidden="true" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">
              <?php if (str_ends_with($scope, '.delete')): ?>
                <path class="mcp-remove" d="M3 6h18M9 6V3h6v3M5 6l1 15h12l1-15M10 10v7m4-7v7"/>
              <?php elseif (str_ends_with($scope, '.write')): ?>
                <path d="M4 16 17 3l4 4L8 20l-5 1zM14 6l4 4"/>
              <?php elseif ($scope === 'mail.read'): ?>
                <rect x="2" y="5" width="20" height="14" rx="2"/><path d="m3 6 9 7 9-7"/>
              <?php elseif ($scope === 'contacts.read'): ?>
                <circle cx="10" cy="8" r="4"/><path d="M3 20v-1a7 5 0 0 1 14 0v1M17 5a3 3 0 0 1 0 6m2 3q3 1 3 5"/>
              <?php else: ?>
                <rect x="2" y="4" width="20" height="16" rx="2"/><circle cx="8" cy="10" r="2"/><path d="M5 16q3-5 6 0m3-6h5m-5 4h4"/>
              <?php endif ?>
            </svg>
            <?= $t($scope) ?>
          </li>
        <?php endforeach ?>
      </ul>
      <?php if ($canDelete || $canSend): ?>
        <div class="mcp-caution">
          <?php if ($canSend): ?><p><?= $t('sendwarning') ?></p><?php endif ?>
          <?php if ($canDelete): ?><p><?= $t('deletewarning') ?></p><?php endif ?>
        </div>
      <?php endif ?>
      <form method="post" action="<?= html::quote($app->url(['_task' => 'settings', '_action' => 'plugin.mcpcube-pair'])) ?>">
        <input type="hidden" name="_token" value="<?= html::quote($app->get_request_token()) ?>">
        <input type="hidden" name="_user_code" value="<?= html::quote($row['user_code']) ?>">
        <?php if ($oauth): ?>
          <fieldset>
            <legend><?= $t('duration') ?></legend>
            <div class="mcp-terms">
              <?php foreach ($terms as $months => $end): ?>
                <label>
                  <input type="radio" name="_months" value="<?= (int) $months ?>" <?= $months === array_key_first($terms) ? 'checked' : '' ?>>
                  <span>
                    <?php if ($months): ?><strong><?= $t('term' . $months) ?></strong><?php endif ?>
                    <?= html::quote(sprintf(self::text('enddate'), $app->format_date(gmdate('Y-m-d H:i:s', $end) . ' UTC', 'd.m.Y H:i'))) ?>
                  </span>
                </label>
              <?php endforeach ?>
            </div>
          </fieldset>
        <?php else: ?>
          <p><?= html::quote(sprintf(self::text('until'), $app->format_date(
              gmdate('Y-m-d H:i:s', time() + (int) $app->config->get('mcpcube_token_ttl', 30 * 86400)) . ' UTC', 'Y-m-d H:i T'
          ))) ?></p>
        <?php endif ?>
        <p class="mcp-advice"><?= $t('warning') ?></p>
        <div class="mcp-decisions">
          <button type="submit" name="_decision" value="deny" class="btn btn-outline-secondary"><?= $t('deny') ?></button>
          <button type="submit" name="_decision" value="approve" class="btn btn-primary"><?= $t('approve') ?></button>
        </div>
        <?php if ($oauth): ?><p class="mcp-return"><?= $t('returnapp') ?></p><?php endif ?>
      </form>
    <?php endif ?>
  </section>
</div>
