<?php

declare(strict_types=1);

final class mcpcube_grant
{
    public static function terms(int $start): array
    {
        $limit = max(1, (int) rcmail::get_instance()->config->get('mcpcube_token_ttl', 30 * 86400));
        $date = new DateTimeImmutable('@' . $start);
        $terms = [];
        foreach ([1, 3, 6] as $months) {
            $target = $date->modify("first day of +{$months} months");
            $end = $target->setDate((int) $target->format('Y'), (int) $target->format('n'),
                min((int) $date->format('j'), (int) $target->format('t')))->getTimestamp();
            if ($end - $start <= $limit) {
                $terms[$months] = $end;
            }
        }

        return $terms ?: [0 => $start + min($limit, self::accessLifetime())];
    }

    public static function editableTerms(array $agent): array
    {
        $terms = self::terms(strtotime($agent['created'] . ' UTC'));
        $current = strtotime($agent['expires'] . ' UTC');
        if ($current <= time() || !in_array($current, $terms, true)) {
            return [];
        }
        return array_filter($terms, static fn (int $end): bool => $end > time());
    }

    public static function accessLifetime(): int
    {
        return max(1, (int) rcmail::get_instance()->config->get('mcpcube_oauth_access_ttl', 3600));
    }

    public static function selector(array $terms, int $selected, bool $compact = false): string
    {
        $app = rcmail::get_instance();
        $options = '';
        foreach ($terms as $months => $end) {
            $date = $app->format_date(gmdate('Y-m-d H:i:s', $end) . ' UTC', 'Y-m-d H:i');
            $label = $months ? $app->gettext('term' . $months, 'mcpcube') . ($compact ? '' : ' · ' . $date) : $date;
            $attrs = ['value' => (string) $months];
            if ($selected === $end) {
                $attrs['selected'] = 'selected';
            }
            $options .= html::tag('option', $attrs, html::quote($label));
        }
        return html::tag('label', ['class' => 'mcp-duration'],
            html::quote($app->gettext($compact ? 'period' : 'duration', 'mcpcube'))
            . html::tag('select', ['name' => '_months', 'class' => 'form-control'], $options));
    }
}
