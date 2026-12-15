<?php

class PluginTwofaCsrf
{
    const FIELD = 'twofa_token';
    const KEY = 'csrf';

    public static function token()
    {
        if (empty($_SESSION['plugin_twofa'][self::KEY])) {
            $_SESSION['plugin_twofa'][self::KEY] = bin2hex(random_bytes(32));
        }
        return $_SESSION['plugin_twofa'][self::KEY];
    }

    public static function field()
    {
        $glpi = Session::getNewCSRFToken();
        return '<input type="hidden" name="_glpi_csrf_token" value="' . htmlspecialchars($glpi) . '">'
            . '<input type="hidden" name="' . self::FIELD . '" value="'
            . htmlspecialchars(self::token()) . '">';
    }

    public static function check($posted)
    {
        $expected = $_SESSION['plugin_twofa'][self::KEY] ?? '';
        $given = (string) ($posted[self::FIELD] ?? '');
        return $expected !== '' && hash_equals($expected, $given);
    }
}
