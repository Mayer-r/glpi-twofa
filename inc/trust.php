<?php

class PluginTwofaTrust
{
    const TABLE = 'glpi_plugin_twofa_trusted';
    const COOKIE = 'twofa_trust';
    const TTL = 172800;

    public static function issue($uid)
    {
        global $DB;

        self::purgeExpired();

        $token = bin2hex(random_bytes(32));
        $expires = time() + self::TTL;

        $DB->insert(self::TABLE, [
            'users_id'      => (int) $uid,
            'token_hash'    => hash('sha256', $token),
            'expires'       => $expires,
            'date_creation' => date('Y-m-d H:i:s'),
        ]);

        $secure = !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off';
        setcookie(self::COOKIE, $token, [
            'expires'  => $expires,
            'path'     => '/',
            'secure'   => $secure,
            'httponly' => true,
            'samesite' => 'Lax',
        ]);
    }

    public static function check($uid)
    {
        global $DB;

        if (empty($_COOKIE[self::COOKIE])) {
            return false;
        }

        $hash = hash('sha256', (string) $_COOKIE[self::COOKIE]);
        foreach ($DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => [
                'users_id'   => (int) $uid,
                'token_hash' => $hash,
                'expires'    => ['>', time()],
            ],
            'LIMIT' => 1,
        ]) as $row) {
            return true;
        }
        return false;
    }

    public static function revokeAll($uid)
    {
        global $DB;
        $DB->delete(self::TABLE, ['users_id' => (int) $uid]);
    }

    public static function purgeExpired()
    {
        global $DB;
        $DB->delete(self::TABLE, ['expires' => ['<', time()]]);
    }
}
