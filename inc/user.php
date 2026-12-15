<?php

include_once(__DIR__ . '/totp.php');

class PluginTwofaUser
{
    const TABLE = 'glpi_plugin_twofa_users';
    const SUPERADMIN_PROFILE = 'Super-Admin';
    const RECOVERY_COUNT = 8;

    const SCOPE = 'superadmin';

    public static function isRequired($uid)
    {
        $superadmin = self::isSuperAdmin($uid);
        return self::SCOPE === 'all' ? !$superadmin : $superadmin;
    }

    public static function getRow($uid)
    {
        global $DB;

        foreach ($DB->request([
            'FROM'  => self::TABLE,
            'WHERE' => ['users_id' => (int) $uid],
            'LIMIT' => 1,
        ]) as $row) {
            return $row;
        }
        return null;
    }

    public static function isEnabled($uid)
    {
        $row = self::getRow($uid);
        return $row !== null && (int) $row['enabled'] === 1;
    }

    public static function isSuperAdmin($uid)
    {
        global $DB;

        foreach ($DB->request([
            'SELECT'     => ['glpi_profiles.name'],
            'FROM'       => 'glpi_profiles_users',
            'INNER JOIN' => [
                'glpi_profiles' => [
                    'ON' => [
                        'glpi_profiles_users' => 'profiles_id',
                        'glpi_profiles'       => 'id',
                    ],
                ],
            ],
            'WHERE'      => [
                'glpi_profiles_users.users_id' => (int) $uid,
                'glpi_profiles.name'           => self::SUPERADMIN_PROFILE,
            ],
            'LIMIT'      => 1,
        ]) as $row) {
            return true;
        }
        return false;
    }

    public static function getSecret($row)
    {
        return (new GLPIKey())->decrypt($row['secret']);
    }

    public static function enable($uid, $secret, $lastStep)
    {
        global $DB;

        $codes = [];
        $hashes = [];
        for ($i = 0; $i < self::RECOVERY_COUNT; $i++) {
            $code = strtoupper(bin2hex(random_bytes(4)) . '-' . bin2hex(random_bytes(4)));
            $codes[] = $code;
            $hashes[] = password_hash($code, PASSWORD_DEFAULT);
        }

        $data = [
            'secret'         => (new GLPIKey())->encrypt($secret),
            'enabled'        => 1,
            'recovery_codes' => json_encode($hashes),
            'last_step'      => (int) $lastStep,
            'date_mod'       => date('Y-m-d H:i:s'),
        ];

        if (self::getRow($uid) === null) {
            $data['users_id'] = (int) $uid;
            $data['date_creation'] = $data['date_mod'];
            $DB->insert(self::TABLE, $data);
        } else {
            $DB->update(self::TABLE, $data, ['users_id' => (int) $uid]);
        }

        return $codes;
    }

    public static function updateLastStep($uid, $step)
    {
        global $DB;
        $DB->update(self::TABLE, ['last_step' => (int) $step], ['users_id' => (int) $uid]);
    }

    public static function consumeRecoveryCode($uid, $code)
    {
        global $DB;

        $row = self::getRow($uid);
        if ($row === null || empty($row['recovery_codes'])) {
            return false;
        }

        $code = strtoupper(trim($code));
        $hashes = json_decode($row['recovery_codes'], true) ?: [];

        foreach ($hashes as $index => $hash) {
            if (password_verify($code, $hash)) {
                unset($hashes[$index]);
                $DB->update(self::TABLE, [
                    'recovery_codes' => json_encode(array_values($hashes)),
                ], ['users_id' => (int) $uid]);
                return true;
            }
        }
        return false;
    }

    public static function reset($uid)
    {
        global $DB;
        $DB->delete(self::TABLE, ['users_id' => (int) $uid]);
        PluginTwofaTrust::revokeAll($uid);
    }
}
