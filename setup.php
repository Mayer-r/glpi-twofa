<?php

define('PLUGIN_TWOFA_VERSION', '1.0.0');

function plugin_version_twofa()
{
    return [
        'name'         => '2FA (TOTP) - Autenticação de dois fatores',
        'version'      => PLUGIN_TWOFA_VERSION,
        'author'       => 'Rodrigo Mayer',
        'license'      => 'GPLv2+',
        'homepage'     => '',
        'requirements' => [
            'glpi' => [
                'min' => '10.0.17',
                'max' => '10.0.99',
            ],
        ],
    ];
}

function plugin_twofa_check_prerequisites()
{
    if (version_compare(GLPI_VERSION, '10.0.17', 'lt')) {
        echo 'Requer GLPI 10.0.17 ou superior.';
        return false;
    }
    if (!function_exists('hash_hmac')) {
        echo 'Requer a extensão hash do PHP.';
        return false;
    }
    return true;
}

function plugin_twofa_check_config($verbose = false)
{
    return true;
}

function plugin_init_twofa()
{
    global $PLUGIN_HOOKS;

    $PLUGIN_HOOKS['csrf_compliant']['twofa'] = true;
    $PLUGIN_HOOKS['post_init']['twofa'] = 'plugin_twofa_post_init';
}

function plugin_twofa_post_init()
{
    global $CFG_GLPI;

    if (PHP_SAPI === 'cli' || empty($_SESSION['glpiID'])) {
        return;
    }

    $uid = (int) $_SESSION['glpiID'];

    if (isset($_SESSION['plugin_twofa']['verified_uid'])
        && (int) $_SESSION['plugin_twofa']['verified_uid'] === $uid) {
        return;
    }

    $script = isset($_SERVER['SCRIPT_NAME']) ? $_SERVER['SCRIPT_NAME'] : '';

    $exempt_paths = [
        '/plugins/twofa/',
        '/front/login.php',
        '/front/logout.php',
        '/apirest.php',
        '/front/ajax/',
        '/ajax/',
        '/cron.php',
    ];
    foreach ($exempt_paths as $path) {
        if (strpos($script, $path) !== false) {
            return;
        }
    }

    if (!PluginTwofaUser::isRequired($uid)) {
        return;
    }

    if (PluginTwofaUser::isEnabled($uid) && PluginTwofaTrust::check($uid)) {
        $_SESSION['plugin_twofa']['verified_uid'] = $uid;
        return;
    }

    if (PluginTwofaUser::isEnabled($uid)) {
        $target = '/plugins/twofa/front/verify.php';
    } else {
        $target = '/plugins/twofa/front/enroll.php';
    }

    Html::redirect($CFG_GLPI['root_doc'] . $target);
    exit;
}
