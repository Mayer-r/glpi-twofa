<?php

include_once(__DIR__ . '/inc/totp.php');
include_once(__DIR__ . '/inc/user.php');
include_once(__DIR__ . '/inc/trust.php');

function plugin_twofa_install()
{
    global $DB;

    $table = PluginTwofaUser::TABLE;
    $charset = DBConnection::getDefaultCharset();
    $collation = DBConnection::getDefaultCollation();

    if (!$DB->tableExists($table)) {
        $query = "CREATE TABLE `$table` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `users_id` INT UNSIGNED NOT NULL,
            `secret` TEXT NOT NULL,
            `enabled` TINYINT NOT NULL DEFAULT 0,
            `recovery_codes` TEXT NULL,
            `last_step` BIGINT NOT NULL DEFAULT 0,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            `date_mod` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            UNIQUE KEY `users_id` (`users_id`)
        ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}";
        $DB->query($query) or die('Erro ao criar tabela: ' . $DB->error());
    }

    $trusted = PluginTwofaTrust::TABLE;
    if (!$DB->tableExists($trusted)) {
        $query = "CREATE TABLE `$trusted` (
            `id` INT UNSIGNED NOT NULL AUTO_INCREMENT,
            `users_id` INT UNSIGNED NOT NULL,
            `token_hash` CHAR(64) NOT NULL,
            `expires` BIGINT NOT NULL,
            `date_creation` TIMESTAMP NULL DEFAULT NULL,
            PRIMARY KEY (`id`),
            KEY `users_id` (`users_id`),
            KEY `token_hash` (`token_hash`)
        ) ENGINE=InnoDB DEFAULT CHARSET={$charset} COLLATE={$collation}";
        $DB->query($query) or die('Erro ao criar tabela: ' . $DB->error());
    }

    return true;
}

function plugin_twofa_uninstall()
{
    global $DB;

    foreach ([PluginTwofaUser::TABLE, PluginTwofaTrust::TABLE] as $table) {
        if ($DB->tableExists($table)) {
            $DB->query("DROP TABLE `$table`") or die('Erro ao remover tabela: ' . $DB->error());
        }
    }

    return true;
}
