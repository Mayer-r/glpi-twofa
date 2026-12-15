<?php

include('../../../inc/includes.php');
include_once(__DIR__ . '/../inc/user.php');
include_once(__DIR__ . '/../inc/csrf.php');

Session::checkLoginUser();
$uid = (int) Session::getLoginUserID();

if (!PluginTwofaUser::isSuperAdmin($uid)) {
    Html::displayRightError();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['reset_users_id'])) {
    if (!PluginTwofaCsrf::check($_POST)) {
        Html::displayErrorAndDie('Sessão expirada. Recarregue a página e tente de novo.');
    }
    PluginTwofaUser::reset((int) $_POST['reset_users_id']);
    Session::addMessageAfterRedirect('2FA resetado para o usuário.', false, INFO);
    Html::redirect($_SERVER['PHP_SELF']);
}

global $DB;

$rows = [];
foreach ($DB->request([
    'SELECT' => ['glpi_users.id', 'glpi_users.name', 'glpi_users.realname', 'glpi_users.firstname'],
    'FROM'   => 'glpi_users',
    'WHERE'  => ['glpi_users.is_deleted' => 0, 'glpi_users.is_active' => 1],
    'ORDER'  => 'glpi_users.name',
]) as $user) {
    $rows[] = $user;
}

$enabled = [];
foreach ($DB->request(['FROM' => PluginTwofaUser::TABLE, 'WHERE' => ['enabled' => 1]]) as $tw) {
    $enabled[(int) $tw['users_id']] = true;
}

Html::header('2FA - Usuários', $_SERVER['PHP_SELF'], 'config');
?>
<div class="center">
<table class="tab_cadre_fixe">
    <tr><th>Usuário</th><th>Nome</th><th>2FA</th><th>Ação</th></tr>
<?php foreach ($rows as $user) {
    $has = !empty($enabled[(int) $user['id']]);
    $is_self = ((int) $user['id'] === $uid);
?>
    <tr class="tab_bg_1">
        <td><?php echo htmlspecialchars($user['name']); ?></td>
        <td><?php echo htmlspecialchars(trim($user['firstname'] . ' ' . $user['realname'])); ?></td>
        <td><?php echo $has ? 'Ativo' : 'Inativo'; ?></td>
        <td>
            <?php if ($has && !$is_self) { ?>
            <form method="post" action="" style="margin:0;">
                <?php echo PluginTwofaCsrf::field(); ?>
                <input type="hidden" name="reset_users_id" value="<?php echo (int) $user['id']; ?>">
                <button type="submit" class="btn btn-warning btn-sm">Resetar 2FA</button>
            </form>
            <?php } ?>
        </td>
    </tr>
<?php } ?>
</table>
</div>
<?php
Html::footer();
