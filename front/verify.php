<?php

include('../../../inc/includes.php');
include_once(__DIR__ . '/../inc/totp.php');
include_once(__DIR__ . '/../inc/user.php');
include_once(__DIR__ . '/../inc/csrf.php');
include_once(__DIR__ . '/../inc/trust.php');

Session::checkLoginUser();
$uid = (int) Session::getLoginUserID();

if (!PluginTwofaUser::isRequired($uid) || !PluginTwofaUser::isEnabled($uid)) {
    Html::redirect($CFG_GLPI['root_doc'] . '/front/central.php');
    exit;
}

if (!isset($_SESSION['plugin_twofa'])) {
    $_SESSION['plugin_twofa'] = [];
}
$state = &$_SESSION['plugin_twofa'];
$error = '';

$locked_until = (int) ($state['locked_until'] ?? 0);
$is_locked = $locked_until > time();

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    if (!PluginTwofaCsrf::check($_POST)) {
        $error = 'Sessão expirada. Recarregue a página e tente de novo.';
    } elseif ($is_locked) {
        $error = 'Muitas tentativas. Aguarde alguns minutos.';
    } else {
        $input = trim($_POST['code'] ?? '');
        $row = PluginTwofaUser::getRow($uid);
        $secret = PluginTwofaUser::getSecret($row);

        $step = PluginTwofaTotp::verify($secret, $input, (int) $row['last_step']);
        $valid = false;

        if ($step !== false) {
            PluginTwofaUser::updateLastStep($uid, $step);
            $valid = true;
        } elseif (PluginTwofaUser::consumeRecoveryCode($uid, $input)) {
            $valid = true;
        }

        if ($valid) {
            $state['verified_uid'] = $uid;
            $state['fails'] = 0;
            $state['locked_until'] = 0;
            PluginTwofaTrust::issue($uid);
            Html::redirect($CFG_GLPI['root_doc'] . '/front/central.php');
            exit;
        }

        $state['fails'] = (int) ($state['fails'] ?? 0) + 1;
        if ($state['fails'] >= 5) {
            $state['locked_until'] = time() + 300;
            $state['fails'] = 0;
            $error = 'Muitas tentativas. Aguarde 5 minutos.';
        } else {
            $error = 'Código inválido.';
        }
    }
}

Html::nullHeader('Verificação em duas etapas', $_SERVER['PHP_SELF']);
?>
<div class="center" style="max-width:420px;margin:40px auto;">
    <h2>Verificação em duas etapas</h2>
    <p>Digite o código de 6 dígitos do seu app autenticador. Se não tiver mais acesso ao app, use um código de recuperação.</p>

    <?php if ($error !== '') { ?>
        <p style="color:#c00;"><strong><?php echo htmlspecialchars($error); ?></strong></p>
    <?php } ?>

    <form method="post" action="">
        <?php echo PluginTwofaCsrf::field(); ?>
        <input type="text" name="code" autocomplete="one-time-code" inputmode="text"
               required autofocus style="font-size:1.4em;letter-spacing:4px;width:100%;text-align:center;"
               <?php echo $is_locked ? 'disabled' : ''; ?>>
        <p><button type="submit" class="btn btn-primary" <?php echo $is_locked ? 'disabled' : ''; ?>>Validar</button></p>
    </form>

    <p><a href="<?php echo $CFG_GLPI['root_doc']; ?>/front/logout.php">Sair</a></p>
</div>
<?php
Html::nullFooter();
