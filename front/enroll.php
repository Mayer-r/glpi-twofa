<?php

include('../../../inc/includes.php');
include_once(__DIR__ . '/../inc/totp.php');
include_once(__DIR__ . '/../inc/user.php');
include_once(__DIR__ . '/../inc/csrf.php');
include_once(__DIR__ . '/../inc/trust.php');

Session::checkLoginUser();
$uid = (int) Session::getLoginUserID();

if (!PluginTwofaUser::isRequired($uid)) {
    Html::redirect($CFG_GLPI['root_doc'] . '/front/central.php');
    exit;
}

if (PluginTwofaUser::isEnabled($uid)) {
    Html::redirect($CFG_GLPI['root_doc'] . '/plugins/twofa/front/verify.php');
    exit;
}

if (!isset($_SESSION['plugin_twofa'])) {
    $_SESSION['plugin_twofa'] = [];
}
$state = &$_SESSION['plugin_twofa'];

if (empty($state['pending_secret'])) {
    $state['pending_secret'] = PluginTwofaTotp::generateSecret();
}
$secret = $state['pending_secret'];

$error = '';
$recovery_codes = [];

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['code'])) {
    $csrf_ok = PluginTwofaCsrf::check($_POST);
    $step = $csrf_ok ? PluginTwofaTotp::verify($secret, $_POST['code'], 0) : false;
    if (!$csrf_ok) {
        $error = 'Sessão expirada. Recarregue a página e tente de novo.';
    } elseif ($step === false) {
        $error = 'Código inválido. Confira o horário do celular e tente de novo.';
    } else {
        try {
            $recovery_codes = PluginTwofaUser::enable($uid, $secret, $step);
            unset($state['pending_secret']);
            $state['verified_uid'] = $uid;
            PluginTwofaTrust::issue($uid);
        } catch (Throwable $e) {
            $error = 'Erro ao ativar o 2FA: ' . $e->getMessage();
        }
    }
}

$login = $_SESSION['glpiname'] ?? ('user' . $uid);
$issuer = 'GLPI';
$uri = PluginTwofaTotp::uri($secret, $login, $issuer);

Html::nullHeader('Ativar verificação em duas etapas', $_SERVER['PHP_SELF']);
?>
<div class="center" style="max-width:560px;margin:30px auto;text-align:left;">
<?php if (!empty($recovery_codes)) { ?>
    <h2>2FA ativado</h2>
    <p><strong>Guarde estes códigos de recuperação agora.</strong> Eles não serão mostrados de novo. Cada código serve uma única vez, caso você perca o celular.</p>
    <pre style="font-size:1.1em;background:#f4f4f4;padding:12px;"><?php echo htmlspecialchars(implode("\n", $recovery_codes)); ?></pre>
    <p><a class="btn btn-primary" href="<?php echo $CFG_GLPI['root_doc']; ?>/front/central.php">Continuar</a></p>
<?php } else { ?>
    <h2>Ative a verificação em duas etapas</h2>
    <p>Para continuar usando o GLPI, configure um app autenticador (Google Authenticator, Microsoft Authenticator, Authy ou similar).</p>
    <ol>
        <li>No app, adicione uma conta manualmente, escolha <em>baseado em tempo</em> e digite a chave abaixo.</li>
        <li>Digite o código de 6 dígitos que o app mostrar.</li>
    </ol>

    <div style="text-align:center;margin:16px 0;">
        <canvas id="twofa-qr" width="240" height="240" style="border:1px solid #ddd;"></canvas>
        <p style="font-size:0.9em;color:#666;">Escaneie com o app autenticador.</p>
    </div>

    <details style="margin-bottom:12px;">
        <summary>Não consegue escanear? Digite a chave manualmente</summary>
        <p><strong>Chave:</strong> <code style="font-size:1.2em;"><?php echo htmlspecialchars(chunk_split($secret, 4, ' ')); ?></code></p>
    </details>

    <script src="<?php echo $CFG_GLPI['root_doc']; ?>/plugins/twofa/js/qrcode.min.js"></script>
    <script>
        (function () {
            var canvas = document.getElementById('twofa-qr');
            if (window.QRCode && canvas) {
                QRCode.toCanvas(canvas, <?php echo json_encode($uri); ?>, { width: 240, margin: 1, errorCorrectionLevel: 'M' }, function (err) {
                    if (err) { canvas.replaceWith('Erro ao gerar o QR code. Use a chave manual.'); }
                });
            }
        })();
    </script>

    <?php if ($error !== '') { ?>
        <p style="color:#c00;"><strong><?php echo htmlspecialchars($error); ?></strong></p>
    <?php } ?>

    <form method="post" action="">
        <?php echo PluginTwofaCsrf::field(); ?>
        <input type="text" name="code" autocomplete="one-time-code" required autofocus
               style="font-size:1.4em;letter-spacing:4px;width:100%;text-align:center;">
        <p><button type="submit" class="btn btn-primary">Confirmar e ativar</button></p>
    </form>

    <p><a href="<?php echo $CFG_GLPI['root_doc']; ?>/front/logout.php">Sair</a></p>
<?php } ?>
</div>
<?php
Html::nullFooter();
