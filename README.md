# 2FA (TOTP) para GLPI

Plugin para GLPI 10 que exige verificação em duas etapas com app autenticador (Google Authenticator, Microsoft Authenticator, Authy etc.) depois do login.

![Tela de ativação](docs/ativacao.png)

TOTP implementado do zero em PHP, seguindo a RFC 6238 (com base32 da RFC 4648), sem dependências externas. O QR code é gerado no navegador com a biblioteca [qrcode](https://github.com/soldair/node-qrcode) (MIT).

## Como funciona

- Depois do login, quem ainda não tem 2FA vai para a tela de ativação, que mostra o QR code e a chave para digitação manual
- Ao ativar, são gerados 8 códigos de recuperação de uso único, mostrados uma vez só
- Quem já tem 2FA vai para a tela de código. Enquanto não validar, qualquer página do GLPI redireciona para ela (hook `post_init`)
- Depois de validar, o navegador fica confiável por 48 horas e não pede o código de novo. Outro navegador sempre pede
- Tela de administração para o Super-Admin ver quem tem 2FA e resetar quando alguém perde o celular

## Segurança

- O segredo TOTP fica criptografado no banco com a `GLPIKey` do próprio GLPI
- Códigos de recuperação são guardados só como hash (`password_hash`)
- Cada código TOTP só vale uma vez: o último passo de tempo usado fica salvo, o que impede reuso dentro da janela de 30 s
- Comparação de códigos com `hash_equals`
- O cookie de confiança é um token aleatório `httponly`, `SameSite=Lax` e `secure` em HTTPS; o banco guarda só o SHA-256 dele
- Resetar o 2FA de um usuário revoga todas as confianças de navegador dele
- Depois de 5 códigos errados, a validação fica bloqueada por 5 minutos
- Formulários com token CSRF

## Escopo

Definido pela constante `SCOPE` em `inc/user.php`:

- `superadmin`: só usuários com perfil Super-Admin precisam de 2FA
- `all`: todos precisam, exceto Super-Admin

Dá para trocar sem reinstalar o plugin.

## Instalação

1. Faça backup do banco e dos arquivos do GLPI
2. Copie a pasta para `glpi/plugins/twofa`
3. Em Configurar > Plugins, instale e ative "2FA (TOTP)"
4. Teste com um usuário de teste antes de liberar para todos

A instalação cria as tabelas `glpi_plugin_twofa_users` e `glpi_plugin_twofa_trusted`.

## Administração

- A tela de administração fica em `plugins/twofa/front/admin.php` e só o Super-Admin acessa
- O Super-Admin não consegue resetar o próprio 2FA pela tela. Se perder o celular e os códigos de recuperação, o reset é direto no banco:
  ```sql
  DELETE FROM glpi_plugin_twofa_users WHERE users_id = <id>;
  DELETE FROM glpi_plugin_twofa_trusted WHERE users_id = <id>;
  ```

## Limitações conhecidas

- O contador de tentativas fica na sessão; abrindo uma sessão nova, as tentativas recomeçam. O ideal seria guardar no banco
- A tela de ativação não tem limite de tentativas
- Chamadas de AJAX e da API REST (`apirest.php`) não passam pela verificação
- Se a chave `config/glpicrypt.key` do GLPI mudar, os segredos salvos deixam de funcionar

## Requisitos

GLPI 10.0.17 a 10.0.x e PHP com a extensão `hash`

## Autor

Rodrigo Mayer · [LinkedIn](https://www.linkedin.com/in/rodrigo-mayer-silveira-42940612a)
