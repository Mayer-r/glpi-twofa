<?php

class PluginTwofaTotp
{
    const DIGITS = 6;
    const PERIOD = 30;
    const WINDOW = 1;
    const ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

    public static function generateSecret($bytes = 20)
    {
        return self::base32Encode(random_bytes($bytes));
    }

    public static function base32Encode($bin)
    {
        $bits = '';
        foreach (str_split($bin) as $char) {
            $bits .= str_pad(decbin(ord($char)), 8, '0', STR_PAD_LEFT);
        }

        $out = '';
        foreach (str_split($bits, 5) as $chunk) {
            $chunk = str_pad($chunk, 5, '0', STR_PAD_RIGHT);
            $out .= self::ALPHABET[bindec($chunk)];
        }
        return $out;
    }

    public static function base32Decode($b32)
    {
        $b32 = strtoupper(preg_replace('/[^A-Za-z2-7]/', '', $b32));

        $bits = '';
        foreach (str_split($b32) as $char) {
            $value = strpos(self::ALPHABET, $char);
            $bits .= str_pad(decbin($value), 5, '0', STR_PAD_LEFT);
        }

        $bin = '';
        foreach (str_split($bits, 8) as $byte) {
            if (strlen($byte) === 8) {
                $bin .= chr(bindec($byte));
            }
        }
        return $bin;
    }

    public static function codeAt($secret, $counter)
    {
        $key = self::base32Decode($secret);
        $bin = pack('J', $counter);
        $hash = hash_hmac('sha1', $bin, $key, true);

        $offset = ord($hash[19]) & 0x0f;
        $value = ((ord($hash[$offset]) & 0x7f) << 24)
            | ((ord($hash[$offset + 1]) & 0xff) << 16)
            | ((ord($hash[$offset + 2]) & 0xff) << 8)
            | (ord($hash[$offset + 3]) & 0xff);

        return str_pad((string) ($value % (10 ** self::DIGITS)), self::DIGITS, '0', STR_PAD_LEFT);
    }

    public static function verify($secret, $code, $lastStep = 0)
    {
        $code = preg_replace('/\s+/', '', (string) $code);
        if (!preg_match('/^\d{' . self::DIGITS . '}$/', $code)) {
            return false;
        }

        $now = intdiv(time(), self::PERIOD);
        for ($i = -self::WINDOW; $i <= self::WINDOW; $i++) {
            $step = $now + $i;
            if ($step <= (int) $lastStep) {
                continue;
            }
            if (hash_equals(self::codeAt($secret, $step), $code)) {
                return $step;
            }
        }
        return false;
    }

    public static function uri($secret, $account, $issuer)
    {
        return 'otpauth://totp/' . rawurlencode($issuer . ':' . $account)
            . '?secret=' . $secret
            . '&issuer=' . rawurlencode($issuer)
            . '&algorithm=SHA1&digits=' . self::DIGITS . '&period=' . self::PERIOD;
    }
}
