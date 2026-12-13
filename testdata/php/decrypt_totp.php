<?php
// Decrypts a Go-written secret_encrypted with the contract owner's Illuminate Encrypter, the way
// TotpFactorBroker does. Usage: php decrypt_totp.php <base64:key> <payload>   prints the secret, exit 1 on failure.
declare(strict_types=1);

require dirname(__DIR__, 3) . '/sp-jwt-auth/vendor/autoload.php';

use Illuminate\Encryption\Encrypter;

[, $key, $payload] = $argv + [null, '', ''];
$raw = str_starts_with($key, 'base64:') ? base64_decode(substr($key, 7), true) : $key;
try {
    echo (new Encrypter($raw, 'aes-256-gcm'))->decryptString($payload);
} catch (Throwable) {
    fwrite(STDERR, "decrypt failed\n");
    exit(1);
}
