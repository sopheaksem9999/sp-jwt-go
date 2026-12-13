<?php
// Generates PHP-minted interop fixtures (TEST-ONLY keys) for the Go signing tests.
// Run: php testdata/php/generate.php   (needs ../sp-jwt-auth/vendor)
declare(strict_types=1);

$root = dirname(__DIR__, 3) . '/sp-jwt-auth';
require $root . '/vendor/autoload.php';

use Firebase\JWT\JWT;
use Sopheak\JwtAuth\Signing\JwksFormatter;
use Sopheak\JwtAuth\Signing\SigningKey;

$b64 = static fn (string $v): string => rtrim(strtr(base64_encode($v), '+/', '-_'), '=');
$out = __DIR__;

$claims = [
    'iss' => 'https://api.example.com', 'aud' => 'https://app.example.com', 'sub' => '42',
    'iat' => 1765335600, 'nbf' => 1765335600, 'exp' => 1765336500,
    'jti' => '01941f00-1234-7000-8000-000000000001', 'sid' => '01941f00-1234-7000-8000-000000000002',
    'scopes' => ['records:read'], 'subject' => ['type' => 'user', 'id' => '42'],
];

// RS256: committed sp-jwt-auth test key, JWKS from the contract owner's own formatter.
$rsaPriv = (string) file_get_contents($root . '/tests/Fixtures/keys/private.pem');
$rsaPub = (string) file_get_contents($root . '/tests/Fixtures/keys/public.pem');
$rsaJwks = (new JwksFormatter())->format([new SigningKey('php-rs256', 'RS256', null, $rsaPub, 'active')]);

// ES256: a fresh TEST-ONLY P-256 key, generated once and committed.
$esPrivPath = $out . '/es256-private.pem';
if (! is_file($esPrivPath)) {
    $res = openssl_pkey_new(['private_key_type' => OPENSSL_KEYTYPE_EC, 'curve_name' => 'prime256v1']);
    openssl_pkey_export($res, $pem);
    file_put_contents($esPrivPath, $pem);
}
$esPriv = (string) file_get_contents($esPrivPath);
$d = openssl_pkey_get_details(openssl_pkey_get_private($esPriv));
$esJwks = ['keys' => [[
    'kty' => 'EC', 'use' => 'sig', 'kid' => 'php-es256', 'alg' => 'ES256', 'crv' => 'P-256',
    'x' => $b64(str_pad($d['ec']['x'], 32, "\0", STR_PAD_LEFT)),
    'y' => $b64(str_pad($d['ec']['y'], 32, "\0", STR_PAD_LEFT)),
]]];

$fixtures = [
    'claims' => $claims,
    'rs256' => ['kid' => 'php-rs256', 'public_pem' => $rsaPub, 'token' => JWT::encode($claims, $rsaPriv, 'RS256', 'php-rs256'), 'jwks' => $rsaJwks],
    'es256' => ['kid' => 'php-es256', 'public_pem' => $d['key'], 'token' => JWT::encode($claims, $esPriv, 'ES256', 'php-es256'), 'jwks' => $esJwks],
];
file_put_contents($out . '/fixtures.json', json_encode($fixtures, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
echo "wrote fixtures.json\n";
