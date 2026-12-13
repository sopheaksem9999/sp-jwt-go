<?php
// Drives the contract owner's own PHP services (sp-jwt-auth) on a throwaway SQLite database
// created by its own migrations, and dumps what PHP wrote: the access JWT and refresh token, an API
// key, a password reset token, a device credential, a TOTP factor and an external identity (provider
// tokens encrypted with Crypt::encryptString). TEST-ONLY keys and data; the clock is frozen.
// Run: php testdata/php/generate_flows.php   (needs ../sp-jwt-auth/vendor)  -> flows_fixture.json
declare(strict_types=1);

putenv('SPJWT_PHP_DB=sqlite');
$db = tempnam(sys_get_temp_dir(), 'spjwtflows');
putenv('SPJWT_PHP_SQLITE=' . $db);
require __DIR__ . '/laravel_app.php';

use Carbon\Carbon;
use Illuminate\Auth\GenericUser;
use Illuminate\Support\Facades\Crypt;
use Illuminate\Support\Facades\DB;
use Sopheak\JwtAuth\DTO\ApiKeyContext;
use Sopheak\JwtAuth\DTO\DeviceRegistration;
use Sopheak\JwtAuth\DTO\ExternalIdentity;
use Sopheak\JwtAuth\DTO\TokenContext;
use Sopheak\JwtAuth\Services\ApiKeyService;
use Sopheak\JwtAuth\Services\DeviceService;
use Sopheak\JwtAuth\Services\ExternalIdentityStore;
use Sopheak\JwtAuth\Services\JwtTokenService;
use Sopheak\JwtAuth\Services\PasswordResetBroker;
use Sopheak\JwtAuth\Services\TotpFactorBroker;
use Sopheak\JwtAuth\Support\Totp;

const TEST_TOTP_KEY = 'base64:' . 'MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=';

$app = spjwt_php_app();
$kernel = $app->make(Illuminate\Contracts\Console\Kernel::class);
$kernel->call('migrate', ['--path' => dirname(__DIR__, 3) . '/sp-jwt-auth/database/migrations', '--realpath' => true, '--force' => true]);

$iat = 1765335600; // 2025-12-10T03:00:00Z
Carbon::setTestNow(Carbon::createFromTimestampUTC($iat));
$app['config']->set('sp-jwt-auth.mfa.totp.enabled', true);
$app['config']->set('sp-jwt-auth.mfa.totp.encryption_key', TEST_TOTP_KEY);
$app['config']->set('sp-jwt-auth.external_identities.store_provider_tokens', true);
$app['config']->set('sp-jwt-auth.devices.enabled', true);
$app['config']->set('sp-jwt-auth.api_keys.enabled', true);
// PHP lets an operator opt out of the cap: with max_ttl_days = 0 the key never expires (expires_at NULL).
$app['config']->set('sp-jwt-auth.api_keys.max_ttl_days', 0);
$app['config']->set('sp-jwt-auth.password_reset.enabled', true);

$user = new GenericUser(['id' => 42, 'email' => 'user@example.com', 'name' => 'Php User']);
$userType = $user::class;

// 1. JWT + rotating refresh token
$pair = $app->make(JwtTokenService::class)->issueTokenPair($user, TokenContext::make()->scopes(['records:read'])->claims(['tenant' => 'acme']));

// 2. API key
$key = $app->make(ApiKeyService::class)->createApiKey(new ApiKeyContext('company', '7', 'php key', ['records:read'], ['company_id' => 7]));

// 3. password reset token
$reset = $app->make(PasswordResetBroker::class)->createResetToken($user, 'User@Example.com');

// 4. device credential
$device = $app->make(DeviceService::class)->register(new DeviceRegistration('ios', 'iPhone', '1.0'));

// 5. TOTP factor with its confirmed state
$totp = $app->make(TotpFactorBroker::class);
$enrol = $totp->enrol($user);
$confirmStep = Totp::step($iat + 30);
Carbon::setTestNow(Carbon::createFromTimestampUTC($iat + 30));
$recovery = $totp->confirm($user, Totp::code($enrol->secret, $confirmStep));
Carbon::setTestNow(Carbon::createFromTimestampUTC($iat));
$nextStep = $confirmStep + 1;

// 6. external identity (provider tokens encrypted with APP_KEY / APP_CIPHER)
$identity = new ExternalIdentity('github', 'gh-1001', 'user@example.com', true, 'Php User', 'https://example.com/a.png', ['login' => 'phpuser'], ['access_token' => 'gho_test_token', 'refresh_token' => 'ghr_test_token']);
$record = $app->make(ExternalIdentityStore::class)->store($identity, $user);

$dump = static function (string $table): array {
    $rows = DB::table($table)->get()->map(static fn ($r) => (array) $r)->all();
    return array_map(static fn (array $r): array => array_map(static fn ($v) => $v === null ? null : (string) $v, $r), $rows);
};
$out = [
    'iat' => $iat,
    'app_key' => SPJWT_TEST_APP_KEY,
    'app_cipher' => (string) config('app.cipher'),
    'hash_key' => SPJWT_TEST_HASH_KEY,
    'totp_key' => TEST_TOTP_KEY,
    'user_type' => $userType,
    'access_jwt' => $pair->accessToken,
    'refresh_token' => $pair->refreshToken,
    'api_key' => $key->plaintext ?? $key->plaintextKey ?? null,
    'reset_token' => $reset->token,
    'device_credential' => $device->credential,
    'totp_secret' => $enrol->secret,
    'totp_recovery_codes' => $recovery,
    'totp_next_code' => Totp::code($enrol->secret, $nextStep),
    'totp_next_code_time' => ($nextStep * 30) + 1,
    'external' => ['provider' => 'github', 'provider_user_id' => 'gh-1001', 'access_token' => 'gho_test_token', 'refresh_token' => 'ghr_test_token'],
    'tables' => [],
];
foreach (['sp_jwt_access_tokens', 'sp_jwt_refresh_tokens', 'sp_jwt_api_keys', 'sp_jwt_password_reset_tokens', 'sp_jwt_devices', 'sp_jwt_totp_factors', 'sp_jwt_totp_recovery_codes', 'sp_jwt_external_identities'] as $t) {
    $out['tables'][$t] = $dump($t);
}
file_put_contents(__DIR__ . '/flows_fixture.json', json_encode($out, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES) . "\n");
@unlink($db);
echo "wrote flows_fixture.json\n";
