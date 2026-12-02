<?php

declare(strict_types=1);

namespace Tests\Feature;

use App\Models\Organization;
use App\Models\OrganizationInvitation;
use App\Models\User;
use App\Service\AuthenticationContract;
use App\Service\Oidc\OidcProfilePhoto;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Http\Client\Request;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Storage;
use Illuminate\Testing\TestResponse;
use Inertia\Testing\AssertableInertia as Assert;
use Mockery\MockInterface;
use PHPUnit\Framework\Attributes\DataProvider;
use Tests\TestCase;

/**
 * Single sign-on with an OpenID Connect provider (see OIDC.md).
 */
class OidcLoginTest extends TestCase
{
    use RefreshDatabase;

    private const string ISSUER = 'https://idp.example.com';

    private const string PICTURE_URL = 'https://photos.example.com/alice.png';

    // 1x1 PNG
    private const string PNG = 'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==';

    /**
     * @var array<string, mixed>
     */
    private array $claims = [];

    /**
     * @var array<string, string>
     */
    private array $authorizationQuery = [];

    private string $publicDisk;

    private string $discoveredIssuer = self::ISSUER;

    protected function setUp(): void
    {
        parent::setUp();

        config([
            'oidc.issuer' => self::ISSUER,
            'oidc.client_id' => 'test-client-id',
            'oidc.client_secret' => 'test-client-secret',
            'oidc.scopes' => ['openid', 'email', 'profile'],
            'oidc.prompt' => null,
            'oidc.button_label' => 'Sign in with SSO',
            'oidc.allowed_emails' => ['alice@example.org'],
            'oidc.allowed_domains' => ['example.com'],
            'oidc.require_verified_email' => true,
            'oidc.sync_name' => true,
            'oidc.sync_photo' => true,
            'oidc.password_login' => true,
        ]);

        config(['cache.default' => 'array']);
        $this->publicDisk = (string) config('filesystems.public');
        Storage::fake($this->publicDisk);

        $this->partialMock(OidcProfilePhoto::class, function (MockInterface $mock): void {
            $mock->shouldAllowMockingProtectedMethods()->shouldReceive('resolve')->andReturn(['93.184.216.34']);
        });

        Http::fake([
            self::ISSUER.'/.well-known/openid-configuration' => fn () => Http::response([
                'issuer' => $this->discoveredIssuer,
                'authorization_endpoint' => self::ISSUER.'/authorize',
                'token_endpoint' => self::ISSUER.'/token',
                'userinfo_endpoint' => self::ISSUER.'/userinfo',
            ]),
            self::ISSUER.'/token' => Http::response(['access_token' => 'test-access-token', 'token_type' => 'Bearer']),
            self::ISSUER.'/userinfo' => fn () => Http::response($this->claims),
            self::PICTURE_URL => Http::response(base64_decode(self::PNG, true), 200, ['Content-Type' => 'image/png']),
        ]);
    }

    /**
     * @param  array<string, mixed>  $claims
     */
    private function signIn(string $email, array $claims = []): TestResponse
    {
        $this->claims = array_merge([
            'sub' => 'subject-'.$email,
            'email' => $email,
            'email_verified' => true,
            'name' => 'Alice Example',
        ], $claims);

        $redirect = $this->get('/auth/oidc/redirect');
        parse_str((string) parse_url((string) $redirect->headers->get('Location'), PHP_URL_QUERY), $query);
        /** @var array<string, string> $query */
        $this->authorizationQuery = $query;

        return $this->get('/auth/oidc/callback?code=test-code&state='.($query['state'] ?? ''));
    }

    public function test_login_page_shows_the_sign_in_button_when_configured(): void
    {
        $this->get('/login')->assertInertia(fn (Assert $page) => $page
            ->where('oidcLogin.label', 'Sign in with SSO')
            ->where('oidcLogin.url', route('oidc.redirect'))
            ->where('oidcLogin.passwordLogin', true));
    }

    /**
     * @return array<string, array{string}>
     */
    public static function requiredSettings(): array
    {
        return ['issuer' => ['oidc.issuer'], 'client ID' => ['oidc.client_id'], 'client secret' => ['oidc.client_secret']];
    }

    #[DataProvider('requiredSettings')]
    public function test_login_page_hides_the_button_and_routes_404_when_not_configured(string $setting): void
    {
        config([$setting => '']);

        $this->get('/login')->assertInertia(fn (Assert $page) => $page->where('oidcLogin', null));
        $this->get('/auth/oidc/redirect')->assertNotFound();
        $this->get('/auth/oidc/callback')->assertNotFound();
    }

    public function test_redirect_goes_to_the_discovered_authorization_endpoint_with_pkce(): void
    {
        config(['oidc.prompt' => 'select_account']);

        $response = $this->get('/auth/oidc/redirect');

        $location = (string) $response->headers->get('Location');
        $this->assertStringStartsWith(self::ISSUER.'/authorize?', $location);
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertSame('test-client-id', $query['client_id']);
        $this->assertSame(route('oidc.callback'), $query['redirect_uri']);
        $this->assertSame('openid email profile', $query['scope']);
        $this->assertSame('code', $query['response_type']);
        $this->assertSame('S256', $query['code_challenge_method']);
        $this->assertNotEmpty($query['code_challenge']);
        $this->assertNotEmpty($query['state']);
        $this->assertSame('select_account', $query['prompt']);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function noPrompt(): array
    {
        return ['none' => ['none'], 'empty' => ['']];
    }

    #[DataProvider('noPrompt')]
    public function test_prompt_none_sends_no_prompt(string $prompt): void
    {
        config(['oidc.prompt' => $prompt]);

        $location = (string) $this->get('/auth/oidc/redirect')->headers->get('Location');
        parse_str((string) parse_url($location, PHP_URL_QUERY), $query);
        $this->assertArrayNotHasKey('prompt', $query);
    }

    public function test_discovery_document_of_another_issuer_is_reported(): void
    {
        $this->discoveredIssuer = 'https://other.example.com';

        $response = $this->get('/auth/oidc/redirect');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'Single sign-on is not available right now. Please try again later.');
    }

    public function test_unreachable_provider_is_reported(): void
    {
        config(['oidc.issuer' => 'https://down.example.com']);
        Http::fake(['https://down.example.com/*' => Http::response('', 503)]);

        $response = $this->get('/auth/oidc/redirect');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'Single sign-on is not available right now. Please try again later.');
    }

    public function test_existing_user_is_logged_in_and_the_code_is_exchanged_with_the_pkce_verifier(): void
    {
        $user = User::factory()->withPersonalOrganization()->create(['email' => 'alice@example.org']);

        $response = $this->signIn('Alice@Example.org');

        $response->assertRedirect(route('dashboard'));
        $this->assertAuthenticatedAs($user);
        Http::assertSent(function (Request $request): bool {
            if ($request->url() !== self::ISSUER.'/token') {
                return false;
            }
            $challenge = rtrim(strtr(base64_encode(hash('sha256', (string) $request['code_verifier'], true)), '+/', '-_'), '=');

            return $request['code'] === 'test-code'
                && $request['client_secret'] === 'test-client-secret'
                && $challenge === $this->authorizationQuery['code_challenge'];
        });
    }

    public function test_existing_user_with_allowed_domain_is_logged_in(): void
    {
        $user = User::factory()->withPersonalOrganization()->create(['email' => 'bob@example.com']);

        $this->signIn('bob@example.com')->assertRedirect(route('dashboard'));

        $this->assertAuthenticatedAs($user);
    }

    public function test_existing_account_with_unverified_email_is_rejected(): void
    {
        // E.g. registered with a password by someone who doesn't own the email
        $user = User::factory()->withPersonalOrganization()->unverified()->create(['email' => 'bob@example.com']);

        $response = $this->signIn('bob@example.com');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'The email address of this account is not verified. Please contact an administrator.');
        $this->assertGuest();
        $this->assertFalse($user->refresh()->hasVerifiedEmail());
    }

    public function test_disallowed_email_is_rejected(): void
    {
        User::factory()->create(['email' => 'mallory@example.org']);

        $response = $this->signIn('mallory@example.org');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'This account is not allowed to sign in.');
        $this->assertGuest();
    }

    public function test_subdomain_of_allowed_domain_is_rejected(): void
    {
        $this->signIn('eve@evil.example.com')->assertRedirect(route('login'));

        $this->assertGuest();
    }

    public function test_unverified_email_is_rejected(): void
    {
        User::factory()->create(['email' => 'alice@example.org']);

        $response = $this->signIn('alice@example.org', ['email_verified' => false]);

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'Your account has no verified email address.');
        $this->assertGuest();
    }

    public function test_email_without_verified_claim_is_accepted_when_verification_is_not_required(): void
    {
        config(['oidc.require_verified_email' => false]);
        $user = User::factory()->create(['email' => 'alice@example.org']);

        $this->signIn('alice@example.org', ['email_verified' => null])->assertRedirect(route('dashboard'));

        $this->assertAuthenticatedAs($user);
    }

    public function test_allowed_user_with_invitation_gets_an_account_in_the_inviting_organization(): void
    {
        $organization = Organization::factory()->create();
        OrganizationInvitation::factory()->forOrganization($organization)->create(['email' => 'carol@example.com']);

        $this->signIn('carol@example.com', ['name' => 'Carol Example', 'picture' => self::PICTURE_URL])
            ->assertRedirect(route('dashboard'));

        /** @var User $user */
        $user = User::query()->where('email', 'carol@example.com')->firstOrFail();
        $this->assertAuthenticatedAs($user);
        $this->assertSame('Carol Example', $user->name);
        $this->assertNull($user->password);
        $this->assertTrue($user->hasVerifiedEmail());
        $this->assertNotNull($user->profile_photo_path);
        $this->assertSame(1, $user->organizations()->count());
        $this->assertSame($organization->getKey(), $user->current_team_id);
        $this->assertDatabaseMissing(OrganizationInvitation::class, ['email' => 'carol@example.com']);

        // The session of a user without a password passes the authenticated web routes.
        $this->get('/dashboard')->assertOk();
    }

    public function test_allowed_user_without_invitation_is_rejected_and_not_created(): void
    {
        $response = $this->signIn('dave@example.com');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'There is no account for this email yet. Ask an organization admin to invite you.');
        $this->assertGuest();
        $this->assertDatabaseMissing(User::class, ['email' => 'dave@example.com']);
    }

    public function test_invited_user_is_rejected_when_registration_is_off(): void
    {
        config(['app.enable_registration' => 'off']);
        OrganizationInvitation::factory()->create(['email' => 'carol@example.com']);

        $this->signIn('carol@example.com')->assertRedirect(route('login'));

        $this->assertGuest();
        $this->assertDatabaseMissing(User::class, ['email' => 'carol@example.com']);
    }

    public function test_placeholder_user_does_not_count_as_existing_account(): void
    {
        User::factory()->placeholder()->create(['email' => 'alice@example.org']);

        $this->signIn('alice@example.org')->assertRedirect(route('login'));

        $this->assertGuest();
    }

    public function test_invalid_state_is_rejected(): void
    {
        $this->get('/auth/oidc/redirect');

        $response = $this->get('/auth/oidc/callback?code=test-code&state=forged');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'Single sign-on failed. Please try again.');
        $this->assertGuest();
        Http::assertNotSent(fn (Request $request): bool => $request->url() === self::ISSUER.'/token');
    }

    public function test_cancelled_consent_is_reported(): void
    {
        $response = $this->get('/auth/oidc/callback?error=access_denied&state=xyz');

        $response->assertRedirect(route('login'));
        $response->assertSessionHas('message', 'Single sign-on was cancelled.');
        $this->assertGuest();
    }

    public function test_name_is_synced_from_the_provider(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org', 'name' => 'Old Name']);

        $this->signIn('alice@example.org', ['name' => 'Alice Example', 'email' => 'alice@example.org']);

        $this->assertSame('Alice Example', $user->refresh()->name);
        $this->assertSame('alice@example.org', $user->email);
    }

    public function test_overlong_or_non_string_claims_are_handled(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org', 'name' => 'Old Name']);

        $this->signIn('alice@example.org', ['name' => str_repeat('a', 300)])->assertRedirect(route('dashboard'));
        $this->assertSame(255, strlen($user->refresh()->name));

        $this->app['auth']->guard('web')->logout();
        $this->signIn('alice@example.org', ['email' => ['alice@example.org']])->assertRedirect(route('login'));
    }

    public function test_name_is_kept_when_sync_is_off(): void
    {
        config(['oidc.sync_name' => false]);
        $user = User::factory()->create(['email' => 'alice@example.org', 'name' => 'Old Name']);

        $this->signIn('alice@example.org', ['name' => 'Alice Example']);

        $this->assertSame('Old Name', $user->refresh()->name);
    }

    public function test_profile_picture_is_taken_over_and_only_downloaded_when_it_changes(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org']);

        $this->signIn('alice@example.org', ['picture' => self::PICTURE_URL]);

        $path = (string) $user->refresh()->profile_photo_path;
        $this->assertStringStartsWith('profile-photos/oidc-'.$user->getKey().'-', $path);
        $this->assertStringEndsWith('.png', $path);
        Storage::disk($this->publicDisk)->assertExists($path);

        app(OidcProfilePhoto::class)->sync($user, self::PICTURE_URL);
        Http::assertSentCount(4); // discovery, token, user info, picture
    }

    public function test_changed_profile_picture_replaces_the_synced_one(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org']);
        $photoSync = app(OidcProfilePhoto::class);
        $photoSync->sync($user, self::PICTURE_URL);
        $oldPath = (string) $user->profile_photo_path;
        Http::fake(['https://photos.example.com/new.png' => Http::response(base64_decode(self::PNG, true))]);

        $photoSync->sync($user, 'https://photos.example.com/new.png');

        $this->assertNotSame($oldPath, $user->profile_photo_path);
        Storage::disk($this->publicDisk)->assertMissing($oldPath);
        Storage::disk($this->publicDisk)->assertExists((string) $user->profile_photo_path);
    }

    public function test_own_profile_photo_is_kept(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org', 'profile_photo_path' => 'profile-photos/own.png']);

        $this->signIn('alice@example.org', ['picture' => self::PICTURE_URL]);

        $this->assertSame('profile-photos/own.png', $user->refresh()->profile_photo_path);
        Http::assertNotSent(fn (Request $request): bool => $request->url() === self::PICTURE_URL);
    }

    public function test_profile_picture_on_a_private_address_is_not_downloaded(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org']);
        $this->partialMock(OidcProfilePhoto::class, function (MockInterface $mock): void {
            $mock->shouldAllowMockingProtectedMethods()->shouldReceive('resolve')->andReturn(['93.184.216.34', '10.0.0.1']);
        });

        $this->signIn('alice@example.org', ['picture' => self::PICTURE_URL])->assertRedirect(route('dashboard'));

        $this->assertNull($user->refresh()->profile_photo_path);
        Http::assertNotSent(fn (Request $request): bool => $request->url() === self::PICTURE_URL);
    }

    /**
     * @return array<string, array{string}>
     */
    public static function nonPublicAddresses(): array
    {
        return [
            'private IPv4' => ['10.0.0.1'],
            'loopback' => ['127.0.0.1'],
            'link-local metadata' => ['169.254.169.254'],
            'CGNAT' => ['100.100.100.200'],
            'IPv6 loopback' => ['::1'],
            'IPv4-mapped IPv6' => ['::ffff:10.0.0.1'],
            'unique local IPv6' => ['fd00::1'],
            'IPv4-translated IPv6' => ['::ffff:0:7f00:1'],
            'NAT64' => ['64:ff9b::a9fe:a9fe'],
            '6to4' => ['2002:a00:1::1'],
            'Teredo' => ['2001:0:a00:1::1'],
            'site-local IPv6' => ['fec0::1'],
        ];
    }

    #[DataProvider('nonPublicAddresses')]
    public function test_profile_picture_on_non_public_addresses_is_not_downloaded(string $ip): void
    {
        $user = User::factory()->create();
        $this->partialMock(OidcProfilePhoto::class, function (MockInterface $mock) use ($ip): void {
            $mock->shouldAllowMockingProtectedMethods()->shouldReceive('resolve')->andReturn([$ip]);
        });

        app(OidcProfilePhoto::class)->sync($user, self::PICTURE_URL);

        $this->assertNull($user->profile_photo_path);
        Http::assertNothingSent();
    }

    public function test_storage_error_while_saving_the_picture_does_not_fail_the_login(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org']);
        Storage::shouldReceive('disk')->andThrow(new \RuntimeException('Storage down'));

        $this->signIn('alice@example.org', ['picture' => self::PICTURE_URL])->assertRedirect(route('dashboard'));

        $this->assertAuthenticatedAs($user);
        $this->assertNull($user->refresh()->profile_photo_path);
    }

    public function test_compressed_profile_picture_is_refused(): void
    {
        $user = User::factory()->create();
        Http::fake(['https://photos.example.com/bomb.png' => Http::response(base64_decode(self::PNG, true), 200, ['Content-Encoding' => 'gzip'])]);

        app(OidcProfilePhoto::class)->sync($user, 'https://photos.example.com/bomb.png');

        $this->assertNull($user->profile_photo_path);
    }

    public function test_profile_picture_that_is_not_an_https_image_is_ignored(): void
    {
        $user = User::factory()->create(['email' => 'alice@example.org']);
        Http::fake(['https://photos.example.com/page' => Http::response('<html></html>', 200, ['Content-Type' => 'image/png'])]);
        $photoSync = app(OidcProfilePhoto::class);

        $photoSync->sync($user, 'http://photos.example.com/alice.png');
        $photoSync->sync($user, 'https://photos.example.com/page');

        $this->assertNull($user->profile_photo_path);
        Http::assertNotSent(fn (Request $request): bool => str_starts_with($request->url(), 'http://'));
    }

    public function test_password_login_still_works_by_default(): void
    {
        $user = User::factory()->create();

        $this->post('/login', ['email' => $user->email, 'password' => 'password']);

        $this->assertAuthenticatedAs($user);
    }

    public function test_password_login_and_registration_can_be_turned_off(): void
    {
        config(['oidc.password_login' => false]);
        $user = User::factory()->create();

        $this->get('/login')->assertInertia(fn (Assert $page) => $page->where('oidcLogin.passwordLogin', false));
        $this->get('/register')->assertRedirect(route('login'));
        $this->post('/register', [
            'name' => 'Mallory', 'email' => 'mallory@example.com', 'password' => 'Secret-password-123',
            'password_confirmation' => 'Secret-password-123', 'terms' => true,
        ])->assertSessionHasErrors('email');
        $this->post('/login', ['email' => $user->email, 'password' => 'password']);

        $this->assertGuest();
        $this->assertDatabaseMissing(User::class, ['email' => 'mallory@example.com']);
        $this->assertFalse(app(AuthenticationContract::class)->isPasswordLoginAllowed($user));
    }

    public function test_password_login_stays_on_while_single_sign_on_is_not_configured(): void
    {
        config(['oidc.password_login' => false, 'oidc.client_secret' => null]);
        $user = User::factory()->create();

        $this->post('/login', ['email' => $user->email, 'password' => 'password']);

        $this->assertAuthenticatedAs($user);
    }
}
