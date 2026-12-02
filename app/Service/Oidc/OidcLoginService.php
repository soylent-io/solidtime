<?php

declare(strict_types=1);

namespace App\Service\Oidc;

use App\Enums\RegistrationMode;
use App\Enums\Weekday;
use App\Models\OrganizationInvitation;
use App\Models\User;
use App\Service\UserService;
use Illuminate\Support\Arr;
use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Facades\Http;
use Illuminate\Support\Facades\Log;
use Illuminate\Support\Str;
use Laravel\Socialite\Facades\Socialite;
use Laravel\Socialite\Two\User as OidcUser;
use RuntimeException;

/**
 * Maps an OpenID Connect account to a solidtime user (see OIDC.md).
 */
class OidcLoginService
{
    private const array ENDPOINTS = ['authorization_endpoint', 'token_endpoint', 'userinfo_endpoint'];

    public function __construct(private readonly OidcProfilePhoto $profilePhoto) {}

    public function isConfigured(): bool
    {
        return filled(config('oidc.issuer')) && filled(config('oidc.client_id')) && filled(config('oidc.client_secret'));
    }

    /**
     * Password login can only be turned off while single sign-on is configured.
     */
    public function isPasswordLoginEnabled(): bool
    {
        return ! $this->isConfigured() || (bool) config('oidc.password_login');
    }

    /**
     * The login page's single sign-on button, or null when not configured.
     *
     * @return array{label: string, url: string, passwordLogin: bool}|null
     */
    public function loginButton(): ?array
    {
        return $this->isConfigured()
            ? [
                'label' => (string) config('oidc.button_label'),
                'url' => route('oidc.redirect'),
                'passwordLogin' => $this->isPasswordLoginEnabled(),
            ]
            : null;
    }

    public function provider(): OidcProvider
    {
        /** @var OidcProvider $provider */
        $provider = Socialite::buildProvider(OidcProvider::class, [
            'client_id' => config('oidc.client_id'),
            'client_secret' => config('oidc.client_secret'),
            'redirect' => route('oidc.callback'),
        ]);

        return $provider->setEndpoints($this->discover())
            ->scopes(config('oidc.scopes'))
            ->enablePKCE();
    }

    /**
     * Exchanges the callback's code for the provider's account.
     */
    public function fetchUser(): OidcUser
    {
        /** @var OidcUser $user */
        $user = $this->provider()->user();

        return $user;
    }

    public function isAllowed(string $email): bool
    {
        $email = Str::lower($email);

        return in_array($email, config('oidc.allowed_emails'), true)
            || in_array(Str::after($email, '@'), config('oidc.allowed_domains'), true);
    }

    /**
     * Finds the existing user for the account, or creates one for an invited email.
     *
     * @throws OidcLoginRejectedException
     */
    public function resolveUser(OidcUser $oidcUser): User
    {
        $email = is_string($oidcUser->getEmail()) ? Str::lower(trim($oidcUser->getEmail())) : '';
        $emailVerified = in_array($oidcUser->getRaw()['email_verified'] ?? null, [true, 'true'], true);

        if ($email === '' || (! $emailVerified && (bool) config('oidc.require_verified_email'))) {
            throw new OidcLoginRejectedException(__('Your account has no verified email address.'));
        }

        if (! $this->isAllowed($email)) {
            Log::info('OIDC sign-in rejected: email not allowed', ['email' => $email]);

            throw new OidcLoginRejectedException(__('This account is not allowed to sign in.'));
        }

        $name = is_string($oidcUser->getName()) ? Str::limit(trim($oidcUser->getName()), 255, '') : '';

        /** @var User|null $user */
        $user = User::query()
            ->where('email', $email)
            ->where('is_placeholder', '=', false)
            ->first();

        if ($user === null) {
            $user = $this->createInvitedUser($email, $name !== '' ? $name : Str::before($email, '@'));
        } else {
            // Someone else may have registered the email with their own password and couldn't verify it;
            // signing in would hand them the account.
            if (! $user->hasVerifiedEmail()) {
                Log::info('OIDC sign-in rejected: account email not verified', ['user' => $user->getKey()]);

                throw new OidcLoginRejectedException(__('The email address of this account is not verified. Please contact an administrator.'));
            }

            if ((bool) config('oidc.sync_name') && $name !== '' && $name !== $user->name) {
                $user->name = $name;
                $user->save();
            }
        }

        $pictureUrl = $oidcUser->getAvatar();
        if ((bool) config('oidc.sync_photo') && is_string($pictureUrl) && $pictureUrl !== '') {
            $this->profilePhoto->sync($user, $pictureUrl);
        }

        return $user;
    }

    /**
     * @throws OidcLoginRejectedException
     */
    private function createInvitedUser(string $email, string $name): User
    {
        $invitations = OrganizationInvitation::query()->whereRaw('lower(email) = ?', [$email]);

        if (RegistrationMode::fromConfig(config('app.enable_registration')) === RegistrationMode::Off
            || ! $invitations->exists()) {
            throw new OidcLoginRejectedException(__('There is no account for this email yet. Ask an organization admin to invite you.'));
        }

        return DB::transaction(function () use ($invitations, $email, $name): User {
            // Signing in with the invited email accepts its invitations; createUser then joins them.
            $invitations->clone()->whereNull('accepted_at')->update(['accepted_at' => now()]);

            return app(UserService::class)->createUser(
                name: $name,
                email: $email,
                password: null,
                timezone: 'UTC',
                weekStart: Weekday::Monday,
                currency: null,
                verifyEmail: true,
            );
        });
    }

    /**
     * The provider's endpoints from its discovery document, cached for an hour.
     *
     * @return array{authorization_endpoint: string, token_endpoint: string, userinfo_endpoint: string}
     */
    private function discover(): array
    {
        $issuer = (string) config('oidc.issuer');

        /** @var array{authorization_endpoint: string, token_endpoint: string, userinfo_endpoint: string} */
        return Cache::remember('oidc-discovery:'.sha1($issuer), 3600, function () use ($issuer): array {
            $document = Http::acceptJson()->timeout(10)
                ->get($issuer.'/.well-known/openid-configuration')
                ->throw()
                ->json();

            if (! is_array($document) || rtrim((string) ($document['issuer'] ?? ''), '/') !== $issuer) {
                throw new RuntimeException('OIDC discovery document does not belong to the issuer '.$issuer);
            }

            foreach (self::ENDPOINTS as $endpoint) {
                if (! is_string($document[$endpoint] ?? null) || ! str_starts_with($document[$endpoint], 'https://')) {
                    throw new RuntimeException('OIDC discovery document has no HTTPS '.$endpoint);
                }
            }

            return Arr::only($document, self::ENDPOINTS);
        });
    }
}
