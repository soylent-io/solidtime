<?php

declare(strict_types=1);

namespace App\Service\Oidc;

use Illuminate\Support\Facades\Http;
use Laravel\Socialite\Two\AbstractProvider;
use Laravel\Socialite\Two\User;
use RuntimeException;

/**
 * Socialite driver for any OpenID Connect provider, with endpoints from its discovery document.
 * The code is exchanged and the user info fetched server-side over TLS, so the ID token is not needed.
 */
class OidcProvider extends AbstractProvider
{
    protected $scopeSeparator = ' ';

    /**
     * @var array{authorization_endpoint: string, token_endpoint: string, userinfo_endpoint: string}
     */
    private array $endpoints;

    /**
     * @param  array{authorization_endpoint: string, token_endpoint: string, userinfo_endpoint: string}  $endpoints
     */
    public function setEndpoints(array $endpoints): static
    {
        $this->endpoints = $endpoints;

        return $this;
    }

    protected function getAuthUrl($state): string
    {
        return $this->buildAuthUrlFromBase($this->endpoints['authorization_endpoint'], $state);
    }

    protected function getTokenUrl(): string
    {
        return $this->endpoints['token_endpoint'];
    }

    /**
     * @param  string  $code
     * @return array<string, mixed>
     */
    public function getAccessTokenResponse($code): array
    {
        $response = Http::asForm()->acceptJson()->timeout(10)
            ->post($this->getTokenUrl(), $this->getTokenFields($code))
            ->throw()
            ->json();

        if (! is_array($response) || ! is_string($response['access_token'] ?? null)) {
            throw new RuntimeException('OIDC token response has no access token');
        }

        return $response;
    }

    /**
     * @param  string  $token
     * @return array<string, mixed>
     */
    protected function getUserByToken($token): array
    {
        $claims = Http::withToken($token)->acceptJson()->timeout(10)
            ->get($this->endpoints['userinfo_endpoint'])
            ->throw()
            ->json();

        if (! is_array($claims) || ! is_string($claims['sub'] ?? null) || $claims['sub'] === '') {
            throw new RuntimeException('OIDC user info has no subject');
        }

        return $claims;
    }

    /**
     * @param  array<string, mixed>  $user
     */
    protected function mapUserToObject(array $user): User
    {
        return (new User)->setRaw($user)->map([
            'id' => $user['sub'],
            'name' => $user['name'] ?? null,
            'email' => $user['email'] ?? null,
            'avatar' => $user['picture'] ?? null,
        ]);
    }
}
