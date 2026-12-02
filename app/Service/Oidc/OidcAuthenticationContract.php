<?php

declare(strict_types=1);

namespace App\Service\Oidc;

use App\Models\User;
use App\Service\AuthenticationContract;

/**
 * Turns off password login and password registration when OIDC_PASSWORD_LOGIN is false.
 */
class OidcAuthenticationContract extends AuthenticationContract
{
    public function __construct(private readonly OidcLoginService $oidc) {}

    public function isPasswordLoginAllowed(User $user): bool
    {
        return $this->oidc->isPasswordLoginEnabled() && parent::isPasswordLoginAllowed($user);
    }

    public function isPasswordRegistrationAllowed(): bool
    {
        return $this->oidc->isPasswordLoginEnabled() && parent::isPasswordRegistrationAllowed();
    }
}
