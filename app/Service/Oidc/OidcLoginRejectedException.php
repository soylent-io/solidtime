<?php

declare(strict_types=1);

namespace App\Service\Oidc;

use Exception;

/**
 * A single sign-on that must not log anyone in; the message is shown on the login page.
 */
class OidcLoginRejectedException extends Exception {}
