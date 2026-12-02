<?php

declare(strict_types=1);

namespace App\Providers;

use App\Http\Controllers\Web\OidcLoginController;
use App\Service\AuthenticationContract;
use App\Service\Oidc\OidcAuthenticationContract;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\ServiceProvider;

/**
 * Single sign-on with an OpenID Connect provider (see OIDC.md).
 */
class OidcServiceProvider extends ServiceProvider
{
    public function boot(): void
    {
        // After AppServiceProvider's default binding; an extension that rebinds it later wins.
        $this->app->bind(AuthenticationContract::class, OidcAuthenticationContract::class);

        Route::middleware(['web', 'guest'])->prefix('auth/oidc')->name('oidc.')->group(function (): void {
            Route::get('redirect', [OidcLoginController::class, 'redirect'])->name('redirect');
            Route::get('callback', [OidcLoginController::class, 'callback'])->name('callback');
        });
    }
}
