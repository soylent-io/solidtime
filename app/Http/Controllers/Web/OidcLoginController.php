<?php

declare(strict_types=1);

namespace App\Http\Controllers\Web;

use App\Service\Oidc\OidcLoginRejectedException;
use App\Service\Oidc\OidcLoginService;
use Illuminate\Http\RedirectResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Auth;
use Illuminate\Support\Facades\Log;
use Symfony\Component\HttpFoundation\Response;
use Throwable;

/**
 * Single sign-on with an OpenID Connect provider (see OIDC.md).
 */
class OidcLoginController extends Controller
{
    public function redirect(OidcLoginService $oidc): Response
    {
        abort_unless($oidc->isConfigured(), 404);

        try {
            $provider = $oidc->provider();
        } catch (Throwable $exception) {
            Log::warning('OIDC provider is not reachable', ['exception' => $exception::class, 'message' => $exception->getMessage()]);

            return $this->fail(__('Single sign-on is not available right now. Please try again later.'));
        }

        // "none" means no prompt parameter here: OIDC's prompt=none (no UI at all) can't start a login
        $prompt = config('oidc.prompt');
        if (is_string($prompt) && ! in_array(strtolower(trim($prompt)), ['', 'none'], true)) {
            $provider->with(['prompt' => $prompt]);
        }

        return $provider->redirect();
    }

    public function callback(Request $request, OidcLoginService $oidc): RedirectResponse
    {
        abort_unless($oidc->isConfigured(), 404);

        if ($request->has('error')) {
            return $this->fail(__('Single sign-on was cancelled.'));
        }

        try {
            $oidcUser = $oidc->fetchUser();
        } catch (Throwable $exception) {
            Log::warning('OIDC sign-in failed', ['exception' => $exception::class, 'message' => $exception->getMessage()]);

            return $this->fail(__('Single sign-on failed. Please try again.'));
        }

        try {
            $user = $oidc->resolveUser($oidcUser);
        } catch (OidcLoginRejectedException $exception) {
            return $this->fail($exception->getMessage());
        }

        Auth::guard('web')->login($user, true);
        $request->session()->regenerate();

        return redirect()->intended(route('dashboard'));
    }

    private function fail(string $message): RedirectResponse
    {
        return redirect()->route('login')->with('message', $message);
    }
}
