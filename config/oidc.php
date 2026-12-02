<?php

declare(strict_types=1);

/*
 * Single sign-on with an OpenID Connect provider (see OIDC.md).
 * Enabled when issuer, client ID and secret are set; only allow-listed emails get in.
 */

$list = static fn (string $name, string $separator = ','): array => array_values(array_filter(array_map(
    static fn (string $item): string => strtolower(trim($item)),
    explode($separator, (string) env($name, ''))
)));

$issuer = rtrim((string) env('OIDC_ISSUER', ''), '/');

return [
    // Discovery happens via {issuer}/.well-known/openid-configuration
    'issuer' => $issuer,
    'client_id' => env('OIDC_CLIENT_ID'),
    'client_secret' => env('OIDC_CLIENT_SECRET'),
    'scopes' => array_values(array_filter(explode(' ', (string) env('OIDC_SCOPES', 'openid email profile')))),
    // e.g. "select_account" to let people with several accounts pick one; "none" sends no prompt
    'prompt' => env('OIDC_PROMPT', 'none'),
    'button_label' => env('OIDC_BUTTON_LABEL', 'Sign in with SSO'),
    // Exact emails, e.g. "alice@example.org,bob@example.net"
    'allowed_emails' => $list('OIDC_ALLOWED_EMAILS'),
    // Email domains, e.g. "example.com"
    'allowed_domains' => $list('OIDC_ALLOWED_DOMAINS'),
    // Only turn off for providers that don't send email_verified but only issue verified emails
    'require_verified_email' => (bool) env('OIDC_REQUIRE_VERIFIED_EMAIL', true),
    // Update the name from the provider on every login
    'sync_name' => (bool) env('OIDC_SYNC_NAME', true),
    // Use the provider's profile picture, unless the user uploaded their own
    'sync_photo' => (bool) env('OIDC_SYNC_PHOTO', true),
    // false: only single sign-on; password login, password reset and password registration are off
    'password_login' => (bool) env('OIDC_PASSWORD_LOGIN', true),
];
