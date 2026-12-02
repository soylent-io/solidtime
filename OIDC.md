# Single sign-on (OpenID Connect)

solidtime can show a sign-in button for an OpenID Connect provider next to the password login,
for example Google, Keycloak, Zitadel, Authentik or Microsoft Entra ID. It is off unless issuer, client ID and secret are set.

## Behaviour

- The account must have an email that is on the allow-list: an exact email in `OIDC_ALLOWED_EMAILS` or its
  domain in `OIDC_ALLOWED_DOMAINS`. Domains match exactly (`example.com` does not allow `mail.example.com`).
  With both lists empty, nobody can sign in this way.
- The provider must mark the email as verified (`email_verified`), unless `OIDC_REQUIRE_VERIFIED_EMAIL=false`.
- Users are matched by email. A user whose email matches an existing account with a verified email is logged in.
  An existing solidtime account whose email is not verified in solidtime is refused, since someone else may have
  registered that email with their own password. `OIDC_REQUIRE_VERIFIED_EMAIL` does not change this; it only
  concerns the provider's `email_verified` claim. Don't simply verify such an account: unless you know who created
  it, delete it and invite the person again, so that single sign-on creates a fresh account.
- If there is no account yet, one is created only when an organization invitation exists for that email
  (pending or accepted) and registration is not `off`. The new user joins the inviting organizations and has
  no password. Everyone else is rejected with a message on the login page.
- On each login the name is updated from the provider (`OIDC_SYNC_NAME`), and the provider's profile picture is
  used as profile photo unless the user uploaded their own (`OIDC_SYNC_PHOTO`). A removed photo comes back on the
  next login while photo sync is on. The email is never changed.
- Single sign-on does not ask for solidtime's own two-factor code.
- The flow uses the authorization code with PKCE; endpoints come from the provider's discovery document.
- API tokens are unchanged. Password login stays on unless `OIDC_PASSWORD_LOGIN=false`.

## Configuration

| Variable | Default | Description |
|---|---|---|
| `OIDC_ISSUER` | | Issuer URL, e.g. `https://accounts.google.com`; `/.well-known/openid-configuration` must exist below it |
| `OIDC_CLIENT_ID` | | Client ID; single sign-on is on when issuer, client ID and secret are set |
| `OIDC_CLIENT_SECRET` | | Client secret |
| `OIDC_ALLOWED_EMAILS` | | Comma-separated emails, e.g. `alice@example.org,bob@example.net` |
| `OIDC_ALLOWED_DOMAINS` | | Comma-separated domains, e.g. `example.com` |
| `OIDC_SCOPES` | `openid email profile` | Space-separated scopes |
| `OIDC_PROMPT` | `none` | `prompt` parameter of the login request, e.g. `select_account`; `none` sends no `prompt` |
| `OIDC_BUTTON_LABEL` | `Sign in with SSO` | Button text |
| `OIDC_REQUIRE_VERIFIED_EMAIL` | `true` | Require the provider's `email_verified` claim; only set to `false` for providers that issue verified emails only |
| `OIDC_SYNC_NAME` | `true` | Update the name on each login |
| `OIDC_SYNC_PHOTO` | `true` | Use the provider's profile picture |
| `OIDC_PASSWORD_LOGIN` | `true` | `false` turns off password login, password reset and password registration |

The callback URL is `https://<host the user opened>/auth/oidc/callback`. Register it with the provider for the public
host name of the instance, and make sure requests reach solidtime with that host and HTTPS (trusted proxy headers
or `APP_FORCE_HTTPS`).

With `OIDC_PASSWORD_LOGIN=false` nobody can log in with a password, administrators included; if the provider is
unreachable, set it back to `true` to get in. Actions that ask for the password (deleting the account, logging out
other browser sessions, enabling two-factor authentication) are then unavailable to users and have to be done by an
administrator. It only takes effect while single sign-on is configured, and an extension that replaces the
authentication rules (such as the SSO extension) takes precedence over it.

## Google

1. In the Google Cloud console, open Google Auth Platform.
2. Branding: set an app name and support email.
3. Audience: choose **External** so that any Google account (including Gmail) can be allow-listed,
   then publish the app. While it is in "Testing", only listed test users can sign in.
   The scopes `openid`, `email` and `profile` need no Google verification.
4. Clients: create a client of type **Web application** with the authorized redirect URI
   `https://<your-domain>/auth/oidc/callback`.
5. Set the variables below and restart solidtime.

```dotenv
OIDC_ISSUER=https://accounts.google.com
OIDC_CLIENT_ID=<client-id>
OIDC_CLIENT_SECRET=<secret>
OIDC_ALLOWED_DOMAINS=example.com
OIDC_PROMPT=select_account
```

## Other providers

Create a confidential client (client ID and secret) with the redirect URI `https://<your-domain>/auth/oidc/callback`,
set `OIDC_ISSUER` to the provider's issuer URL (e.g. `https://keycloak.example.com/realms/main`) and the client
credentials. If the provider does not send `email_verified`, set `OIDC_REQUIRE_VERIFIED_EMAIL=false` only when
users can't choose their own email there.

solidtime sends the client secret in the token request body (`client_secret_post`) and always uses PKCE (`S256`).

### Keycloak

1. In your realm, **Clients → Create client**: type *OpenID Connect*, client ID e.g. `solidtime`.
2. **Capability config**: turn on *Client authentication*; keep only *Standard flow* checked.
3. **Login settings**: *Valid redirect URIs* `https://<your-domain>/auth/oidc/callback`.
4. Optional: set the client's *PKCE Method* to `S256` to make PKCE mandatory.
5. Copy the secret from the client's **Credentials** tab.

```dotenv
OIDC_ISSUER=https://keycloak.example.com/realms/<realm>
OIDC_CLIENT_ID=solidtime
OIDC_CLIENT_SECRET=<secret>
OIDC_ALLOWED_DOMAINS=example.com
```

Keycloak sends `email_verified` from the user's *Email verified* flag. Users without it are refused, so turn on
**Realm settings → Login → Verify email** or set the flag for each user. Keycloak has no profile photo
claim by default, so photo sync does nothing.

### Zitadel

1. In a project, **New application**: type *Web*, authentication method *POST*.
2. Redirect URI `https://<your-domain>/auth/oidc/callback`; no post-logout URI is needed.
3. Copy the client ID and secret shown after creation (the secret is shown only once).

```dotenv
OIDC_ISSUER=https://<instance>.zitadel.cloud
OIDC_CLIENT_ID=<client-id>
OIDC_CLIENT_SECRET=<secret>
OIDC_ALLOWED_DOMAINS=example.com
OIDC_PROMPT=select_account
```

For a self-hosted instance the issuer is its external domain, e.g. `https://zitadel.example.com`. Zitadel sends
`email_verified` and the user's avatar as `picture`, so verification and photo sync work without extra settings.
Choose *POST*, not *Code* (`client_secret_basic`): solidtime sends the secret in the request body.

### Authentik

1. **Applications → Applications → Create with provider**: name `solidtime`, slug `solidtime`.
2. Provider type *OAuth2/OpenID Provider*, client type *Confidential*.
3. Redirect URI (strict) `https://<your-domain>/auth/oidc/callback`; keep the default scopes
   `openid`, `email` and `profile`.
4. Copy the client ID and secret from the provider.

```dotenv
OIDC_ISSUER=https://authentik.example.com/application/o/solidtime/
OIDC_CLIENT_ID=<client-id>
OIDC_CLIENT_SECRET=<secret>
OIDC_ALLOWED_DOMAINS=example.com
```

The issuer ends with the application slug. Depending on its version and scope mappings, Authentik sends
`email_verified` as `false`; logins then fail with "no verified email". Either use a custom `email` scope mapping
that returns `email_verified: True` for emails you trust, or set `OIDC_REQUIRE_VERIFIED_EMAIL=false` if users
can't change their own email (**System → Settings → Allow users to change email** off). Authentik sends no profile
photo by default, so photo sync does nothing.

### Microsoft Entra ID

1. In the Microsoft Entra admin center, **App registrations → New registration**: supported account types
   *Accounts in this organizational directory only (single tenant)*, redirect URI platform *Web*
   `https://<your-domain>/auth/oidc/callback`.
2. **Certificates & secrets → New client secret**; copy its *Value*.
3. **API permissions**: Microsoft Graph delegated `openid`, `email` and `profile` (no admin consent needed).
4. Use the *Application (client) ID* and the *Directory (tenant) ID* from the overview page.

```dotenv
OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
OIDC_CLIENT_ID=<application-id>
OIDC_CLIENT_SECRET=<secret-value>
OIDC_ALLOWED_DOMAINS=example.com
OIDC_PROMPT=select_account
OIDC_REQUIRE_VERIFIED_EMAIL=false
OIDC_SYNC_PHOTO=false
```

Only a single tenant works: the `common` and `organizations` endpoints publish a placeholder issuer, which
solidtime rejects. Entra sends no `email_verified`; turning the check off is acceptable here because users can't
change their own email (`mail`) in a tenant, only administrators can. The email is the user's `mail` attribute, so
users without a mailbox or `mail` value can't sign in. The `picture` URL needs a Graph token, so photo sync can't
download it; turn it off.

## Adding people

Add their email or domain to the allow-list and invite them to an organization with that email.
They can then use the sign-in button; the invitation email is not needed.
The first account on an instance cannot be created with single sign-on, since nobody can invite it yet.
When someone leaves, remove their solidtime account or membership: accounts are matched by email.
