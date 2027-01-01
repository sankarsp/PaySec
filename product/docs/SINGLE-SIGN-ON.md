# Single sign-on

People sign in to PaySec with the account they already have. Two-step sign-in, leavers and password rules then stay with your company.

| | Company account (Microsoft Entra ID, Okta, Ping, Keycloak) | Google |
|---|---|---|
| Who can get in | Everyone your company allows | Only people an Admin has added in PaySec |
| Who sets the role | Your groups, or an Admin in PaySec | An Admin in PaySec |

You can use one or both. PaySec passwords keep working, so keep at least one Admin with a password in case the sign-in service is down.

Everyone must open PaySec at the same address as in the settings below. `localhost` and `127.0.0.1` count as different addresses.

## Microsoft Entra ID

In the Microsoft Entra admin center:

1. **App registrations → New registration.** Name: PaySec Review. Accounts: this organisation only.
2. **Redirect URI:** platform **Web**, address `https://<your-host>/api/auth/oidc/callback`.
3. **Certificates & secrets → New client secret.** Copy the value now. Note when it expires.
4. **Token configuration → Add groups claim → Groups assigned to the application.** This avoids the limit for people who are in very many groups.
5. Create one group for each role and add people to it. Under **Enterprise applications → PaySec Review → Users and groups**, assign those groups.
6. Note the **Application (client) ID**, the **Directory (tenant) ID** and the **Object ID** of each group.

In PaySec's `.env`:

```
PAYSEC_OIDC_ISSUER=https://login.microsoftonline.com/<tenant-id>/v2.0
PAYSEC_OIDC_CLIENT_ID=<application-id>
PAYSEC_OIDC_CLIENT_SECRET=<secret>
PAYSEC_OIDC_REDIRECT_URI=https://<your-host>/api/auth/oidc/callback
PAYSEC_OIDC_NAME=Microsoft
PAYSEC_OIDC_GROUP_ROLES=<group-object-id>=tiso,<group-object-id>=ciso,<group-object-id>=dev
```

Roles: `pentester`, `dev`, `tiso`, `itao`, `ciso`, `iso`, `viewer`, `admin`. Someone in no mapped group becomes a Viewer and sees no application until given one. Someone in an Admin group and a review group gets the review role only.

To set roles in PaySec instead, leave `PAYSEC_OIDC_GROUP_ROLES` empty and skip step 4. New people arrive as Viewers.

## Okta and others

Create an OpenID Connect **web application** with the same redirect address, and add a `groups` claim to the ID token. Use the issuer address your service shows, such as `https://<org>.okta.com/oauth2/default`. Map group names, or IDs if a name has a comma in it.

## Google

In the Google Cloud console:

1. Create or pick a project, and set up the consent screen. Choose **Internal** if you have Google Workspace, so only your company can use it.
2. **Clients → Create client → Web application.**
3. **Authorised redirect URI:** `https://<your-host>/api/auth/google/callback`. Google accepts only `https` and a public domain name, or `http://localhost` for a test.
4. Copy the client ID and the client secret.

In PaySec's `.env`:

```
PAYSEC_GOOGLE_CLIENT_ID=<client-id>
PAYSEC_GOOGLE_CLIENT_SECRET=<secret>
PAYSEC_GOOGLE_REDIRECT_URI=https://<your-host>/api/auth/google/callback
PAYSEC_GOOGLE_DOMAIN=<yourcompany.com>
```

`PAYSEC_GOOGLE_DOMAIN` refuses private Gmail accounts. Leave it empty only for a test.

Then, as an Admin, open **Settings → People and roles → Add a person**, fill in the email of their Google account, and leave the password empty.

## Finish

1. Restart: `docker compose up -d`.
2. Open PaySec. There is a **Sign in with …** button for each one you set up.
3. Sign in as one person from each group and check the role at the top right.

## Try it on your laptop

Put the settings in a file called `.paysec-signin.env` in your home folder, not in the project, so the secret never reaches Git. On a Mac, run `chmod 600 ~/.paysec-signin.env`. For Google:

```
PAYSEC_GOOGLE_CLIENT_ID=<client-id>
PAYSEC_GOOGLE_CLIENT_SECRET=<secret>
PAYSEC_GOOGLE_REDIRECT_URI=http://localhost:8090/api/auth/google/callback
```

Use the same redirect address in the Google console. Run `./start-demo.sh` (or `start-demo.bat`) again and open `http://localhost:8090`. First sign in as **PaySec Admin** and add yourself with your Google email.

## An account that already has a password

PaySec never joins it to a company account by itself, because someone else could be using that name. An Admin opens **Settings → People and roles → Reset password → No password: single sign-on only**. The next company sign-in with the same username is then joined to it, and the history stays. Google finds the person by email and needs no such step.

## If it does not work

| Message | What to do |
|---|---|
| Could not be matched to this browser | Open PaySec at the address used in the redirect setting |
| Could not be reached, or did not accept PaySec | Check the issuer address, client ID and secret, and that the server can reach the sign-in service |
| Too many groups | Use "Groups assigned to the application" in step 4 |
| Not on the PaySec list | An Admin adds the person with that exact Google email |
| Signed in as a Viewer | The group is not in `PAYSEC_OIDC_GROUP_ROLES`. Entra ID needs the Object ID, not the name |

The **Audit log** has the reason for each refused sign-in. Never put the client secret in Git, a ticket or a chat.
