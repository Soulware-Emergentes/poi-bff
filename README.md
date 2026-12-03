# poi-bff

The backend for poi's web application (poi-web). The browser logs in and calls poi's API through it,
holding nothing but a session cookie (`HttpOnly`, `SameSite=Lax`, `Secure` outside development). The
BFF is the confidential client registered in staff: it keeps the person's poi token, renews it while
the login lasts, and sends each request on with it.

| Path | What it does |
| --- | --- |
| `GET /bff/login?returnUrl=&role=&prompt=none&ui_locales=` | Logs in with staff, acting as `role` (or the only role the person holds), and goes on to `returnUrl`. Asking again with another role switches roles without a password. A silent login staff cannot complete ends on `/welcome?signedOut`. |
| `GET /bff/callback` | Where staff redirects back to. |
| `GET /bff/me` | The claims of the person's ID and poi access tokens, and `expiresIn`: the seconds the login has left. |
| `POST /bff/logout` | Ends the session here and in staff. |
| `/api/poi/**` | poi's API, with the person's token. |

Without a session, or once the login has lasted `SESSION_MAX`, the API and `/bff/me` answer `401`.
A request that changes something must echo the `XSRF-TOKEN` cookie in `X-XSRF-TOKEN`, which
Angular's `HttpClient` does by itself.

Sessions live in memory: one instance, and a restart asks everyone to log in again, silently for
whoever still has a session in staff.

## Running it

```bash
cp .env.example .env
bun install
bun run dev
```

In development the SPA runs on `ng serve` (port 4201), which proxies `/bff` and `/api` here, so the
cookie belongs to `localhost:4201`. Staff and poi run as usual (8082, 8083).

## Tests

```bash
bun test
bun run typecheck
```

## Deploying

The `Dockerfile` builds poi-web from its repository (`WEB_REPOSITORY`, `WEB_REF`) and serves it from
the BFF, with `index.html` for the SPA's own routes. Set `BFF_PUBLIC_URL` to the deployment's address
and `SECURE_COOKIES=true`, and register `<BFF_PUBLIC_URL>/bff/callback` and `<BFF_PUBLIC_URL>/` as the
client's login and logout redirect URIs in staff.
