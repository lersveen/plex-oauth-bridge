# plex-oauth-bridge

A small Go service with no dependencies that lets users sign in with Plex through a standard OAuth 2.0 flow (authorization code grant, optional S256 PKCE). Only accounts with access to your Plex server can log in. The server owner and invited friends get different `groups`, so the client can authorize them differently.

Any OAuth client that accepts custom authorization, token and userinfo URLs can use it. One client is supported. State is kept in memory, so run a single instance.

## Endpoints

- `GET /authorize` (public): creates a PIN on plex.tv, sets an `__Host-plex_flow` cookie and redirects the browser to Plex.
- `GET /callback` (public): Plex returns the user here. The bridge checks that the account has access to `PLEX_SERVER_ID` and redirects to the client's redirect URI with an authorization code.
- `POST /token` (internal): exchanges the code for an access token. Requires client credentials, either HTTP Basic or in the form body.
- `GET /userinfo` (internal): returns `sub` (`plex:<id>`), `preferred_username`, `name`, `email` and `groups` for a bearer token. Scopes are ignored.
- `GET /healthz` (internal): health check.

## Setup

You need three values:

- `PLEX_SERVER_ID`: the `machineIdentifier` from `https://<plex-ip>:32400/identity`.
- `PLEX_CLIENT_ID`: a UUID that identifies this app to Plex. Generate one with `uuidgen`.
- A client secret of at least 16 characters, shared with your OAuth client: `openssl rand -base64 32`.

## Configuration

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PLEX_SERVER_ID` | yes | | Machine identifier of your Plex server. |
| `PLEX_CLIENT_ID` | yes | | UUID sent to Plex as `X-Plex-Client-Identifier`. |
| `BRIDGE_URL` | yes | | Public HTTPS origin of the bridge, without path (e.g. `https://plex-bridge.example.com`). |
| `OAUTH_CLIENT_ID` | yes | | Client ID your OAuth client uses. |
| `OAUTH_CLIENT_SECRET_FILE` | yes* | | File containing the client secret. Takes precedence over `OAUTH_CLIENT_SECRET`. |
| `OAUTH_CLIENT_SECRET` | yes* | | Client secret as plain text. |
| `OAUTH_REDIRECT_URI` | yes | | Exact redirect URL of your OAuth client. |
| `PLEX_PRODUCT` | no | `Plex SSO` | App name shown on the Plex login screen. |
| `OWNER_GROUPS` | no | `plex-members,plex-owner,admins` | Groups for the server owner. |
| `MEMBER_GROUPS` | no | `plex-members` | Groups for everyone else with access. |
| `TRUSTED_PROXIES` | no | | Comma-separated CIDRs or IPs of your reverse proxies. `X-Forwarded-For` is only used for rate limiting when the request comes from one of these. |
| `LISTEN_ADDR` | no | `:3000` | Address to listen on. |

\* One of the two is required.

## Deployment

The bridge serves plain HTTP, so put it behind a reverse proxy that terminates TLS. Expose only `/authorize` and `/callback`; the OAuth client calls `/token` and `/userinfo` over an internal network.

Example with Docker Compose and Traefik:

```yaml
services:
  plex-bridge:
    image: ghcr.io/lersveen/plex-oauth-bridge:latest
    container_name: plex-bridge
    restart: unless-stopped
    read_only: true
    security_opt:
      - no-new-privileges:true
    cap_drop:
      - ALL
    secrets:
      - plex_bridge_secret
    environment:
      PLEX_SERVER_ID: "0123456789abcdef0123456789abcdef01234567"
      PLEX_CLIENT_ID: "8f1d4e2a-9c3b-4d7e-8a1f-2b3c4d5e6f7a"
      BRIDGE_URL: "https://plex-bridge.example.com"
      OAUTH_CLIENT_ID: "plex-bridge-client"
      OAUTH_CLIENT_SECRET_FILE: "/run/secrets/plex_bridge_secret"
      OAUTH_REDIRECT_URI: "https://app.example.com/oauth/callback"
      TRUSTED_PROXIES: "172.18.0.0/16" # subnet of the Docker network shared with Traefik
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.plex-bridge.rule=Host(`plex-bridge.example.com`) && (Path(`/authorize`) || Path(`/callback`))"
      - "traefik.http.routers.plex-bridge.entrypoints=websecure"
      - "traefik.http.routers.plex-bridge.tls=true"
      - "traefik.http.services.plex-bridge.loadbalancer.server.port=3000"

secrets:
  plex_bridge_secret:
    file: ./secrets/plex_bridge_secret.txt
```

Configure your OAuth client with:

- Authorization URL: `https://plex-bridge.example.com/authorize`
- Token URL: `http://plex-bridge:3000/token`
- Userinfo URL: `http://plex-bridge:3000/userinfo`
- The same client ID, secret and redirect URI as the bridge.

## Tinyauth

[Tinyauth](https://github.com/steveiliop56/tinyauth) can use the bridge as a custom provider:

```yaml
environment:
  TINYAUTH_OAUTH_PROVIDERS_PLEX_NAME: "Plex"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_CLIENTID: "plex-bridge-client"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_CLIENTSECRETFILE: "/run/secrets/plex_bridge_secret"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_AUTHURL: "https://plex-bridge.example.com/authorize"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_TOKENURL: "http://plex-bridge:3000/token"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_USERINFOURL: "http://plex-bridge:3000/userinfo"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_REDIRECTURL: "https://tinyauth.example.com/api/oauth/callback/plex"
  TINYAUTH_OAUTH_PROVIDERS_PLEX_SCOPES: name email groups
```

Set the bridge's `OAUTH_REDIRECT_URI` to the same redirect URL. To restrict an app to the Plex owner, use a label like `tinyauth.apps.<app>.oauth.groups=admins`; use `plex-members` to allow invited friends too.

## Development

```sh
go test -race ./...
docker build -t plex-oauth-bridge:local .
```

## Security notes

- Authorization codes are single-use and expire after 60 seconds. Access tokens expire after 2 minutes. Login flows (the `__Host-plex_flow` cookie) expire after 10 minutes. Everything is held in memory only.
- `/authorize` and `/callback` are rate limited per client IP. Set `TRUSTED_PROXIES` when running behind a proxy, otherwise all users share the proxy's address and one rate limit.
