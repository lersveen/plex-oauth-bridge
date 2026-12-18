# plex-oauth-bridge

A minimal, zero-dependency Go microservice that bridges **Plex PIN authentication** and **Plex Media Server membership checks** into a standard **OAuth 2.0 provider** (`authorization_code` + `S256` PKCE).

## Authentication Flow

1. User visits `https://service.yourdomain.com` › Traefik checks Tinyauth -> Tinyauth displays **Pocket ID** and **Plex** login buttons.

1. Clicking **Plex** redirects the browser to `https://plex-bridge.yourdomain.com/authorize` (with `state` and optional `S256` PKCE `code_challenge`).

1. `plex-oauth-bridge` creates a strong PIN on `plex.tv`, stores a short-lived flow ID in an `__Host-plex_flow` cookie, and sends the browser to `app.plex.tv/auth`.

1. After approval, the browser returns to `/callback`. The bridge claims the PIN, verifies `PLEX_SERVER_ID` membership (and ownership) via `/api/v2/resources`, fetches the user profile, and redirects back to Tinyauth with a single-use authorization `code`.

1. Tinyauth calls `http://plex-bridge:3000/token` and `http://plex-bridge:3000/userinfo` over the internal Docker network, receives the user's identity and `groups`, and establishes the SSO session.

---

## Prerequisites

1. Your Plex Server Machine Identifier (`PLEX_SERVER_ID`):
   - Sign into Plex Web, open browser DevTools -> Network, or visit `https://<local-plex-ip>:32400/identity` and copy the 40-character `machineIdentifier`.
2. A Static UUID v4 (`PLEX_CLIENT_ID`):
   - Generate once with `uuidgen` (e.g., `8f1d4e2a-9c3b-4d7e-8a1f-2b3c4d5e6f7a`).
3. A Shared OAuth Client Secret:

   ```sh
   openssl rand -base64 32
   ```

## Configuration

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `PLEX_SERVER_ID` | Yes | — | `machineIdentifier` of your Plex Media Server. |
| `PLEX_CLIENT_ID` | Yes | — | Static UUID v4 sent as `X-Plex-Client-Identifier`. |
| `BRIDGE_URL` | Yes | — | Public HTTPS URL of this bridge (e.g., `https://plex-bridge.yourdomain.com`). |
| `OAUTH_CLIENT_ID` | Yes | — | OAuth 2.0 Client ID configured in Tinyauth (e.g., `tinyauth-plex`). |
| `OAUTH_CLIENT_SECRET_FILE` | Yes* | — | Path to Docker Secret file containing the OAuth client secret (>= 16 chars). |
| `OAUTH_CLIENT_SECRET` | Yes* | — | Plaintext fallback if `OAUTH_CLIENT_SECRET_FILE` is not used. |
| `OAUTH_REDIRECT_URI` | Yes | — | Exact Tinyauth callback URL (e.g., `https://tinyauth.yourdomain.com/api/oauth/callback/plex`). |
| `PLEX_PRODUCT` | No | `Plex SSO` | Application name shown to users on the Plex consent screen. |
| `OWNER_GROUPS` | No | `plex-members,plex-owner,admins` | Comma-separated groups emitted when `owned == true` on the Plex server. |
| `MEMBER_GROUPS` | No | `plex-members` | Comma-separated groups emitted for invited/shared Plex server members. |
| `LISTEN_ADDR` | No | `:3000` | Internal HTTP bind address. |

## Docker Compose example

```yaml
services:
  plex-bridge:
    build: .
    image: plex-oauth-bridge:latest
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
      PLEX_PRODUCT: "Plex SSO"
      BRIDGE_URL: "[https://plex-bridge.yourdomain.com](https://plex-bridge.yourdomain.com)"
      OAUTH_CLIENT_ID: "tinyauth-plex"
      OAUTH_CLIENT_SECRET_FILE: "/run/secrets/plex_bridge_secret"
      OAUTH_REDIRECT_URI: "https://tinyauth.yourdomain.com/api/oauth/callback/plex"
      OWNER_GROUPS: "plex-members,plex-owner,admins"
      MEMBER_GROUPS: "plex-members"
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.plex-bridge.rule=Host(`plex-bridge.yourdomain.com`) && (Path(`/authorize`) || Path(`/callback`))"
      - "traefik.http.routers.plex-bridge.entrypoints=websecure"
      - "traefik.http.routers.plex-bridge.tls=true"
      - "traefik.http.services.plex-bridge.loadbalancer.server.port=3000"

  tinyauth:
    image: ghcr.io/pocket-id/pocket-id:latest
    container_name: tinyauth
    restart: unless-stopped
    secrets:
      - plex_bridge_secret
      - pocketid_client_secret
    volumes:
      - tinyauth_data:/data
    environment:
      TINYAUTH_OAUTH_PROVIDERS_PLEX_NAME: "Plex"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_CLIENTID: "tinyauth-plex"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_CLIENTSECRETFILE: "/run/secrets/plex_bridge_secret"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_AUTHURL: "https://plex-bridge.yourdomain.com/authorize"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_TOKENURL: "http://plex-bridge:3000/token"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_USERINFOURL: "http://plex-bridge:3000/userinfo"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_REDIRECTURL: "https://tinyauth.yourdomain.com/api/oauth/callback/plex"
      TINYAUTH_OAUTH_PROVIDERS_PLEX_SCOPES: name email groups
  app:
    image: nginxinc/nginx-unprivileged:alpine-slim
    labels:
      - "traefik.enable=true"
      - "traefik.http.routers.app.rule=Host(`app.yourdomain.com`)"
      - "traefik.http.routers.app.entrypoints=websecure"
      - "traefik.http.routers.app.tls=true"
      - "traefik.http.routers.app.middlewares=tinyauth@docker"
      - "traefik.http.services.app.loadbalancer.server.port=8080"
      - "tinyauth.apps.app.oauth.groups=admins,plex-members"

volumes:
  tinyauth_data:

secrets:
  plex_bridge_secret:
    file: ./secrets/plex_bridge_secret.txt
  pocketid_client_secret:
    file: ./secrets/pocketid_client_secret.txt
```

---

## Per-App Access Control Patterns

Because Tinyauth evaluates `tinyauth.apps.<app>.oauth.groups` against the `groups` array returned by whichever OAuth provider the user chose:

- **Shared Media Tools (Pocket ID `admins` OR any shared Plex friend):**
  ```yaml
  labels:
    - "tinyauth.apps.requests.config.domain=requests.yourdomain.com"
    - "tinyauth.apps.requests.oauth.groups=admins,plex-members"
  ```
- **Admin Infrastructure (Pocket ID `admins` OR Plex server owner, excluding invited Plex friends):**
  ```yaml
  labels:
    - "tinyauth.apps.sonarr.config.domain=sonarr.yourdomain.com"
    - "tinyauth.apps.sonarr.oauth.groups=admins"
  ```

## Development

Run the unit test suite:

```bash
go test -v -race ./...
```

Build and verify the container image locally:

```bash
docker build -t plex-oauth-bridge:local .
```

## Security Notes

- **Trust Forwarding Headers at the Edge:** Ensure Traefik is configured so untrusted external clients cannot spoof `X-Forwarded-For` (used for per-IP rate limiting on `/authorize` and `/callback`).
- **Keep `/token` and `/userinfo` Internal:** The Traefik router rule in the example (`Path("/authorize") || Path("/callback")`) blocks external traffic from reaching paths like `/token`, `/userinfo`, and `/healthz`.
- **Single-Use Credentials:** Flow cookies (`__Host-plex_flow`, 10m TTL), authorization codes (60s TTL), and bearer access tokens (2m TTL) are deleted from memory immediately upon first consumption.
