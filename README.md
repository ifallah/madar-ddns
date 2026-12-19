# Madar DDNS

[العربية](README.ar.md) · [License](LICENSE) · [Security](SECURITY.md)

Madar keeps Cloudflare A records in sync with an IPv4 address. Run it on a NAS or a server with Docker Compose. The web dashboard is available in English, Arabic and French.

## Downloads

- [Readable standalone Compose file](standalone/compose.yaml?raw=1) for recent Docker Compose v2
- [QNAP Container Station file](standalone/qnap.yaml?raw=1) for a trusted LAN

Use the **Raw** button if the browser displays YAML. The QNAP file publishes port 18080 on all interfaces. Secure the first login immediately.

## Start locally

From a checkout of this repository, run:

```sh
docker compose up -d
```

Open [localhost:18080](http://localhost:18080). The first visitor sets the administrator password. Keep the dashboard private, choose a strong unique password and use HTTPS on shared networks.

1. Add a Cloudflare API token. Select only the zones you manage. The dashboard links to a token template. Use Zone Read and DNS Edit, plus Dynamic URL Redirects Edit if you want the HTTPS switch.
2. Select one or more zones, or enter a subdomain. Choose the address source and update interval. Saving an active domain starts synchronization and can change live DNS.
3. Compare the stored A record with the selected address. Missing records are created automatically. Multiple A records stop synchronization. Review CNAME conversion carefully because it replaces the alias.

A scoped token is preferred. Global API keys also require the Cloudflare account email. Do not commit credentials or paste them into issues.

## Configuration

The repository's Compose file mounts `src/` and `LICENSE` read-only. Copy `.env.example` to `.env` if you want to change the defaults.

| Variable | Default | Purpose |
| --- | --- | --- |
| MADAR_BIND | 127.0.0.1 | Set to a LAN address owned by the Docker host for trusted network access. |
| MADAR_PORT | 18080 | Published TCP port. The container listens on 8080. |
| MADAR_ORIGIN | empty | Exact dashboard origin, including scheme and nonstandard port, for certificate management. |
| NPM_URL | empty | Nginx Proxy Manager origin, reachable from the container, without an API path. |

### Address sources and checks

- Use automatic public IPv4 discovery, a fixed IPv4 address, a hostname resolving to one public IPv4, or a container interface. A bridge address is usually private. DNS can publish it but it is generally unreachable from the Internet.
- Pick a per-domain interval. Change-only mode skips a matching address. Scheduled updates write on every check.
- The HTTPS switch controls a Madar-managed Cloudflare redirect and requires proxying. The dashboard separately checks HTTP redirects and certificate validity. A valid certificate alone does not force a redirect.
- TLS checks inspect the public endpoint on port 443. With the proxy enabled this can be Cloudflare's edge certificate. Browser notifications need a signed-in open tab. Telegram alerts run on the server and can include outage, recovery and old/new IP messages. Configure them for individual domains or a selection.

### Optional certificate management

Set both manager variables and restart with `docker compose up -d`. Use **Manage SSL** on a domain matching one enabled Proxy Host. Madar can attach an existing certificate, request a new Let's Encrypt certificate for a single host via HTTP-01, or request renewal of an attached Let's Encrypt certificate. Port 80 must reach Nginx Proxy Manager for HTTP-01. A renewal affects every host sharing the certificate.

Nginx Proxy Manager handles automatic renewal. The integration targets its 2.13.7 API. Check the served expiration date after renewal. Use HTTPS for both connections. The session token stays in memory for up to ten minutes. The password is not saved.

## Single-file installations and QNAP

Run `node build.mjs` with Node.js 24. No npm install is needed. The generated files each run independently.

- `standalone/compose.yaml` contains readable source in [Compose configs](https://docs.docker.com/reference/compose-file/configs/). Use a recent Docker Compose v2 release supporting inline content.
- `standalone/qnap.yaml` is for Container Station. It packs the same source and license into a single command to avoid multiline editor issues. Its startup script checks the archive digest and unpacks the files into memory. It publishes port 18080 on all host interfaces. Restrict access to a trusted network before deployment. Set the optional manager values directly in the YAML if needed.

In Container Station, use Applications → Create for a first install, enter a lowercase application name such as `madar-ddns`, paste the QNAP file, then Validate and Create. Open the NAS address on port 18080. For an upgrade, edit the existing application and preserve its data volume.

## Data and upgrades

Keep the same Compose project name. The named volume `madar_data` holds the database and encryption key. Stop the service and back up the whole volume together before upgrades. Deleting the volume loses settings, account access and credentials. Avoid `docker compose down -v` when keeping data.

## Development

Edit `src/server.cjs` for the API and background jobs. The browser uses `src/index.html`, `src/app.js` and `src/app.css`. Each `src/messages.json` entry contains English, Arabic and French strings in that order. Run `node --test` and `node build.mjs` before publishing. Regenerate both standalone files after editing the source.

## License

Copyright © 2026 Madar DDNS Contributors. Distributed under the [GNU General Public License, version 3 only](LICENSE), without warranty. This independent project is unaffiliated with Cloudflare, QNAP, Telegram or Nginx Proxy Manager.
