# Security

Keep Madar behind a firewall or private VPN. The first person to reach an uninitialized dashboard can set its password. Establish the administrator account before sharing network access. Use TLS and a strong, unique password.

- Prefer a Cloudflare API token restricted to the required zones. Rotate any credential pasted into a chat, commit or public issue.
- The local database stores encrypted service credentials. Its master key lives on the same volume. Anyone with the volume can recover those secrets. Protect backups accordingly.
- Automatic address discovery contacts ipify or icanhazip. DNS synchronization contacts Cloudflare. HTTP and TLS checks contact configured domains. Enabled Telegram alerts can disclose domain names, monitoring results and addresses to the selected chat.
- The optional Nginx Proxy Manager integration forwards the login to the configured manager. HTTP sends credentials without transport encryption. Use HTTPS for both the dashboard and the manager.
- A restricted parent handles ICMP diagnostics with NET_RAW. The web worker runs as UID 1000 in the container. Do not run the container in privileged mode.

Report vulnerabilities privately to the repository maintainers. Use GitHub private vulnerability reporting if available. Never include passwords, tokens, session cookies, private keys or live database files in reports.
