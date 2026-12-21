# VulnMart v1.1.3

**An Intentionally Vulnerable Web Application for Web Pentesting Training**

VulnMart is a realistic e-commerce platform built specifically for web application security training. It covers a vast range of web vulnerabilities across multiple difficulty levels.

---

## Test Accounts

| Username | Password | Role |
|---|---|---|
| admin | admin123 | Administrator |
| john_doe | password123 | User |
| alice_smith | password123 | User |
| bob_jones | password123 | User |

---

## Setup

```bash
docker compose up --build
```

Access at: `http://localhost:8080`

Admin panel: `http://localhost:8080/admin/`

Training aids (hint banners and the query log) are **off by default** for a clean, realistic site. Turn them on in **Admin → Training Settings** (`/admin/settings.php`).

---

## Updating

```bash
git fetch --tags && git checkout v1.1.3   # specific version (or: git pull for latest)
docker compose up --build
```

Missing training-setting rows (added in later versions) are created automatically on first page load, so existing databases keep their users, orders, and difficulty selections. Only reset the database when the schema itself changes:

```bash
docker compose down -v && docker compose up --build   # wipes lab data
```

Check the running version at `http://localhost:8080/version.php` or in the page footer.

---

## Difficulty Control

Each vulnerability is individually configurable in **Admin → Training Settings** (`/admin/settings.php`). Pages expose only the levels they actually implement.

- **Low** — Fully vulnerable
- **Medium** — Partial mitigation (where applicable)
- **Hard** — Secured

---

## Shipment Tracking Command-Injection Lab

The public tracker at `http://localhost:8080/track.php` is reachable without signing in. It uses fictional shipment records, and its Low / Medium / Hard behavior is controlled from the **Training Settings** page.

The vulnerable Low and partially filtered Medium lookups run in a separate worker container with no network, no database credentials, and no host mounts. Hard validates the tracking-code format and performs a direct fixture lookup. Container isolation is the security boundary for the intentionally vulnerable path.

For a local Commix demonstration, start the stack and run:

```bash
docker compose up -d --build
commix -u "http://127.0.0.1:8080/track.php?tracking=VM-DEMO-1001" --os-cmd="whoami" --batch
```

---

## For Educational Use Only

This application is intentionally vulnerable. Never deploy on a public network.

A self-contained lab for practicing and teaching web application penetration testing. Developed by TechSky - Security Research Team.
