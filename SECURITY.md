# Security policy

Network Monitor is a security tool, so security problems in it matter. Thank you for reporting them responsibly.

## Supported versions

| Version | Supported |
|---|---|
| 1.0.x | Yes |
| Older | No |

## Reporting a vulnerability

**Please don't open a public issue for a security problem.**

Report it privately through GitHub instead: on the repository's **Security** tab, choose **Report a vulnerability**. You can also use [this link](https://github.com/fredfeldman/NetworkMonitor/security/advisories/new).

It helps to include:

- what the problem is and what an attacker could do with it
- the steps to reproduce it, and the version and platform (Windows or Raspberry Pi)
- any ideas you have for a fix

You should get a reply within a week. Once the problem is confirmed, a fix is prepared and released, and you're credited in the release notes unless you'd rather not be.

## What's in scope

- The dashboard: its login, sessions, HTTPS, and protection against cross-site requests and DNS rebinding
- How the router login is stored and sent
- The Raspberry Pi installer and its services
- Anything that lets someone on your network, or on the internet, read or change Network Monitor's data or run code

Alerts that are missed or wrong are worth reporting too, but as ordinary issues.
