# Security Policy

## Supported Versions

Security fixes are applied to the latest release on the `main` branch.

| Version | Supported |
|---|---|
| Latest release (`main`) | Yes |
| Older releases | No |

---

## Reporting a Vulnerability (Private)

**Please do not report security vulnerabilities through public GitHub issues, pull requests, or discussions.**

Report vulnerabilities privately using **GitHub Private Vulnerability Reporting**:

- Open a private security advisory at:
  `https://github.com/viettpt357/tpt-browser/security/advisories/new`

Please include:
1. A clear description of the vulnerability and its security impact.
2. Step-by-step reproduction instructions or a minimal proof of concept.
3. The affected commit hash or release version and your Windows / WebView2 version.

### Response Timeline
- **Acknowledgement:** Within 72 hours.
- **Triage & status update:** Within 7 days.
- **Coordinated disclosure:** After a fix is released, credit will be given unless you prefer to remain anonymous.

---

## Security Scope Notes

- **In scope:** Localhost proxy authentication bypasses, DNS rebinding / local-network blocking bypasses, updater signature/integrity bypasses, external protocol handler abuse, DLL planting, credential vault (`DPAPI`) leaks, adblock/scriptlet privilege escalation, and IPC boundary violations.
- **Out of scope:** Vulnerabilities in Microsoft Edge WebView2 itself (report to [MSRC](https://msrc.microsoft.com/)), third-party public community proxies (see [README.md](README.md#proxy--vpn-notice)), and attacks requiring an already-compromised local administrator account.
