# AutopilotDoctor

[![Release](https://img.shields.io/github/v/release/autopilotdoctor/AutopilotDoctor?style=flat-square&color=0078D4)](https://github.com/autopilotdoctor/AutopilotDoctor/releases/latest)
[![VirusTotal](https://img.shields.io/badge/VirusTotal-0%2F65%20Clean-brightgreen?style=flat-square)](https://www.virustotal.com/gui/file/d1b8240933483e16aed87f3f244a1c052e896bf2cd35534645fae46d9f4a2eb2)
[![Package Size](https://img.shields.io/badge/package-33%20KB%20portable-success?style=flat-square)](https://github.com/autopilotdoctor/AutopilotDoctor/releases/latest)
[![Telemetry](https://img.shields.io/badge/telemetry-zero-brightgreen?style=flat-square)](#privacy--security)
[![Compatibility](https://img.shields.io/badge/OOBE-Shift%2BF10%20Ready-0078D4?style=flat-square)](#quick-start)

**10-second Windows Autopilot, Entra ID, and Intune MDM pre-flight & failure diagnostics — in a 33 KB portable, fully auditable package.**

Stop digging through `MDMDiagnosticsTool` cabs, Event Viewer XMLs, and `dsregcmd` outputs during OOBE. Launch AutopilotDoctor to audit device readiness, spot TLS/SSL inspection blockers, verify TPM/BitLocker/SCEP posture, and generate a clean, shareable HTML report with one-click PII redaction.

🌐 **[Official Website](https://autopilotdoctor.github.io/AutopilotDoctor/)** | ⬇️ **[Download v1.3.0 (Free)](https://github.com/autopilotdoctor/AutopilotDoctor/releases/latest)** | ⚡ **[Get Pro / MSP License](https://autopilotdoctor.gumroad.com/l/qtryi)**

---

![AutopilotDoctor HTML Diagnostic Report](a1.png)

## Why AutopilotDoctor?

* **Zero Dependencies & Fully Auditable:** Lightweight 33 KB portable ZIP (native Windows PowerShell 5.1 + WPF GUI). No unsigned `.exe` wrappers, **0/65 on VirusTotal**, and works directly inside **OOBE (`Shift+F10`)**.
* **Built for Sharing & Escalation:** Generates a standalone, Dark/Light mode HTML report. Redact **Tenant IDs, UPNs, and Hostnames** in one click before attaching to Microsoft Support tickets, Reddit, or internal docs.
* **Zero Telemetry:** Runs 100% locally. No external beacons, no analytics, no data leaves the endpoint.

## Diagnostic Coverage (~10 Seconds)

* **Autopilot & Enrollment:** Autopilot profile presence, ZTDID/Hardware Hash readiness, ESP status, and MDM enrollment state.
* **Identity & Auth:** Entra ID Join / Hybrid Join state, PRT (Primary Refresh Token) health, NGC/WHfB readiness.
* **Hardware & Security:** TPM 2.0 attestation readiness, Secure Boot, and BitLocker encryption posture.
* **Intune MDM & IME:** Intune Management Extension service health, sync state, and policy/app delivery checks.
* **Network & PKI:** TLS/SSL inspection (MITM proxy) detection on Microsoft endpoints, plus SCEP / PKCS / 802.1X certificate chain checks.

## Quick Start

### Standard Windows Session
1. Download **`AutopilotDoctor-v1.3.0-Portable.zip`** from the [Latest Release](https://github.com/autopilotdoctor/AutopilotDoctor/releases/latest) and extract it.
2. Double-click **`Start-AutopilotDoctor.cmd`** (automatically prompts for Administrator elevation).
3. Click **Run Full Diagnostic Scan** and export your HTML report (check **Anonymize** before sharing).

### Inside Windows OOBE (`Shift+F10`)
1. Extract the ZIP folder onto a USB drive (e.g., `D:\AutopilotDoctor\`).
2. During OOBE, press `Shift + F10` to open Command Prompt.
3. Run `D:\AutopilotDoctor\Start-AutopilotDoctor.cmd`.

## Editions: Free vs. Pro

The core diagnostic engine and anonymized HTML reporting are **free forever**. Pro unlocks remediation automation and offline engineering workflows for busy SysAdmins and MSPs.

| Feature | Free Edition | Pro SysAdmin ($39) | MSP & Team Pack ($149) |
| :--- | :---: | :---: | :---: |
| Full Autopilot, Entra ID, TPM, Intune, TLS & PKI Scan | ✅ | ✅ | ✅ |
| Single-File Dark/Light HTML Report | ✅ | ✅ | ✅ |
| 1-Click Tenant / UPN / Hostname Anonymization | ✅ | ✅ | ✅ |
| Copy-Paste CLI Remediation Commands | — | ✅ | ✅ |
| Hex Error Root-Cause Analysis | — | ✅ | ✅ |
| Raw `.json` Export for Automation / SIEM | — | ✅ | ✅ |
| 30-Day Offline OOBE License Cache | — | ✅ | ✅ |
| Seat Count | Unlimited | **3 Seats** | **15 Seats** |

👉 **[Upgrade to Pro or MSP Pack on Gumroad](https://autopilotdoctor.gumroad.com/l/qtryi)**

## Privacy & Security

* **Local Execution & Clean Verification:** All diagnostic queries run locally against Windows WMI/CIM, Registry, Certificate Store, and standard Microsoft connectivity endpoints. Verified **0/65 Clean on [VirusTotal](https://www.virustotal.com/gui/file/d1b8240933483e16aed87f3f244a1c052e896bf2cd35534645fae46d9f4a2eb2)**.
* **License Verification:** Free Edition makes zero license calls. Pro activation verifies your Gumroad key once and caches validation offline for 30 days so you can troubleshoot air-gapped or broken OOBE networks.

## Feedback & Roadmap (v1.4)

Found an edge case with a specific proxy, SCEP/NDES setup, or Autopilot error code? [Open an Issue](https://github.com/autopilotdoctor/AutopilotDoctor/issues) with an anonymized report snippet and it will be prioritized for v1.4.
