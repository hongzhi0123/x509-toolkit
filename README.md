# X.509 Certificate Toolkit

A VS Code extension for viewing, analyzing, and creating X.509 certificates with a rich Svelte-powered webview UI.

![Certificate Viewer](images/cert_viewer.png)

## Features

### Custom Editors (Default)

Supported certificate, CSR, key, CRL, P12/PFX, and JKS files now open directly in X.509 Toolkit custom editors by default.

- **Enabled by default**: `x509toolkit.useCustomEditor.enabled = true`
- **Disable custom editors**: set `x509toolkit.useCustomEditor.enabled` to `false` in User or Workspace settings
- When disabled, files fall back to the legacy command-based open flow

### Viewing Certificates

Open certificates in several ways:

- **From editor selection** — Select any PEM-encoded certificate text in an open file, then right-click → *X.509 Toolkit: Show Certificate from Selection* or use the Command Palette. Works in any file type.
- **Open a certificate file** — Load a PEM, DER, PKCS#7, or PKCS#12/PFX file from disk via the Command Palette.
- **Open a P12/PFX file** — Dedicated command for PKCS#12 keystores. A password prompt appears for encrypted files; leave it empty if the file has no password.
- **Open a JKS file** — Inspect Java KeyStore files through the same certificate viewer. Trusted-certificate entries and private-key entries are shown by alias, with private-key certificate chains preserved in order.

### Java KeyStore Support

JKS files (`.jks`) are read-only. The extension supports X.509 trusted-certificate entries and private-key entries, including their certificate chains. Opening a JKS prompts for the keystore password through the webview passphrase dialog; cancellation and incorrect passwords are reported in the viewer.

Format detection is content-aware. If a file named `.jks` is actually PKCS#12, the extension falls back to the existing PKCS#12 parser. JCEKS secret-key entries and keystore editing, creation, alias management, and secret-key export are not supported.

### Certificate Details

Each certificate is presented in collapsible sections:

- **Subject & Issuer** — Common Name, Organization, Org. Unit, Country, State, Locality, Email, Domain Component, User ID.
- **Validity** — Not Before / Not After dates with a live status indicator: *Valid*, *Expiring soon* (≤ 30 days), or *Expired*.
- **Public Key** — Algorithm (RSA, EC, Ed25519, …), key size or named curve, and the full SPKI in hex.
- **Signature** — Algorithm name and raw signature hex.
- **Extensions** — Every X.509 extension is listed with its OID, human-readable name, criticality flag, decoded value, and raw hex. Decoded values include SAN, Key Usage, Extended Key Usage, Basic Constraints, SKI, AKI, CDP, AIA, OCSP, and more. Qualified certificate statements (ETSI EN 319 412-5 / eIDAS) are fully decoded, including QC type (eSign, eSeal, Web), SSCD/QSCD indication, transaction limits, PSD2 payment service provider roles, and applicable legislation.
- **Fingerprints** — SHA-1 and SHA-256, displayed as colon-separated hex.
- **DER hex dump** — Full raw encoding of the certificate.

Every field and hex value has a **copy to clipboard** button.

### Certificate Chains

When a PEM file contains multiple certificates, a tab bar appears at the top so you can navigate between them. Each tab is labelled with the certificate's Common Name and badged as **EE** (end-entity) or **CA**.

### Fetch CA Issuer

When a certificate's Authority Information Access extension contains a CA Issuers URL, a **Load** button appears next to the URL. Clicking it downloads the issuer certificate and adds it as an extra tab in the chain view.

### Private Key Import

You can supply a private key for any certificate in the viewer. The key is loaded from a PEM or DER file (passphrase-protected keys are supported via a prompt) and matched against the certificate's public key.

### Export & Bundle

- **Export as PEM** — Save the certificate (or any cert in a chain) as a `.pem` file.
- **Create P12** — Bundle a certificate, its chain, and an optional private key into a new PKCS#12 file, protected by a password of your choice.

### Create Certificate

The **Create Certificate** command opens a dedicated form to generate a new key pair and signed certificate or a CSR:

- **Subject fields** — CN, O, OU, C, ST, L, Email.
- **Subject Alternative Names** — DNS names and IP addresses (one per line).
- **Key algorithm** — RSA-2048, RSA-4096, EC P-256, EC P-384, or EC P-521.
- **Validity period** — Configurable number of days (not used in CSR mode).
- **CA certificate** — Optionally mark the certificate as a CA and set the path-length constraint.
- **Key Usage** — Digital Signature, Key Encipherment, Data Encipherment, Key Cert Sign, CRL Sign; defaults adjust automatically when CA mode or an EC key is selected.
- **Extended Key Usage** — Server Authentication, Client Authentication, Code Signing, Email Protection.
- **Signing mode** — *Self-signed*, *CA-signed*, or *CSR*. For CA-signed certificates, select a CA certificate and its private key from disk (passphrase-protected keys are supported).
- **P12 output** — For self-signed and CA-signed modes, the generated key pair and certificate are saved as a PKCS#12 file with an optional password. The file is then opened immediately in the certificate viewer.

### Create a CSR (Certificate Signing Request)

Choose **CSR** as the signing mode in the Create Certificate form to generate a key pair and a PKCS#10 CSR instead of a complete certificate:

- Fill in the subject fields, SANs, key algorithm, key usage, and EKU as usual.
- Optionally set a password to encrypt the private key PEM file.
- After generation, a results screen shows the CSR PEM and lets you:
  - **Copy** the PEM to the clipboard.
  - **Save CSR (.csr)** — write the PEM to disk.
  - **Save Private Key (.key)** — save the private key while it is still in memory.
- The CSR is also sent to the certificate viewer panel (see *View CSR* below).

> **Important:** The private key is held in memory only for the duration of the session. Save it before closing the panel or opening another file.

### View CSR

When a CSR is loaded (either generated via *Create Certificate* or opened from a `.csr` / `.req` file), the viewer panel shows a dedicated CSR view:

- A yellow **CSR** badge and subtitle ("not yet signed") distinguish it from a regular certificate.
- **Subject** — all DN fields from the CSR.
- **Public Key** — algorithm, key size or named curve, and signature algorithm.
- **Requested Extensions** — any extensions embedded in the CSR (e.g. SAN, Key Usage, EKU).
- **Raw PEM** — copy to clipboard or save as a `.csr` file.
- **Private Key** — if the CSR was just generated, the private key is shown here with a *Save Private Key…* button and a warning that it will be lost when the panel is closed.

### Sign a CSR

From the CSR viewer, click **✍ Sign this CSR…** to issue a certificate from the CSR using a local CA:

1. Select the CA certificate file (PEM or DER).
2. Select the CA private key file (PEM; passphrase-protected keys are supported).
3. Optionally select the requester's private key file (needed to bundle the issued cert into a P12).
4. Enter the certificate validity in days.
5. Enter a P12 password (leave empty for no encryption).

The signed certificate and private key are saved as a PKCS#12 file, which is then opened immediately in the certificate viewer.

### UI

- Collapsible section cards keep the view uncluttered.
- Long hex values are truncated with a **Show all** toggle.
- Fully integrated with the active VS Code theme — light and dark modes are supported via CSS variables.

## Commands

| Command | Description |
|---|---|
| `X.509 Toolkit: Show X.509 from Selection` | Parse PEM from the active editor's selected text |
| `X.509 Toolkit: Open X.509 File` | Open a PEM, DER, P7B, P12, PFX, JKS, CSR, key, or CRL file from disk |
| `X.509 Toolkit: Create Certificate` | Open the certificate generation form |
| `X.509 Toolkit: Inspect TLS Server Certificate` | Inspect and display a live TLS server certificate chain |
| `X.509 Toolkit: Convert Certificate Format` | Open the conversion hub |
| `X.509 Toolkit: Generate Key Pair` | Open key generation panel |

The **Show Certificate from Selection** command is also available in the editor **right-click context menu** whenever text is selected.

## Supported Formats

| Format | Extensions | Notes |
|---|---|---|
| PEM | `.pem`, `.crt`, `.cer` | Single certificate or full chain |
| DER (binary) | `.der`, `.cer` | Single certificate |
| PKCS#7 | `.p7b`, `.p7c` | Certificate bundle |
| PKCS#12 / PFX | `.p12`, `.pfx` | Keystore; supports password-protected files |
| Java KeyStore | `.jks` | Read-only X.509 trusted and private-key entries; aliases and chains are preserved |
| PKCS#10 CSR | `.csr`, `.req` | Certificate Signing Request (PEM or DER) |
| Private/Public key | `.key`, `.pk8`, `.p8`, `.pub` | Key viewer, key details, export support |
| CRL | `.crl` | Certificate revocation list viewer |
| Editor selection | — | PEM text selected in any open file |

## Tech Stack

- **Extension host**: TypeScript compiled with webpack
- **Certificate parsing**: [`@peculiar/x509`](https://github.com/PeculiarVentures/x509) + [`@peculiar/webcrypto`](https://github.com/PeculiarVentures/webcrypto)
- **P12 parsing & generation**: [`node-forge`](https://github.com/digitalbazaar/forge)
- **JKS parsing**: [`jks-js`](https://www.npmjs.com/package/jks-js)
- **Webview UI**: [Svelte 4](https://svelte.dev/) + [Vite](https://vitejs.dev/)

## Development

```bash
# First-time setup: install all dependencies and do a full build
cd ./x509-toolkit
npm install
npm run build

# Watch mode for iterative development (run in separate terminals):
npm run watch:ext        # webpack watch – rebuilds extension on src/ changes
npm run watch:webview    # vite dev build – rebuilds webview on webview-ui/src/ changes
```

Press **F5** in VS Code (with this folder open) to launch the Extension Development Host.

## Testing

Run the package-level test suites:

```bash
# Unit and integration tests (existing suite)
npm test -w packages/extension

# Workflow E2E tests (new local suite)
npm run test:e2e -w packages/extension
```

From the repository root you can also run:

```bash
npm run test:e2e
```

Current E2E coverage focuses on command-to-webview workflow behavior, including encrypted P12 open with passphrase round-trip and error handling.

```bash
# True UI-driven E2E (Playwright + Electron)
npm run test:e2e:ui -w packages/extension
```

The UI-driven suite launches a real VS Code window and performs user-like keyboard and click interactions (e.g., Command Palette command execution and webview form input/click flows).
