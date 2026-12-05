# Code signing

Watchtower builds are **unsigned** right now. That is why:

- **Windows** shows "Windows protected your PC" (SmartScreen) the first time. Users click **More info → Run anyway**.
- **macOS** says the app "can't be opened" or is from an unidentified developer. Users right-click the app, choose **Open**, then click **Open** again. On newer macOS they may need **System Settings → Privacy & Security → Open Anyway**.

Signing removes these warnings. The build is already set up for it: add the secrets below to the GitHub repository and the next release is signed on its own. No code changes are needed.

Add a secret with the `gh` CLI, or on GitHub under **Settings → Secrets and variables → Actions → New repository secret**:

```
gh secret set NAME -R darkwinterr/watchtower
```

## Windows

You need a code-signing certificate as a `.pfx` file from a certificate authority (for example Sectigo, DigiCert or SSL.com). Expect about $200–400 a year. An EV certificate builds SmartScreen trust straight away; a standard (OV) one gains it over time as people download the app.

| Secret | Value |
|---|---|
| `WIN_CERT_PFX` | The `.pfx` file as base64. In PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("cert.pfx")) \| Set-Clipboard` |
| `WIN_CERT_PASSWORD` | The `.pfx` password |

`build.ps1` signs `Watchtower.exe` before it is packed into the installer and the portable zip, then signs `Watchtower-Setup.exe`. Both get a SHA-256 signature and a timestamp.

Many newer certificates come only on a hardware token or as a cloud service (such as Azure Trusted Signing, about $10 a month) and can't be exported as a `.pfx`. In that case, replace the `Sign-File` function in `build.ps1` with that provider's signing command.

## macOS

You need an Apple Developer Program membership ($99 a year).

1. In Xcode or on developer.apple.com, create a **Developer ID Application** certificate.
2. In Keychain Access, export it together with its private key as a `.p12` file, and set a password.
3. Create an app-specific password for your Apple ID at appleid.apple.com (Sign-In and Security → App-Specific Passwords).

| Secret | Value |
|---|---|
| `MAC_CERT_P12` | The `.p12` file as base64: `base64 -i cert.p12 \| pbcopy` |
| `MAC_CERT_PASSWORD` | The `.p12` password |
| `APPLE_ID` | Your Apple ID email (for notarization) |
| `APPLE_APP_PASSWORD` | The app-specific password |
| `APPLE_TEAM_ID` | Your 10-character Team ID (developer.apple.com → Membership) |

With the first two set, `scripts/build-mac.sh` signs with your Developer ID and the hardened runtime (`scripts/entitlements.mac.plist`). With all five set, it also notarizes the DMG with Apple and staples the result, so Gatekeeper opens it without any warning.

## Checking a signed build

- Windows: right-click `Watchtower-Setup.exe` → Properties → Digital Signatures.
- macOS: `codesign -dv --verbose=4 /Applications/Watchtower.app` and `spctl -a -vv /Applications/Watchtower.app` (should say "accepted, source=Notarized Developer ID").
