<p align="center"><img src="docs/img/icon.png" width="128" alt="Watchtower"></p>

<h1 align="center">Watchtower</h1>

<p align="center"><b>Find spyware, hidden startup tricks and whatever is slowing your computer down, and see exactly how to fix it.</b><br>
A free glass-style security and speed scanner for <b>Windows</b> and <b>macOS</b>.</p>

<p align="center">
  <a href="https://github.com/darkwinterr/watchtower/releases/latest/download/Watchtower-Setup.exe"><b>⬇ Download for Windows</b></a> ·
  <a href="https://github.com/darkwinterr/watchtower/releases/latest/download/Watchtower-mac.dmg"><b>⬇ Download for macOS</b></a> ·
  <a href="https://darkwinterr.github.io/watchtower/">Website</a>
</p>

![Dashboard](docs/img/dashboard.png)

## Downloads

| Platform | Download | Notes |
|---|---|---|
| 🪟 **Windows 10 / 11** (64-bit) | [Watchtower-Setup.exe](https://github.com/darkwinterr/watchtower/releases/latest/download/Watchtower-Setup.exe) | Installs to `C:\Program Files\Watchtower` |
| 🧳 **Windows portable** (no install, for USB sticks) | [Watchtower-portable.zip](https://github.com/darkwinterr/watchtower/releases/latest/download/Watchtower-portable.zip) | Unzip and run `Watchtower.exe` |
| 🍎 **macOS 12 or newer** (Apple silicon and Intel) | [Watchtower-mac.dmg](https://github.com/darkwinterr/watchtower/releases/latest/download/Watchtower-mac.dmg) | One universal app |
| 🤖 **Android** | Coming soon | |
| 📱 **iPhone** | Coming soon | |

All versions are on the [Releases](https://github.com/darkwinterr/watchtower/releases) page.

## Mac security vs Windows security

Both systems come with good protection built in, but it works differently, and neither one shows you the whole picture.

| | Windows 10 / 11 | macOS |
|---|---|---|
| **Built-in antivirus** | **Microsoft Defender**: real-time scanning, manual quick/full/offline scans, and a history you can look at | **XProtect**: runs silently in the background. There's no scan button and no list of what it checked |
| **Blocking unknown apps** | **SmartScreen** warns about new, unsigned downloads (Windows 11 can also use Smart App Control) | **Gatekeeper** only opens apps that are signed and notarized by Apple unless you allow them |
| **Protecting the system itself** | **UAC** asks before changes that need admin rights. Memory integrity and Secure Boot protect the core of Windows | **System Integrity Protection** and a sealed, signed system volume stop even admin accounts from changing system files |
| **Camera, mic and privacy** | Privacy settings per app, plus a record of which apps used the camera, mic and location | Apps must ask first for the camera, mic, screen recording and your files. The history is kept private |
| **Firewall** | On by default | Off by default |
| **Disk encryption** | BitLocker (Pro) or Device Encryption (many Home PCs) | FileVault |
| **Where most attacks come from** | Windows is the biggest target: malware, fake downloads, hidden startup items, remote-access tools, and "paste this command" (ClickFix) tricks | Fewer viruses, but a growing number of password and crypto-wallet stealers, fake app installers, adware, and the same "paste this into Terminal" tricks |

**What Windows and Mac protection have in common:** Microsoft Defender and XProtect are both good at stopping *known* malware. But neither one clearly shows you what starts with your computer, which browser extensions can read every site, who has remote access, whether someone set up spyware on purpose, or what's slowing everything down. And both still let you run something harmful if a website tricks you into it.

**Watchtower shows you all of this**, and gives you a button to fix each one.

## What Watchtower adds on top

Watchtower doesn't replace Defender or XProtect. It works next to them and shows you everything they don't, in plain language, with a button to fix each thing:

| | On Windows | On Mac |
|---|---|---|
| **Finds hidden startup items** | Run keys, Startup folder, scheduled tasks (including hidden ones), services, drivers, WMI tricks | Launch agents, launch daemons, login items, kernel and system extensions |
| **Checks your built-in protection** | Defender, real-time protection, tamper protection, firewall, Defender exclusions | Gatekeeper, SIP, FileVault, firewall, XProtect |
| **Double-checks suspicious files** | Asks Microsoft Defender to scan just the flagged files, or a VirusTotal hash lookup | VirusTotal hash lookup and code-signature checks |
| **Catches hijacked settings** | IFEO, Winlogon, AppInit, proxy and DNS changes, added root certificates | Configuration profiles, proxy and DNS changes, added root certificates |
| **Spots spying** | Stalkerware, remote-control apps, other admin accounts, camera and mic use, extensions that can read every site | The same checks, using the Mac's own settings |
| **Stops pasted-command attacks** | Reads the Run box and PowerShell history | Reads the Terminal (shell) history |
| **Blocks ads and scam sites everywhere** | One switch for every browser and app | One switch for every browser and app |
| **Speeds things up** | Live CPU, memory, disk, GPU and network, heaviest apps, junk cleaning, startup load | Live CPU, memory, disk and network, heaviest apps, startup load |

Every fix can be undone from **More › Quarantine**, and a scan never changes anything on its own.

## What it checks

### 🛡️ Ad blocker for the whole computer

Open the **Ad blocker** tab and click **Turn on**. Watchtower then blocks ads, trackers, malware, phishing and scam sites for **every browser and every app at once**: Chrome, Edge, Firefox, Safari, Discord, Spotify, game launchers and Windows itself.

| | Watchtower | Browser ad-block extension |
|---|:---:|:---:|
| Every browser at once | ✅ | one browser |
| Apps and games | ✅ | ❌ |
| Malware, phishing and scam sites | ✅ | some |
| Spyware calling home | ✅ | ❌ |
| Encrypted DNS (your provider can't see which sites you visit) | ✅ | ❌ |
| Slows pages or the browser down | ❌ | can |
| Live list with one-click **Allow** for a broken site | ✅ | some |
| YouTube video ads and leftover empty boxes | ❌ | ✅ |

They work well together: keep uBlock Origin in your browser for YouTube and let Watchtower handle everything else.

- **What to block:** ads and trackers (**Strict**, or **Balanced** if links in ads or marketing emails don't open), malware/phishing/scams, plus optional Windows and Apple telemetry, gambling and adult sites.
- **Fix a broken site in one click:** the **Live** list shows every blocked request as it happens, with an **Allow** button.
- **Pause** for 5 minutes or an hour, and keep your own **Always allow** and **Always block** lists.
- **How it works:** a small DNS filter runs in the background on this computer (at `127.0.0.1`). Lookups that aren't blocked go over encrypted DNS to Quad9, Cloudflare, Mullvad or Google (your choice). Block lists are [HaGeZi's DNS blocklists](https://github.com/hagezi/dns-blocklists), updated daily. Firefox's and iCloud Private Relay's own DNS is switched off automatically so nothing slips past. **Turn off** puts your original DNS settings back exactly, and so does uninstalling.
- **Limits:** it can't remove ads served from the same server as the content (YouTube), and a VPN may use its own DNS and skip it while connected. It needs the installed version (not the portable zip); on Mac, keep Watchtower in Applications.

![Ad blocker](docs/img/adblock.png)

### ✨ Things most antivirus apps don't show you

- **Pasted-command attacks ("ClickFix").** Fake "verify you're human" pages trick people into pasting a command into Win+R, PowerShell or Terminal. Watchtower reads your Run box and shell history and flags hidden, encoded or download-and-run commands. Well-known installers like Homebrew and Scoop are left alone.
- **Account stealers.** It checks whether **Discord** was modified to steal your login token, and finds scripts that grab **Discord, Roblox, Steam**, browser or crypto-wallet logins and send them to a webhook or Telegram bot. Client mods you installed on purpose, like BetterDiscord or Vencord, are recognised.
- **Exposed secrets.** It finds password lists, 2FA backup codes, wallet recovery phrases and private keys sitting in your Desktop, Documents or Downloads. It only looks at **file names** and never opens the files.
- **Changes timeline.** Every scan is compared with the last one. **More › Changes** shows new startup items, extensions, accounts, certificates and apps. You get an alert when a browser extension quietly gains new access after an update, or when a new admin account or root certificate appears.

- **Am I being watched?** One page checks every sign of stalkerware and remote spying: known spy apps, remote-control apps, remote access, other admins, camera and mic use, account stealers, traffic interception, and extensions that can read every site. It comes with safety tips for people in abusive situations.
- **Share a private report.** Save an HTML report with your names, computer name, home folders, emails and IP addresses removed, so you can ask someone for help safely.
- **Help a friend.** The portable version runs from a USB stick without installing anything.
- **Try without it for one restart.** Not sure whether a startup item is needed? Turn it off as a test. After your next restart, Watchtower asks whether everything still worked and puts it back with one click if not.
- **Scheduled scans that stay quiet.** Daily or weekly background scans only alert you when something *new* turns up, not about things you've already seen.

![Changes](docs/img/changes.png)

![Am I being watched?](docs/img/watched.png)

### Everything else

- **Threats:** unsigned programs in odd places, remote-access tools, spyware and stalkerware names, hidden scheduled tasks, encoded PowerShell, and files dropped in the last 30 days.
- **Startup:** everything that starts by itself. On Windows that means Run keys, the Startup folder, scheduled tasks, services and drivers. On Mac it means launch agents, launch daemons, and kernel and system extensions.
- **Hijacks:** browser and system settings that malware likes to change: IFEO, Winlogon, AppInit, WMI persistence, proxy and DNS, configuration profiles and trusted root certificates.
- **Browser extensions** for Chrome, Edge, Brave, Opera, Vivaldi, Arc and Firefox, with what each one is allowed to do.
- **Network:** live connections per app, listening ports, firewall rules and remote-access settings.
- **Privacy:** which apps used your camera, microphone and location (Windows), with shortcuts to the right settings on Mac.
- **Speed:** live CPU, memory, disk, GPU and network graphs, the heaviest apps, junk files you can clean, and startup load.
- **Protection:** Microsoft Defender, the firewall and tamper protection on Windows. Gatekeeper, SIP, FileVault, the firewall and XProtect on Mac.

A scan **only looks**. Nothing changes until you press a button, and almost every fix can be undone.

---

## Install

### 🪟 Windows

1. Download **Watchtower-Setup.exe**.
2. Open it. Windows asks *"Do you want to allow this app to make changes?"*. Click **Yes**. Watchtower needs administrator rights to read services, drivers and other users' startup items.
3. If **SmartScreen** says *"Windows protected your PC"*, click **More info**, then **Run anyway**. This appears because the app is new and not code-signed yet.
4. Choose whether you want a desktop shortcut, then click **Install**.

<p align="center"><img src="docs/img/setup-welcome.png" width="31%"> <img src="docs/img/setup-work.png" width="31%"> <img src="docs/img/setup-done.png" width="31%"></p>

To **update**, run the newer Setup. Your scan history and settings are kept.
To **uninstall**, go to **Settings › Apps › Installed apps › Watchtower › Uninstall**. You can choose to keep or delete your scan history.

### 🍎 macOS

1. Download **Watchtower-mac.dmg** and open it.
2. Drag **Watchtower** into the **Applications** folder.
3. The first time you open it, macOS says it *"cannot verify"* the app, because it is not notarized by Apple yet. To open it:
   - **macOS 15 Sequoia and newer:** try to open it once and click **Done**. Then go to **System Settings › Privacy & Security**, scroll down, and click **Open Anyway** next to Watchtower. Confirm with your password.
   - **macOS 12 to 14:** right-click (or Control-click) Watchtower in Applications, choose **Open**, then click **Open**.
4. If macOS says the app *"is damaged"*, the download was quarantined. Run this once in Terminal, then open it again:
   ```bash
   xattr -cr /Applications/Watchtower.app
   ```

Fixes that change system files, such as turning off a launch daemon, ask for your Mac password when you use them.

---

## How to use it

### 1. Run your first scan
Open Watchtower and click **Scan now**. A scan takes about 1 to 3 minutes and does not change anything.

### 2. Read the Dashboard
- **Security score** and **Speed score** out of 100. Click **See details** to see what lowered them.
- **Protection** shows whether your built-in antivirus and firewall are on.
- **Needs your attention** lists the most important findings first.
- **Live** shows CPU, memory, disk, GPU and network use, updated every second.

### 3. Check Threats
![Threats](docs/img/threats.png)

Each finding has a color:

| Color | Meaning |
|---|---|
| 🔴 **Threat / High** | Looks like malware or a serious risk. Deal with it now. |
| 🟠 **Medium** | Worth a look. Often fine if you installed it yourself. |
| 🔵 **Low / Info** | Usually harmless. Shown so nothing is hidden from you. |

Click a finding to see **why** it was flagged and **where it lives**. Then use the buttons:

| Button | What it does |
|---|---|
| **Show in folder** | Opens the folder with the file selected. |
| **VirusTotal** | Looks up the file's hash on VirusTotal. Only the hash is sent, never the file. |
| **Check with Defender** (Windows) | Scans just that file with Microsoft Defender. |
| **End process** | Stops it right now. |
| **Quarantine** | Moves the file into a locked folder. You can restore it from **More › Quarantine**. |
| **Disable startup** | Stops it starting with your computer. Undo it from **More › Quarantine**. |
| **I trust this** | Hides the finding from future scans. You can see trusted items in **More › Settings**. |

> 💡 Not sure about something? Search its name, check it on VirusTotal, and use **Disable startup** rather than deleting it. Disabling can always be undone.

#### Which button should I use?

| If you want to… | Use | What happens |
|---|---|---|
| Stop something right now, just this once | **End process** | It closes, but the file stays. It can start again next time you restart. |
| Get rid of something you think is malware | **Quarantine** | Watchtower ends it if it's running and moves the file into a locked folder where it can't run. You can still restore it. |
| Stop something starting with your computer, but you're not sure what it is | **Disable startup** | The safest choice. Nothing is deleted, and you can turn it back on from **More › Quarantine**. |
| Remove something for good | **Quarantine**, then **Delete** in **More › Quarantine** | Deleting can't be undone, so wait a few days first to make sure nothing broke. |
| Stop seeing a warning about something you know is fine | **I trust this** | It won't count against your score anymore. |

For real malware, the usual order is **Quarantine**, then **Disable startup** if it also starts with your computer, then run a **Defender quick scan**.

#### Not everything flagged is malware

Watchtower shows you everything unusual, not only viruses, so most findings on a normal computer are harmless. A finding tells you *why* it was flagged. Read that before deciding:

- **Orange and blue findings are usually fine** if you recognise the app: a game launcher that starts with your computer, a remote-desktop tool you installed, a script you wrote yourself.
- **Old commands in your PowerShell or Terminal history** are flagged if they download and run something. If you remember running it (an installer like Spicetify or Homebrew), it's fine. If a website told you to paste it to "verify you're human", treat it as an attack and run a full scan.
- **Red findings deserve a closer look.** Click **Check with Defender** and **VirusTotal** first. If both say it's clean and you know the app, press **I trust this**.
- **A finding about a program that's no longer running** (it says the process has exited) is just a record of what was there during the scan. Run a new scan to see if it's back.

If you're unsure, click **Share a private report** and ask someone you trust, or open an issue here.

### 4. Speed up your computer
![Speed](docs/img/speed.png)

- **Heaviest apps** shows what is using your CPU and memory right now.
- **Clean** empties temp files, crash dumps and error reports older than a day. Caches are left to their apps.
- The **Startup** tab lists everything that launches when you sign in. Disabling things you do not need makes start-up faster.

### 5. Am I being watched?
Open **More › Am I being watched?** for a single yes/no style check of everything that could be used to spy on you. Each line has a **Look** button that takes you to the details. If you think someone close to you is watching, read the **Safety first** tips before removing anything, because removing spyware can alert the person who installed it.

### 6. Ask for help safely
Click **Share a private report** on the Dashboard. It saves an HTML file with your personal details replaced by `<you>`, `MY-COMPUTER`, `<email>` and `<ip>`. Open it and check it before sending.

### 7. Set it and forget it
Open **More › Settings › Automatic**:
- **Scheduled scans:** pick *Daily* or *Weekly* and a time. Watchtower scans in the background, even when it's closed, and shows an alert only if something new turns up. Click the alert to open the results. (Installed version only; the portable copy never sets anything up on the computer.)
- **Check for updates:** when a new version is out, the Dashboard shows **Update now**. On Windows it installs and reopens by itself. On Mac it opens the new DMG for you to drag into Applications.
- **Theme:** Dark, Light, or follow your system.

On the **Startup** page, **Try without it** turns an item off as a test. Restart whenever you like; Watchtower then asks *"Did everything work without it?"* with **Keep it off** or **Turn it back on**.

![Settings](docs/img/settings.png)

### 8. Other tabs
- **Apps:** every running app with its publisher, CPU, memory and connections. Click one to end it or show its file.
- **Processes:** the raw process list, with signatures and command lines.
- **Network:** who each app is talking to, listening ports, firewall rules and remote-access settings.
- **Privacy:** which apps used your camera, microphone and location, and when (on Mac it links to the right System Settings pages, because macOS keeps that history private).
- **More › Phone:** step-by-step checks for stalkerware on Android and iPhone.
- **More › Changes:** what changed between scans.
- **More › Quarantine:** bring back anything you quarantined or disabled.
- **More › Installed:** every installed program, with a quick uninstall (Move to Trash on Mac).

![Apps](docs/img/apps.png)

### 🧳 Portable version (Windows)
Download **Watchtower-portable.zip**, unzip it anywhere (a USB stick works), and run `Watchtower.exe`. Click **Yes** when Windows asks for admin rights. It installs nothing; scan results are kept in a `Data` folder next to it. Delete the folder to remove it.

### 📱 Phone
Watchtower for **Android and iPhone is coming soon**. Until then, the **Phone** page has checklists that find almost all phone stalkerware.

![Phone](docs/img/phone.png)

---

## Privacy

- Everything runs **on your computer**. There are no accounts, no telemetry and no cloud scanning. The pasted-command and account-stealer checks read your Run box, shell history and script files locally, and nothing is uploaded.
- With the **ad blocker** on, your DNS lookups go to the encrypted DNS provider you pick in the Ad blocker tab (Quad9 by default) instead of your internet provider, and block lists are downloaded from GitHub once a day. Which sites you visit are never sent to Watchtower or anyone else.
- The other network requests are the optional **VirusTotal** lookup, which opens a web page with the file's SHA-256 hash, and the **update check**, which asks GitHub for the latest release (nothing about your computer is sent; turn it off in Settings).
- Scan results are stored only on your machine:
  - Windows: `C:\ProgramData\Watchtower`
  - Mac: `~/Library/Application Support/Watchtower`

## FAQ

**Is Watchtower an antivirus?**
No. It works alongside Microsoft Defender or XProtect and finds what they often miss: unwanted startup items, risky extensions, remote-access tools, hijacked settings and slowdowns. On Windows it can ask Defender to double-check files.

**Why does it need administrator rights?**
Without them it cannot see services, drivers, scheduled tasks or other users' startup items. Those are the places malware hides.

**Something I need was flagged.**
Click **I trust this**. It will not show up again.

**I disabled or quarantined something by mistake.**
Go to **More › Quarantine** and click **Restore** or **Undo**.

**Why does Windows or macOS warn me when I open it?**
The app is not code-signed or notarized yet. Signing certificates cost money each year. The source is all here, and the builds are made by GitHub Actions from this repository.

## Build from source

You need Node.js 22 or newer.

```bash
git clone https://github.com/darkwinterr/watchtower.git
cd watchtower
npm install
npm start               # run in dev mode (no installer, no admin gate)
npm run smoke           # run a real scan from the command line
npm run build:win       # Windows: dist/Watchtower-Setup.exe
npm run build:mac       # macOS:   dist/Watchtower-mac.dmg
```

Releases are built by [GitHub Actions](.github/workflows/release.yml) when a `v*` tag is pushed.

### Project layout

```
app/                Electron app (main.js, preload.js, installer.js)
app/engine/         scanner: collect.ps1 + analyze.js on Windows, mac/collect.js on macOS
app/ui/             interface: app, installer and admin gate pages
setup/              Setup.exe launcher (C#) and the icon/manifest tool
scripts/            mac build and smoke test
docs/               website (GitHub Pages) and screenshots
```

## License

[MIT](LICENSE) © darkwinterr
