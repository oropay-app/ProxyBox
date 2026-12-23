# ProxyBox

**English** | [Русский — пошаговая установка](README.ru.md)

Connect your phone or Mac to a Raspberry Pi Wi-Fi hotspot and route its internet
traffic through your chosen proxy. Manage it from a local web page.
The panel currently says **GeoBox**; this is normal. This independent project
does not distribute the commercial GeoBox firmware.

> **Preview, not a verified one-click appliance.** The app works on our Pi 5,
> but the new installer has not passed a complete clean-card installation and
> reboot test. Start with a spare SD card. Existing users: use the update section,
> not the fresh-install commands below.

**Start here:** [Equipment](#before-you-start) · [Installation](#1-write-the-sd-card)
· [iPhone location](#optional-iphone-location) · [Troubleshooting](#if-something-goes-wrong)
· [Updates](#update-and-roll-back)

![Connection diagram: home router by Ethernet to Pi, phone or Mac by Wi-Fi to Pi; panel at 10.77.0.1](docs/images/setup-en.png)

## Before you start

| You need | What it is for |
| --- | --- |
| Raspberry Pi 5 and a suitable power supply | Runs the gateway |
| Spare microSD card and card reader | A clean 64-bit Raspberry Pi OS based on Debian 13 |
| Ethernet cable and home router with internet | Router LAN port → Pi Ethernet port; keep it connected |
| Windows PC or Mac on the same home network | Writes the card and opens an SSH terminal |
| A working proxy from your provider | The project does not supply proxies |
| Phone or Mac | Connects to the new hotspot after installation |

**Three passwords:** the Pi login password is for SSH/`sudo`; later you create a
Wi-Fi password and a separate panel password. Keep all three. Typing an SSH or
`sudo` password shows no characters, not even dots — type it and press Enter.

The Pi receives internet by **Ethernet**, not its built-in Wi-Fi. Its Wi-Fi is
reserved for your devices. A display and keyboard attached to the Pi are not required.

## 1. Write the SD card

**On your Windows PC or Mac:** open [Raspberry Pi Imager](https://www.raspberrypi.com/software/).

1. Select **Raspberry Pi 5**.
2. Choose **Raspberry Pi OS Lite (64-bit)** based on **Debian 13 / Trixie**.
3. Select your **spare SD card**. Writing the image erases that card.
4. In customization, set hostname **`geobox`**, username **`pi`**, and your own strong password.
5. Enable **SSH** with password authentication, or use your existing SSH key.
6. Write the card, eject it, and insert it into the Pi.
7. Connect the Pi to a **LAN port** on your router using Ethernet, then connect power.

Allow the first boot to finish. These are example names for following this guide;
if you choose another username or hostname, replace them in the SSH command.
[Official Imager setup instructions](https://www.raspberrypi.com/documentation/computers/getting-started.html).

## 2. Connect to the Pi

**On Windows:** open PowerShell. **On Mac:** open Terminal. Run:

```sh
ssh pi@geobox.local
```

For the first connection, confirm the host fingerprint belongs to your Pi before
accepting it. Enter the Pi login password if prompted.

**Checkpoint:** the prompt now looks like `pi@geobox:~ $`.
**All command blocks below run in this SSH window, on the Pi.** Do not paste them
into a fresh Windows PowerShell window. Run each block in order; if a command
fails, stop and check the troubleshooting table before continuing.

## 3. Prepare the Pi

```sh
sudo apt-get update
sudo apt-get install -y git python3 python3-venv python3-paramiko network-manager dnsmasq nftables iproute2 iw curl ca-certificates avahi-daemon avahi-utils rfkill
sudo systemctl stop dnsmasq
sudo systemctl enable --now NetworkManager avahi-daemon
sudo nmcli radio wifi on
sudo raspi-config
```

In `raspi-config`, set **WLAN Country** to the country where the hardware is
physically located, then Finish. If it reboots, reconnect using step 2.
This sets radio regulations, not your proxy's country.

Add the [official sing-box package repository](https://sing-box.sagernet.org/installation/package-manager/)
and install the version this project checks:

```sh
sudo mkdir -p /etc/apt/keyrings
sudo curl -fsSL https://sing-box.app/gpg.key -o /etc/apt/keyrings/sagernet.asc
sudo chmod a+r /etc/apt/keyrings/sagernet.asc
sudo tee /etc/apt/sources.list.d/sagernet.sources > /dev/null <<'EOF'
Types: deb
URIs: https://deb.sagernet.org/
Suites: *
Components: *
Enabled: yes
Signed-By: /etc/apt/keyrings/sagernet.asc
EOF
sudo apt-get update
sudo apt-get install sing-box=1.14.4
sudo apt-mark hold sing-box
sudo systemctl disable --now sing-box.service
sing-box version
```

**Checkpoint:** the first version line must be `sing-box version 1.14.4`.
If APT says this version is unavailable, stop rather than installing an untested
version. OS package changes are outside the ProxyBox installer's rollback.

## 4. Download and check ProxyBox

**Still on the Pi:** this downloads the source and builds the installation
archive locally. No Git or Python installation on your Windows PC/Mac is needed.

```sh
cd ~
git clone https://github.com/Gavrenok/ProxyBox.git
cd ProxyBox
python3 pi/build_release.py --output dist/geobox-preview.tar.gz
mkdir ~/proxybox-install
tar -xzf dist/geobox-preview.tar.gz -C ~/proxybox-install
cd ~/proxybox-install
sudo python3 install.py --check
```

**Checkpoint:** the last line includes `"preflight": "passed"` and `"changes": false`.
This checks prerequisites; it has not installed ProxyBox yet. `STOP:` means you
must fix the reported problem first. If `existing_installation` is `true`, use
the update instructions instead. Do not reuse a nonempty extraction directory.

## 5. Install and choose passwords

**In the same SSH window**, run:

```sh
sudo python3 install.py --install --ssid 'My ProxyBox'
```

The installer asks for the new Wi-Fi password and panel password with hidden input.
Use 8–63 printable ASCII characters for Wi-Fi (Latin letters, digits and symbols)
and at least 12 characters for the panel. Each password is entered twice.
`My ProxyBox` is the Wi-Fi name you will select on the phone. You can change the
name in this command. The default is 2.4 GHz; experienced users can add `--band a`
for 5 GHz if their country's channels support it.

**Checkpoint:** the final JSON includes `"installed": true` and a backup path.
Keep that path. Keep Ethernet connected. Internet on the new Wi-Fi is deliberately
blocked until you add a working proxy in the next step.

## 6. Open the panel and add your proxy

**On your phone or Mac:**

1. Join **My ProxyBox** using the Wi-Fi password you just created. Stay connected
   if the device warns that the network has no internet yet.
2. Open **[http://10.77.0.1/](http://10.77.0.1/)** in Safari or another browser.
   Type it into the address bar, not a search box. It uses **http**, not https.
3. Sign in with the **panel password** from step 5.
4. Open **Setup wizard**. New browser sessions start in **English**; the language
   switch at the top of the panel also offers **Русский** and remembers your choice.
5. Keep the current Wi-Fi settings. Paste your provider's proxy on step 2 and
   press **Check and apply**. Wait for the result.
6. Step 3 offers an optional capability check; step 4 explains how to check
   the connection from your phone. The wizard is also at **http://10.77.0.1/setup**
   after login. It configures the installed panel; it does not replace steps 1–5.

You can also manage proxies directly in **Proxies** and verify the
active exit in **Overview → Check exit**. The library shows 15 entries per page;
search and tag/favorite filters cover the entire library. Select a row to open
its actions and metadata. Settings have separate Network, Notifications and
Backup sections; Wi-Fi separates adapters from access-point settings.

Example input format — **not a working proxy**:

```text
socks5://YOUR_LOGIN:YOUR_PASSWORD@proxy.example:1080
```

Paste the real string supplied by your provider. Never post it in a GitHub issue
or screenshot. [http://geobox.local/](http://geobox.local/) is an alternative address
when local hostname resolution works.

**Checkpoint:** an external page opens on the client, and the exit check shows
your proxy's address. For a client-side comparison, open [BrowserLeaks IP](https://browserleaks.com/ip).
Test on the device connected to **My ProxyBox**, not your PC on the home Wi-Fi.
The panel is also available on your trusted home LAN; do not forward its port 80
from your router to the internet.

### Use your own VPS as the default exit

Open **VPS** and enter the server's public IPv4 address, SSH port, user and
password. Ubuntu/Debian with Python 3 and root (or passwordless sudo) is required.
Leave the service port blank to retain an existing instance's port or choose an
available TCP/UDP port for a new instance. Click **Set up server**.
The panel installs its SSH dependency on the Pi if needed, then provisions an
independent encrypted Shadowsocks service on the VPS and verifies both HTTPS
and a UDP STUN round trip. An existing library proxy stays selected; if the
server is already active or no proxy is selected, the verified server is
activated. The SSH password is used for this operation and is not saved.

**Turn off proxy / Use server now** selects your configured VPS. Applying a
library proxy selects that proxy again. A failed proxy does **not** silently
switch to the VPS. Per-device proxy/block assignments remain in effect.
Without a configured VPS, turning off the default proxy keeps the existing
blocked-default behavior.

Setup creates its own `geobox-egress-<instance>.service` and configuration under
`/etc/geobox-egress/`; it does not rewrite SSH, default routes or existing
services. Package upgrades/removals found in the install plan stop setup.
An active UFW receives rules for the chosen TCP and UDP service port. A provider-side
cloud firewall may still need both opened. If the exit check fails, a newly
created GeoBox service is removed and the previous selection stays active.
If cleanup cannot finish, the panel reports it; retrying reuses the same instance.
The distribution package may remain installed after rollback. Upgrading an existing
TCP-only instance keeps a rollback snapshot until UDP is verified; failure restores
that instance's previous TCP configuration. Other server services are not restarted.

The first observed SSH host key is trusted and pinned; later changes stop setup.
Use the password form only through your trusted management network. Settings
backups include the tunnel credential, never the SSH password. Restore does not
replace this Pi's existing SSH trust pins. Protect backups like proxy passwords.

When the managed server is selected and its UDP exit has been verified, **IPv4 TCP,
UDP and DNS** use the server. This permits UDP games such as Dota 2, subject to
the game's and server's network availability. Devices with a separate proxy or
block assignment still have UDP blocked. Selecting a regular library proxy
blocks client UDP again; there is no direct fallback. IPv6 keeps its existing
policy, with IPv6 UDP blocked. ICMP is not tunneled by this mode.

**Existing TCP-only installs:** update GeoBox, then submit **VPS → Set up server**
again with the SSH password. The panel upgrades only its own service and checks
UDP before enabling the client route. Select **Use server now** if a library
proxy is active. If setup reports an unverified UDP exit, check the chosen UDP
port in the provider firewall; merely updating the panel does not enable UDP.
The VPS changes the exit IP, not your ISP bandwidth: a 100 Mbps internet link
still limits a faster Wi-Fi adapter. Setup and activation were also verified on
a live server: the connected Windows client's external IP matched the VPS.
Compatibility still depends on the server's OS, package manager and firewall.

**A server IP does not replace device coordinates.** Websites granted location
permission can obtain the Windows/iPhone position independently of the exit IP.
Our Windows location result used a temporary local sensor, removed after the
test; there is no persistent Windows component in this release. See
[Windows location](docs/windows-location.md). Paired iPhones use the separate
location synchronization feature below. Deny a site's location permission if
you do not want to share device coordinates.

### Capability checks and backup proxies

**Проверить возможности** (Check capabilities) in the library records HTTPS,
SOCKS5 UDP and IPv6 HTTPS results. It makes external requests through that
proxy without selecting it or enabling UDP/IPv6 for clients. “Inconclusive”
does not mean unsupported. Client DNS remains **Not tested**: these Pi-side
checks are not a browser leak test. Speed is measured with a separate button.

To use automatic replacement, add backup proxies to the library and give them
a shared tag, for example `reserve`. In **Резервные прокси** (Backup proxies):

1. Enter that tag, an optional two-letter exit country (`DE`, `ES`, `PR`), and a
   minimum interval between successful replacements (default **300 seconds**).
2. Save the constraints, then enable automatic replacement with its separate button.
3. The watchdog can replace a failing **default proxy** with a freshly checked
   backup. It checks up to six candidates per cycle. Individual device assignments
   are not changed. If no suitable backup works, direct access is not enabled.

Country is checked before switching and again when confirming the new exit;
a mismatch at confirmation triggers rollback. This does not pin the country
of a rotating proxy after connection. The last 25 successful automatic replacements
are kept locally. Restoring a backup keeps the constraints but resets this history.

## Optional: iPhone location

**Skip this entire section if you only need internet through a proxy.** Developer
Mode and pairing are required for our iPhone location feature, not basic routing.
Mac system-location simulation is not implemented.

![iPhone setup sequence: enable Developer Mode, pair using the panel PIN, apply coordinates, explicitly enable automatic updates](docs/images/iphone-en.png)

### A. Install the optional component

**On the Pi, in SSH**, run this once on a new installation. Do not overwrite an
existing Python environment with a different version:

```sh
sudo install -d -m 755 /opt/geobox-ios
sudo python3 -m venv /opt/geobox-ios/venv
sudo /opt/geobox-ios/venv/bin/python -m pip install 'pymobiledevice3==11.49.0'
sudo install -d -m 700 /var/lib/geobox/ios
sudo systemctl restart geobox-panel
```

This downloads [pymobiledevice3](https://github.com/doronz88/pymobiledevice3) and
dependencies. The main version is pinned; a complete dependency lock is still pending.

### B. Enable Developer Mode

1. On iPhone, open **Settings → Privacy & Security → Developer Mode**.
2. Turn the switch on and tap **Restart**.
3. Unlock the phone after restarting. Confirm **Turn On** and enter the iPhone's
   own passcode if requested.
4. Return to Settings and check that the mode is enabled. The GeoBox six-digit
   pairing code is not needed yet.

**If Developer Mode is missing:** Apple makes it visible after starting computer
pairing or when the device was previously paired. The official route is to connect
the unlocked iPhone to a Mac with Xcode, start pairing in Xcode's device list,
then follow the steps above.
[Apple's instructions](https://developer.apple.com/documentation/xcode/enabling-developer-mode-on-a-device).

**Without a Mac, USB preparation can be performed on the Pi itself.** You need
the optional component from step A and a data-capable USB cable:

1. In SSH on the Pi, install the USB service if it is not already installed:

   ```sh
   sudo apt-get update
   sudo apt-get install usbmuxd
   ```

2. Connect **only the intended iPhone** to the Pi by USB, unlock it, and approve
   **Trust This Computer?** using the phone's passcode.
3. In SSH on the Pi, run:

   ```sh
   sudo /opt/geobox-ios/venv/bin/python -m pymobiledevice3 amfi reveal-developer-mode
   ```

4. If the trust prompt appeared only after the command, approve it and retry.
   This reveals the switch; it does not turn Developer Mode on. Complete the
   manual enable/restart steps above. USB can then be disconnected.

The command is present in pinned
[pymobiledevice3 11.49.0](https://github.com/doronz88/pymobiledevice3/blob/v11.49.0/pymobiledevice3/cli/amfi.py).
This fallback was checked against source; we have not repeated the complete flow
on a fresh, unprepared iPhone in our lab. Keep the exact error if it fails; do not
remove the passcode or reset the phone. USB trust and the following Wi-Fi pairing
are separate steps: USB trust alone does not add the phone to Mimic.

### C. Pair the iPhone and obtain the six-digit code

1. Join the **Pi's Wi-Fi**, using the SSID chosen in the setup wizard (default:
   **My ProxyBox**). Keep the phone unlocked.
2. On a computer or second device, open the Pi's panel, sign in, and press
   **Mimic → Подключить iPhone** (Connect iPhone). Keep that tab open.
3. Wait for **Выбери GeoBox на iPhone** (Select GeoBox on iPhone). No code may be
   visible yet: the panel is waiting for the phone to initiate pairing.
4. On the tested iOS 27 setup, the pairing section was inside **Settings →
   Privacy & Security → Developer Mode**. Open it and select **GeoBox**. The
   separate **Developer → Paired Computers** screen stayed empty on that setup.
   Menu names and availability can differ on other iOS versions.
5. After selecting GeoBox, the **computer's panel displays a six-digit PIN**.
   Enter those digits **in the prompt on the iPhone**. It is not an SMS code,
   a code you invent, your Wi-Fi password, or the phone's unlock passcode.
6. Wait for **iPhone подключён** (iPhone connected) and its card in Mimic.

The pairing window lasts at most **five minutes**. Only the panel session that
started it can see the PIN; another browser or private window may not show it.
If the window expires or pairing fails, cancel, start again, and use the new PIN.
The old PIN is not retained.

If GeoBox does not appear, check Developer Mode is enabled **after** reboot,
the phone is on the Pi's Wi-Fi, and the panel's pairing window is still active.
If GeoBox was selected but no PIN appears, read the status in the same panel tab.
USB preparation in step B does not guarantee that every iOS version exposes the
new wireless pairing menu; that compatibility has not been established.

### D. Apply coordinates — and turn on automatic updates if wanted

1. Under the paired phone, press **По текущему прокси** (Use current proxy).
2. Wait for the result. The first command may download a developer image and
   contact Apple; keep the phone unlocked and on the hotspot.
3. On **that paired phone**, open Apple Maps and tap the current-location arrow.
   Separately, open [BrowserLeaks Geolocation](https://browserleaks.com/geo),
   allow location access, press **Get Current Position**, and check the new
   result's timestamp.
4. **Want coordinates to follow proxy changes? Press Включить автообновление
   (Enable automatic updates). Verify the line says включено (enabled).**

**A one-time “Use current proxy” command does not enable automatic updates.**
Enabling auto-update also schedules an attempt with the current proxy profile.
Without auto-update, the previous coordinates can remain after changing proxies.
When the phone is unavailable, a new location may not be delivered immediately.
An unknown command outcome stops automatic retries; inspect the phone and panel status.
Auto-update sends coordinates when the proxy profile changes or the iPhone
reconnects to GeoBox Wi-Fi. If the connection fails before delivery, retries
back off from 15 seconds to two minutes. A new profile or a reconnect skips
this delay. Provider-side IP rotation alone does not trigger an update.

Coordinates come from IP geolocation of the phone's assigned proxy, or the
default proxy when no assignment exists. A failed proxy or geolocation lookup
can prevent a new command. Restore proxy connectivity first, then press **Use
current proxy** and inspect the status. IP-database accuracy is not GPS accuracy.
An unpaired phone or a Windows computer does not receive this command; disconnecting
a second phone is not a required setup step.

**Вернуть реальную** (Restore real location) queues a reset and disables auto-update.
Simply disabling auto-update does not clear the last simulated coordinates.
“Command accepted” is an acknowledgement, not a readback of the phone's location.
Native apps may detect software simulation. Long sleep/reboot behavior is not fully tested.

## If something goes wrong

| What you see | What to do next |
| --- | --- |
| `geobox.local` cannot be found over SSH | Find the Pi's Ethernet address in your router's client list; use `ssh pi@ADDRESS` with that actual address. |
| Password typing appears blank | Normal for SSH and sudo. Type the password and press Enter. |
| `mkdir` says the folder already exists | Stop. Use a new empty folder and adjust later paths; do not unpack over old files. |
| `STOP:` or a failed package command | Keep the exact error; do not continue or substitute dependency versions at random. |
| New Wi-Fi has no internet | Add/apply a working proxy first. If already configured, use **Обзор → Почему нет интернета?**. |
| Panel does not open | Join **My ProxyBox** and try **http://10.77.0.1/**; leave Ethernet connected. |
| Proxy changed but iPhone's map did not | Check **Mimic → Включить автообновление**, phone connectivity and the last command status. |
| A Google button shows an unexpected language | Language is not a location test. Compare IP and browser language in ordinary/private tabs; don't infer a leak from the button alone. |
| IP country changed but GPS/time zone/language did not | These are separate settings. Basic proxy routing only changes the network route. |

When asking for help, share the failed step and error text. Hide proxy passwords,
Telegram tokens/chat IDs, pairing PINs and device identifiers. Do not upload `/etc/geobox`
or `/var/lib/geobox/ios`. Bounded Wi-Fi beacon experiments are included as an opt-in feature; commercial firmware and private research captures are not distributed.

## Update and roll back

Only for installations originally created by this installer. In SSH on the Pi,
download the latest sources and extract a new archive into a new directory:

```sh
cd ~/ProxyBox
git pull --ff-only
python3 pi/build_release.py --output dist/geobox-preview.tar.gz
proxybox_stage=$(mktemp -d "$HOME/proxybox-update.XXXXXX")
tar -xzf dist/geobox-preview.tar.gz -C "$proxybox_stage"
cd "$proxybox_stage"
```

Then check and update. Stop if the check fails:

```sh
sudo python3 install.py --check
sudo python3 install.py --update
```

The application code and local release manifest are updated. `/etc/geobox`,
proxy assignments, the panel password, statistics, the Wi-Fi profile and
`/var/lib/geobox/ios` are preserved. Only the panel restarts. An active pairing
or location operation prevents an update. Locally edited code is not overwritten.

Network scripts, firewall rules and systemd template changes require a
dedicated reviewed migration; ordinary `--update` refuses them. Legacy
installations made with `step*.sh` have no release receipt and also require a
migration. They can run `--check`, but passing preflight does not mean that
`--update` is supported.

The update prints the backup directory. Use that exact path to roll back code:

```sh
sudo python3 install.py --rollback /var/lib/geobox-installer/release-BACKUP_NAME_FROM_OUTPUT
```

This is not an uninstall command: a completed initial installation cannot be
removed this way. Keep a separate backup of your settings. Private directories
and pairing records must not be added to a public repository.

The archive includes both guides and their images for offline viewing. Only
explicitly listed source files and diagrams are packaged; runtime secrets and
firmware are excluded. Its SHA256 manifest detects corruption, not publisher identity.

For contributors, the packaging and installer tests use temporary files and mock
network/service commands; they do not install anything on the host:

```sh
python3 -m unittest discover -s pi/tests -p 'test_release_*.py'
```

## Known limitations

This repository contains the application, installer, build tool and guides.
Private research, deployment history and local test fixtures are excluded.
The installer validates the configuration using `sing-box check` and checks
nftables syntax without applying rules.

Not yet confirmed through full end-to-end testing: installation and reboot on
a clean SD card; updating and rolling back that installation; pairing a new
iPhone entirely through the panel; long-term location persistence. A complete
dependency lock and a project license are also still pending.

<details>
<summary>Features and technical requirements</summary>

## Features

- Proxy import and library, per-device assignments and exit checks.
- Russian/English setup wizard; saved proxy capability snapshots.
- Opt-in default-proxy failover with a reserve tag, exit-country constraint,
  cooldown and a bounded local history.
- Switching between compatible saved proxies without restarting the engine.
- Blocking direct client access when the tunnel is unavailable; traffic counters.
- IPv6 blocked by default, with a proxy mode enabled after checking support
  through the global proxy. Per-device assignments disable IPv6 for all clients.
- Browser IP/WebRTC diagnostics and a separate audit of the Pi's network rules.
- An on-demand “Why is there no internet?” report in Overview: proxy assignment,
  upstream route, Wi-Fi, tunnel, network policy, HTTPS and local DNS. It does not
  switch proxies or restart services. Results expire after five minutes or changes
  to configuration/client address. A timeout is not treated as proof of an expired proxy.
- Settings backup and Telegram notifications.
- Experimental location simulation for a paired iPhone: apply the proxy's
  coordinates, restore real location, and optionally synchronize automatically.

An IP address and a device's location are different things. A proxy connection
does not itself change the phone's GPS, language or time zone. Our iPhone
method requires Developer Mode and initial pairing. Wireless pairing, location
simulation and persistence after closing the control tunnel were verified on
an iPhone 16 Pro Max running iOS 27.0. Long sleep and reboot behavior have not
completed full testing. System location simulation for Mac is not implemented.

## Supported starting system

The current target is a Raspberry Pi 5 running 64-bit Raspberry Pi OS/Debian 13,
Python 3.13, NetworkManager and systemd. The upstream connection uses **eth0**;
the built-in **wlan0** is dedicated to the access point.

The installation reserves `10.77.0.0/24`, `fd77:6765:6f62:1::/64`, routing
table 100, the `geobox-ap` connection profile and the `sbtun` interface. Your
home network must not overlap `10.77.0.0/24`. Globally disabling IPv6 is not
supported: the local iPhone tunnel needs it, while client egress is filtered
separately.

Verified versions: sing-box **1.14.4** with Clash API support, and optional
iPhone runtime **pymobiledevice3 11.49.0**. These dependencies are not
automatically upgraded to newer versions.


</details>

## Wi-Fi adapter selection and experimental beacons

The **Wi-Fi** tab now shows which radio serves the internet and lets you try a
built-in or USB access point. Unsupported bands are refused. Reconnect and confirm
within 120 seconds or the change rolls back. USB does not automatically mean
faster Wi-Fi or greater range.

A separate idle USB radio can transmit a user-supplied beacon dataset for
10–300 seconds, with Stop and automatic cleanup. It is off by default.
**Wi-Fi beacon-based system location spoofing has not been demonstrated on the tested unpaired
iPhone or Windows client; Android and macOS have not been tested.** The iPhone received the
beacons and calculated target Wi-Fi positions, but its location fusion rejected
them. Absence of surrounding networks is not a proven fix.
During a subsequent live beacon trial, Windows scanned up to 25 of 40 test BSSIDs,
but its native location API still returned the original city with source `WiFi`
and reported accuracy of 137–158 m.

A separate local Windows sensor test **did** change the native Windows location
API to the test city: GPSDirect supplied 14 consecutive fresh target positions.
The temporary device was removed and a fresh Wi-Fi position returned afterwards.
A later test resolved the current proxy's coordinates at startup: both Windows
and the tested browser's Geolocation API returned Dortmund, with an advancing
result timestamp. This requires software on the PC. Continuous synchronization
after proxy changes and other applications are not yet validated.
[Windows test details](docs/windows-location.md).

[Adapter instructions, evidence, limitations and client test procedure](docs/radio-experiments.md).
Existing receipt-based installations need the documented `--update-network`
migration for this version; ordinary `--update` deliberately refuses network changes.
