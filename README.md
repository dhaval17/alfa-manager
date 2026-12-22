# Alfa Manager

A small Rust desktop app for the **Alfa AWUS036H** (Realtek RTL8187L, USB `0bda:8187`).
It lists nearby Wi-Fi access points with their signal quality, analyses channels and networks
(congestion chart, best channel, full AP details, vendors, evil-twin warnings, an AP finder and
alerts), keeps a history of every AP heard, switches the card between managed, monitor and
ad-hoc mode, captures and analyses raw frames in monitor mode, hosts an open **soft AP** with
internet sharing, approval, a device monitor and a website log, and manages TX power, country
(regulatory domain), MAC address and radio state.

> [!WARNING]
> **Built and tested with one card only: the Alfa AWUS036H** (RTL8187L chipset, in-kernel
> `rtl8187` driver). Alfa sells many other models with different chipsets and drivers, and this
> app **may not work, or may only partly work, with other Alfa cards**. The soft AP refuses to
> run on cards with any other driver. See [Tested hardware](#tested-hardware) and the
> [Disclaimer](#disclaimer) before using it.

## Tested hardware

The app was developed and tested on this setup:

| | |
|---|---|
| Card | **Alfa AWUS036H**: Realtek RTL8187L, USB ID `0bda:8187`, 2.4 GHz 802.11b/g |
| Driver | `rtl8187`, the driver built into the Linux kernel (no extra driver installed) |
| System | Ubuntu 26.04, Linux 7.0, Wayland desktop, NetworkManager, `ufw` firewall enabled |
| Soft AP clients | An Android phone and an iPhone: joining, approval, internet sharing and the website log |

Confirmed on that card: scanning and the network views, switching between managed and monitor
mode, country and MAC address changes, and the soft AP (which runs in monitor mode) with both
phones. The network list, Channels and Stats views were also run with a second, non-Alfa USB
adapter (TP-Link, `rtw88_8822bu` driver) in managed mode.

**Other Alfa cards** (and other Wi-Fi cards) are **untested**. What to expect, roughly:

| Part of the app | On other cards |
|-----------------|----------------|
| Network list, Channels, Stats, history, exports | Uses the standard Linux Wi-Fi interface (nl80211), so it should work with most cards whose driver can scan, but it isn't guaranteed |
| Mode switching, card settings, monitor capture | Depends on what the card's driver supports (monitor mode, MAC changes, TX power, country rules); features the driver lacks are greyed out or fail with an error |
| Soft AP | **AWUS036H (`rtl8187` driver) only.** It relies on how this chip and driver behave in monitor mode, and the app refuses to start it on cards with any other driver. For cards whose drivers support AP mode, use `hostapd` or NetworkManager's hotspot instead |
| Out-of-tree drivers | Drivers installed separately (DKMS, vendor drivers) may behave differently from in-kernel ones; untested |

Even another AWUS036H can differ (hardware revisions, clones, a different kernel), so treat the
list above as what was seen on one setup, not a promise.

## What it shows

For every BSSID the adapter hears:

| Column    | Meaning |
|-----------|---------|
| SSID      | Network name, `<hidden>` for hidden networks; `●` marks the AP you're connected to; `⚠` / `ℹ` mark possible evil twins (hover for why) |
| BSSID     | AP MAC address |
| Vendor    | Maker, from the BSSID's first three bytes (hover for the full registered name) |
| Ch        | Channel (hover for frequency, band and beacon interval) |
| Signal    | Received signal in dBm, as reported by the driver |
| Quality   | 0–100 % bar: −100 dBm = 0 %, −40 dBm = 100 % (same scale as NetworkManager); hover for a rating |
| Security  | Open / WEP / WPA / WPA2 / WPA3 / Enterprise / OWE, plus a `WPS` tag when WPS is on |
| Standard  | 802.11 modes the AP advertises (b/g/n/ac/ax/be) |
| Width     | Channel width (20/40/80/160 MHz) |
| Seen      | How long ago the AP was last heard; rows older than 10 s are dimmed |

Click a column header to sort. The filter box matches SSID, BSSID or security.
**Click a row** (here or in the session history) to open that network's details.

## Analysis

### Channels view

The **Networks | Channels** switch above the list. Channels draws every network as a curve over
the frequencies it occupies (height = signal), the way Wi-Fi analysers do, so crowded channels
are obvious. Hover anywhere on it to list the networks at that frequency.

Below the chart, **channel advice** scores 1, 6 and 11 (the non-overlapping 2.4 GHz channels
your country allows) by how much other networks overlap each one, weighted by their signal.
Partial overlap counts 1.5x: neighbours on overlapping channels interfere, while networks on the
very same channel take turns. Select your own network first and tick *Advise for my network* to
leave it out of the count. Cards with 5 GHz also get the least crowded 5 GHz channels.

### Network details

Clicking a network opens a side panel with:

- its **signal over the session** (a chart; gaps mean it was out of range),
- everything its beacon advertises, decoded: vendor, channel and width, beacon and DTIM
  interval, country rules (placeholder codes like `AA` are flagged), legacy and required rates,
  cipher suites, key management, protected management frames (PMF), WPS details (state, maker,
  model), connected clients and channel load (BSS Load), 802.11r/k/v roaming support, HT/VHT/HE
  capabilities and spatial streams, BSS colour, and vendor elements.
- **Find this AP**: a big live signal meter with a trend arrow (getting closer / further) and
  optional beeps that speed up as the signal gets stronger. It scans just that AP's channel every
  2 s (with `setcap`), or asks NetworkManager for a full scan every 2 s.
- **Watch**: get alerted when it leaves range, comes back, or drops below a signal you choose.

### Evil-twin warnings

When one network name shows up with **weaker security** than other networks of that name (for
example an open `HomeWiFi` next to the real WPA2 one) it's flagged `⚠`: that's how fake
"evil twin" hotspots lure devices. Same name and security but a **different maker** gets a softer
`ℹ`: usually a range extender or mesh unit, but worth a look if you don't own both.

### Alerts

The **Alerts** menu (top right) turns on alerts for possible evil twins (on by default), new
networks (after the first 30 s, so the usual neighbours don't count) and your watched networks.
Alerts show in the status bar and the menu's history, and as desktop notifications
(`notify-send`) unless you switch those off. Bursts are combined into one notification.

Vendor names come from the IEEE registry your system already has
(`/usr/share/ieee-data/oui.txt`, package `ieee-data`); nothing is downloaded. Randomised and
"virtual" BSSIDs (a router's extra networks) have no vendor.

## Session history

The pane under the live table keeps **every AP heard since the app started**, so networks that drop
out of range don't vanish. Its **This session** view lives in memory only; for networks remembered
between runs, see [All-time history](#all-time-history) below.

| Column              | Meaning |
|---------------------|---------|
| Status              | `● In range` while the kernel still lists it, `○ Gone` once it has dropped out (about 30 s after the last beacon) |
| Best / Last         | Strongest and most recent signal |
| Signal over session | Signal quality over time on one shared timeline (app start → now), so rows line up; the line breaks while an AP was out of range. Hover for reading count and best/avg/worst dBm |
| First / Last seen   | Local clock time the AP was first and last heard |

- Sorted by *Last seen* by default; click headers to re-sort.
- **Only out of range** (on by default) lists just the APs that have disappeared; untick it to see every AP heard this session.
- The toolbar filter and *Show hidden networks* apply here too.
- **Clear** forgets the history for the selected interface. History is kept per interface.
- The `⏷ Session history` title collapses the pane; drag its top edge to resize it.
- A hidden AP that revealed its name earlier keeps that name in the history.

## History and data

### All-time history

Switch the history pane to **All time** to see every network ever seen, remembered between runs:
SSID, BSSID, maker, channel, security, best and last signal, first and last seen (date and time;
"in range now" when it's around) and **Runs**, the number of app sessions it appeared in.

- Saved to `~/.local/share/alfa-manager/networks.json` (or `$XDG_DATA_HOME/alfa-manager/`), every
  minute and when you close the app. The file is readable only by you, written atomically, and
  never leaves your computer. It holds the names and addresses of networks around you.
- **Forget all...** clears it, on disk too.
- A damaged file is set aside (`networks.json.broken-<time>`) rather than overwritten.
- Recorded in managed mode, from the card shown.

### Export

**Export** (top right) saves, as **CSV** (spreadsheets) or **JSON** (scripts), to `~/alfa-exports/`:

| Export | Contents |
|--------|----------|
| Networks list (as shown) | The live list with the current filter and sort: SSID, BSSID, maker, channel, frequency, band, signal, quality, security, WPS, standards, width, seen, connected |
| Session history | Everything heard this session: first/last seen, best/last/average signal, readings; JSON also includes every signal reading (seconds since start, dBm) |
| All-time networks | Everything remembered, with first/last seen as local time and Unix time, and runs |

The status bar shows where the file went; *Open the exports folder* opens it. Network names with
commas, quotes or line breaks are quoted properly, and hidden networks export with an empty name.

### Stats

The **Stats** tab (next to Networks and Channels) summarises **Around now**, **This session** or
**All time**: access points, network names, hidden, open and WPS counts; then security, Wi-Fi
generation, band, signal (best seen) and top makers as bars, and networks per channel.

The interface picker lists every wireless interface. If the AWUS036H is plugged in it's selected
automatically (it's recognised by its USB ID plus Alfa's `00:c0:ca` factory MAC prefix).

The app **sticks to the card you chose**. If it disappears for a moment (unplugged, knocked loose,
a USB reset), the app shows another card meanwhile with a warning in the top bar, and switches back
by itself when the card reappears. Changing the mode or MAC of the card that carries the laptop's
**internet connection** (the default route) always asks first, and says so plainly.

## Build

Needs a Rust toolchain ([rustup](https://rustup.rs)). No `-dev` packages are needed: the
Wayland/X11/OpenGL libraries are loaded at runtime.

```bash
cargo build --release
```

## Run

```bash
./target/release/alfa-manager
```

```text
-i, --iface <NAME>       use this interface instead of auto-detecting the Alfa card
-l, --list               print the AP list to the terminal (no window), e.g. over SSH
    --json               with --list: print JSON instead, for scripts
    --card               open the Card settings panel at start
    --tab <networks|channels|stats>  start on the Networks list, Channels view or Stats
    --history <session|all-time>   show this session's history or all remembered networks
    --select <BSSID>     open the details of this access point at start
    --screenshot <FILE>  open the window, save a PNG once results are in, then exit
    --screenshot-delay <SECS>  how long to run before that screenshot (default 4)
    --demo <devices|websites|setup|capture|frames|roaming>  show a pretend Alfa with made-up
                         data: the soft AP (devices or Websites tab) or its setup, or a capture
                         (Security, Frames or Roaming tab). Changes nothing and saves nothing
```

`--list --json` prints one JSON document: the interface (`name`, `driver`, `mac`, `mode`,
`alfa_awus036h`), `country`, `scan` (how the scan was done), `networks` (the same fields as the
Export menu's JSON, strongest first) and `warnings` (possible evil twins), e.g.

```bash
./target/release/alfa-manager --list --json | jq -r '.networks[] | "\(.signal_dbm) \(.ssid)"'
```

## Look and settings

The interface uses the system's **Noto Sans** (or DejaVu Sans) when installed, with high-contrast
text and one colour scheme for status: green = good / on, amber = needs attention, red = bad or
destructive, blue = information. **Appearance** in the **⚙ App** menu follows the system's light
or dark setting, or stays dark or light.

The app remembers its settings between runs in `~/.config/alfa-manager/settings.json` (or under
`$XDG_CONFIG_HOME`): window size, the card you picked, the open tab, sort orders, history
options, auto-scan and its interval, the Card settings panel, the Stats range, alert settings
and watched networks, the soft AP setup (name, channel, internet sharing, approval, website
log), privacy mode and appearance. It's
saved a couple of seconds after a change and when you close the window. Command-line options
override it for that run; `--screenshot` runs read it but never change it. Delete the file to go
back to the defaults (a damaged file is set aside and reported, not overwritten).

**Privacy mode** (*Privacy* in the top bar, also in the **⚙ App** menu) is for screenshots and
screen-sharing. On screen, network names become stable aliases ("Network 3"), device names
become "Device 2", and MAC addresses keep only the maker part (`00:11:22:••:••:••`). That
includes interface names such as `wlx…` that contain a MAC, and text in the status bar, alerts,
desktop notifications and logs. The MAC address field in Card settings is hidden like a
password. Only the screen changes: exports, the saved history and `--list` stay real.

## Fewer password prompts

The **⚙ App** menu (top right) can set up two things. Each asks for your password once, through
the standard prompt; **Remove** undoes it the same way.

- **Set up nicer prompt.** Installs a root-owned copy of the program at
  `/usr/local/libexec/alfa-manager/alfa-manager-helper` and a polkit policy for it
  (`/usr/share/polkit-1/actions/local.alfa-manager.helper.policy`). The prompt then says
  *Alfa Manager wants to change the Wi-Fi card, capture on it, or run its lab network* instead of
  showing a raw command, and your password is remembered for a few minutes (polkit's
  `auth_admin_keep`). The copy is root-owned because polkit recognises the program by its path
  alone: a copy you could write to would let any program running as you swap it and get root
  while your password is remembered. The app uses the copy only while it matches the running
  build byte for byte; after a rebuild it goes back to the standard prompt and the menu offers
  **Update**. The remembered password never covers this setup itself.
- **Grant capabilities.** Runs `setcap cap_net_admin,cap_net_raw+ep` on the program (see below),
  so card changes and captures need no password at all after a restart. Anyone who can run the
  binary can then change Wi-Fi cards, and rebuilding removes it. The **soft AP still asks**: it
  needs full root (DHCP port, IP forwarding, firewall).

## How scanning works (and why it doesn't need root)

The app talks to the kernel over **nl80211** directly (generic netlink, no extra crates).

- **Reading results**: the kernel's scan cache can be read by any user, so the list always works.
- **Starting a scan** needs `CAP_NET_ADMIN`. Without it the app asks **NetworkManager** to scan
  instead, which desktop users are normally allowed to do. NetworkManager may turn down a request
  if it scanned a moment ago; the status bar says so, and the next auto-scan tries again.

To let the app start scans itself (faster, and works on interfaces NetworkManager doesn't manage),
give the binary these capabilities instead of running the GUI as root:

```bash
sudo setcap cap_net_admin,cap_net_raw+ep target/release/alfa-manager
```

Rebuilding replaces the binary, so run `setcap` again after each `cargo build` (or use
**Grant capabilities** in the **⚙ App** menu). `cap_net_admin` also lets every card change below
apply without a password prompt, and `cap_net_raw` lets monitor-mode captures start without one.

## Monitor and ad-hoc mode

The **Mode: Managed | Monitor | Ad-hoc** toggle in the top bar switches the selected card. Modes
the hardware doesn't support are greyed out; the info line lists what it supports.

Switching to **Monitor** (or **Ad-hoc**):

1. tells NetworkManager to stop managing the card (`nmcli device set <if> managed no`, runtime
   only: a reboot undoes it),
2. brings the interface down, sets its new type, and brings it back up.

Switching to **Managed** does the reverse and hands the card back to NetworkManager, then scans.

- Step 2 needs root. Without `CAP_NET_ADMIN` the app re-runs itself through **pkexec**, so you get
  the normal desktop password prompt. Cancelling it leaves the card as it was.
- If the card is connected to a network, the app asks before switching, since switching
  disconnects it (pick the wrong card and you lose your internet connection).
- Outside managed mode the AP table is replaced by a notice, the scan and filter bar is hidden,
  and the session history is **paused** (APs aren't marked gone just because the card stopped
  scanning) and its pane is hidden to give the monitor or soft AP view the room.
- In monitor mode the main area becomes the **monitor view** (next section). You can also
  capture with your usual tools on the same interface, e.g. Wireshark, `tcpdump -i <if>` or
  `airodump-ng <if>`.
- In ad-hoc mode, join or create a network in **Card settings** (below).

To undo by hand if anything gets stuck:

```bash
IF=wlan0  # your card's interface name, as shown in the app's interface picker
sudo ip link set $IF down && sudo iw dev $IF set type managed && sudo ip link set $IF up && nmcli device set $IF managed yes
```

## Monitor view

With the card in monitor mode, press **▶ Start capture**. Reading raw frames needs root, so this
asks for your password once per capture (not per channel change).

| Part | What it does |
|------|--------------|
| Channel | *Hop all channels* (the ones the card and your country allow), *Hop 1, 6, 11*, or lock to one channel. Set how long to stay on each channel while hopping |
| ● Record | Saves frames to `~/alfa-captures/capture-YYYYMMDD-HHMMSS.pcap` (radiotap + 802.11, opens in Wireshark). *Open folder* shows it |
| Injection test | Sends 5 broadcast probe requests (what any Wi-Fi device sends when looking for networks) on the current channel and counts the replies addressed to this card. Replies mean injection works |
| Counters | Frames per second and totals by type: beacons, probe requests/responses, data, control, join (auth/association), deauth/disassociation, corrupt |
| Air time | How much of the time each channel is busy, from the frames heard there (each frame's length and bit rate give its time on the air) divided by how long the card listened to that channel; green under 25 %, amber, red from 50 %. The tuned channel is outlined. This card decodes only 802.11b/g, so 802.11n/ac traffic isn't counted: busy channels can be busier than shown. The driver doesn't report the hardware's own busy-time counters |
| Access points | SSID, BSSID, channel (as the AP announces it), signal, security, beacon and data counts, clients, deauth frames. Hidden networks are **revealed** when a probe response or a device joining names them |
| Clients | Devices exchanging data with an AP: which AP, signal, frame count, and the networks they've asked for |
| Probe requests | Devices looking for networks and the names they asked for. `random` marks a locally administered (randomised) MAC, which phones use while searching |
| Frames | The latest 3,000 frames, newest first: time, channel, signal, type in words (*Beacon*, *Probe request*, *Deauthentication*, *QoS data*, *ACK*…), from, to, and what's in it (`"Home" · ch 6 · WPA2`, `looking for any network`, `reason 7: not associated yet`, `to AP · Key handshake (EAPOL)`). Show all, management, control or data; beacons hidden by default; **Pause** to read. Click a frame for its radio details, the 802.11 header with each address's role and maker, the decoded contents (beacons in full) and a hex dump. **Save as pcap** writes the frames shown to `~/alfa-captures/frames-….pcap` (**Open in Wireshark** when it's installed) |
| Security | Attacks noticed while listening (below); the tab turns red or amber when there are any |
| Roaming | Devices moving from one access point to another (for example between mesh nodes): when, which device, which network, from and to which access point and channel. Switching to a different network is marked |

The table filter (top right of the tabs) searches names and addresses in every tab.

### Attack detector

While a capture runs, the **Security** tab watches for patterns ordinary networks don't produce.
It only listens; nothing is transmitted.

| Finding | Raised when |
|---------|-------------|
| Disconnect flood | 20 or more deauthentication / disassociation frames for one access point within 10 s, or 5 or more sent to everyone (broadcast). Names the network, the targets and the reason codes |
| Fake network flood | 20 or more new access points within 10 s, after the first 30 s of a capture (the first sweep finds every real network at once) |
| Join flood | 30 or more different devices authenticating to one access point within 10 s |
| Possible evil twin | A network name that is protected (WPA2/WPA3) on one access point but open, WEP or WPA1 on another. Mixed WPA2/WPA3 is normal and isn't flagged |
| Cloned access point | One address advertised with channels or security that keep switching (two radios using one address) |
| Answering for many networks | One address advertising 3 or more network names within 2 minutes, how KARMA-style rogue access points lure devices |

Each finding shows what was seen, when, on which channel and why it matters; it's also added to
the **Alerts** log and, if desktop alerts are on, sent as a notification. While hopping, the card
hears each channel only part of the time: lock it to one channel to watch a network closely. A
finding is a strong hint, not proof (a guest network can share a name with a protected one).

How it works: the app runs itself as `alfa-manager --helper monitor-session <iface>` through
pkexec. That helper only accepts a wireless interface already in monitor mode, streams frames to
the app as pcap, and takes four commands (`channel`, `hop`, `inject`, `quit`), each strictly
checked. When the app stops the capture or quits, it closes the helper's input and the helper
exits, so nothing is left running as root. Decoding, statistics and the recording all happen in
the app, as your user.

Only capture where you're allowed to; contents of protected networks stay encrypted, and the app
only reads frame headers and network names. Tables are bounded (2,000 access points, 4,000
devices, the latest 3,000 frames), so floods of made-up addresses can't use up memory.

## Soft AP

The soft AP runs **only on the Alfa AWUS036H** (the `rtl8187` driver it was built and tested
for). The AWUS036H's driver has no access-point mode, so the app builds one itself: **Soft AP** (in the
Mode row) switches the card to monitor mode and the app acts as the access point, sending beacons,
answering devices that want to join, and passing their traffic through a virtual network
interface. It's an **open network for testing and labs**: unencrypted, a few Mb/s, and phones in
power-saving mode may drop now and then.

Set a name, a 2.4 GHz channel, whether to share internet and whether to **approve devices
manually** (on by default), then **▶ Start soft AP** (it asks for your password: it needs root for
the network interface, DHCP server and firewall).

While it runs:

- **Approval ON / OFF**: with approval on, every device that joins is held at the door: it can
  associate, but gets no address and nothing it sends gets through. It appears in **Waiting for
  your approval** at the top, with a desktop notification, and you choose:

  | Button | Effect |
  |--------|--------|
  | ✔ Approve | Let it in now. Its pending DHCP request completes and it's online in a second or two |
  | Deny | Turn it away this time (it may ask again) |
  | Block | Turn it away now and every time |

  An approval lasts **for that one connection**: when the device disconnects (or times out), it
  must be approved again, even if it connected before. Devices that give up while waiting stay in
  the list for 10 minutes; approving one lets it straight in on its next try. A device nobody
  approves is sent away after 5 minutes. Switching approval off lets everyone who's waiting in.
- **Internet sharing ON / OFF**: one button. On, devices reach the internet through this laptop;
  off, they stay connected but can only reach the laptop. Either way they **can't reach your home
  network** (router, NAS, other devices: all private address ranges are blocked).
- **Website log ON / OFF**: whether the Websites tab (below) records anything. On by default
  (a setup option, remembered); turning it off stops recording, and the list so far stays until
  you clear it.
- **Device monitor**, in five tabs:

  | Tab | Shows |
  |-----|-------|
  | Connected | Devices on the network: name (DHCP hostname, or maker), MAC, IP, signal, download/upload, connected since |
  | Attempting | Devices looking for this network by name, joining, or refused, in the last 10 minutes |
  | Past | Devices that were connected and left, with why (left, timed out, disconnected by you) and totals |
  | Blocked | Devices you blocked; they're refused whenever they try |
  | Websites | The sites each device visited, by name (see *Website log* below) |

  **Disconnect** (it may rejoin), **Block** and **Unblock** act only on devices of this soft AP.
  **Websites** opens the Websites tab for that device.
  Device history survives stopping and restarting the soft AP while the app is open.
- **Activity**: a running log (joined, got an address, left, refused...).

### Website log

The **Websites** tab lists, per device, the **names** of the sites it visits, the way a home
router's traffic log or a DNS filter would:

| Column | Shows |
|--------|-------|
| Site | The site (`youtube.com`), or with *Group by site* off each server name (`rr3.sn-….googlevideo.com`). Hover a grouped row for the names in it |
| Service | A friendly name for well-known services whose names don't say whose they are, e.g. `googlevideo.com` → YouTube video, `fbcdn.net` → Facebook/Instagram media |
| Seen as | **DNS**: the device looked the name up · **HTTPS** / **QUIC**: it opened a secure connection with that name · **HTTP**: an unencrypted request |
| Requests | Lookups plus connections opened |
| Down / Up | Data exchanged with that site, matched by connection |
| First / Last | When; a green dot means active in the last 15 seconds |

Filter by device (or use a device's **Websites** button) and by name or service, sort by any
column, **Export CSV** to `~/alfa-exports/`, or **Clear**.

How it works: the soft AP's helper already passes every packet between the devices and the
laptop, so it reads the names that travel in the clear: DNS questions and answers, the server
name a device sends when it opens a TLS connection (over TCP, reassembled when it spans several
packets) or a QUIC connection (its first packets are encrypted with keys anyone can derive from
the packet, by design; the app decrypts just those, RFC 9001), and the `Host` of plain HTTP
requests. Data is then counted per connection.

What it can't see, by design:

- **Pages, searches, messages, anything inside HTTPS**: only the site name is visible. For plain
  HTTP it also keeps only the name, never the path.
- **Names hidden from the network**: Private DNS / DNS-over-HTTPS set to a specific provider,
  VPNs, and iCloud Private Relay hide the names (traffic then shows up under the relay or VPN).
  With Encrypted Client Hello, the secure connection shows the provider's public name, but the
  DNS lookup still shows the real one.
- IPv6 traffic: the soft AP hands out IPv4 addresses only.

Privacy: the log is kept **in memory only**, for as long as the app is open (it survives stopping
and restarting the soft AP), and is written to disk only when you click *Export CSV* (or turn on
*Troubleshooting*, whose log has every line the helper sends). Only watch devices you own or have
permission to monitor. Privacy mode hides device names and MACs here but not the site names.

The inspector runs inside the root helper on packets from untrusted devices, so it is written
defensively: every read is bounds-checked, its tables are capped (connections, names,
handshakes in progress), it's tested against truncated and randomly corrupted packets and
against real `curl` and Chrome handshakes (`src/testdata/`), and if it ever failed it turns
itself off and says so instead of taking the network down.

Good to know:

- The soft AP always uses the card's **factory MAC** (`00:c0:ca:…`) as its BSSID, even if you
  changed the card's MAC in Card settings. In monitor mode the driver reloads the factory address
  into the chip, and the hardware only acknowledges frames sent to that address. With any other
  BSSID, devices get no acknowledgements: Android limps along with thousands of retries, iPhones
  give up after a few seconds.
- **Troubleshooting:** tick *Save a capture of the handshakes and a log* before starting. Frames
  to and from the soft AP (cut at 600 bytes), probe requests and what it sends are saved as
  `~/alfa-captures/softap-<time>.pcap` (opens in Wireshark), with an event log next to it.
- If the card drops off USB while the soft AP runs (a knock, a loose cable, a USB reset), the
  soft AP stops and says so. The card comes back in managed mode within a second or two: press
  **Soft AP** and **Start** again. If it keeps happening, plug it straight into the laptop or use a
  powered USB hub; the AWUS036H draws a lot of power while transmitting.
- Under heavy downloads the card's transmit queue can fill up; the soft AP waits briefly for it
  to drain rather than dropping frames, and only warns if transmitting stops altogether.

Guardrails:

- It won't use the name of any network heard nearby, and stops at once if another access point
  starts broadcasting its name, so it can't be used to impersonate someone's Wi-Fi.
- Disconnect/block frames only ever go to devices associated with this soft AP.

What it changes on the system, all undone when you stop it, quit the app, or the helper exits for
any reason:

| Thing | Detail |
|-------|--------|
| `alfaap0` | A TAP interface, `10.84.42.1/24`: the devices' gateway |
| `dnsmasq` | DHCP (`10.84.42.10`–`.200`) and DNS on `alfaap0` only |
| Firewall | `iptables` rules tagged `alfa-softap`: DHCP + DNS to the laptop only; with sharing on, forwarding and NAT to the internet with private ranges dropped. Works alongside `ufw` |
| IP forwarding | Turned on only while sharing; the previous value is saved and restored |

If the helper is ever killed outright, the next start removes leftover `alfa-softap` rules and
restores IP forwarding. To clean up by hand:

```bash
sudo iptables -S | grep alfa-softap; sudo iptables -t nat -S | grep alfa-softap
```

(replace `-A` with `-D` in each line printed and run it with `sudo iptables` / `sudo iptables -t nat`).

## Card settings

The **Card settings** button (top right) opens a side panel for the selected card.

| Section     | What you can do |
|-------------|-----------------|
| Status      | Driver and kernel version, firmware, USB id and port, supported modes, connected network, channel. **Radio** shows rfkill state, with an *Unblock* button for a software block (airplane mode); a hardware switch can only be flipped by hand |
| TX power    | *Automatic* or a *Fixed* 0–30 dBm, with the current value and the country's limit. The kernel caps anything above the limit |
| Country     | The current regulatory domain (`00` = the restrictive world default) and its rules in plain words: allowed frequency ranges, max power, passive-only and radar (DFS) ranges. Set a two-letter code such as `IN` or `US` |
| MAC address | Current and factory address, *Randomize* (optionally keeping the vendor prefix), set your own, or *Restore factory* |
| Ad-hoc      | In ad-hoc mode: join or create an open network by name and channel 1–13, and leave it |

Things to know:

- **Use your real country.** It decides which channels and power levels are legal where you are.
  The setting applies to all Wi-Fi cards and resets at reboot. A connected access point can also
  advertise a country that the kernel takes into account.
- **TX power on the AWUS036H:** the `rtl8187` driver sets power from the card's factory
  calibration and doesn't apply user limits, so on this card the setting only changes the value
  the kernel reports. It works on cards whose drivers support it.
- **MAC changes** briefly take the card down and aren't saved: replugging or rebooting restores the
  factory address, and NetworkManager may apply its own MAC policy when it connects.
- **Ad-hoc networks** are open (no encryption) and get no IP address automatically: give each
  device one yourself, e.g. `sudo ip addr add 10.42.0.1/24 dev <if>`.
- Mode and MAC changes on a **connected** card ask for confirmation first, since they disconnect it.
- Every change except *Unblock* needs root, so without `CAP_NET_ADMIN` you'll get the password
  prompt each time. The app re-runs itself as `alfa-manager --helper <action> <args>` through
  pkexec; the helper only accepts these few actions, strictly checked, on a real wireless interface.

## Limits of this adapter

The AWUS036H is 2.4 GHz-only, 802.11b/g. The in-kernel `rtl8187` driver supports **managed**,
**monitor** and **ad-hoc** modes, but not AP mode.

## Code layout

```text
src/
  main.rs      CLI flags, window setup, --list output (text or JSON)
  theme.rs     look and feel: fonts, sizes, spacing, colours (dark and light), shared widgets
               (switch, tags, cards)
  app.rs       egui UI: toolbar, AP table, session history pane, status bar, App menu,
               remembered settings
  settings.rs  settings file: load (tolerant of old or damaged files), atomic save
  privacy.rs   privacy mode: aliases for names, masked MACs, scrubbing of free text
  setup.rs     password-prompt setup: polkit policy + root-owned helper copy, setcap
  card_ui.rs   Card settings side panel (status, TX power, country, MAC, ad-hoc)
  analysis_ui.rs  Channels view: congestion chart and channel advice
  details_ui.rs  network detail panel: signal chart, finder, watch, decoded beacon
  analysis.rs  evil-twin detection and channel scoring
  ap_details.rs  full decoding of beacon information elements
  alerts.rs    alert rules, in-app log, desktop notifications
  oui.rs       vendor lookup from the system's IEEE OUI registry
  netlog.rs    all-time network history, saved between runs
  export.rs    CSV / JSON export of the list, session and all-time history
  stats.rs     totals and breakdowns; stats_ui.rs draws the Stats tab
  monitor_ui.rs  monitor view: capture controls, counters, channel bars, AP/client/probe tables
  monitor.rs   capture session (helper process, pcap recording), frame statistics, air time,
               roaming, the frame log
  ids.rs       attack detector: disconnect / fake-network / join floods, evil twins, cloned
               access points, access points answering for many networks
  frame_info.rs  frames in plain words for the frame viewer: summary, details, hex dump
  monitor_helper.rs  the root capture helper: packet socket, channel hopping, injection test
  frames.rs    pcap stream, radiotap and 802.11 decoding, air time, made-up frames for tests and --demo
  softap_ui.rs   Soft AP view: setup, internet switch, device monitor, activity log
  sites_ui.rs  Websites tab: per-device site list, grouping, filters, CSV export
  sites.rs     website log inspector (in the helper): DNS, TLS/QUIC server names, HTTP Host,
               data per site; bounded tables
  quic.rs      QUIC Initial decryption (RFC 9001 / 9369) to read the ClientHello
  domains.rs   group names by site (system Public Suffix List), well-known service names
  softap.rs    soft AP session (pkexec helper) and the device tracker
  softap_helper.rs  the root soft AP: TAP, dnsmasq, firewall/NAT, channel, cleanup
  ap_engine.rs  the access-point protocol: beacons, auth/association, data bridging
  rawio.rs     raw packet socket, polling and stdin commands for the helpers
  history.rs   in-memory session history: per-AP samples, best signal, first/last seen
  card.rs      runs card changes; NetworkManager hand-off around mode switches
  privileged.rs  the root-only actions: strict validation, in-process or via pkexec helper
  netdev.rs    ioctls (link up/down, MAC), ethtool driver info, rfkill, MAC helpers
  scanner.rs   background thread: refresh every 1 s, scan on interval, NetworkManager fallback
  nl80211.rs   minimal generic-netlink/nl80211 client (interfaces, modes, scan, TX power,
               regulatory domain, ad-hoc)
  ap.rs        802.11 information-element decoding: SSID, RSN/WPA, HT/VHT/HE, quality %
  device.rs    interface details from sysfs (driver, USB id), Alfa detection
  png.rs       tiny PNG writer for --screenshot
```

```bash
cargo test
```

## Disclaimer

- **Not affiliated with ALFA Network.** This is an independent project; it isn't made, endorsed
  or supported by ALFA Network Inc. "Alfa" and the model names are trademarks of their owners and
  are used only to say which hardware the app was built for.
- **No warranty.** The app is provided as is, without warranty of any kind, and you use it at
  your own risk. It was tested with one card on one system (see
  [Tested hardware](#tested-hardware)) and **may not work with other Alfa cards** or other
  Wi-Fi hardware.
- **It changes your system when you ask it to** (after the password prompt, unless you granted
  capabilities): it switches the card's mode and MAC address, sets the Wi-Fi country, tells
  NetworkManager to stop or resume managing the card, and for the soft AP creates a network
  interface, starts `dnsmasq`, adds firewall rules and turns on IP forwarding. It's built to undo these changes, but a crash, a power cut or an
  unplugged card can leave some behind; a reboot resets most of them, and the sections above
  show how to undo the rest by hand. Pick the right card: switching the card that carries your
  internet connection disconnects it.
- **Use it only with authorization.** Wi-Fi scanning and monitor-mode capture can reveal nearby
  network names, device identifiers, probe requests and other frame metadata; unencrypted traffic
  may expose contents as well. Encryption does not make it appropriate to collect traffic without
  permission. Capture, analyze or retain traffic only on networks and devices you own, or where
  you have clear, explicit authorization from the network owner and affected users. Do not use
  this app to spy on people, track devices, inspect private communications, collect credentials,
  or disrupt networks. Active test transmissions also require authorization. Laws vary by
  location; check the rules that apply before using these features.
- **Respect users' privacy.** The soft AP is open and unencrypted, and its website log records the
  names of sites devices visit. Clearly tell users what is monitored and logged before they
  connect, obtain their consent, and provide a way to opt out. Collect only what is needed to
  perform an authorized test, restrict access to captures and logs, and delete them when the test
  is finished. Do not publish or share data that could identify people or reveal their activity.
- **Follow radio regulations.** Set your real country so the card stays within the channels and
  transmit power allowed where you are.
