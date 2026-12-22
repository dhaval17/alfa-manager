# Alfa Manager

A small Rust desktop app for the **Alfa AWUS036H** (Realtek RTL8187L, USB `0bda:8187`).
It lists nearby Wi-Fi access points with their signal quality, keeps a history of every AP heard
during the session, switches the card between managed, monitor and ad-hoc mode, and manages TX
power, country (regulatory domain), MAC address and radio state.

## What it shows

For every BSSID the adapter hears:

| Column    | Meaning |
|-----------|---------|
| SSID      | Network name, `<hidden>` for hidden networks; `●` marks the AP you're connected to |
| BSSID     | AP MAC address |
| Ch        | Channel (hover for frequency, band and beacon interval) |
| Signal    | Received signal in dBm, as reported by the driver |
| Quality   | 0–100 % bar: −100 dBm = 0 %, −40 dBm = 100 % (same scale as NetworkManager); hover for a rating |
| Security  | Open / WEP / WPA / WPA2 / WPA3 / Enterprise / OWE, plus a `WPS` tag when WPS is on |
| Standard  | 802.11 modes the AP advertises (b/g/n/ac/ax/be) |
| Width     | Channel width (20/40/80/160 MHz) |
| Seen      | How long ago the AP was last heard; rows older than 10 s are dimmed |

Click a column header to sort. The filter box matches SSID, BSSID or security.

## Session history

The pane under the live table keeps **every AP heard since the app started**, so networks that drop
out of range don't vanish. Nothing is written to disk: the history ends when you close the app.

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

The interface picker lists every wireless interface. If the AWUS036H is plugged in it's selected
automatically (it's recognised by its USB ID plus Alfa's `00:c0:ca` MAC prefix).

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
    --card               open the Card settings panel at start
    --screenshot <FILE>  open the window, save a PNG once results are in, then exit
    --screenshot-delay <SECS>  how long to run before that screenshot (default 4)
```

## How scanning works (and why it doesn't need root)

The app talks to the kernel over **nl80211** directly (generic netlink, no extra crates).

- **Reading results**: the kernel's scan cache can be read by any user, so the list always works.
- **Starting a scan** needs `CAP_NET_ADMIN`. Without it the app asks **NetworkManager** to scan
  instead, which desktop users are normally allowed to do. NetworkManager may turn down a request
  if it scanned a moment ago; the status bar says so, and the next auto-scan tries again.

To let the app start scans itself (faster, and works on interfaces NetworkManager doesn't manage),
give the binary that one capability instead of running the GUI as root:

```bash
sudo setcap cap_net_admin+ep target/release/alfa-manager
```

Rebuilding replaces the binary, so run `setcap` again after each `cargo build`.
The same capability also lets every card change below apply without a password prompt.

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
- Outside managed mode the AP table is replaced by a notice, *Scan now* is disabled and the
  session history is **paused** (APs aren't marked gone just because the card stopped scanning).
- In monitor mode, capture with your usual tools on the same interface, e.g. Wireshark,
  `tcpdump -i <if>` or `airodump-ng <if>`.
- In ad-hoc mode, join or create a network in **Card settings** (below).

To undo by hand if anything gets stuck:

```bash
IF=wlan0  # your card's interface name, as shown in the app's interface picker
sudo ip link set $IF down && sudo iw dev $IF set type managed && sudo ip link set $IF up && nmcli device set $IF managed yes
```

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
  main.rs      CLI flags, window setup, --list output
  app.rs       egui UI: toolbar, AP table, session history pane, status bar
  card_ui.rs   Card settings side panel (status, TX power, country, MAC, ad-hoc)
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
