# Alfa Manager

A small Rust desktop app for the **Alfa AWUS036H** (Realtek RTL8187L, USB `0bda:8187`).
It lists nearby Wi-Fi access points with their signal quality, keeps a history of every AP heard
during the session, and switches the card between managed and monitor mode.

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
The same capability also lets the app switch modes without a password prompt.

## Monitor mode

The **Mode: Managed | Monitor** toggle in the top bar switches the selected card. Modes the
hardware doesn't support are greyed out; the info line lists what it supports.

Switching to **Monitor**:

1. tells NetworkManager to stop managing the card (`nmcli device set <if> managed no`, runtime
   only: a reboot undoes it),
2. brings the interface down, sets its type to monitor, and brings it back up.

Switching to **Managed** does the reverse and hands the card back to NetworkManager, then scans.

- Step 2 needs root. Without `CAP_NET_ADMIN` the app re-runs itself through **pkexec**, so you get
  the normal desktop password prompt. Cancelling it leaves the card as it was.
- If the card is connected to a network, the app asks before switching, since switching
  disconnects it (pick the wrong card and you lose your internet connection).
- In monitor mode the AP table is replaced by a notice, *Scan now* is disabled and the session
  history is **paused** (APs aren't marked gone just because the card stopped scanning).
- Capture with your usual tools on the same interface, e.g. Wireshark, `tcpdump -i <if>`
  or `airodump-ng <if>`.

To undo by hand if anything gets stuck:

```bash
IF=wlan0  # your card's interface name, as shown in the app's interface picker
sudo ip link set $IF down && sudo iw dev $IF set type managed && sudo ip link set $IF up && nmcli device set $IF managed yes
```

## Limits of this adapter

The AWUS036H is 2.4 GHz-only, 802.11b/g. The in-kernel `rtl8187` driver supports **managed**,
**monitor** and **ad-hoc** modes, but not AP mode.

## Code layout

```text
src/
  main.rs      CLI flags, window setup, --list output
  app.rs       egui UI: toolbar, AP table, session history pane, status bar
  history.rs   in-memory session history: per-AP samples, best signal, first/last seen
  mode.rs      managed/monitor switching: NetworkManager hand-off, pkexec helper, link up/down
  scanner.rs   background thread: refresh every 1 s, scan on interval, NetworkManager fallback
  nl80211.rs   minimal generic-netlink/nl80211 client (interfaces, modes, scan dump, trigger)
  ap.rs        802.11 information-element decoding: SSID, RSN/WPA, HT/VHT/HE, quality %
  device.rs    interface details from sysfs (driver, USB id), Alfa detection
  png.rs       tiny PNG writer for --screenshot
```

```bash
cargo test
```
