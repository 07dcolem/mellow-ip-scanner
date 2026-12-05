# Changelog

## 0.1.5

- The full window title shows the radar logo, drawn in the theme accent color.
- README style and logo packaging: logo files under assets/, the scan screenshot at assets/screenshot.png, and the marketplace card at preview.png.

## 0.1.4

- The plugin no longer sets or checks its own Hyprland shortcut. It writes nothing under `~/.config/hypr` or `~/.local/state/default/hypr`. The last scan is still `~/.local/state/mellow-ip-scan/last-scan.json`. The README shows the bind line to add by hand. An existing 0.1.2 marked block in `~/.config/hypr/bindings.lua` is left as it is.

## 0.1.3

- Stopping a scan records the cancel in the signal handler and stops the ping, name-lookup, and port-check programs from another thread. The handler does not take the cleanup lock and does not wait on those programs.
- Setting Super+Alt+N does not write `~/.config/hypr/bindings.lua`. It creates `~/.local/state/default/hypr/helpers.lua` only when that path is absent. Opening the panel does not create that file and does not reload Hyprland. The file runs Omarchy's helpers, then adds the chord after the rest of the config has loaded, and only when Hyprland has not already registered that chord. The check includes another spelling, a bind from another file, and a physical keycode for the same key on a listed layout. An unlisted layout, or a keyboard module that does not answer, counts every Super+Alt `code:` bind as that chord and does not guess keycode 57. A personal bind whose description is Mellow IP Scan is registered. The loader holds back only this plugin's panel id on `SUPER + ALT + N`. An older marked block in `bindings.lua` is not rewritten. Set publishes the helpers loader when that block is present and the helpers path is absent. An existing file at the helpers path is left in place, so a direct bind beside it is not moved into this check. An older `~/.local/state/hypr/bindings.lua` is not replaced.
- The dropdown is wide enough for the whole key line. `w wake` stays on screen.
- In the host list, the selected row keeps the stronger fill. The row under the pointer uses the lighter hover fill, in the dropdown and the window.
- In the full window, name, vendor, and ports grow to the longest value, then share the width that is left. Latency, MAC, and source stay as wide as a full value. Ports stays on its header until a host has an open port. The dropdown still hides a column that does not fit.
- The filter text and latency lines have a label above the field. A faded example stays in an empty field until you type. Latency shows that example while the limit is off.
- Options shows Set Super+Alt+N above the Range and ports label, in the dropdown and the window, while that chord is free. `b` sets it. That button has no hide control. Dismissing the offer under Open full does not hide it.
- Stopping a scan terminates the ping, name-lookup, and port-check programs it started, including when those programs have no deadline of their own.

## 0.1.2

- Setting Super+Alt+N reads `bindings.lua` again after the Hyprland checks and appends the marked block to that current file.
- If the reload reports a new config error, only that marked block is removed. Bindings saved while the check was running stay in the file.

## 0.1.1

- The filter text and the latency line show the keyboard cursor.
- Filters Back returns to the host you left, the same as Esc and Back on Options.
- Copy and Wake use that host from Filters and Options.
- On the dropdown, `b` sets Super+Alt+N while the offer is showing. `x` on the host list dismisses the offer. Nothing is written until `b` or the Set button.

## 0.1.0

- First release of Mellow IP Scan.
- Ping discovery for up to 1024 addresses, with optional TCP checks on 22, 80, 443, 445, 3389, and 9100.
- MAC address, vendor from the system hwdata file, hostname from DNS and mDNS, and latency.
- Bar widget, keyboard dropdown, and a separate window. The dropdown can set Super+Alt+N to open the dropdown. The window has no global key.
- Filters, copy, CSV and text export, range presets, Wake-on-LAN, and a saved last scan with its time.
- Copy, export, wake, and re-detect no longer cancel a scan that is already running.
- The host list stays in address order, and the highlight follows the host you moved to.
- Saving a preset name again updates it. `x` removes the focused preset.
- A missing settings key no longer resets the other options. Port-check and preset status messages clear on their own.
- Fields, presets, and the main actions accept the mouse. The dropdown title row has Open full (v).
- The first launch detects a sensible subnet when none is saved. Empty option fields show a gray example until they are clicked or selected.
- A fade and a scrollbar show when the host list continues below the dropdown or the window. The window list uses the height the window has.
- The key hint line stays fully visible when the window is maximized.
- Name, latency, MAC, vendor, ports, and name source appear as columns when the row is wide enough. Options sets which of those come first. A missing program for one of them stays on screen as a warning.
- The open-port warning names the package to install, `openbsd-netcat`.
- The dropdown title row has Open full (v). `v` opens the full window. The dropdown can set Super+Alt+N to open the dropdown. The full window has no global key.
- The Super+Alt+N offer sits under Open full and the host count. Its x hides the offer and does not ask again.
- The last scan time uses the bar clock's date and time pattern.
- The action buttons and the key hints stay on one line in a narrow window.
- The IP and MAC columns are wide enough for a full address. A MAC that does not fit is left off the row and shown on the focused host.
