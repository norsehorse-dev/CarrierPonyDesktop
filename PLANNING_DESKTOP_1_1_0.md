# CarrierPony Desktop 1.1.0: planning

Status: planning (opened 2026-09-23). Seeded from the first tester report on the 1.0.0 Windows
build (PC to Android, relay and LAN-direct). The report confirmed text, text plus files and
LAN-direct all work; the items below are what it found missing. Item 1 is small enough to ship
alone as 1.0.1 if it lands before the rest.

## 0. Parity with the phones' 4.0.2

Added 2026-12-08. The desktop was still on the 3.0.0 vendor sync, so it could not hold a v6
contact and a v6 phone identity refused to pair with it. Phase D13 re-syncs `vendor/` to
CarrierPonyAndroid 4.0.2 and brings over what the phones gained since: v6 identities with
ML-KEM-768 + X25519, pairing caps, add by public key and contact requests, the group rule, held
messages and the waiting-for-pairing line, the disappearing timer, copying message text, drafts,
and importing a v6 key. The record, the decisions and the verify list are in
`docs/phases/PHASE_D13_NOTES.md`. Built, unit suite and device checks green on 2026-12-08.

Item 2 below is done as part of D13 except Reset App. Item 1 is still open.

## 1. Title bar stays white in the dark theme (Windows)

Priority: high (first thing a Windows user sees). Origin: tester report, Sep 2026, screenshot of
Windows 11 with Theme = Dark.

The window uses native decorations (`Window(...)` in `Gui.kt`), so Windows draws the caption bar
itself and paints it light unless the window opts in to dark mode. Compose has no API for this.

Fix: call `DwmSetWindowAttribute(hwnd, DWMWA_USE_IMMERSIVE_DARK_MODE, TRUE)` on the AWT window.

- Attribute 20 on Windows 10 20H1 and later and on Windows 11; fall back to 19 on older Windows 10
  builds when 20 returns an error. Ignore failure on anything older.
- HWND from `Native.getComponentPointer(window)`. Needs `net.java.dev.jna:jna-platform` (adds JNA
  to the classpath; check the msi and the jpackage module list still build).
- Apply once the window is displayable, and again whenever the resolved theme changes
  (`ThemeState`, including System following the OS setting), so switching Light/Dark in Settings
  updates the caption live. On Windows 10 the caption only repaints after a non-client redraw;
  nudge it with `SetWindowPos(..., SWP_FRAMECHANGED)` if needed.
- Windows 11 22H2+ can also take `DWMWA_CAPTION_COLOR` (35) to match the app's black canvas
  exactly. Optional; the plain dark caption is enough for 1.1.0.
- macOS: set `apple.awt.application.appearance` to `system` in `main()` before AWT starts so the
  title bar follows the OS. An explicit Dark or Light choice only takes effect at next launch on
  macOS; say so in the help text on that platform rather than fight AppKit.
- Linux: the window manager draws the decoration from the GTK theme. Nothing to do.

Verify: Windows 10 and 11, toggle System/Light/Dark with the window open; macOS with the OS in
light mode and the app on Dark.

## 2. Account settings parity with the phone apps

Priority: medium. Origin: same tester report ("missing options in account settings").

The desktop Accounts card has Edit Profile, Back Up Identity and Add account (restore lives inside
Add account). The Android Account and support sections carry more. Candidates, split by whether
they belong on desktop:

Bring over for 1.1.0:
- Restore from backup and Import key as their own buttons, not only through Add account.
- Resync sealed sender (the Android `settings_sealed_resync` action and its confirm dialog).
- Sign out / Reset app, with the same confirm wording as Android.
- Open source links (app repo, crypto core) next to the existing feedback, privacy and terms rows.

Stays out, by design:
- SMS transport (phone only).
- Nostr and WAN-direct toggles: on the post-1.0 roadmap with those transports, not a settings
  gap. They arrive with the transports.
- App lock toggle: desktop already locks through the launch passphrase and the idle timer in
  Notifications and lock.

Verify: every string already exists in `vendor/app-strings`, so no new translations should be
needed for the ported rows. Check each action against a restored phone identity and a fresh one.

## 3. Considered, not taken

- Icon redesign (tester sent a speech-bubble variant because the current icon's envelope can read
  as a mail client). Not adopting: the proposed icon uses a different color scheme, and changing it
  means updating the brand across iOS, Android and desktop plus the store listings. Revisit only
  as part of a deliberate brand pass.
- Email as a transport: tracked cross-platform in CarrierPonyAndroid `PLANNING_EMAIL_TRANSPORT.md`,
  not a desktop-only item.
