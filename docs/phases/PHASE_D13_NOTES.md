# Phase D13: parity with the phones' 4.0.2

Status: written in a Cowork session on 2026-12-08, which cannot build. The first
`./gradlew test` on the Mac compiled clean and ran 213 tests: 206 passed, 5 skipped, 2 failed.
Both failures were in desktop tests, not in the app, and are fixed (see below). The second run
was green, and so were the device checks under Verify, run the same day on the Mac against the
phone on 4.0.2.

Version: 1.1.0 (`AppVersion.VERSION` and `packageVersion`).

## What landed

| Piece | Where |
|---|---|
| Vendor sync | Every tree, from CarrierPonyAndroid `main` at 0499f15 (4.0.2). Core gains the ML-KEM-768 + X25519 composite KEM, v6 identity generation and import, `CPContactKey`, `CPKeyTrust`, `CPSignatureRepair` and nine new test classes with their vectors. App gains `PairingCaps`, `GroupRules`, `ContactRequestStore` and the 3.1.0 to 4.0.2 changes to `ChatStore`. No Android import arrived in a file that is not already excluded |
| New identities are v6 | `DesktopAccounts.create` calls `generateV6Identity`. Existing v4 identities stay v4. A restored phone backup of either kind works as before |
| Twins | `DesktopSealedKeyStore.existingDevice()`. No other twin needed a change: `IdentityStore`, `PassphraseVault`, `GroupKeyStore`, `LanDiscovery` and `WanDirectBridge` are unchanged upstream since the last sync, and so are `AppSupport` constants, `UiFormat`, `FilesScreen` and `LegalContent` |
| Stack wiring | `DesktopSession`: `signerKeys`, `updatePeerCaps`, `contactRequest`, `peerSeen`, a `ContactRequestStore` per account, drafts saved on stop. `AppController.lock()` drops the core's unlocked-key caches |
| Pairing | `DesktopPairing`: a v6 identity refuses an invite from an app that cannot hold it (before the relay is asked), invites and contacts carry caps, every contact is told the caps once (`announceCapsIfNeeded`, on the refresh pass), the waiting-for-pairing set (`awaitingPeers`), `addContactByKey`, `acceptContactRequest`, `declineContactRequest` |
| Messages screen | Notices above the list for contact requests and for held envelopes (plural wording from 4.0.1, Dismiss hides it). In a conversation: the waiting-for-pairing line, the disappearing timer (menu, dialog, header label), Copy on a message, unsent text kept per thread, and a thread that follows a new message only at its end or when the message is yours. Compose menu: Add by public key |
| Dialogs | `AddByKeyDialog` (paste or open a file, copy or save your own key), `ContactRequestsDialog`, `DisappearingDialog`, `ImportKeyDialog`. New group and add members say who must update when the group would include a v6 identity. Subscribe says when the channel's admin must update. The invite screen shows the 4.0 note for a v6 identity |
| Settings | Accounts: Pair with Someone and Add by public key (the phones keep pairing in Settings, and the compose menu in Messages was the only door once the inbox had a contact), Restore from Backup and Import a Key as their own buttons, copy or save this account's public key, Resync sealed delivery with its confirm. About: link to the crypto core. More from NorseHorse: TapPony, HashPony, StegPony |
| First run | Import a Key next to Create and Restore |
| CLI | `pubkey`, `add-key`, `requests`, `accept-request`, `decline-request`. `import-key` takes v6 keys through the vendored `KeyImport` |
| Selftest | A v6 identity is generated, signs, and trades envelopes with a v4 one, so a packaged runtime that cannot run the composite KEM fails CI |
| Strings | Two desktop keys in nine languages (`d_inbox_contact_requests`, `d_import_body`). Everything else reuses Android's keys |
| Tests | `DesktopPairingTest`: caps on invites, the v6 refusal leaving the token unused, add by key through to a conversation, decline, and the four ways a key is refused. `FakeRelay.strictRecipients` answers 404 for a fingerprint with no device. `I18nTest` accepts a plural form English lacks (Russian few and many); the vendored strings have plurals for the first time |

## Decisions that are not obvious from the code

The sync ran without `tools/sync-vendor.sh`. The script deletes and recopies, and deleting is off
in the mounted folder. Each tree was copied over itself and `diff -rq` confirmed nothing exists
only on the vendor side. Upstream removed no file between 3.0.0 and 4.0.2, so the result is the
same. `vendor/README.md` records this.

`announceCapsIfNeeded` runs before `sweep` inside ChatStore's `pairingSweep` hook, which is where
AppModel calls it. The hook runs outside the receive lock, so `sendCaps` is safe there.

`AddByKeyResult` has no `NotReady`. On the phones it covers a store that does not exist yet; a
`DesktopSession` always has one.

The contact-request notice uses a desktop string because Android's says "Tap to review".

The import screen uses a desktop string because Android's says the key unlocks with the app lock
and that importing replaces the current identity. On desktop the passphrase goes into the vault
and an import adds an account.

Remove (per account) is the desktop's Sign Out. Reset App is not built: it would erase the vault
and every account from inside a running session, and that deserves its own change with a test.

The Windows title bar item from the 1.1.0 plan is not part of this phase. It needs JNA on the
classpath and a check of the msi and the jpackage module list on a real build.

Not ported, by design: SMS, push and UnifiedPush, App Lock (the launch passphrase and idle lock
cover it), Nostr and WAN-direct toggles (post-1.0 transports), picking a key from a key app
(Android's OpenPGP API), opening a key file with the app (no file association is registered).

## The two first-run test failures

`I18nTest.everyKeyTheUiUsesExists` flagged `inbox_held_messages`. It is the first plurals key
the window reads, and the test only knew single-template keys. It now accepts a key that has
plural forms.

`LanDirectTest` failed at "both sides need the pair key". The test used `resyncSealedKeys()` to
repeat a key announcement that was lost because the peer had not registered yet. Since 3.3.3
the store shares inbound keys at most once every 30 seconds, so a resync right after `start()`
regenerates the key and shares it on a later pass, not at once. The test now registers the
second peer with the relay before the first one starts, so nothing is lost and no resync is
needed. In the app this only means Resync sealed delivery can take up to half a minute to reach
contacts, which is what its done message already says.

## Open questions

1. TapPony, HashPony and StegPony have no icon under `src/main/resources/icons/`, so their rows
   draw the letter placeholder. Three PNGs named `tappony.png`, `hashpony.png`, `stegpony.png`
   fix it.
2. The platform lines in `PonyApps.ALL` for the older entries date from September and were left
   alone.
3. `README.md` still says 1.0.0 is in preparation.

## Verify

1. `./gradlew test`. The vendored core suite runs with it, including the iOS interop vectors.
2. `./gradlew run --args="selftest"`: nine steps.
3. A new desktop account is v6 (64-character fingerprint in Accounts) and pairs both ways with
   the phone on 4.0.2, by invite and by QR.
4. An existing v4 desktop account still opens, still talks to its contacts, and the phone side
   shows no change.
5. Add by public key from desktop to phone and from phone to desktop: the request appears,
   accept and decline both behave, the waiting line clears once the other side answers.
6. Disappearing timer set on desktop shows on the phone, and the reverse.
7. Type in two threads, lock, unlock, quit, relaunch: both drafts are still there.
8. A group with a v6 member and a contact still on 3.x: creation is refused and names them.
9. Import a v6 key exported from PGPony, with and without a passphrase.
