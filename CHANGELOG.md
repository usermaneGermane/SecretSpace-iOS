# Changelog

Every released version of SecretSpace-iOS, newest first. Built from the [GitHub releases](https://github.com/usermaneGermane/SecretSpace-iOS/releases). Download, install and checksum notes are left out: they are on each release page. Pre-releases (test versions) are marked.

## [6.0.1](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v6.0.1) - 2027-01-01

**SecretSpace for iPhone 6.0.1:** syncs by itself.

- **Sync after every change.** A second after you add, edit, archive, restore, delete, move or import something, the app syncs by itself, quietly. It never asks anything; a question waits until you press **Sync**. It is on for every account on a server; turn it off under *Settings → Sync server*.
- **When the server can't be reached** no message pops up. The line under the account's name says *Not synced yet, will try again*, and the app tries again every five minutes while it is open and unlocked, and after the next unlock.
- **Nothing you save during a sync is lost.** Until now an entry saved in the very moment in which a sync wrote the vault could be. You can also go on adding and changing entries while a sync runs.
- **Log out of this device** takes the place of *Remove this account from this phone* for an account on a server. It syncs first, and if something is or may be on this phone only, it says what would be lost and asks.
- **“Changed it on another device?”** on the lock screen, after a wrong master password: the new master password with the old one, or with the Secret Key, brings the phone up to date. Changes that were not synced yet stay.

No change to the vault format, its encryption or the server.

**Works with** SecretSpace server 6.0.0 and newer, and every 6.x app.

## [6.0.0](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v6.0.0) - 2026-12-30

**SecretSpace for iPhone 6.0.0:** a login for one server only.

**Update the server and every device.** SecretSpace 6.0 syncs only with SecretSpace Server 6.0 or newer, and that server takes only apps from 6.0 on. Until both are updated a sync says so and changes nothing. Your vaults open as always.

- **A login is now good for one server only.** The app signs which server it is really connected to, and the server checks that. What this app sends to one server is of no use at another.
- **A new master password and a recovery are signed too**, by your account's own key, which only your devices have.
- **Your account moves by itself** at the first sync with 6.0. There is nothing to type and nothing to choose. The other devices need no new sign-in.
- **SecretSpace does not go back to the old login.** If a server says that it does not know your login any more, the app stops and asks you. That is right only when the server's admin put back a backup from before 6.0; then choose **Register again**. If nobody did, choose **Cancel**.
- **Behind a reverse proxy** the server's admin enters the address you use, once. Until then the app shows what the server says about it.
- **Use https.** On a plain `http://` address there is no certificate to sign, so this protection works there only when the server's admin entered its address (`public-urls`).
- **iPhones before iOS 26** keep syncing the Personal vault as before.

No change to the vault format or its encryption.

**Works with** SecretSpace server 6.0.0 and newer, and every 6.x app. Update the server first, then every device.

## [5.4.0](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.4.0) - 2026-12-28

**SecretSpace for iPhone 5.4.0:** a security release. A review of the whole of SecretSpace found weak points, and this version fixes them. We know of nobody who used them. **Please update every device and the server.**

- **Sharing:** a vault's new key goes only to people you confirmed for that vault on this phone. A vault you shared before 5.4 needs this once: *Vaults → Check members*. Compare the fingerprint with each person, or remove them.
- **Your own vaults are never deleted because of what the server says.** One that is no longer there stays on this phone, and you choose: put it on the server, or delete it here.
- **Old vault keys are refused**, answers about another name too, and vault ids that are not written as one.
- **Entries:** a version replaced by a sync stays in the entry's history.
- **Recovery copy:** signed by the account; one without a signature no longer replaces the copy on the phone, both are kept.
- **The master password again** before a plain-text export, the Emergency Kit and a new recovery phrase. Face ID does not count there.
- **An address with `http://`** on another machine is asked about before anything is sent.
- **Lock, clipboard and the delay after wrong passwords** go by the phone's running time, not by its date. A file picker holds the lock off for two minutes at most, or for the time you chose if that is longer.
- **Keyboards:** no field corrects, suggests or learns. The recovery words are typed in a secure field.
- **AutoFill:** on an http page the search no longer fills a login saved for https.
- **Face ID is asked for only when you press *Unlock with Face ID*.** Until now the app asked at once, before you could pick the account.
- **The title of a window is no longer cut off** when the keyboard is open.
- **Server replies** have a size limit and redirects are not followed.

No change to the vault format or the encryption.

**Works with** SecretSpace server 5.0, 5.1 and 5.4, and every 5.x app. Update the server to 5.4.0 too: some of the fixes are there.

## [5.1.11](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.11) - 2026-12-27

**SecretSpace for iPhone 5.1.11:** one vault with a problem no longer stops the sync of the others, and a sync goes on for a while when you leave the app.

- **The problem:** when one vault could not be synced, for example because its key on the server is not the one this phone trusts, the whole sync ended there. The vaults after it were not synced.
- **Now** the other vaults are synced, and a message says which vault was left out and why, also after *Sync when I unlock*. It stays until you close it, and *Try again* is right there. Nothing of that vault is sent, and it gets no new key in that sync. The line under your name keeps the time of the last complete sync.
- **A server that cannot be reached** or a login it refuses still ends the sync, as before.
- **Leaving the app during a sync:** iOS pauses an app a few seconds after you leave it, which could cut the sync off. The app now asks iOS for time to finish, usually about 30 seconds.

No change to the vault format, the account on the server or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.x app.

## [5.1.10](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.10) - 2026-12-27

**SecretSpace for iPhone 5.1.10:** the buttons at the top stay free while the app syncs, and a clear message when your server cannot be reached.

- **The problem:** while the app synced, the *Syncing…* bar lay over the top of the screen. On the vault screen it covered Sync, Lock and the menu with Settings until the sync was done.
- **Now** the vault screen says *Syncing…* in the line under your name. Nothing is covered and nothing moves. The other screens show it at the bottom, in a place of its own.
- **You can go on while it syncs:** open entries, Settings, Vaults and Archive, or lock the app. Import and Export wait until the sync is done. Members and the Server log load when it is done. Anything else that has to wait now says so; before, it did nothing.
- **When your server can't be reached,** pressing Sync now says so in plain words: your vaults keep working and your changes go to the server at the next sync. *Try again* is right there, and the technical part is a small line below. Look also in the iPhone's *Local Network* setting; the message says where.
- **No message at every unlock:** with *Sync when I unlock* on and the server away, the line under your name says *Offline* and nothing pops up.
- **The line under your name tells the truth:** it said *Synced with your server* even after a sync that failed. Now it says when the last sync went through, for example *Synced 14:05* or *Offline · synced 14:05*.
- **Faster to know:** the app waits 10 seconds for a server that does not answer, not 20.
- **A connection that breaks off** half-way is called that, and no longer a rejected certificate or an unexpected reply.
- **Locking during a sync:** the sync still finishes. If it has a question or a result, nothing of that appears over the lock screen any more. The question comes at the next Sync.

No change to the vault format, the account on the server or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.x app.

## [5.1.9](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.9) - 2026-12-24

**SecretSpace for iPhone 5.1.9:** AutoFill no longer offers a login saved for https on an unencrypted page.

- **AutoFill, the new rule:** on an unencrypted page (`http://`) the app offered logins saved for the `https://` address of the same site. It no longer does. This is the rule the PC apps already have.
- **What counts as https:** an Address that starts with `https://`, or with no scheme at all (`bank.example`). A login saved with `http://` is offered on both kinds of page.
- **What changes for you:** a router, NAS or other device with only an `http://` page is no longer offered a login saved with `https://` or without a scheme. **To fix it,** open the entry, press Edit and set **Address** to the `http://` address, for example `http://router.example`. Local names and IP addresses follow the same rule.
- **The autofill window says so** when a page is not encrypted. Its search still finds every login, so you can fill one yourself.
- **When it is not known:** for some login forms, mostly in apps, iOS names only the site and not if the page is encrypted. The app then goes by the site's name as before and tells you to look at the address bar. It never claims the page is encrypted.
- **This is about the full build.** The free-Apple-ID build has no AutoFill; nothing changes in it but the version.

No change to the vault format, the account on the server or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.x app.

**Files**
- `SecretSpace-5.1.9-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.9-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.8](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.8) - 2026-12-24

**SecretSpace for iPhone 5.1.8:** the names of your vaults and contacts are sealed on the phone, and autofill is stricter about which site a login belongs to.

- **Autofill, the new rule:** a login is offered on the site of its Address and on that site's subdomains, never the other way round. A `www.` in front of the Address does not count.
- **Autofill, what changes for you:** a login saved for a subdomain (for example `login.example.com`) may no longer be offered on the parent site (`example.com`) or on its other subdomains. **To fix it,** open the entry, press Edit and set **Address** to the parent site, for example `https://example.com`: it is then offered there and on every subdomain. The search in the autofill window still finds every login.
- **Shared hosting:** names under which anyone can have a site (`github.io`, `co.uk`, `herokuapp.com` and about 10,000 more, from the Public Suffix List) are never taken for one site. An entry for `github.io` itself is offered on exactly that address only.
- **AutoFill only reads:** the AutoFill extension (full build) no longer syncs or tidies up accounts. The app does that.
- **Names are sealed:** a settings file of the app (`account.json`) held the names of your vaults and the usernames and fingerprints of the people you share with in clear text. Someone with a copy of the app's files could read them, but no passwords. They are now encrypted and open only when the account is unlocked.
- **By itself:** an account already on the phone is changed at its next unlock. If that fails, the old file stays and the unlock goes on.
- **If that list is ever damaged or changed by someone,** the app now says so and does not sync until you decide. It never quietly starts again with "nobody known yet".
- **Older versions cannot open the new file.** After this update, SecretSpace for iPhone 5.1.7 or older says the account was made by a newer version. A PC app older than 5.3.7 says the same about a copy of the phone's account folder. A phone backup or a copy made before this update still holds the names in clear text.

No change to the vault format, the account on the server or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.x app.

**Files**
- `SecretSpace-5.1.8-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.8-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.7](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.7) - 2026-12-23

**SecretSpace for iPhone 5.1.7:** the Secret Key kept on the phone is now locked to this iPhone.

- **Two things needed:** the stored Secret Key was sealed under the master password alone, so someone with a copy of the app's files or of a phone backup could try passwords on their own computer. It now also needs a device key that stays in this iPhone's Keychain: this device only, never synced to iCloud.
- **By itself:** an account already on the phone is changed over at its next unlock, which takes a little longer that once. The app says so once. If anything fails, everything stays as it was and the account still opens.
- **Keep your Emergency Kit:** another iPhone (also one restored from a backup), or this one after a reset, asks for the Secret Key once.
- **Older backups:** a copy made before this version still holds the Secret Key under the master password alone.
- Removing the account from the phone deletes its device key.

Nothing else changes: no change to the vault format, the account on the server or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.x app.

**Files**
- `SecretSpace-5.1.7-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.7-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.6](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.6) - 2026-12-18

**SecretSpace for iPhone 5.1.6:** the 2FA secret is hidden in the edit screen.

- **2FA secret:** the edit screen showed an entry's 2FA secret in clear text. It is now hidden like the password, with **Show** / **Hide**.
- **A saved secret** is shown only after the master password, asked every time, as the entry's 2FA code. Face ID does not count. **Hide** never asks.
- **A secret you are typing** (a new entry, an entry without one, the field emptied first, or one scanned from the site's QR code) is your own and shows at once.

The same rule is in the PC apps since 5.3.0 and in the Android app 5.1.6. Nothing else changes: no change to the look, the vault format, the encryption or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.x app.

**Files**
- `SecretSpace-5.1.6-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.6-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.5](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.5) - 2026-12-16

**SecretSpace for iPhone 5.1.5:** the Address field takes ssh://, sftp:// and rdp://, and an IP address autofills only on itself.

- **Address:** the entry field "Web address" is now **Address**. Besides web addresses it also takes the address of an SSH, SFTP or remote-desktop login, for example `ssh://192.168.222.133` or `rdp://10.0.0.5`, stored as you typed it. Such an address is shown with Copy and is never opened; only http:// and https:// addresses get an Open button. Other kinds of address are still refused, and a bare host or IP address still becomes https://.
- **Autofill:** an entry with an ssh://, sftp:// or rdp:// address is never suggested. An IP address now matches only itself: an entry for `10.3` is no longer offered on `10.10.10.3`.
- Imported ssh://, sftp:// and rdp:// addresses are kept.

The same change is in the PC apps 5.2.1 and the Android app 5.1.5. Nothing else changes: no change to the vault format, the encryption or the sync protocol.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.0, 5.1 and 5.2 app.

**Files**
- `SecretSpace-5.1.5-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.5-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.4](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.4) - 2026-12-11

**SecretSpace for iPhone 5.1.4:** faster sync.

- **One login per sync.** Before, every vault logged in again, which cost a password check on the server and left a session open for each vault. If the session ends half-way through, the app logs in once more and carries on.
- **Unchanged vaults are not downloaded.** A vault that nothing has changed since the last sync (on this iPhone or anywhere else) is skipped. Anything else downloads as before.
- **Each member list is asked for once per sync.** The membership check after unlocking still asks the server every time.

A sync with nothing new (4 vaults) now makes 7 requests instead of about 20. Nothing in the app looks or works differently.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.0 and 5.1 app.

**Files**
- `SecretSpace-5.1.4-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.4-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.3](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.3) - 2026-12-10

**SecretSpace for iPhone 5.1.3:** Face ID opens your account right after the app starts.

- With *Unlock with Face ID* on, the app no longer asks for the master password the first time after it starts (or after iOS closed it in the background). Face ID is asked for at once; cancel it to type the password instead.
- How: the master password, sealed to the Face ID key in the phone's Secure Enclave, is kept in this app's Keychain on this iPhone only. It is never synced to iCloud or restored to another phone, and only Face ID (or the phone's passcode) opens it.
- It is deleted when you turn Face ID off for the account, remove the account, or change your face/passcode enrolment. If the master password was changed on another device, the app asks for the new one once, then Face ID works again.
- The AutoFill extension (paid Apple ID builds) still asks for the master password.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.0 and 5.1 app.

**Files**
- `SecretSpace-5.1.3-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.3-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.2](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.2) - 2026-12-10

**SecretSpace for iPhone 5.1.2:** open the server's admin page from the phone.

- **Open server admin page** in *Settings → Sync server*, like the PC apps: it opens `https://<your server>/admin` in the browser, on the port the server says (server 5.1.6; 443 with an older server). When the server's admin page is off it says so. It shows only for an account on a server that has the admin page (server 5.1 or newer).
- The app now carries a build number (50102), and a key change without its post-quantum signatures is refused on the phone before anything is sent (the server refused it already).

**Works with** SecretSpace server 5.0 and 5.1, and every 5.0 and 5.1 app.

**Files**
- `SecretSpace-5.1.2-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.2-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.1.1](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.1.1) - 2026-12-10

**SecretSpace for iPhone 5.1.1:** each vault's short id.

- **Vault ID:** *Vaults* now shows each vault that is on your server with its short id, e.g. **Vault ID 4c7f7ed9**. Tap it (or hold it and choose *Copy Vault ID*) to copy the whole id. It is the id the server's admin page lists the vault by: a vault's name is encrypted, so the server never sees it, and server 5.1.5 lets the admin give each vault a label there. Vaults only on this phone show no id.
- The version goes from 5.0.0 to 5.1.1, to match the other apps. There was no iPhone 5.1.0; nothing else changes.

**Works with** SecretSpace server 5.0 and 5.1, and every 5.0 and 5.1 app.

**Files**
- `SecretSpace-5.1.1-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.1.1-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [5.0.0](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v5.0.0) - 2026-12-06

SecretSpace for iPhone **5.0.0**, the first full release (tested on a real iPhone). The version jumps from 0.4 to 5.0 to match every other SecretSpace app.

**SecretSpace 5.0 is post-quantum only**, and every SecretSpace app and server now has the same version number: the same 5.x works together.

- **Always on:** no switch any more. Each account's post-quantum keys (ML-KEM-768, ML-DSA-65) are published at the first sync.
- **Only post-quantum from now on:** vault keys are wrapped with X25519 + ML-KEM-768 and signed with Ed25519 + ML-DSA-65; every batch of change-log lines gets an ML-DSA-65 seal.
- **Old vaults upgrade by themselves:** an owner's device gives every vault still protected the classic way a new key at sync, once every member is on 5.0.
- **New fingerprint:** it now covers the post-quantum keys too, so the number you compare has changed. People you already checked stay checked; compare once more when you can.
- **Sharing** needs the other account to be on 5.0 (it must have post-quantum keys).
- **Activity** marks each line *post-quantum*, *not sealed yet* or *classic*.

**Update everything together:** server 5.0.0 refuses apps older than 5.0 (they say so and change nothing), and 5.0 apps need server 5.0.0. Update the server first, then every device. Each device can go straight to 5.0 from the version it has now.

**iOS 26 or newer is needed for post-quantum.** On iOS 17–25, 5.0 still installs: it says once (and in Settings) that vaults other than the personal one need iOS 26, and skips them at sync. Everything else works: the personal vault, entries, passwords and accounts on the phone only.

**Files**
- `SecretSpace-5.0.0-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-5.0.0-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [0.4.0](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v0.4.0) - 2026-12-06 (pre-release)

A test version of SecretSpace for iPhone (0.x).

**New in 0.4.0: post-quantum seals on the change log (step 2)**, the same as Windows 4.17.0, Linux 2.15.0 and Android 1.3.0.
- Every change in a shared vault is written to its change log, each line signed by its author (Ed25519). 0.4 adds one **ML-DSA-65 seal** per author per sync, covering all of that author's new lines, so the log stays small.
- Nothing to turn on: it follows *Settings → Post-quantum protection*. **Activity** marks a line *post-quantum* when a valid seal from its own author covers it; a seal that does not check out is noted and ignored, never marks a line bad.
- **Needs iOS 26 or newer**; before it, nothing is sealed or marked.

**Files**
- `SecretSpace-0.4.0-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-0.4.0-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [0.3.0](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v0.3.0) - 2026-12-05 (pre-release)

A test version of SecretSpace for iPhone (0.x).

**New in 0.3.0: post-quantum signatures on vault keys (step 2)**, the same as Windows 4.16.0, Linux 2.14.0 and Android 1.2.0.
- Each vault key that reaches a member carries the signature of the account that handed it out, so a dishonest server cannot slip in a key of its own. That was Ed25519 alone; 0.3 adds an **ML-DSA-65** signature next to it.
- Nothing to turn on: it follows *Settings → Post-quantum protection*, with SecretSpace Server 2.7.0 (Linux) / 2.6.0 (Windows). Existing vaults get it at the next Sync, for every key copy you signed.
- A key carrying a post-quantum signature is accepted only when it checks out. **Needs iOS 26 or newer**: an older iOS cannot check it and refuses such a key with a message saying so.

**Files**
- `SecretSpace-0.3.0-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-0.3.0-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [0.2.1](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v0.2.1) - 2026-12-05 (pre-release)

A test version of SecretSpace for iPhone (0.x).

**New in 0.2.1:** the server certificate is found again after the app is updated or reinstalled. Before, iOS moved the app's folder on an update and the certificate (and sign-up code) had to be entered again.

**0.2.0: post-quantum protection (step 1)**, the same as Windows 4.15.0, Linux 2.13.0 and Android 1.1.0.
- **Settings → Post-quantum → Post-quantum protection**, off by default. Turn it on once every device of the account has a version with it. It needs SecretSpace Server 2.6.0 (Linux) / 2.5.0 (Windows) and **iOS 26 or newer**; otherwise it says so and stays off.
- Vault keys are wrapped with **X25519 + ML-KEM-768** together, secret as long as either holds. The post-quantum keys come from your keyset and are vouched for by your signing key and an **ML-DSA-65** signature, so your fingerprint does not change.
- **Members** shows each member's copy as *post-quantum* or *classic*; owners get **Upgrade to post-quantum** (a new key, every copy post-quantum). Never done by itself.

**Files**
- `SecretSpace-0.2.1-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-0.2.1-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [0.2.0](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v0.2.0) - 2026-12-05 (pre-release)

A test version of SecretSpace for iPhone (0.x).

**New in 0.2.0: post-quantum protection (step 1)**, the same as Windows 4.15.0, Linux 2.13.0 and Android 1.1.0.
- **Settings → Post-quantum → Post-quantum protection**, off by default. Turn it on once every device of the account has a version with it. It needs SecretSpace Server 2.6.0 (Linux) / 2.5.0 (Windows) and **iOS 26 or newer**; otherwise it says so and stays off.
- Vault keys are wrapped with **X25519 + ML-KEM-768** together, secret as long as either holds. The post-quantum keys come from your keyset and are vouched for by your signing key and an **ML-DSA-65** signature, so your fingerprint does not change.
- **Members** shows each member's copy as *post-quantum* or *classic*; owners get **Upgrade to post-quantum** (a new key, every copy post-quantum). Never done by itself.

**Files**
- `SecretSpace-0.2.0-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-0.2.0-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [0.1.2](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v0.1.2) - 2026-12-04 (pre-release)

The first iPhone version of SecretSpace, a test version (0.x). It has every feature of the Android app: accounts on the phone or on your own server, vaults, sharing and members, activity, password change and recovery, import and export, 2FA codes with the QR scanner, the password generator and Face ID unlock.

**New in 0.1.2:** dialogs, such as the master password prompt for a 2FA code, now cover the whole screen. Before, the buttons below them showed through.

**Files**
- `SecretSpace-0.1.2-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-0.1.2-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.

## [0.1.1](https://github.com/usermaneGermane/SecretSpace-iOS/releases/tag/v0.1.1) - 2026-12-03 (pre-release)

The first iPhone version of SecretSpace, a test version (0.x). It has every feature of the Android app: accounts on the phone or on your own server, vaults, sharing and members, activity, password change and recovery, import and export, 2FA codes with the QR scanner, the password generator and Face ID unlock.

**New in 0.1.1:** the app accepts your server's own self-signed certificate. iOS had refused it as "not standards compliant".

**Files**
- `SecretSpace-0.1.1-unsigned.ipa`: the full app, with the AutoFill extension. It needs a paid Apple Developer account to sign.
- `SecretSpace-0.1.1-free-apple-id-unsigned.ipa`: the same app without AutoFill, which a free Apple ID can sign.

Both files are unsigned. Sign and install them with your own Apple ID, for example with xtool (see the README). Apps signed with a free Apple ID stop opening after 7 days and need Developer Mode turned on in the iPhone's settings.
