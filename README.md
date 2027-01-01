# SecretSpace for iPhone

[![Latest release](https://img.shields.io/github/v/release/usermaneGermane/SecretSpace-iOS?label=release)](https://github.com/usermaneGermane/SecretSpace-iOS/releases/latest)
[![Licence](https://img.shields.io/github/license/usermaneGermane/SecretSpace-iOS?label=licence)](LICENSE)
[![tests](https://img.shields.io/github/actions/workflow/status/usermaneGermane/SecretSpace-iOS/tests.yml?branch=main&label=tests)](https://github.com/usermaneGermane/SecretSpace-iOS/actions/workflows/tests.yml)
![Platform: iOS 17+](https://img.shields.io/badge/platform-iOS%2017%2B-blue)

**SecretSpace is an open-source password manager, and this is its app for
iPhone (work in progress).** Your vaults are encrypted on the phone and it
works without any online account; if you want your devices in step, or a
vault shared with other people, it syncs through a SecretSpace server you
run yourself. Vault keys are protected with post-quantum encryption, and the
same account opens on iPhone, Windows, Linux and Android.

**Install:** not in the App Store yet. Build it and install it with your own
Apple ID: see [Building](#building) (a free Apple ID installs for 7 days at a
time, without AutoFill: [A free Apple ID](#a-free-apple-id)).

| SecretSpace app | Repository | How you get it |
|---|---|---|
| Windows | [SecretSpace-Client-Windows](https://github.com/usermaneGermane/SecretSpace-Client-Windows) | installer from Releases |
| Linux | [SecretSpace-Client-Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) | apt, or a .deb from Releases |
| Android | [SecretSpace-Android](https://github.com/usermaneGermane/SecretSpace-Android) | APK from Releases |
| **iPhone** | **SecretSpace-iOS** (this one) | work in progress: build it yourself |
| Browser extension (Chrome, Edge, Brave, Firefox) | [SecretSpace-Browser](https://github.com/usermaneGermane/SecretSpace-Browser) | fills from the Windows or Linux app |
| Sync server for Windows | [SecretSpace-Server-Windows](https://github.com/usermaneGermane/SecretSpace-Server-Windows) | installer from Releases (optional) |
| Sync server for Linux | [SecretSpace-Server-Linux](https://github.com/usermaneGermane/SecretSpace-Server-Linux) | apt, or a .deb from Releases (optional) |

## SecretSpace and other password managers

A rough guide to a few facts side by side (December 2026). They
change, so check each project's own website before you choose.

| | SecretSpace | Bitwarden | KeePassXC | 1Password |
|---|---|---|---|---|
| Open source | yes (GPL-3.0) | yes (GPL-3.0 and AGPL-3.0; some parts under its own licence) | yes (GPL) | no |
| Sync between devices | optional, through a server you run yourself | Bitwarden's cloud, or a server you host yourself | no server: you sync the database file yourself | 1Password's cloud |
| Online account needed | no: the account lives on your device | yes | no | yes |
| Platforms | Windows, Linux, Android, iPhone (in progress), browser extension | Windows, macOS, Linux, Android, iOS, browser extensions, web | Windows, macOS, Linux, browser extension; phones through other KeePass apps | Windows, macOS, Linux, Android, iOS, browser extensions, web |
| Price | free | free plan and paid plans | free | paid subscription |

**Help and contributing:** [questions and ideas (Discussions)](https://github.com/usermaneGermane/SecretSpace-iOS/discussions) · [reporting a security problem](SECURITY.md) · [contributing](CONTRIBUTING.md) · [what changed in each version](CHANGELOG.md).

## In more detail

The iPhone app of [SecretSpace](https://github.com/usermaneGermane/SecretSpace-Client-Windows),
a password manager with its own sync server. **Work in progress: not usable yet.**

It will open the same accounts and vaults as the apps for
[Windows](https://github.com/usermaneGermane/SecretSpace-Client-Windows),
[Linux](https://github.com/usermaneGermane/SecretSpace-Client-Linux) and
[Android](https://github.com/usermaneGermane/SecretSpace-Android), and sync
with [SecretSpace Server](https://github.com/usermaneGermane/SecretSpace-Server-Linux)
on your own network.

## New in 6.0.1: syncs by itself

- **Sync after every change.** A second after you add, edit, archive, restore,
  delete, move or import something, the app syncs by itself, quietly: only the
  time in *Synced 07:31* moves. It never asks anything; a question waits until
  you press **Sync**. It is on for every account on a server. Turn it off, on
  this phone, under **Settings → Sync server → Sync after every change**.
- **When the server can't be reached** no message pops up. The line under the
  account's name says *Not synced yet, will try again*, and the app tries again
  every five minutes while it is open and unlocked, and after the next unlock.
- **Nothing you save during a sync is lost.** Until now an entry saved in the
  very moment in which a sync wrote the vault could be. You can also go on
  adding and changing entries while a sync runs.
- **Log out of this device** takes the place of *Remove this account from this
  phone* for an account on a server. It syncs first. If something is, or may
  be, on this phone only, it says what would be lost and asks. An account that
  is on this phone only is removed as before.
- **“Changed it on another device?”** appears on the lock screen after a wrong
  master password, for an account on a server. The new master password with the
  old one, or with the Secret Key, brings the phone up to date. Changes that
  were not synced yet stay.

The server stays as it is: SecretSpace Server 6.0.0 or newer.

## New in 6.0.0: a login for one server only

**Update the server and every device.** SecretSpace 6.0 syncs only with
SecretSpace Server 6.0 or newer, and that server takes only apps from 6.0 on.
Until both are updated a sync says so and changes nothing. Your vaults open as
always.

- **A login is now good for one server only.** The app signs which server it
  is really connected to, and the server checks that. What this app sends to
  one server is of no use at another.
- **A new master password and a recovery are signed too**, by your account's
  own key, which only your devices have.
- **Your account moves by itself** at the first sync with 6.0. There is
  nothing to type and nothing to choose. The other devices need no new
  sign-in.
- **SecretSpace does not go back to the old login.** If a server says that it
  does not know your login any more, the app stops and asks you. That is right
  only when the server's admin put back a backup from before 6.0; then choose
  **Register again**. If nobody did, choose **Cancel**.
- **Behind a reverse proxy** the server's admin enters the address you use,
  once. Until then the app shows what the server says about it.
- **iPhones before iOS 26** keep syncing the Personal vault as before: the new
  login does not need the post-quantum signatures that they lack.

How it works is under [Logging in to the server](#logging-in-to-the-server-600).

### Logging in to the server (6.0.0)

A login needs two things, and both come from your master password and your
Secret Key: the **Login Key**, and a **signature** that names the server. For
the signature the app takes a one-time number from the server, looks at the
certificate it sees on that very connection and at the address you entered,
and signs all of it. The server lets the login in only if the certificate is
its own (behind a reverse proxy: if its admin entered that address). The
signing key never leaves the phone; the server has only its public half. The
phone does not store it: it is made anew at every unlock, with Face ID too.

- **An account from 5.x** has no public half on the server yet. The first
  login of a 6.0 app sends it, signed with the account's own signing key.
- **It is sent once.** This phone remembers, sealed in the account's file,
  which servers have it. Should one of them say later that it has none,
  SecretSpace does not send it again and asks you. The honest cause is a
  backup from before 6.0 that the admin put back. **Register again** then
  sends it once more. A sync that runs by itself, at unlock or after a change,
  only says so; press Sync to get the question.
- **“This server does not know the address you use”** is the server's own
  message: it is behind a reverse proxy whose address its admin has not
  entered. It says what to do. If there should be no proxy, do not use that
  connection.
- **Over plain `http://`** there is no certificate, so only the address is
  signed. That does not stop someone on the network in between.
- **AutoFill** never sends the public half: it cannot write to the account's
  file. It logs in once the app itself has synced with 6.0.

## New in 5.4.0: a server that lies gets nothing

The app no longer believes the server where a lie could cost you a vault, a
key or your recovery phrase.

- **A new vault key goes only to people you confirmed for that vault** on this
  phone, with the keys seen then. Sharing after comparing the fingerprint
  confirms; removing takes it away. Being known from another vault is not
  enough, and nothing the server says about a member changes it. The automatic
  post-quantum upgrade waits too: the vault then says *Check the members of
  this vault*, and **Vaults → Check members** shows each one with their
  fingerprint, to confirm or to remove. A vault shared before 5.4 is checked
  once.
- **An answer about someone else is refused** when the app asks for a person's
  keys.
- **A vault id is 32 characters `0-9a-f`, exactly**; anything else is skipped
  with a message. Your Personal vault is never replaced or deleted because of a
  server.
- **A vault that is or ever was yours is never deleted by a sync.** When the
  server does not list it any more, or has another vault with its id, it stays
  here and a window *Not on the server any more* lets you decide: delete it
  here, or put it on the server (with a new id where the old one is taken). A
  vault you were only ever an editor or reader of still goes when you are
  removed.
- **An old key never comes back**, also not after the vault was gone: the app
  keeps a list (hashes, sealed) of the keys each vault has had.
- **What a sync replaces stays in the entry's history**, so a server handing
  out an old copy cannot take your newest password away.
- **The recovery copy is signed** (`recovery_sig`). One with a wrong signature
  is ignored; one without (an older server) is taken beside the earlier copy,
  and a recovery tries both.
- **Replies are read only up to a limit** (4 MiB, a vault about 11 MiB), and a
  redirect is never followed.

On the phone itself:

- **Export, Save kit and New phrase ask for the master password.** An unlocked
  phone in someone else's hands is not enough. Face ID does not count here.
- **An `http://` address of another machine** is asked about before anything is
  sent, wherever an address is entered.
- **The automatic lock, the clipboard and the delay after wrong passwords**
  count on the phone's uptime, not on the time of day, which can be set back or
  forward in Settings. A restart does not shorten the delay. A file picker or
  the camera holds off the lock for 2 minutes (or for the time you chose, if
  that is longer), no more.
- **No field corrects, suggests or learns** what you type. The recovery words
  are typed in a secure field, which only Apple's own keyboard serves; they
  stand below it to be checked, unless you hide them.
- **The search in AutoFill keeps to the rule of
  [5.1.9](#new-in-519-nothing-saved-for-https-on-an-http-page)**: on an
  unencrypted page a login saved for https is not found either, and the window
  says how to change that.

Works with 5.x servers; only a 5.4 server keeps `recovery_sig`.

## New in 5.1.11: one vault with a problem does not stop the others

- **When one vault cannot be synced,** the others are, and the app says which one
  was left out and why. Before, the sync ended at that vault. Nothing of the vault
  with the problem is sent.
- **Leaving the app during a sync:** the app asks iOS for time to finish, usually
  about 30 seconds, so the sync is less often cut off.

## New in 5.1.10: the top buttons stay free during a sync

The *Syncing…* line no longer lies over the top of the screen. The vault
screen says it under the account's name; the other screens show it at the
bottom, in a place of its own. Meanwhile entries, Settings, Vaults and Lock
work; Import and Export wait, Members and the Server log load when the sync
is done. A sync that ends after the app was locked shows nothing over the
lock screen.

The line under the account's name says when the last sync went through
(*Synced 14:05*), and *Offline* while the server does not answer. Pressing
Sync then says what that means, with *Try again*; an unlock away from home
shows no message.

## New in 5.1.9: nothing saved for https on an http page

**AutoFill looks at the page's scheme**, with the rule of the PC apps
(`site_match.py`). An entry saved for an `https://` address was also offered
on an `http://` page of the same site, where anyone on the network can read
what is filled in, or change the page to collect it. Now:

| The entry's Address | on an `https://` page | on an `http://` page |
|---|---|---|
| `https://bank.example` | offered | not offered |
| `bank.example` (no scheme: counts as https) | offered | not offered |
| `http://router.example` | offered | offered |
| `ssh://`, `sftp://`, `rdp://` | never | never |

- **No exceptions:** `localhost`, a router, a NAS or an IP address on your own
  network follow the same rule. For a device that has only an `http://` page,
  save its Address with `http://` in front (a bare address gets `https://`
  when you save it).
- **The port still does not count**, and which host belongs to which entry is
  as in [5.1.8](#new-in-518-sealed-names-and-a-stricter-autofill).
- **The window says it:** on such a page it shows *This page is not encrypted
  (http). Logins saved for https are not offered here.* Its search follows the
  same rule since 5.4.0 (before, it still found every entry).

**What the phone cannot know.** iOS does not always say if a page is
encrypted. SecretSpace then never takes it for https: the host alone decides,
as before 5.1.9, and the window says *iOS does not say if this page is
encrypted. In a browser, look at the address bar before you fill.* Offering
nothing instead would stop AutoFill for all of those. iOS names what a login
form is on in one of two ways:

- **a web address**, as for a page in a browser: it has a scheme, and the rule
  above applies;
- **only a domain**, as for the login form of an app that is linked to a web
  site: there is no scheme to look at. If iOS names the same host with its
  address as well, that address counts, `http://` first.

Also not known: whether an https page's certificate was accepted after a
warning, and how an app sends the password on. iOS is given no list of
your logins (no `ASCredentialIdentityStore` entries), so it offers none by
itself: every suggestion goes through this rule. The free-Apple-ID build has
no AutoFill, so nothing changes there.

`autofill-matching.json` holds these cases for both phone apps, and
`pc-site-match-cases.json` is the PC's own list of cases, which both are held
to as well.

## New in 5.1.8: sealed names, and a stricter AutoFill

**Names in `account.json` are sealed.** The file held the names of your
vaults, and the usernames and key fingerprints of the people you share with,
in clear text. Now it is format 3: all of that is one AES-256-GCM blob
(`sealed`: version, nonce, ciphertext, the same as in the PC apps from 5.3.7
on) that opens only with a key made from the account's personal vault key (HKDF-SHA256, a label of its own), bound to
the username. What stays in the clear is what the app needs before an unlock:

| In the clear | Why |
|---|---|
| `format` | which kind of file it is |
| `username` | whose account it is |
| `secret_key` | the sealed Secret Key record: it opens the account |
| `personal_vault` | the id (no name) of the vault the account key is for; a sign-in checks that it is the same account |
| `server` | the server's address and certificate file: a recovery with the 12 words asks the server before anything is open |
| `sealed_damaged` | only after *Start again* (below): the sealed part that did not open, kept unread |

Everything else, also a field a later version adds, is sealed. How many
vaults there are can still be counted from the files in `vaults/`, whose
names are random ids.

- **An account already on the phone** is changed at its next unlock: the
  sealed file is opened again to check it, then replaces the old one in one
  step. If anything fails the old file stays and the unlock goes on. It works
  together with the Secret Key change of 5.1.7, in either order.
- **Damage is reported.** If the blob does not open, or is gone, the app
  opens the Personal vault, says *Vault list damaged* and syncs, shares and
  changes nothing: known contacts are never quietly forgotten. **Start again**
  makes a new list: vaults on the server come back, a vault on this phone
  only is lost, and contacts must be compared again. The part that did not
  open stays in the file, unread, in case it can still be read one day.
- **5.1.7 and older** say *made by a newer SecretSpace; update this one* and
  change nothing. So does a PC app up to 5.3.6 with an account folder copied
  from the phone; from 5.3.7 on it opens it.
- It does not protect against someone who can write the app's files and puts
  back an older copy of the whole file, and copies and phone backups made before
  the update still hold the names in the clear.

**AutoFill knows which site is which.** An entry is offered when the page's host is
the host of its Address, or a subdomain of it, and never the other way round:
an entry for `login.example.com` is no longer offered on `example.com`. To
have it there, set its Address to `https://example.com`. A `www.` in front of
the saved host does not count. If the saved host is a *public suffix*, a name
under which anyone can have a site (`github.io`, `co.uk`, `herokuapp.com`),
only that exact host matches; so do IP addresses and single names like
`localhost`. A public suffix between the two counts as well: an entry for
`amazonaws.com` is not offered on `bucket.s3.amazonaws.com`. The suffixes are a snapshot of the
[Public Suffix List](https://publicsuffix.org/) inside the app
(`Sources/SecretSpaceCore/PublicSuffixList.swift`); nothing is
fetched. `tools/make_public_suffix_list.py` makes it again from a newer list,
and the cases both phone apps are held to are in `autofill-matching.json`.

The AutoFill extension (full build) reads accounts and never writes
`account.json`: it moves nothing over and no longer syncs, purges the archive
or finishes moves after its unlock; the app does that. It still asks the
server which shared vaults you are a member of, and one you were removed from
is not shown there; the app deletes it at its next unlock.

## New in 5.1.7: the stored Secret Key is locked to this iPhone

After the first sign-in the phone keeps your account's Secret Key, so that
unlocking needs only the master password. Until 5.1.6 it was sealed under the
master password alone: someone with a copy of the app's files (or of a phone
backup) could try passwords against it on a computer of their own. Now it
needs **two** things, your master password and a **device key** that only this
iPhone has:

- The device key is 32 random bytes in this iPhone's Keychain, one per
  account: a generic password item (service
  `io.github.usermanegermane.secretspace.device-key`), readable only while
  the phone is unlocked, for this device only
  (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), never synced to iCloud.
  It is not in the app's files.
- `account.json` holds the Secret Key in a record of the scheme `device`:
  AES-256-GCM under HKDF-SHA256 of Argon2id(master password) and the device
  key together, bound to the account. A short hash in the record names the
  device key, so another key is not mistaken for a wrong password.
- **An account already on the phone** is changed over at its next unlock with
  the app (that one unlock takes a little longer), and the app says so once.
  The new record is tried before it replaces the old one; if anything fails,
  the old one stays and the unlock goes on.
- **Keep your Emergency Kit.** On another iPhone (also one restored from this
  one's backup), or after this one is reset, the app asks for the Secret Key
  once. The PC does the same with a copy of the phone's account folder.
- If the Keychain cannot be used, the Secret Key is kept as before (the
  `password` scheme) and changed over at a later unlock. If the Keychain does
  not answer at an unlock, the app says so, changes nothing and does not count
  it as a wrong password.
- AutoFill (the full build) reads the device key through the App Group. It
  never changes how the Secret Key is kept.
- Logging out, or removing the account from the phone, deletes its device key.

A backup or copy made **before** the change still holds the old record, and
updating does not change that copy: there the master password alone still
protects the Secret Key and the vaults in that copy.

## New in 5.1.6: the 2FA secret is hidden while editing

As on the PC (Windows and Linux 5.3.0): an entry's edit screen no longer
shows its 2FA secret in clear text. The field hides it with dots, like the
password, and has **Show** / **Hide** beside it:

- **a saved secret** (editing an entry that has one) is shown only after
  your master password, asked every time, as for the 2FA code on the
  entry's screen. Face ID does not count. **Hide** never asks.
- **a secret being typed** (a new entry, one without a saved secret, after
  the field was emptied, or one just scanned from a QR code) is your own
  and shows at once.

The note under the field says which: *Hidden like the password. Show asks
for your master password.*, or *Hidden like the password.* Nothing else
changes: the screen keeps its look and the stored entry is unchanged.

## New in 5.1.5: the Address field takes ssh://, sftp:// and rdp://

As on the PC (Windows and Linux 5.2.1) and on Android 5.1.5: an entry's
*Web address* is now called **Address**, and besides a web address
(`https://…`, `http://…`, or a bare `github.com/login`, which gets
`https://` in front) it takes the address of an SSH, SFTP or remote-desktop
login: `ssh://192.168.222.133`, `ssh://user@host:2222`, `sftp://host/path`,
`rdp://10.0.0.5`. It is kept as typed (the scheme in lower case) and shown
in full, with **Copy** only:

- **never opened:** an `ssh://`, `sftp://` or `rdp://` address has no
  **Open**; it is never handed to `UIApplication.open`, so no other app is
  started. Only `http://` and `https://` addresses open.
- **never autofilled:** AutoFill never suggests such an entry, on any site
  or app, not even one on the same host or IP address.
- **nothing else:** every other scheme (`ftp:`, `file:`, `mailto:`,
  `javascript:` and the like) is refused, as before, and every address needs
  a host. An import keeps an `ssh://`, `sftp://` or `rdp://` address, and
  drops any other that is not a web address, as before.
- **an IP address matches only itself:** AutoFill no longer suggests an
  entry for `10.3` on `10.10.10.3`; an IP address is never a "subdomain" of
  another one.

The stored field is unchanged (`url`), so a vault stays readable by every
5.x app. An older app shows such an address, but its edit form will not
save the entry until the address is changed.

## New in 5.1.4: a faster sync

The sync speed-ups of SecretSpace 5.1.4 on the PC:

- **One login per sync.** Each vault used to check the server and log in
  again (a health check, a login with the server's Argon2, and a session
  left open on the server per vault). Now the session from the start of a
  sync carries every vault in it. A session that ends half-way (it expired,
  or another device ended it) is logged in again once and the request sent
  again; a second refusal is an answer. The sync ends with one logout.
- **Each shared vault's member list is asked for once per sync** (the
  signature back-fill and the post-quantum upgrade check share it). It is
  dropped when the vault's members or key change, and never kept from one
  sync to the next: the membership check after every unlock still asks the
  server.
- **A vault in step on both sides is not downloaded.** The server's list of
  vaults (asked once per sync) gives each one's revision. When that is the
  revision this phone last agreed with the same server, under the same key
  generation and member count, and the vault here is exactly that agreed
  copy, the merge runs against the agreed copy instead of a download of the
  same thing. If that leaves any work (a post-quantum seal owed, for one)
  the vault is downloaded as before. Anything sent about a vault in the
  sync drops what the list said about it.

One server object (one URLSession, whose connection is kept between
requests) carries the whole sync, so with SecretSpace Server 5.1.7 (which
keeps connections open) the requests of a sync reuse its connection instead
of a new connection and TLS handshake each.
Nothing changes in what is stored or sent; older servers work as before.

## New in 5.1.3: Face ID right after the app starts

With **Unlock with Face ID** on for an account (Settings → Security), Face ID
now opens it right after SecretSpace starts too, also when iOS has closed the
app in the background, not only after a lock. Until 5.1.2 the sealed master
password lived in the app's memory only, so every start asked for the master
password first.

The master password is sealed to the account's Secure Enclave key, as
before, and that sealed copy is now kept in this iPhone's Keychain: a
generic password item (service `io.github.usermanegermane.secretspace.unlock`,
the username as its account), readable only while the phone is unlocked,
for this device only (`kSecAttrAccessibleWhenUnlockedThisDeviceOnly`), never
synced to iCloud. It is not in the settings or any file. Only the Secure
Enclave key opens it, after Face ID, Touch ID or the phone's passcode.

Locking keeps it. It is deleted when the feature is turned off, the account
is removed from the phone, a face or finger is added (or the key stops
working), or when it turns out to hold an old master password (changed on
another device and synced): then the app says *The master password was
changed. Enter the new one.*, and unlocking with the new one seals that, so
Face ID works again. Changing the master password on the phone replaces it.
The unlock screen asks for Face ID only when you press **Unlock with Face ID**
(since 5.4.0; before, it asked by itself each time it appeared).

## New in 5.1.2: a link to the server's admin page

The same as SecretSpace 5.1 on the PC. **Settings → Sync server** now has
**Open server admin page** under *Server admin*, for an account that is on a
server. It opens the server's own admin web page in the browser, where its
admin manages accounts, vaults, sign-up and the log with the admin password.
The app never logs in there and never calls the server's admin API.

The address is always `https://<your server's host>/admin`, on the host of
the account's sync address. Its port comes from the server's `/health`:
server 5.1.6 says `admin_port`. Port 443 is left out of the address. A port
of 0 means the admin page is off, and Settings says *The server's admin page
is off*. A server that does not say a port is taken as 443. The link is shown
only when the server's `/health` lists the `admin-web` feature (server 5.1
and newer), and only an `https://` address is ever opened.

5.1.2 also has a build number: `CFBundleVersion` is major × 10000 + minor ×
100 + patch (5.1.2 = `50102`) in both Info.plists, the app's and AutoFill's.
xtool would otherwise set `1`. A test checks that the two files carry the
same version and build number as the app. A rotate (a vault's new key) that
lacks a post-quantum signature for a member who stays is now refused on the
phone before it is sent, as the server refuses it.

## New in 5.1.1: each vault's short id

The same as SecretSpace 5.1.1 on the PC. SecretSpace Server 5.1 has an
admin web page (`https://<your server>/admin`) that lists vaults by a short
id: the first 8 characters of the vault's id, such as `4c7f7ed9`, because a
vault's name is encrypted and the server never sees it (server 5.1.5 lets
its admin give each vault a label there). So the **Vaults** screen shows
that same id, quietly, under the name and status of every vault that is on
the account's server: *Vault ID  4c7f7ed9*. Tap it, or touch and hold it for
**Copy Vault ID**, to copy the whole id (a plain copy: a vault id is not a
secret). Your personal vault has one as soon as the account is on a server;
a vault on this phone only (no server yet, not synced yet, or gone from the
server) shows none. Nothing else changed: 5.1.1 still works with server 5.0
and 5.1.

## SecretSpace 5.0: post-quantum only

The same as SecretSpace 5.0 on the PC and Android 5.0, and it works together
with them. From 5.0 every SecretSpace app and server has the same version
number: this app goes from 0.4 straight to **5.0.0**, its first full
release (tested on a real iPhone).

Every vault key this app writes is now protected against quantum computers,
with no switch to turn on. 5.0 needs **SecretSpace Server 5.0**, and the
server takes nothing else; an older SecretSpace on another device has to be
updated to 5.0 before it can sync with that server (it says so and changes
nothing).

**On iOS older than 26** (5.0 still installs from iOS 17): Apple's ML-KEM and
ML-DSA arrived in iOS 26, so there the vaults other than your personal one
need iOS 26. The app says so once (a dialog) and for good in *Settings →
Post-quantum*. Everything else works: your personal vault, its entries and
passwords, syncing it, and accounts on this phone only. At a sync the other
vaults are skipped and named in the summary (*Not synced (needs iOS 26): …*);
that is not an error, and what this phone already has of them stays readable
here. Sharing from such an iPhone, and putting a new account on a 5.0
server from it (its sign-up carries the post-quantum keys), wait for iOS 26
too. Once the iPhone has iOS 26, the next sync takes everything.

- **Always on.** The 0.2 - 0.4 *Post-quantum protection* switch is gone:
  *Settings → Post-quantum* is a status line. Your post-quantum keys are
  published at the first sync with the server (or when the account is made
  on it, or put on it), if they are not there yet. An account that had the
  switch off still opens as it is.
- **Only post-quantum wraps.** New vaults, sharing and **Change key** write
  only the hybrid wrap (X25519 + ML-KEM-768), always signed twice (Ed25519 +
  ML-DSA-65). Every change-log batch of yours gets its post-quantum seal at
  the sync.
- **Your vaults upgrade themselves.** A vault you own whose key is still
  wrapped the classic way for someone gets a new, post-quantum key at your
  sync by itself, once every member has post-quantum keys (and, since 5.4.0,
  you confirmed them all for this vault): the same as
  **Change key**, and the sync summary names it (*New post-quantum key
  for: …*). The *Upgrade to post-quantum* card in *Members* is gone.
- **Signatures are required.** A vault key signed by someone whose
  post-quantum keys this phone knows (you, once your keys are on the server,
  or a contact whose keys it holds) must carry a valid post-quantum
  signature, or it is refused. Keys from before that get theirs with their
  signer's next sync, which adds it to every copy it signed.
- **Activity.** A line is marked **· post-quantum** when its author's seal
  checks it, **· not sealed yet** (muted, not an error) when its author has
  post-quantum keys and the seal comes with their next sync, and
  **· classic** when its author has no post-quantum keys on this phone
  (**Check signatures** fetches them). Before iOS 26 no line is marked.
- **Fingerprint v2.** The fingerprint now covers all four public keys
  (X25519, Ed25519, ML-KEM-768, ML-DSA-65), in the same 6 × 4 digits, so
  it reads differently from 0.x and 4.x. People you checked before stay
  checked: their post-quantum keys were vouched for by the key you compared.
  The fingerprint window says the number changed and suggests comparing once
  more. (Before iOS 26 this iPhone cannot make its post-quantum keys and
  shows the first fingerprint.)
- **Sharing** needs post-quantum keys: an account without them (an app
  older than 5.0 that never published them) cannot be added until it has
  updated to 5.0 and synced once.
- **Straight from any older version.** An iPhone that goes from 0.x
  straight to 5.0 works: it reads the classic wraps it has, publishes its
  keys, signs its old keys post-quantum, seals its lines and upgrades the
  vaults it owns.

Not changed: the Secret Key and recovery phrase stay at 128 bits (about 64
bits against a quantum search, the class of AES-128); the Face ID key stays
P-256 in the Secure Enclave, usable only on the unlocked phone.

The sections below describe 0.2 - 0.4 as they were released; 5.0 replaced
their switch and their *Upgrade* card as said above.

**The connection to the server** (HTTPS) is post-quantum too where the
system allows it: the hybrid key exchange X25519MLKEM768 needs OpenSSL 3.5 or
newer on both ends. SecretSpace Server on Ubuntu 26.04 and the Windows
server and app (which bundle OpenSSL 3.5) use it, and so do iPhones with
iOS 26. On Ubuntu 22.04 / 24.04 (OpenSSL 3.0), and on Android depending on
the phone, the connection uses the classic exchange. Your vault data is
post-quantum protected either way, because it is encrypted on the device
before it travels.

## New in 0.4: post-quantum seals on the change log

**Needed iOS 26 or newer**, like 0.2 and 0.3. The same as SecretSpace 4.17 on
the PC and Android 1.3 (the PC's DESIGN-PQC.md, step 2b). In 5.0 every batch
is sealed, with no switch.

Every line of a vault's **Activity** is signed by the account that made it
(Ed25519), so nobody can write a line under someone else's name. With
**Post-quantum protection** on (always, from 5.0), your lines now also get a **seal**: at each
sync, one **ML-DSA-65** signature over all of your lines that are not
sealed yet (their ids and a hash of exactly what each line says).

- In a vault's **Activity**, a line checked by its author's seal shows
  **· post-quantum** next to it. For another member's lines that needs their
  checked post-quantum keys on this phone: **Check signatures** fetches them.
- A seal that does not check out is ignored, and Activity says so under the
  list; it never makes a line look forged. Whether a line is genuine is
  still decided by its own signature.
- One seal per sync, not one signature per line: about 4.4 KB per seal, at
  most 200 seals per vault, and a seal goes once none of its lines is left
  in the log. An older SecretSpace keeps the seals as they are.
- Nothing changes on the server: the seals travel inside the encrypted vault.
- On iOS older than 26 the phone makes no seals and shows no mark, and it
  never holds a seal against a line: the lines are judged by their own
  signatures, as before. Seals made by your other devices are kept as they are.

## New in 0.3: post-quantum signatures on vault keys

**Needed iOS 26 or newer**, like 0.2's post-quantum protection. The same as
SecretSpace 4.16 on the PC and Android 1.2 (the PC's DESIGN-PQC.md, step 2a).
In 5.0 the second signature is always written, and required where the
signer's post-quantum keys are known (see above).

Every copy of a vault key on the server carries its owner's signature, so a
server cannot hand out a key of its own making. With **Post-quantum
protection** on (always, from 5.0), that signature now comes twice: **Ed25519** as before and
**ML-DSA-65** over the same thing, so it holds against a quantum forger too.

- Written at new vaults, sharing and **Change key**, once your post-quantum
  keys are published and the server keeps the new signature (SecretSpace
  Server 2.7.0 Linux / 2.6.0 Windows or newer, which says `pq2`); with an
  older server nothing changes.
- Keys you signed earlier get the second signature at your next sync, with
  no new key.
- A key whose post-quantum signature does not check out against the
  signer's checked post-quantum keys is **refused**, and nothing is changed.
  A key with no post-quantum signature is taken on Ed25519 alone, as before.
- On iOS older than 26 the phone cannot check an ML-DSA signature: a vault
  key that carries one is refused with a message saying it needs iOS 26
  (nothing is changed); keys without one are taken as before.

## New in 0.2: post-quantum protection

**Needed iOS 26 or newer** (Apple's ML-KEM and ML-DSA arrived in iOS 26).
In 5.0 there is no switch any more: post-quantum is always on, and before
iOS 26 the vaults other than the personal one wait (see above).

In 0.2 - 0.4, Settings → **Post-quantum protection** (off by default): turning it on
published your account's post-quantum keys to your server (it needs
SecretSpace Server 2.6.0 Linux / 2.5.0 Windows or newer, which says `pq1`).
From then on vault keys wrapped for you, and for every member who has such
keys too, are wrapped with **X25519 and ML-KEM-768 together** (a "hybrid"
wrap): they stay secret while either algorithm holds, so a copy of the
server taken today cannot be opened later by a quantum computer. The keys
are derived from your keyset, so every device of the account has the same
ones, and they are vouched for by your existing signing key (your
fingerprint does not change) and by an ML-DSA-65 signature.

It was to be turned on once every device of the account was updated: an
older SecretSpace cannot open vault keys protected this way.

- **Members** marks each member's copy of the key "post-quantum" or
  "classic".
- **Upgrade to post-quantum** (0.2 - 0.4): for a vault you own, once everyone
  in it had post-quantum keys, a card offered it. In 5.0 the card is gone: an
  owner's sync does it by itself.
- A contact whose published post-quantum keys do not check out is shown a
  warning in the fingerprint dialog (in 0.2 - 0.4 they got the classic wrap;
  5.0 does not share with them until their keys check out).

The same as the PC's 4.15.0 and Android 1.1.0 (the PC's DESIGN-PQC.md, step 1).

## Where it is

| Step | State |
|---|---|
| 0. A build environment without a Mac (Swift and xtool on Linux / WSL) | done |
| 1. The cryptography, byte for byte as on the PC | done |
| 2. Accounts and vaults on the phone, sign-in from a server | core done |
| 3. Sync (the same three-way merge as the PC) | core done |
| 4. The app in SwiftUI: list, details, edit, generator, 2FA codes (typed or scanned) | model done; screens compiled, not yet on a phone |
| 5. A new account on the phone (phone only, or on your server), the Emergency Kit and the 12 words | model done; screens compiled |
| 6. The desktop's look (its colours, Manrope, cards and tiles, light and dark; the PC's design rules) | palette tested; screens compiled |
| 7. Face ID / Touch ID / passcode unlock, the master password sealed in the Secure Enclave | model done; Secure Enclave code compiled |
| 8. Vaults, sharing, activity, password and recovery, import / export, settings: what Android has | model done; screens compiled |
| 9. AutoFill: "Passwords" in iOS settings, filled from SecretSpace (a credential provider extension) | compiled into the app's PlugIns; not yet on a phone |
| 10. 1.0.0: after a test on a real iPhone | |

"Compiled": `xtool dev build` builds the whole app, AutoFill extension
included, for iOS 17 and later with the iOS 27.2 SDK (no errors, no
warnings), and CI compiles the same code with Xcode on every change. What
only a phone can show is listed under "Waiting for the phone" below.
Everything else is built and tested on Linux.

The order follows the Android app, which went the same way. Two things are
different on an iPhone:

- the look is the desktop's from the first screen on (as on Android: the PC's
  colours and typeface, never the platform's defaults);
- AutoFill needs an app extension with Apple's AutoFill Credential Provider
  entitlement, and installing on a phone needs an Apple ID. A free Apple ID
  installs for 7 days at a time and cannot be given that entitlement, so it
  gets a build without AutoFill (see "A free Apple ID" below); a paid Apple
  Developer account (99 USD a year) is needed for step 9 and for anything
  beyond the owner's own phone.

"Core done" means everything behind those screens is in
`Sources/SecretSpaceCore`, ported from the Android app's core (which mirrors
the PC's Python line for line) and tested against the PC's own code; the
screens themselves come with the app.

## What the core does

Everything the Android app 1.0.0 does that is not screens, with the same
names where Swift allows:

| File | What it is (the PC's module) |
|---|---|
| `AccountCrypto`, `JSON`, `Bip39Words` | keys, keysets, vaults, names, the 12 words (`account_crypto`) |
| `Py` | Python's dict and list, truthiness, `str()` and `json.dumps`, byte for byte: hashes and signatures are made of them |
| `Disk`, `Times` | atomic files and backups, usernames; dates as the PC shows them |
| `SecretStore` | the Secret Key kept under the master password and this phone's device key (the "device" scheme, the iPhone's own), or under the password alone (`secret_store`, the "password" scheme) |
| `SealedInfo` | the sealed names in account.json (5.1.8), the same as Android's |
| `Accounts` | `AccountStore`, `Account`, `VaultFile`: the PC's folder layout, vaults, contacts, the server address (`accounts`) |
| `Entries`, `Changelog`, `Merge` | entries and their history, moves, the signed change log, the three-way merge (`vault`, `moves`, `changelog`, `sync`) |
| `AccountServer` | the server's API v2 over HTTPS, with the server's own certificate pinned (`sync_client`) |
| `SignedConnection` | the connection of a signed request (6.0): one of its own, whose certificate is the one that is signed |
| `VaultSync`, `AccountSync` | one vault's sync; signing in, the list of vaults, sharing, members and roles, key changes, whose key to trust, password change, the membership check after unlock (`account_sync`) |
| `OpenAccount` | an unlocked account as the app shows it: edits, archive, moves, vaults, members, activity, server log, import, auto-purge, Sync with its questions |
| `NewAccount`, `Recovery` | a new account (phone only, or on a server) and its Emergency Kit; recovery with the 12 words, a new phrase; the delay after wrong passwords (`recovery`, `lockout`) |
| `Importers` | CSV and JSON from other password managers, and the PC's CSV / JSON export, byte for byte (`importers`, `weblink`) |
| `Totp`, `Passwords`, `Matching`, `UpdateCheck` | 2FA codes from a secret or a scanned `otpauth://` link; the generator and strength meter; AutoFill suggestions (with `PublicSuffixes`, `PublicSuffixList`); "is there a newer version" (this repository's releases) |

## The app layer

Four more targets, laid out the way [xtool](https://github.com/xtool-org/xtool)
builds an app (`xtool.yml`: the app is the library product `SecretSpace`,
its AutoFill extension the library product `SecretSpaceAutoFill`):

| Target | What it is | Built on Linux |
|---|---|---|
| `Sources/SecretSpaceModel` | the Android app's `AppState` and the logic of every screen, in plain Swift: tested | yes |
| `App/SecretSpaceUI` | the desktop's look (`Look`, Manrope, `Parts`: bar, cards, buttons, tiles, fields, meter, dialogs) and the iPhone's services | empty there |
| `App/SecretSpace` | the SwiftUI screens, one for each Android screen, and `@main` | empty there |
| `App/SecretSpaceAutoFill` | the AutoFill credential provider extension | empty there |

**The model** (`SecretSpaceModel`). `AppModel` is Android's `AppState`:
which screen shows, what is open, what runs (`busy`), the message line, a
sync's question, a new account and a recovery on their way, the lock after
time away, the delay after wrong master passwords. After an unlock it runs
the membership check (a vault this account was removed from goes at once)
or, with "Sync when I unlock", a full sync whose questions wait for Sync;
while the check runs, Sync answers "A sync is already running". A second
after a change it syncs by itself (`AutoSync`). `LogOut` syncs, looks at what
is on this phone only and then removes the account here; `OtherDevice` takes
over a master password changed on another device. Next to it,
what each screen decides: the list and its search, order and "All vaults"
(`VaultListing`), an entry and its 2FA code behind the master password, the
form for a new or changed entry (`EntryForm`), the generator, earlier
versions, the archive, the Vaults screen, members and sharing
(`MembersModel`), activity and the server log, settings, the master
password, a new phrase and recovery, import and export, a sync's conflicts,
and what AutoFill offers for a site. Its messages are word for word
Android's; only "fingerprint" becomes the phone's own word ("Face ID").
It is `@Observable` (Observation works on Linux too), so SwiftUI redraws
what reads it.

The phone's services are protocols there (`Services.swift`), each with a
fake in the tests: `KeyVault` (the key behind Face ID), `Pasteboard`,
`Files`, `CameraAccess`, `ReleaseSource`, `LinkOpener`, `KeyValueStore`
(UserDefaults), `Clock` and `Worker` (threads). `Biometrics` is Android's
`Biometric` over a `KeyVault`: off until turned on per account, the master
password sealed to the key and kept (`saveSealed`) so Face ID opens the
account after a lock and right after the app starts (5.1.3; before, it lived
in memory only).

**On an iPhone** (`App/SecretSpaceUI/PhoneServices.swift`):

- Face ID / Touch ID / passcode: a Secure Enclave P-256 key in the Keychain
  whose private half needs the user (`.biometryAny` or the passcode); the
  master password is sealed to its public half (ECIES). A face or finger
  added since is noticed (the enrolment's `evaluatedPolicyDomainState`) and
  turns it off, as Android's invalidated key does. The sealed password is a
  Keychain generic password item, this device only, never synced.
- The device key of each account (`KeychainDeviceKeys`, 5.1.7): a Keychain
  generic password item, this device only, never synced; in the App Group's
  Keychain access group when the app has the App Group, so the AutoFill
  extension can read it, else in the app's own.
- The clipboard: `UIPasteboard`, local only (no Universal Clipboard), with
  an expiry of 30 seconds; whether it still holds this app's copy is told by
  its change count, never by reading it (that would show iOS's paste banner).
- The camera: AVFoundation's QR code reader; the document picker
  (`fileImporter` / `fileExporter`) for certificates, imports, exports and
  Emergency Kits; `ShareLink` to print or share a new account's kit.
- An App Group (`group.io.github.usermanegermane.secretspace`) holds the
  accounts and settings, so the AutoFill extension reads the same vaults.
  Signed without it (the free build), the app keeps them in its own
  container (Application Support, `UserDefaults.standard`), and Settings says
  AutoFill is not in this build.
- `Info.plist`: Face ID and camera usage strings, the local network
  permission, and `NSAllowsLocalNetworking` for a server at a LAN address;
  its self-signed certificate is pinned by the core (`AccountServer`).

**AutoFill** works as on Android: iOS is given no names beforehand; the
user picks SecretSpace, unlocks and picks an entry (the site's first, a
search for the rest). The extension is a process of its own, so it always
asks for the master password: the copy Face ID opens is in the app's own
Keychain access group, which the extension does not share. Of the Keychain it
reads only the account's device key (5.1.7), through the App Group.

## Waiting for the phone

The app is built (`xtool dev build`, unsigned), and what it holds was checked:

```
SecretSpace.app/
  SecretSpace                 the app (arm64, iOS 17.0 and later)
  Info.plist                  Face ID, camera and local network texts, ATS local networking
  AppIcon.png  Logo.png  Manrope-Regular.ttf  Manrope-Bold.ttf  Manrope-OFL.txt
  PublicSuffixList-MPL.txt
  PlugIns/SecretSpaceAutoFill.appex/
    SecretSpaceAutoFill       the extension, with its CredentialProviderViewController
    Info.plist                NSExtension: credential provider, that principal class
    Logo.png  Manrope-Regular.ttf  Manrope-Bold.ttf
```

Both carry the entitlements (AutoFill, the App Group). Two things the
first build settled:

- `Account.fingerprint` throws (a damaged keyset); the screens show an empty
  line then instead of not compiling.
- Nothing calls the extension's code (iOS finds its class by its name), so the
  link xtool runs, which strips what nothing uses, left an extension without
  it. `Package.swift` now names the class as a root of that link
  (`-u _OBJC_CLASS_$_CredentialProviderViewController`).

What only an iPhone can show (`xtool dev` with the owner's Apple ID):

1. Each screen in light and dark against the Android app's, and the icon on
   the home screen (a loose `AppIcon.png`, no asset catalog).
2. Face ID: turn it on, lock, unlock; add a face (or finger) and check it
   turns itself off.
3. The camera's QR reader, the file pickers, sharing a new account's kit.
4. A server on the network: the local network prompt, then sign-in and sync
   with the pinned certificate.
5. AutoFill: needs the AutoFill and App Group entitlements, which a free
   Apple ID cannot have (a paid developer account can); then pick
   SecretSpace under Passwords and fill a site. Steps 1-4 work with the free
   build.
6. The device key (5.1.7): unlock an account made with 5.1.6 (the notice comes
   once), lock and unlock again; with AutoFill, that the extension unlocks it too.
7. The sealed names (5.1.8): unlock an account made with 5.1.7; vaults, people
   and Sync as before; with AutoFill, a site and a subdomain of it.
8. The login's own connection (6.0.0), over the iPhone's own TLS:
   `py -3 tools/swap_server.py --phone <this computer's address>` on a PC in
   the same network. It says what to type on the phone and tells PASS or FAIL
   for each of its four steps. The account it uses does not exist.
9. The page's scheme (5.1.9), with AutoFill: a login saved for https on the
   https and on the http page of a site in Safari (the second offers nothing
   and says why), and what the window says in an app's own login form.

## How it is kept in step with the PC

`Sources/SecretSpaceCore` is plain Swift: everything that is not iPhone UI,
tested on Linux without a Mac or phone.

- `tools/make_vectors.py` makes test data **with the PC app's own code**;
  `Tests/SecretSpaceCoreTests/vectors.json` is that data, and the Swift tests
  must reproduce every byte of it.
- `tools/make_merge_vectors.py` does the same for the merge, entry history,
  the change log and moves (`merge-vectors.json`, 170 merges and every way to
  resolve each), with counters in place of the clock and fresh ids on both
  sides, so every value is compared exactly.
- `tools/check_on_pc.py` goes the other way: the PC's code opens what the
  Swift code made (`build/made-on-iphone.json`, written by `swift test`),
  and checks its post-quantum keys, both signatures on them, its hybrid
  wraps, its Ed25519 + ML-DSA-65 signatures on vault keys and its
  post-quantum seals on a change log, with the PC's own `changelog` code,
  and its 5.0 fingerprints v2 (`build/iphone-pq-made.json`).
- The PC's post-quantum vector groups (`pq-vectors.json`: `pq_key_sigs`,
  `pq_change_seals`) are taken as they are, so the seal messages, line
  hashes and which seals must (or must not) check are held to the PC's bytes;
  5.0 added `fingerprint_v2`. Groups already in `vectors.json` stay byte for
  byte as they are; a new one is only appended.
- `tools/lab_server.py` starts a real SecretSpace Server 6.0 over HTTPS with a
  certificate of its own, fills it from the PC's code (alice, bob, carol and
  more, with shared vaults), runs the tests against it, and lets them ask the
  PC's code to act in between (edit, sync, share, remove, describe, import,
  export; for the seals, `PqSealsTests` has PCs and phones seal and sync the
  same vaults, each checking the other's seals; for 5.0, `V5Tests` takes the
  server, the PCs and the phone back to what 4.14 left and jumps straight to
  5.0, and plays an iPhone before iOS 26). At the end the PC's code
  opens the account folder the Swift core
  wrote. Without it those tests are skipped. The app model's tests
  (`Tests/SecretSpaceModelTests`) use it too, as nora and jill: signing in,
  a new account on the server, the unlock with its membership check or sync,
  Sync's questions, sharing, the master password and recovery, each step
  through `AppModel` as the screens call it.
- **No change is ever lost (6.0.1).** `LostEditTests` saves entries at every
  step of a sync, and from a second thread; `UnsyncedTests` checks what counts
  as not on the server yet; `AutoSyncTests` and `LogOutTests` run the sync
  after a change, the log out and the new master password against the lab
  server.
- **The login of 6.0**: what is signed is checked against
  `login-vectors.json`, which every app and the server share.
  `LoginServerTests` moves accounts from a real 5.4 server to 6.0 and tries
  the login against a dishonest server with an HTTPS certificate of its own.
  `LoginConnectionTests` runs against `tools/swap_server.py`, which breaks the
  connection at every point of a request and shows another certificate on the
  next: what was signed for one connection must never arrive over another.
- CI does all of it against the PC app's current `main` on every change and
  once a week (`SECRETSPACE_LAB_REQUIRED=1`: a lab that did not start fails).
  A second job runs `LoginConnectionTests` on a Mac, over Apple's own TLS, and
  compiles the iPhone app and its AutoFill extension with Xcode
  for iOS (`xcodebuild`, macOS runner, unsigned), so the screens cannot break
  unnoticed either.

The certificate pinning: on Apple platforms `AccountServer` uses URLSession
with a delegate that trusts the server's certificate file and nothing else.
FoundationNetworking on Linux has no such delegate, so there the same
requests go through libcurl (`Sources/CCurlShim`, opened at run time) with
that file as the only CA; the tests check that another certificate is
refused.

**A signed request (6.0) does not use URLSession.** URLSession wants the
body before it connects, keeps connections, may send a request again by
itself, and asks about the certificate only at a full handshake. So the app
opens one connection for each signed request (Network.framework; libcurl on
Linux), waits until it stands, reads the certificate from it, signs for that
one and writes the request into that same connection. If it breaks, that is an
error: nothing is sent again over another one. The code that writes the request
and reads the answer is the same on both and tested on Linux; the few lines
around `NWConnection` run only on Apple systems (CI's Mac, and step 8 above).

Libraries: [swift-crypto](https://github.com/apple/swift-crypto) (4.0.0 or
newer) for HKDF, X25519, Ed25519, AES-GCM, SHA-256 and ML-KEM-768 /
ML-DSA-65 made from their seeds (on an iPhone it is Apple's CryptoKit, which
has ML-KEM and ML-DSA from iOS 26 on);
Argon2id is the reference C implementation
([P-H-C/phc-winner-argon2](https://github.com/P-H-C/phc-winner-argon2),
20190702, CC0 / Apache-2.0, in `Sources/CArgon2` with its licence). JSON is
written by the core itself, spelled exactly as Python's `json.dumps` spells
it on the PC.

One known difference: Apple's CryptoKit makes Ed25519 signatures with added
randomness, so on an iPhone a signature is not the PC's byte for byte. Every
Ed25519 verifier (the PC's too) accepts it; the tests compare signatures
byte for byte only off Apple platforms, and check verification everywhere.

## Building

Swift 6 (no Xcode project: a Swift package, which xtool builds into the app):

```bash
swift test                                                         # core and app-model tests (lab tests skipped)
python3 tools/make_vectors.py ../SecretSpace-Client-Windows/sourceFiles        # new test data
python3 tools/make_merge_vectors.py ../SecretSpace-Client-Windows/sourceFiles  # new merge data
python3 tools/lab_server.py ../SecretSpace-Client-Windows/sourceFiles -- swift test   # with the lab
python3 tools/check_on_pc.py ../SecretSpace-Client-Windows/sourceFiles         # the PC opens Swift's output
```

The tools need Python 3 with the PC's `cryptography` (a venv is enough); the
PC's GUI toolkit is not needed.

The iPhone app (needs the iOS SDK from Xcode.xip, installed with `xtool setup`):

```bash
xtool dev build              # unsigned: xtool/SecretSpace.app, the AutoFill extension in PlugIns/
xtool dev                    # signed with your Apple ID and installed on the phone
```

`python3 tools/check_app_bundle.py xtool/SecretSpace.app full` (or `free`, for
the build below) checks that the Public Suffix List is in the app's and the
extension's binary, whole, with its licence notice.

xtool has no `-j`; on a small machine put a `swift` first on `PATH` that adds
`-j 2` to `swift build`.

### A free Apple ID

A free Apple ID (an Apple "Personal Team") cannot sign everything the full
build carries, so there is a second build for it:

```bash
tools/build_free.sh                # unsigned: xtool/SecretSpace.app, no PlugIns/, no entitlements
tools/build_free.sh run --usb      # signed with the Apple ID of `xtool auth`, installed over USB
tools/build_free.sh run --usb --udid <UDID>   # one phone of several (`xtool devices` lists them)
```

`xtool-free.yml` is `xtool.yml` without the AutoFill extension and without
the entitlements file. xtool reads only `./xtool.yml`, so the script puts the
free one in its place for that one run and puts the full one back when xtool
ends. Plain `xtool dev ...` stays the full build.

| | Full build (`xtool.yml`) | Free build (`xtool-free.yml`) |
|---|---|---|
| AutoFill extension (`PlugIns/SecretSpaceAutoFill.appex`) | yes | no |
| App Group entitlement | yes | no: accounts and settings in the app's own container |
| AutoFill Credential Provider entitlement | yes | no |
| Device key for the stored Secret Key (5.1.7) | yes, in the App Group's Keychain access group | yes, in the app's own |
| Face ID / Touch ID / passcode (Secure Enclave key in the Keychain), clipboard, camera, files, sharing, sync | yes | yes (none of them needs an entitlement) |

Why:

- **AutoFill Credential Provider**: Apple's
  [capability table](https://developer.apple.com/help/account/reference/supported-capabilities-ios)
  gives it to the Apple Developer Program and the Enterprise Program, not to
  "Apple Developer" (a free Apple ID). xtool 1.24.0 also has no mapping for it,
  so it would stay in the signature without being in the profile, and iOS
  refuses such an install. The extension does nothing without it.
- **App Groups**: Apple's table allows them for a free Apple ID, but xtool
  1.24.0 removes them when the team is free (`AppGroupEntitlement` is
  `isFree: false`, "FIXME: Enable app groups on free accounts", in
  `Sources/XKit/DeveloperServices/App IDs/Entitlements/DeveloperServicesCapability.swift`).
  Without the extension nothing shares the group anyway.
- **App extensions** as such are allowed (xtool registers each `.appex` as an
  App ID of its own), but a free Apple ID may register 10 App IDs per 7 days
  and its installs expire after 7 days: rebuild and reinstall then.

Accounts made in the free build stay in its own container: a later full
build (signed by a paid account) does not see them, so sign in from the
server again, or export and import.

Development happens without a Mac: Swift and [xtool](https://github.com/xtool-org/xtool)
in a WSL distro of its own (`E:\CLAUDE\SecretSpace-Mobile-Env\ios`, see its
README.txt), kept apart from the rest of the PC:

```bash
wsl -d SecretSpace-iOS --cd /mnt/e/CLAUDE/SecretSpace-iOS -- bash -lc "swift test -j 2 --scratch-path ~/ss-build"
wsl -d SecretSpace-iOS --cd /mnt/e/CLAUDE/SecretSpace-iOS -- bash -lc \
  "~/py/bin/python tools/lab_server.py /mnt/e/CLAUDE/SecretSpace-Client-Windows/sourceFiles -- swift test -j 2 --scratch-path ~/ss-build"
```

## Licence

GPL-3.0, as the rest of SecretSpace. `Sources/CArgon2` keeps its own
licence (CC0 / Apache-2.0), which allows this. The app contains the
[Public Suffix List](https://publicsuffix.org/) (Mozilla Public License 2.0;
the notice is in `Sources/SecretSpaceCore/PublicSuffixList.swift` and in the
app, `PublicSuffixList-MPL.txt`) and the Manrope typeface (SIL Open Font
License, `Manrope-OFL.txt`).
