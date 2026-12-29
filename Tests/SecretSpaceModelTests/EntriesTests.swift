import Foundation
import XCTest
@testable import SecretSpaceCore
@testable import SecretSpaceModel

/// The list, an entry, editing, the archive, earlier versions, moves and the
/// Vaults screen, on an account on this phone only (Android's Vault.kt,
/// Entry.kt, Edit.kt, Vaults.kt and the archive).
final class EntriesTests: XCTestCase {
    private func phone(_ tag: String) -> (Phone, AppModel) {
        let phone = Phone(tag)
        makeLocalAccount(phone)
        return (phone, phone.model)
    }

    private func add(_ m: AppModel, _ site: String, user: String = "", password: String = "pw", totp: String = "",
                     url: String = "", notes: String = "", in vaultId: String? = nil) {
        let form = EntryForm(m, vaultId: vaultId ?? m.open!.account.personalId, entryId: nil)
        form.site = site; form.username = user; form.password = password; form.totp = totp; form.url = url; form.notes = notes
        XCTAssertTrue(form.canSave(m), "\(site): \(form.totpProblem) \(form.urlProblem)")
        form.save(m)
        XCTAssertEqual(m.screen, .vault)
    }

    func testANewEntryIsListedSearchedAndShownWithItsLine() {
        let (_, m) = phone("list")
        XCTAssertEqual(m.listing()!.countText, "0 entries")
        XCTAssertEqual(AppModel.emptyListText(""), "No entries yet.")
        add(m, "GitHub", user: "dana", totp: "JBSWY3DPEHPK3PXP", url: "github.com/login", notes: "n")
        add(m, "Bank", user: "d.b")
        let listing = m.listing()!
        XCTAssertEqual(listing.countText, "2 entries")
        XCTAssertEqual(listing.title, "Personal")
        XCTAssertEqual(Set(m.listed()), ["GitHub", "Bank"])
        XCTAssertEqual(m.listed("git"), ["GitHub"])
        XCTAssertEqual(m.listed("D.B"), ["Bank"], "the username, any case")
        XCTAssertEqual(m.listed("nothing"), [])
        XCTAssertEqual(AppModel.emptyListText("nothing"), "Nothing matches “nothing”.")
        let github = m.entry("GitHub")!
        XCTAssertEqual(AppModel.rowLine(github), "dana · 2FA · note")
        XCTAssertEqual(AppModel.rowLine(github, shared: true), "dana · shared · 2FA · note")
        XCTAssertEqual(Py.text(github, "url"), "https://github.com/login", "the web address cleaned as on the PC")
        XCTAssertTrue(AppModel.changedLine(github).hasPrefix("Last changed "))
        XCTAssertTrue(AppModel.changedLine(github).hasSuffix(" by dana"))
        XCTAssertEqual(AppModel.hidden("abc"), "•••")
        XCTAssertEqual(AppModel.hidden(String(repeating: "x", count: 30)), String(repeating: "•", count: 12))
        XCTAssertEqual(AppModel.hidden(""), "—")
        XCTAssertEqual(listing.addTarget?.id, m.open!.account.personalId)
    }

    func testTheSortOrderIsKeptAndUsed() {
        let (phone, m) = phone("sort")
        add(m, "b-site")
        phone.clock.now += 1
        add(m, "A-site")
        m.settings.setSortOrder("name_asc")
        XCTAssertEqual(m.listed(), ["A-site", "b-site"])
        XCTAssertEqual(m.settings.sortLabel, "Name A → Z")
        m.settings.setSortOrder("name_desc")
        XCTAssertEqual(m.listed(), ["b-site", "A-site"])
        XCTAssertEqual(phone.settings.string("sort_order"), "name_desc")
        XCTAssertEqual(PhoneSettings(phone.settings).sortOrder, "name_desc", "kept for the next start")
    }

    func testEditingAnEntryKeepsTheOldVersionAndPutBackReturnsIt() {
        let (_, m) = phone("edit")
        add(m, "Mail", user: "me", password: "one")
        let vid = m.open!.account.personalId
        let id = m.entry("Mail")!["id"] as! String
        let form = EntryForm(m, vaultId: vid, entryId: id)
        XCTAssertEqual(form.title, "Edit entry")
        XCTAssertEqual(form.password, "one")
        XCTAssertEqual(form.back, .entry(vaultId: vid, entryId: id))
        form.password = "two"
        form.save(m)
        XCTAssertEqual(m.screen, .entry(vaultId: vid, entryId: id))
        XCTAssertEqual(Py.text(m.entry("Mail"), "password"), "two")
        let revisions = AppModel.revisions(m.entry("Mail")!)
        XCTAssertEqual(revisions.count, 1)
        XCTAssertEqual(Py.text(revisions[0], "password"), "one")
        XCTAssertEqual(AppModel.revisionChanged(revisions[0]), "Then changed: password")
        XCTAssertTrue(AppModel.revisionTitle(revisions[0]).hasPrefix("Until "))
        let log = m.entryLog(vid, id)
        XCTAssertEqual(log.count, 2, "added, then edited")
        XCTAssertFalse(log[0].bad)
        XCTAssertTrue(log[0].text.hasPrefix("dana "))
        m.revert(vid, id, revisions[0]["rid"] as! String)
        XCTAssertEqual(Py.text(m.entry("Mail"), "password"), "one")
        XCTAssertEqual(m.screen, .entry(vaultId: vid, entryId: id))
        m.clearHistory(vid, id)
        XCTAssertEqual(AppModel.revisions(m.entry("Mail")!).count, 0)
    }

    func testTheFormSaysWhatIsWrongBeforeItSaves() {
        let (phone, m) = phone("form")
        let form = EntryForm(m, vaultId: m.open!.account.personalId, entryId: nil)
        XCTAssertEqual(form.title, "New entry")
        XCTAssertFalse(form.canSave(m), "a name first")
        form.site = "  "
        XCTAssertFalse(form.canSave(m))
        form.site = "Site"
        XCTAssertTrue(form.canSave(m))
        XCTAssertEqual(form.urlNote, "Optional: a web address, or an ssh://, sftp:// or rdp:// one")
        XCTAssertEqual(EntryForm.urlPlaceholder, "e.g. github.com/login or ssh://192.168.1.10")
        form.url = "SSH://192.168.222.133"
        XCTAssertTrue(form.urlProblem.isEmpty)
        XCTAssertEqual(form.cleanUrl, "ssh://192.168.222.133", "kept as typed, the scheme in lower case")
        XCTAssertTrue(form.canSave(m))
        form.url = "ftp://files.example"
        XCTAssertEqual(form.urlNote, "Only http://, https://, ssh://, sftp:// and rdp:// addresses can be saved.")
        XCTAssertFalse(form.canSave(m))
        form.url = "javascript:alert(1)"
        XCTAssertFalse(form.urlProblem.isEmpty)
        XCTAssertFalse(form.canSave(m))
        XCTAssertEqual(String(form.urlNote.prefix(1)), String(form.urlNote.prefix(1)).uppercased())
        form.url = ""
        form.totp = "not base32 !!"
        XCTAssertFalse(form.totpProblem.isEmpty)
        XCTAssertEqual(form.totpNote, form.totpProblem)
        XCTAssertFalse(form.canSave(m))
        XCTAssertFalse(form.scanned("https://example.com", m))
        XCTAssertTrue(m.message!.hasPrefix("That QR code is not a 2FA code: "))
        XCTAssertTrue(form.scanned("otpauth://totp/Site:me?secret=JBSWY3DPEHPK3PXP&issuer=Site", m))
        XCTAssertTrue(form.totpProblem.isEmpty)
        XCTAssertTrue(form.canSave(m))

        var started = false
        phone.camera.allowed = false
        m.startScan { started = true }
        XCTAssertFalse(started)
        XCTAssertEqual(m.message, "The camera is needed to scan; you can type the secret instead.")
        phone.camera.allowed = true
        m.startScan { started = true }
        XCTAssertTrue(started)
        XCTAssertFalse(m.away)
        m.scanFailed(nil)
        XCTAssertEqual(m.message, "This device has no camera to scan with; type the secret instead.")
        m.scanFailed("busy")
        XCTAssertEqual(m.message, "The camera could not be started (busy); type the secret instead.")
    }

    func testTheGeneratorMakesWhatIsAskedFor() {
        let g = Generator()
        XCTAssertEqual(g.made.count, 20)
        g.length = 40
        XCTAssertEqual(g.made.count, 40)
        XCTAssertEqual(g.lengthLabel, "Length 40")
        g.upper = false; g.symbols = false; g.lower = false
        XCTAssertTrue(g.made.allSatisfy { $0.isNumber }, g.made)
        g.digits = false
        XCTAssertEqual(g.made.count, 40, "nothing ticked: the last one stays")
        XCTAssertFalse(g.strength.0.isEmpty)
    }

    func testCopyingSaysWhatWasCopiedAndAPasswordClearsAgain() {
        let (phone, m) = phone("copy")
        m.copy("Username", "dana", sensitive: false)
        XCTAssertEqual(m.message, "Username copied")
        XCTAssertNil(phone.pasteboard.lastExpiry)
        XCTAssertFalse(phone.pasteboard.lastSensitive)
        m.copy("Password", "s3cret", sensitive: true)
        XCTAssertEqual(m.message, "Password copied · clears in 30s")
        XCTAssertEqual(phone.pasteboard.lastExpiry, 30)
        XCTAssertTrue(phone.pasteboard.lastSensitive)
        m.copy("Notes", "", sensitive: true)
        XCTAssertEqual(m.message, "Nothing to copy")
        XCTAssertEqual(phone.pasteboard.string, "s3cret")
        phone.clock.now += 29
        m.cameBack()
        XCTAssertEqual(phone.pasteboard.string, "s3cret")
        phone.clock.now += 1
        m.cameBack()
        XCTAssertNil(phone.pasteboard.string, "gone after 30 seconds")
        m.copy("Password", "s3cret", sensitive: true)
        phone.pasteboard.string = "something the user copied elsewhere"
        m.lock()
        XCTAssertEqual(phone.pasteboard.string, "something the user copied elsewhere", "only what this app put there is cleared")
    }

    /// 5.1.6 (the PC's 5.3.0): the edit screen's 2FA secret is hidden like the password; a saved one shows only after
    /// the master password, every time; one being typed shows at once; Hide never asks.
    func testTheTwoFactorSecretIsHiddenWhileEditing() {
        let (_, m) = phone("secret")
        let secret = "JBSWY3DPEHPK3PXP"
        add(m, "Mail", totp: secret)
        add(m, "Bank")
        let vid = m.open!.account.personalId

        // a saved secret: hidden, and Show asks for the master password
        let form = EntryForm(m, vaultId: vid, entryId: m.entry("Mail")!["id"] as? String)
        XCTAssertEqual(form.savedTotp, secret)
        XCTAssertEqual(form.totp, secret, "kept in the field, only hidden")
        XCTAssertFalse(form.totpShown)
        XCTAssertTrue(form.totpShowAsks)
        XCTAssertEqual(form.totpNote, "Hidden like the password. Show asks for your master password.")
        XCTAssertTrue(form.tapShowTotp(), "the master password is asked first")
        XCTAssertFalse(form.totpShown, "nothing shown before it is given")
        form.showTotp(m, password: "nope")
        XCTAssertFalse(form.totpShown)
        XCTAssertEqual(m.message, "That is not the master password.")
        form.showTotp(m, password: "pw")
        XCTAssertTrue(form.totpShown)
        form.hideTotp()
        XCTAssertFalse(form.totpShown, "Hide never asks")
        XCTAssertTrue(form.tapShowTotp(), "asked every time, not once per screen")
        XCTAssertFalse(form.totpShown)

        // changed in part: still (part of) the saved one, so still asked
        form.totp = String(secret.dropLast(4))
        XCTAssertTrue(form.tapShowTotp())
        XCTAssertFalse(form.totpShown)
        // emptied first: what is typed from then on is the user's own
        form.totp = ""
        form.totp = "NEWSECRETNEWSECR"
        XCTAssertFalse(form.totpShowAsks)
        XCTAssertFalse(form.tapShowTotp(), "shown at once")
        XCTAssertTrue(form.totpShown)
        XCTAssertEqual(form.totpNote, EntryForm.totpHint, "the note goes by what is saved")

        // a new entry, and one without a saved secret: shown at once
        let fresh = EntryForm(m, vaultId: vid, entryId: nil)
        XCTAssertEqual(fresh.totpNote, "Hidden like the password.")
        fresh.totp = secret
        XCTAssertFalse(fresh.tapShowTotp())
        XCTAssertTrue(fresh.totpShown)
        let none = EntryForm(m, vaultId: vid, entryId: m.entry("Bank")!["id"] as? String)
        XCTAssertEqual(none.totpNote, EntryForm.totpHintNew)
        none.totp = secret
        XCTAssertFalse(none.tapShowTotp())
        XCTAssertTrue(none.totpShown)

        // a QR code scanned over a saved secret is the user's own too
        let scanned = EntryForm(m, vaultId: vid, entryId: m.entry("Mail")!["id"] as? String)
        XCTAssertTrue(scanned.totpShowAsks)
        XCTAssertTrue(scanned.scanned("otpauth://totp/Site:me?secret=GEZDGNBVGY3TQOJQ&issuer=Site", m))
        XCTAssertFalse(scanned.tapShowTotp())
        XCTAssertTrue(scanned.totpShown)

        // the problem still comes first under the field
        let bad = EntryForm(m, vaultId: vid, entryId: m.entry("Mail")!["id"] as? String)
        bad.totp = "not base32 !!"
        XCTAssertEqual(bad.totpNote, bad.totpProblem)
    }

    func testTheTwoFactorCodeIsHiddenUntilTheMasterPasswordIsGiven() {
        let (_, m) = phone("totp")
        let secret = "JBSWY3DPEHPK3PXP"
        let hidden = AppModel.totpCard(secret, shown: false, now: 59)
        XCTAssertEqual(hidden.label, "2FA code · Show asks for your master password")
        XCTAssertEqual(hidden.value, "••• •••")
        XCTAssertNil(hidden.code)
        let shown = AppModel.totpCard(secret, shown: true, now: 59)
        XCTAssertEqual(shown.code, Totp.code(try! Totp.parse(secret), at: 59))
        XCTAssertEqual(shown.label, "2FA code · changes in 1 s")
        XCTAssertEqual(AppModel.totpCard("!!", shown: true, now: 0).label, "2FA")
        XCTAssertTrue(AppModel.totpCard("!!", shown: true, now: 0).value.hasPrefix("No codes from this secret: "))
        var ok = false
        m.checkToShowCode(password: "nope") { ok = true }
        XCTAssertFalse(ok)
        XCTAssertEqual(m.message, "That is not the master password.")
        m.checkToShowCode(password: "pw") { ok = true }
        XCTAssertTrue(ok)
    }

    func testArchiveRestoreAndDeleteForGood() {
        let (_, m) = phone("archive")
        add(m, "Old")
        let vid = m.open!.account.personalId
        let id = m.entry("Old")!["id"] as! String
        m.screen = .entry(vaultId: vid, entryId: id)
        m.archiveEntry(vid, id)
        XCTAssertEqual(m.screen, .vault)
        XCTAssertEqual(m.listed(), [])
        let archived = m.open!.entries(vid, archived: true)
        XCTAssertEqual(archived.count, 1)
        XCTAssertTrue(AppModel.archivedLine(archived[0]).hasPrefix("Archived "))
        XCTAssertTrue(AppModel.changedLine(archived[0]).hasPrefix("Archived · "))
        m.back(fromEntry: vid, archived[0])
        XCTAssertEqual(m.screen, .archive(vaultId: vid))
        m.restore(vid, id)
        XCTAssertEqual(m.listed(), ["Old"])
        m.archiveEntry(vid, id)
        m.purge(vid, id)
        XCTAssertEqual(m.open!.entries(vid, archived: true).count, 0)
        XCTAssertNil(m.open!.find(vid, id))
    }

    func testVaultsAreMadeRenamedMovedBetweenAndDeletedWithThePassword() {
        let (_, m) = phone("vaults")
        let personal = m.open!.account.personalId
        add(m, "Router")
        let personalInfo = m.open!.vaults().first { $0.personal }!
        XCTAssertEqual(m.vaultActions(personalInfo), [.open, .activity])
        XCTAssertEqual(m.open!.vaultStatus(personal).0, "Your own vault. It comes with the account.")

        m.newVault("Home")
        let home = m.vault(named: "Home")!
        XCTAssertEqual(m.vaultId, home.id, "the new vault is the one shown")
        XCTAssertEqual(m.vaultActions(home), [.open, .activity, .members("Share"), .rename, .delete("Delete")])
        XCTAssertEqual(m.countText(home.id), "0 entries")
        m.showMembers(home.id)
        XCTAssertEqual(m.message, "Put the account on a server first (Settings → Sync server).")
        XCTAssertEqual(m.renameVaultNote(), "")
        m.renameVault(home.id, "House")
        XCTAssertEqual(m.vault(named: "House")?.id, home.id)

        m.vaultId = AppModel.ALL
        let all = m.listing()!
        XCTAssertTrue(all.all)
        XCTAssertEqual(all.title, "All vaults")
        XCTAssertEqual(all.menu().map { $0.0 }, [.vaults, .settings])
        XCTAssertEqual(m.listLine(all, personal, m.entry("Router")!), "Personal")

        let id = m.entry("Router")!["id"] as! String
        XCTAssertEqual(m.moveTargets(personal).map { $0.name }, ["House"])
        m.moveEntry(personal, id, to: home.id)
        XCTAssertEqual(m.open!.entries(home.id).map { Py.text($0, "site") }, ["Router"])
        XCTAssertEqual(m.open!.entries(personal).count, 0, "the original goes once the copy is on disk")
        XCTAssertEqual(m.countText(home.id), "1 entry")

        m.openVault(home.id)
        XCTAssertEqual(m.screen, .vault)
        let one = m.listing()!
        XCTAssertEqual(one.menu().map { $0.1 }, ["Archive of “House”", "Activity in “House”", "Share “House”…",
                                                 "Import into “House”…", "Export “House”…", "Vaults", "Settings"])
        let dialog = m.deleteVaultDialog(home.id, "House")
        XCTAssertEqual(dialog.title, "Delete “House”?")
        XCTAssertEqual(dialog.text, "This deletes the vault and everything in it (1 entry, archive included) on this phone. " +
                       "It cannot be undone here.")
        XCTAssertEqual(dialog.action, "Delete vault")
        m.deleteVault(home.id, "House", password: "nope")
        XCTAssertEqual(m.message, "That is not the master password. Nothing was deleted.")
        XCTAssertNotNil(m.vault(named: "House"))
        m.deleteVault(home.id, "House", password: "pw")
        XCTAssertEqual(m.message, "Vault “House” deleted")
        XCTAssertNil(m.vault(named: "House"))
        XCTAssertEqual(m.vaultId, personal, "the deleted vault was on screen")
    }

    func testAVaultOnTheServerShowsItsShortIdAndCopiesTheWholeOne() throws {
        let (phone, m) = phone("vault-id")
        let personal = m.open!.account.personalId
        m.newVault("Home")
        let home = m.vault(named: "Home")!.id
        // on this phone only: no line, and nothing to copy
        XCTAssertEqual(m.vaultIdLine(personal), "")
        XCTAssertEqual(m.vaultIdLine(home), "")
        m.copyVaultId(home)
        XCTAssertEqual(m.message, "Nothing to copy")
        XCTAssertNil(phone.pasteboard.string)

        try m.open!.account.setServer("https://10.0.0.5:59872")
        XCTAssertEqual(m.vaultIdLine(personal), "Vault ID  " + String(personal.prefix(8)))
        XCTAssertEqual(m.vaultIdLine(home), "", "not synced yet")
        try m.open!.account.markVault(home, ("on_server", .bool(true)))
        XCTAssertEqual(m.vaultIdLine(home), "Vault ID  " + String(home.prefix(8)))
        XCTAssertEqual(AppModel.vaultIdLine(serverId: "4c7f7ed9a1b2c3d4"), "Vault ID  4c7f7ed9")
        XCTAssertEqual(AppModel.vaultIdLine(serverId: ""), "")

        m.copyVaultId(home)
        XCTAssertEqual(phone.pasteboard.string, home, "the whole id, not the short one")
        XCTAssertEqual(m.message, "Vault ID copied")
        XCTAssertFalse(phone.pasteboard.lastSensitive)
        XCTAssertNil(phone.pasteboard.lastExpiry)

        try m.open!.account.markVault(home, ("gone_from_server", .bool(true)))
        XCTAssertEqual(m.vaultIdLine(home), "", "gone from the server")
    }

    func testActivityListsWhoChangedWhatWithSignaturesChecked() {
        let (_, m) = phone("activity")
        add(m, "One")
        add(m, "Two")
        let rows = m.activity(m.open!.account.personalId)
        XCTAssertEqual(rows.count, 2)
        XCTAssertEqual(rows.map { $0.by }, ["dana", "dana"])
        XCTAssertTrue(rows.allSatisfy { $0.state == Changelog.OK })
        XCTAssertTrue(rows.allSatisfy { AppModel.activityNote($0) == nil })
        XCTAssertEqual(m.unknownSigners(rows), [])
        XCTAssertFalse(m.canCheckSignatures(rows))
        XCTAssertFalse(m.canSeeServerLog(m.open!.account.personalId))
        let bad = OpenAccount.ActivityRow(at: "", by: "eve", what: "", state: Changelog.BAD)
        XCTAssertEqual(AppModel.activityNote(bad), "⚠ The signature does not match eve's key: this line may not be theirs.")
        let unknown = OpenAccount.ActivityRow(at: "", by: "eve", what: "", state: Changelog.UNKNOWN)
        XCTAssertEqual(AppModel.activityNote(unknown), "Not checked: this phone has not seen eve's key.")
        XCTAssertEqual(m.unknownSigners([unknown, unknown, bad]), ["eve"])
    }

    func testArchivedEntriesGoAfterTheChosenDays() {
        let (_, m) = phone("purge")
        let vid = m.settingsVaultId!
        XCTAssertEqual(m.open!.purgeDays(vid), 0)
        XCTAssertEqual(AppModel.PURGE_CHOICES.map(AppModel.purgeLabel).first, "Keep archived entries until I delete them")
        XCTAssertEqual(AppModel.purgeLabel(30), "Delete them after 30 days")
        m.setPurgeDays(vid, 30)
        XCTAssertEqual(m.open!.purgeDays(vid), 30)
        m.vaultId = AppModel.ALL
        XCTAssertEqual(m.settingsVaultId, m.open!.account.personalId)
    }

    func testAutoFillOffersTheEntriesOfTheSiteFirstAndSearchesTheRest() {
        let (_, m) = phone("autofill")
        add(m, "GitHub", user: "dana", url: "https://github.com/login")
        add(m, "Bank", user: "d.b", url: "https://bank.example")
        XCTAssertEqual(m.autofillEntries(webDomain: "github.com", webScheme: "https", appId: "", query: "").map { Py.text($0.1, "site") }, ["GitHub"])
        XCTAssertEqual(m.autofillEntries(webDomain: "gist.github.com", webScheme: "https", appId: "", query: "").count, 1)
        XCTAssertEqual(m.autofillEntries(webDomain: "evil.example", webScheme: "https", appId: "", query: "").count, 0)
        XCTAssertEqual(AppModel.autofillEmpty(query: "", webDomain: "evil.example"),
                       "Nothing saved for this site yet: search for the entry.")
        XCTAssertEqual(AppModel.autofillEmpty(query: "", webDomain: nil), "Nothing saved for this app yet: search for the entry.")
        XCTAssertEqual(AppModel.autofillEmpty(query: "x", webDomain: nil), "No entry matches.")
        XCTAssertEqual(m.autofillEntries(webDomain: "evil.example", webScheme: "https", appId: "", query: "BANK").map { Py.text($0.1, "site") }, ["Bank"])
        // An unencrypted page: not what is saved for https, and since 5.4 not through the search either.
        add(m, "Router", user: "admin", url: "http://router.example")
        func searched(_ q: String, _ scheme: String?) -> [String] {
            m.autofillEntries(webDomain: "github.com", webScheme: scheme, appId: "", query: q).map { Py.text($0.1, "site") }
        }
        XCTAssertEqual(m.autofillEntries(webDomain: "github.com", webScheme: "http", appId: "", query: "").count, 0)
        XCTAssertEqual(searched("github", "http"), [])
        XCTAssertEqual(searched("github", "HTTP"), [])
        XCTAssertEqual(searched("github", "https"), ["GitHub"])
        XCTAssertEqual(searched("github", nil), ["GitHub"], "iOS did not name the scheme: as before")
        XCTAssertEqual(searched("router", "http"), ["Router"], "saved for http")
        XCTAssertEqual(m.autofillRefused(webScheme: "http", query: "GitHub")?.hasPrefix("1 entry is not saved for an http://"), true)
        XCTAssertNil(m.autofillRefused(webScheme: "http", query: "router"))
        XCTAssertNil(m.autofillRefused(webScheme: "http", query: " "))
        XCTAssertNil(m.autofillRefused(webScheme: "https", query: "github"))
        XCTAssertEqual(m.autofillEntries(webDomain: "github.com", webScheme: nil, appId: "", query: "").count, 1)
        XCTAssertNil(AppModel.autofillPageNote(webDomain: "github.com", webScheme: "https"))
        XCTAssertNil(AppModel.autofillPageNote(webDomain: nil, webScheme: nil))
        XCTAssertEqual(AppModel.autofillPageNote(webDomain: "github.com", webScheme: "http"),
                       "This page is not encrypted (http). Logins saved for https are not offered here.")
        XCTAssertTrue(AppModel.autofillPageNote(webDomain: "github.com", webScheme: nil)?.hasPrefix("iOS does not say") == true)
        XCTAssertFalse(m.autofillNamesVaults)
        m.newVault("Work")
        XCTAssertTrue(m.autofillNamesVaults)
    }

    func testOnlyWebLinksOpenInTheBrowser() {
        let (phone, m) = phone("links")
        m.openLink("github.com")
        m.openLink("javascript:alert(1)")
        XCTAssertEqual(phone.links.opened, ["https://github.com"])
    }
}
