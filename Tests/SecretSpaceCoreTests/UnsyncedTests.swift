import Foundation
import XCTest
@testable import SecretSpaceCore

/// 6.0.1: what is not on the server yet, judged by what this phone and the server last agreed on. A sync by itself and
/// "Log out" both go by it.
final class UnsyncedTests: XCTestCase {
    private func start() throws -> (AccountStore, OpenAccount, EvilServer) {
        let (store, open) = try localAccount()
        return (store, open, try EvilServer(open))
    }

    private func sync(_ open: OpenAccount, _ server: EvilServer) throws {
        try open.sync(server: server) { _, _ in nil }
    }

    func testEveryKindOfChangeCountsUntilItIsSynced() throws {
        let (store, open, server) = try start()
        let id = open.account.personalId
        try open.add(id, "Bank", "me", "1")
        try sync(open, server)
        XCTAssertEqual(open.unsynced(), [])
        XCTAssertFalse(open.hasUnsynced)
        let entry = Py.text(Entries.accountsOf(open.data[id]!)[0], "id")
        let changes: [(String, () throws -> Void)] = [
            ("edit", { try open.edit(id, entry, ["password": "2"]) }),
            ("archive", { try open.archive(id, entry) }),
            ("restore", { try open.restore(id, entry) }),
            ("add", { try open.add(id, "Mail", "me", "1") }),
        ]
        for (name, change) in changes {
            try change()
            let left = open.unsynced()
            XCTAssertEqual(left.map(\.why), [.changes], name)
            XCTAssertEqual(left.first?.entries, 1, name)
            XCTAssertEqual(OpenAccount(try store.unlock("dana", "pw")).unsynced().first?.why, .unknown, "not loaded: not known")
            let again = OpenAccount(try store.unlock("dana", "pw"))
            again.load()
            XCTAssertEqual(again.unsynced(), left, "\(name): the same after the app started again")
            try sync(open, server)
            XCTAssertEqual(open.unsynced(), [], name)
        }
    }

    func testAnAccountWithoutAServerHasNothingToSync() throws {
        let (_, open) = try localAccount()
        try open.add(open.account.personalId, "Bank", "me", "1")
        XCTAssertEqual(open.unsynced(), [])
    }

    func testANewVaultARenamedOneAndOneThatIsGone() throws {
        let (_, open, server) = try start()
        let id = try open.createVault("Team")
        try open.add(id, "Router", "me", "1")
        XCTAssertEqual(open.unsynced().filter { $0.id == id }.map(\.why), [.newVault])
        XCTAssertEqual(open.unsynced().first { $0.id == id }?.entries, 1)
        try sync(open, server)
        XCTAssertEqual(open.unsynced(), [])
        try open.renameVault(id, "Crew")
        XCTAssertEqual(open.unsynced().map(\.why), [.changes])
        XCTAssertEqual(open.unsynced().first?.entries, 0)
        try sync(open, server)
        XCTAssertEqual(open.unsynced(), [])
        server.hidden.insert(id)
        try sync(open, server)
        XCTAssertEqual(open.unsynced().map(\.why), [.hereOnly], "the server has it no more, and no sync puts it back")
        XCTAssertFalse(open.hasUnsynced, "so nothing for a sync by itself to do")
    }

    /// Without the last agreed state nobody can say that nothing changed.
    func testALostBaseIsNotTakenForNothing() throws {
        let (_, open, server) = try start()
        let id = open.account.personalId
        try open.add(id, "Bank", "me", "1")
        try sync(open, server)
        let folder = try open.account.vaultFile(id).path.deletingLastPathComponent()
        for file in try FileManager.default.contentsOfDirectory(atPath: folder.path) where file.hasSuffix(".base") {
            try FileManager.default.removeItem(at: folder.appendingPathComponent(file))
        }
        XCTAssertEqual(open.unsynced().map(\.why), [.changes])
        try sync(open, server)
        XCTAssertEqual(open.unsynced(), [], "the next sync agrees on it again")
    }

    func testAStoppedSyncEndsLeavesEverythingWholeAndDoesNotStartAgain() throws {
        for (method, end) in [("GET", "/v2/me"), ("GET", ""), ("PUT", "")] {
            let (store, open, server) = try start()
            let id = open.account.personalId
            try open.add(id, "Old", "me", "1")
            try sync(open, server)
            try open.add(id, "Mine", "me", "2")
            try server.elsewhere(id) { Entries.addAccount($0, "Theirs", "me", "3") }
            let path = end.isEmpty ? "/v2/vaults/\(id)" : end
            server.after = { m, p in if m == method && p == path { open.stopSync() } }
            // After the push only the note of it is left to write, and that is done.
            do {
                try sync(open, server)
                XCTAssertEqual(method, "PUT")
            } catch { XCTAssertTrue(error is SyncStopped, "\(method) \(path): \(error)") }
            XCTAssertThrowsError(try sync(open, server)) { XCTAssertTrue($0 is SyncStopped, "\($0)") }
            // the next unlock goes on with it
            let again = OpenAccount(try store.unlock("dana", "pw"))
            XCTAssertEqual(again.load(), [])
            let next = try EvilServer(again)
            next.vaults = server.vaults
            try sync(again, next)
            for data in [again.data[id]!, try next.holds(id)] {
                XCTAssertEqual(sites(Entries.accountsOf(data)).sorted(), ["Mine", "Old", "Theirs"], "\(method) \(path)")
            }
        }
    }
}
