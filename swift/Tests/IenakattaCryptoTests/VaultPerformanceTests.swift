import Foundation
import IenakattaCrypto
import Testing

@Suite(.serialized, .enabled(if: ProcessInfo.processInfo.environment["IENAKATTA_BENCHMARKS"] == "1"))
struct VaultPerformanceTests {
    @Test(arguments: [1_024, 102_400, 1_048_576])
    func recordSizes(_ bytes: Int) throws {
        try measure(bytes: bytes, count: 100)
    }

    @Test func largeDiary() throws {
        try measure(bytes: 1_024, count: 100_000)
    }

    private func measure(bytes: Int, count: Int) throws {
        let key = try VaultCrypto.generateKey()
        let vaultID = UUID()
        let text = String(repeating: "a", count: bytes)
        let clock = ContinuousClock()
        var encryption = Duration.zero
        var decryption = Duration.zero

        // Bound memory and exclude setup and equality checks from the timings.
        let batchSize = min(1_000, 4_194_304 / bytes)
        for start in stride(from: 0, to: count, by: batchSize) {
            let contexts = (0..<min(batchSize, count - start)).map { _ in
                VaultHeader.entryAAD(vaultID: vaultID, entryID: UUID(), revision: 1)
            }
            let sealStart = clock.now
            let records = try contexts.map { try VaultCrypto.seal(text, using: key, authenticating: $0) }
            encryption += sealStart.duration(to: clock.now)

            let openStart = clock.now
            let opened = try zip(records, contexts).map { record, context in
                try VaultCrypto.open(String.self, from: record, using: key, authenticating: context)
            }
            decryption += openStart.duration(to: clock.now)
            try #require(opened.allSatisfy { $0 == text })
        }
        print("\(count) × \(bytes) bytes, seal \(encryption), open \(decryption)")
    }
}
