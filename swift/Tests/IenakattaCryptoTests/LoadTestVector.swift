import Foundation
import Testing

func loadTestVector<Vector: Decodable>(_ type: Vector.Type, from name: String) throws -> Vector {
    let url = try #require(
        Bundle.module.url(forResource: name, withExtension: "json", subdirectory: "test-vectors"),
        "Missing test-vectors/\(name).json")
    return try JSONDecoder().decode(type, from: Data(contentsOf: url))
}
