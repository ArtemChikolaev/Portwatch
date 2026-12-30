import CryptoKit
import Foundation

package enum ProfileSync {
  package static func keyFile(_ id: UUID, directory: URL) -> URL {
    directory.appending(path: "Sync", directoryHint: .isDirectory)
      .appending(path: id.uuidString.lowercased() + ".key")
  }
  package static func hasKey(_ id: UUID, directory: URL) async -> Bool {
    FileManager.default.fileExists(atPath: keyFile(id, directory: directory).path)
  }
  package static func decode(_ sealed: Data, revision: String, key: Data) throws -> DiscoveredServer
  {
    guard sealed.count >= 60, sealed.count <= 4 << 20,
      SHA256.hash(data: sealed).map({ String(format: "%02x", $0) }).joined() == revision
    else { throw DiscoveryError.unsupported }
    let domain = Data("Portwatch profiles v1".utf8)
    let identity = try Curve25519.KeyAgreement.PrivateKey(rawRepresentation: key)
    let peer = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: sealed.prefix(32))
    let shared = try identity.sharedSecretFromKeyAgreement(with: peer)
    let session = shared.hkdfDerivedSymmetricKey(
      using: SHA256.self,
      salt: identity.publicKey.rawRepresentation, sharedInfo: domain, outputByteCount: 32)
    let payload = try AES.GCM.open(
      try AES.GCM.SealedBox(combined: sealed.dropFirst(32)), using: session, authenticating: domain)
    return try JSONDecoder().decode(DiscoveredServer.self, from: payload)
  }
}

extension DiscoveryPlan {
  package func synchronized() throws -> Library {
    try applying(selected: Set(items.map(\.id)), pairs: suggested)
  }
}
