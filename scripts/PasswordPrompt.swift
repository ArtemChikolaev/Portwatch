import Darwin
import Foundation

// SSH_ASKPASS for the password method only. A single password is supplied
// by the app to the child of the exact OpenSSH process it launched.
let environment = ProcessInfo.processInfo.environment
guard CommandLine.arguments.count == 2, isatty(STDOUT_FILENO) == 0,
  environment["SSH_ASKPASS_PROMPT"] == nil,
  let path = environment["PORTWATCH_ASK_SOCKET"]
else { exit(1) }
var address = sockaddr_un()
address.sun_family = sa_family_t(AF_UNIX)
address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
let bytes = Array(path.utf8) + [0]
guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else { exit(1) }
withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
let fd = socket(AF_UNIX, SOCK_STREAM, 0)
guard fd >= 0 else { exit(1) }
let connected = withUnsafePointer(to: &address) {
  $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
    connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
  }
}
guard connected == 0 else { exit(1) }
let input = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
do {
  guard let data = try input.readToEnd(), !data.isEmpty, data.count <= 1024 else { exit(1) }
  try FileHandle.standardOutput.write(contentsOf: data + Data([10]))
} catch { exit(1) }
