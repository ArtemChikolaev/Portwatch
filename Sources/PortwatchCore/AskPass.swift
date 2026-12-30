import Darwin
import Foundation

// A one-use local handoff for OpenSSH. Never pass the password through argv,
// environment, temporary files, or the remote command's stdin.
final class AskPass {
  let path: String
  private let listener: Int32
  private let expectedHelper: String
  private(set) var sent = false

  init(directory: URL, helper: URL) throws {
    let path = directory.appending(path: "ask").path
    self.path = path
    expectedHelper = helper.standardizedFileURL.resolvingSymlinksInPath().path
    let fd = socket(AF_UNIX, SOCK_STREAM, 0)
    guard fd >= 0 else { throw SSHFailure.configuration }
    var address = sockaddr_un()
    address.sun_family = sa_family_t(AF_UNIX)
    address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)
    let bytes = Array(path.utf8) + [0]
    guard bytes.count <= MemoryLayout.size(ofValue: address.sun_path) else {
      Darwin.close(fd)
      throw SSHFailure.configuration
    }
    withUnsafeMutableBytes(of: &address.sun_path) { $0.copyBytes(from: bytes) }
    let bound = withUnsafePointer(to: &address) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
      }
    }
    guard bound == 0, listen(fd, 1) == 0, fcntl(fd, F_SETFL, O_NONBLOCK) == 0 else {
      Darwin.close(fd)
      throw SSHFailure.configuration
    }
    listener = fd
  }

  deinit {
    Darwin.close(listener)
    unlink(path)
  }

  // Check the kernel-reported peer's parent, not a PID supplied by the peer.
  static func isChild(_ pid: pid_t, of parent: pid_t) -> Bool {
    var info = kinfo_proc()
    var size = MemoryLayout.size(ofValue: info)
    var mib = [CTL_KERN, KERN_PROC, KERN_PROC_PID, pid]
    return parent > 1 && sysctl(&mib, 4, &info, &size, nil, 0) == 0
      && size == MemoryLayout<kinfo_proc>.size && info.kp_eproc.e_ppid == parent
  }

  static func executablePath(of pid: pid_t) -> String? {
    var buffer = [CChar](repeating: 0, count: Int(MAXPATHLEN) * 4)
    let count = proc_pidpath(pid, &buffer, UInt32(buffer.count))
    guard count > 0 else { return nil }
    let raw = buffer.withUnsafeBufferPointer { pointer -> String in
      let bytes = pointer.prefix(Int(count)).map { UInt8(bitPattern: $0) }
      return String(decoding: bytes, as: UTF8.self)
    }
    return URL(fileURLWithPath: raw).standardizedFileURL.resolvingSymlinksInPath().path
  }

  func respond(to ssh: Process, password: Data) throws {
    guard !sent else { return }
    let peer = accept(listener, nil, nil)
    guard peer >= 0 else {
      if errno == EAGAIN || errno == EINTR { return }
      throw SSHFailure.authentication
    }
    defer { Darwin.close(peer) }
    var uid: uid_t = 0
    var gid: gid_t = 0
    var pid: pid_t = 0
    var length = socklen_t(MemoryLayout.size(ofValue: pid))
    guard getpeereid(peer, &uid, &gid) == 0, uid == geteuid(),
      getsockopt(peer, SOL_LOCAL, LOCAL_PEERPID, &pid, &length) == 0,
      ssh.isRunning, Self.isChild(pid, of: ssh.processIdentifier),
      Self.executablePath(of: pid) == expectedHelper
    else { return }
    sent = true
    var flag: Int32 = 1
    guard
      setsockopt(peer, SOL_SOCKET, SO_NOSIGPIPE, &flag, socklen_t(MemoryLayout.size(ofValue: flag)))
        == 0
    else { throw SSHFailure.authentication }
    let ok = password.withUnsafeBytes { raw -> Bool in
      guard let base = raw.baseAddress else { return false }
      var written = 0
      while written < raw.count {
        let count = Darwin.write(peer, base.advanced(by: written), raw.count - written)
        if count < 0 {
          if errno == EINTR { continue }
          return false
        }
        if count == 0 { return false }
        written += count
      }
      return true
    }
    guard ok else { throw SSHFailure.authentication }
  }
}
