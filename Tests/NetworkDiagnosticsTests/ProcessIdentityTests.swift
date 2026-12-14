import Darwin
import Testing
@testable import MySafeAI

@Test func desktopProcessExitingBeforeWorkspaceRefresh() throws {
    let executable = try #require(strdup("/bin/sleep"))
    let duration = try #require(strdup("30"))
    defer { free(executable); free(duration) }
    var arguments: [UnsafeMutablePointer<CChar>?] = [executable, duration, nil]
    var pid: pid_t = 0
    try #require(posix_spawn(&pid, executable, nil, nil, &arguments, nil) == 0)
    defer {
        _ = kill(pid, SIGKILL)
        waitpid(pid, nil, 0)
    }

    let live = try #require(try ProcessIdentity.desktopProcess(pid))
    #expect(live.isRunning)
    try #require(kill(pid, SIGKILL) == 0)
    var status = siginfo_t()
    try #require(waitid(P_PID, id_t(pid), &status, WEXITED | WNOWAIT) == 0)
    // The PID is still reserved until waitpid reaps the child.
    #expect(kill(pid, 0) == 0)
    #expect(try ProcessIdentity.desktopProcess(pid) == nil)
    #expect(!live.isRunning)
}

@Test func sameIPRequiresSeparateApprovalForDirectConnectionsAndAppRules() {
    let addresses = ["203.0.113.42"]
    let vpn = ProtectionController.Approval(addresses: addresses, directTarget: nil)
    let direct = ProtectionController.Approval(addresses: addresses, directTarget: "global")
    let scoped = ProtectionController.Approval(addresses: addresses, directTarget: "cli:codex")
    #expect(vpn != direct)
    #expect(direct != scoped)
    #expect(scoped != vpn)
}
