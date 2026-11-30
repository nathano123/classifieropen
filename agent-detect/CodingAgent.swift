import Foundation

/// Which coding agent, if any, started this process (for example the MCP client that launched a tool). Swift copy of
/// agent.js: both must give the answers in agent-vectors.json. A hint for the
/// activity log, not proof (an agent can unset these variables) and never used to allow anything.
/// Signal list after the detect-coding-agent crate (github.com/sunsided/detect-coding-agent, MIT/Apache-2.0).
public enum CodingAgent {
    private typealias Env = [String: String]
    private static func set(_ e: Env, _ k: String) -> Bool { !(e[k] ?? "").isEmpty }
    private static func eq(_ e: Env, _ k: String, _ v: String) -> Bool { e[k] == v }
    private static func truthy(_ v: String?) -> Bool {
        guard let v = v?.trimmingCharacters(in: .whitespaces) else { return false }
        return !["", "0", "false", "no", "off"].contains(v.lowercased())
    }

    // Order matters: Cowork also sets CLAUDECODE.
    private static let agents: [(String, (Env) -> Bool)] = [
        ("claude-cowork", { set($0, "CLAUDE_CODE_IS_COWORK") }),
        ("claude-code", { eq($0, "CLAUDE_CODE_CHILD_SESSION", "1") || set($0, "CLAUDECODE") }),
        ("codex", { e in ["CODEX_THREAD_ID", "CODEX_SESSION_ID", "CODEX_CI", "CODEX_SANDBOX", "CODEX_SANDBOX_NETWORK_DISABLED"].contains { set(e, $0) } }),
        ("gemini-cli", { eq($0, "GEMINI_CLI", "1") }),
        ("copilot", { set($0, "COPILOT_AGENT_SESSION_ID") || set($0, "COPILOT_AGENT_JOB_ID") || eq($0, "COPILOT_CLI", "1") || eq($0, "COPILOT_AGENT", "1") }),
        ("cursor", { truthy($0["CURSOR_AGENT"]) }),
        ("amp", { set($0, "AMP_CURRENT_THREAD_ID") || eq($0, "AGENT", "amp") }),
        ("opencode", { eq($0, "OPENCODE", "1") || set($0, "OPENCODE_SESSION_ID") }),
        ("cline", { eq($0, "CLINE_ACTIVE", "true") }),
        ("roo-code", { eq($0, "ROO_ACTIVE", "true") }),
        ("goose", { eq($0, "GOOSE_TERMINAL", "1") || eq($0, "AGENT", "goose") }),
        ("crush", { eq($0, "CRUSH", "1") || eq($0, "AGENT", "crush") }),
        ("windsurf", { set($0, "WINDSURF_CASCADE_TERMINAL") }),
        ("amazon-q", { ($0["AWS_EXECUTION_ENV"] ?? "").contains("AmazonQ-For-CLI") }),
        ("augment", { eq($0, "AUGMENT_AGENT", "1") }),
        ("qwen-code", { eq($0, "QWEN_CODE", "1") }),
        ("kilo", { eq($0, "KILO", "1") }),
        ("junie", { set($0, "JUNIE_DATA") || set($0, "JUNIE_SHIM_PATH") }),
        ("kiro", { set($0, "KIRO_AGENT_PATH") }),
        ("trae", { set($0, "TRAE_AI_SHELL_ID") }),
        ("antigravity", { set($0, "ANTIGRAVITY_AGENT") }),
    ]

    /// AI_AGENT=name, name@1.2, name_1.2_mode, or just 1/true. Only a short, plain name is kept.
    private static func announced(_ v: String?) -> String? {
        guard truthy(v), let raw = v else { return nil }
        let s = raw.trimmingCharacters(in: .whitespaces).lowercased()
        if ["1", "true", "yes", "on"].contains(s) { return "unknown-agent" }
        var name = String(s.split(separator: "@", maxSplits: 1, omittingEmptySubsequences: false).first ?? "")
        if let r = name.range(of: "_[0-9]", options: .regularExpression) { name = String(name[..<r.lowerBound]) }
        return name.range(of: "^[a-z][a-z0-9.-]{0,39}$", options: .regularExpression) != nil ? name : "unknown-agent"
    }

    /// Agent id ("claude-code", ...), "unknown-agent", or nil when no agent is seen.
    public static func detect(_ env: [String: String] = ProcessInfo.processInfo.environment) -> String? {
        for (id, test) in agents where test(env) { return id }
        return announced(env["AI_AGENT"]) ?? (truthy(env["PUSH_GUARD_AGENT"]) ? "unknown-agent" : nil)
    }
}
