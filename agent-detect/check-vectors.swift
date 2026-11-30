import Foundation
let data = try! Data(contentsOf: URL(fileURLWithPath: CommandLine.arguments[1]))
let vs = try! JSONSerialization.jsonObject(with: data) as! [[String: Any]]
var bad = 0
for v in vs { let env = v["env"] as! [String: String]; let want = v["agent"] as? String
  let got = CodingAgent.detect(env); if got != want { bad += 1; print("MISMATCH", env, got ?? "nil", want ?? "nil") } }
print(bad == 0 ? "ALL \(vs.count) PASS" : "\(bad) FAIL")
