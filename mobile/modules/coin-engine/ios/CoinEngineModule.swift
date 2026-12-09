import CoinCore
import ExpoModulesCore

public class CoinEngineModule: Module {
  public func definition() -> ModuleDefinition {
    Name("CoinEngine")
    AsyncFunction("call") { (request: String) throws -> String in
      guard let result = request.withCString({ coin_call($0) }) else {
        throw NSError(domain: "CoinEngine", code: 1)
      }
      defer { coin_free(result) }
      return String(cString: result)
    }
  }
}
