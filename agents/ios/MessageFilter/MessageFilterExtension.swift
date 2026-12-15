import Foundation
import IdentityLookup

/// iOS SMS filter extension. It classifies messages from senders that are not in Contacts.
/// The system calls it on demand; the app never reads the SMS inbox and stores no messages.
final class MessageFilterExtension: ILMessageFilterExtension {}

extension MessageFilterExtension: ILMessageFilterQueryHandling {
    func handle(_ queryRequest: ILMessageFilterQueryRequest,
                context: ILMessageFilterExtensionContext,
                completion: @escaping (ILMessageFilterQueryResponse) -> Void) {
        let body = queryRequest.messageBody ?? ""
        let verdict = HoldRules.classifyMessage(body)
        let response = ILMessageFilterQueryResponse()
        switch verdict.level {
        case .hold, .check:
            response.action = .filter
        case .ok:
            response.action = .none
        }
        completion(response)
    }
}
