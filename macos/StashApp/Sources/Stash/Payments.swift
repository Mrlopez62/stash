// Payment cards and bank accounts in the app: live hints while typing, and
// the card face in the inspector. The backend (stash-core/src/payment.rs)
// is the authority and re-checks everything on save; these checks only let
// the editor flag a typo before you hit Save.

import SwiftUI

enum PaymentHints {
    static func digits(_ s: String) -> String { s.filter(\.isNumber) }

    static func brand(_ number: String) -> String? {
        let d = digits(number)
        func p(_ n: Int) -> Int? { d.count >= n ? Int(d.prefix(n)) : nil }
        if d.hasPrefix("4") { return "Visa" }
        if let two = p(2), two == 34 || two == 37 { return "American Express" }
        if let two = p(2), (51...55).contains(two) { return "Mastercard" }
        if let four = p(4), (2221...2720).contains(four) { return "Mastercard" }
        if let four = p(4), four == 6011 { return "Discover" }
        if let three = p(3), (644...649).contains(three) { return "Discover" }
        if let two = p(2), two == 65 { return "Discover" }
        if let four = p(4), (3528...3589).contains(four) { return "JCB" }
        if let two = p(2), [36, 38, 39].contains(two) { return "Diners Club" }
        if let three = p(3), (300...305).contains(three) { return "Diners Club" }
        if let two = p(2), two == 62 { return "UnionPay" }
        return nil
    }

    static func luhn(_ number: String) -> Bool {
        let d = digits(number).compactMap(\.wholeNumberValue)
        guard d.count >= 12 else { return false }
        let sum = d.reversed().enumerated().reduce(0) { acc, pair in
            let (i, n) = pair
            let v = i % 2 == 1 ? (n * 2 > 9 ? n * 2 - 9 : n * 2) : n
            return acc + v
        }
        return sum % 10 == 0
    }

    /// How many digits each network's numbers have (payment.rs, Brand::lengths).
    static func cardLengths(brand: String?) -> [Int] {
        switch brand {
        case "Visa": [13, 16, 19]
        case "Mastercard": [16]
        case "American Express": [15]
        case "Discover", "JCB", "UnionPay": [16, 17, 18, 19]
        case "Diners Club": [14, 15, 16, 17, 18, 19]
        default: Array(12...19)
        }
    }

    /// What's wrong with a typed card number, in the vault's order
    /// (payment.rs, validate_card_number); nil if it's fine or empty.
    static func cardNumberProblem(_ number: String) -> String? {
        guard !number.isEmpty else { return nil }
        if number.contains(where: { !($0.isASCII && $0.isNumber) && $0 != " " && $0 != "-" }) {
            return "A card number has only digits (spaces and dashes are fine)."
        }
        let d = digits(number)
        let network = Self.brand(d)
        let lengths = cardLengths(brand: network)
        if !lengths.contains(d.count) {
            let subject = switch network {
            case nil: "A card number"
            case "American Express": "An American Express number"
            case let name?: "A \(name) number"
            }
            return "\(subject) has \(describe(lengths)) digits; this one has \(d.count)."
        }
        if !luhn(d) { return "Check the card number for a typo." }
        return nil
    }

    /// The security code must be 3 or 4 digits (payment.rs, validate_cvv).
    static func cvvProblem(_ cvv: String, brand: String?) -> String? {
        guard !cvv.isEmpty else { return nil }
        if cvv.allSatisfy({ $0.isASCII && $0.isNumber }) && (3...4).contains(cvv.count) { return nil }
        return brand == "American Express"
            ? "The security code is the 4 digits on the front of the card."
            : "The security code is the 3 digits on the back of the card."
    }

    /// International Bank Account Numbers: country code, check digits,
    /// mod-97 (payment.rs, validate_iban).
    static func ibanOK(_ iban: String) -> Bool {
        let compact = iban.filter { !$0.isWhitespace }.uppercased()
        guard (15...34).contains(compact.count),
              compact.allSatisfy({ $0.isASCII && ($0.isLetter || $0.isNumber) }),
              compact.prefix(2).allSatisfy(\.isLetter)
        else { return false }
        let rearranged = compact.dropFirst(4) + compact.prefix(4)
        var remainder = 0
        for c in rearranged {
            guard let value = c.isNumber ? c.wholeNumberValue : Int(c.asciiValue! - 55) else { return false }
            for digit in String(value) { remainder = (remainder * 10 + digit.wholeNumberValue!) % 97 }
        }
        return remainder == 1
    }

    /// "16", "15 or 16", "16 to 19".
    private static func describe(_ lengths: [Int]) -> String {
        guard let first = lengths.first, let last = lengths.last else { return "" }
        if lengths.count == 1 { return "\(first)" }
        if lengths == Array(first...last) && lengths.count > 2 { return "\(first) to \(last)" }
        return lengths.dropLast().map(String.init).joined(separator: ", ") + " or \(last)"
    }

    /// A short status for the number being typed.
    /// What to say under a card number: `text` in full, or `note` beside the
    /// network's logo.
    static func cardStatus(_ number: String) -> (ok: Bool, text: String, brand: String?, note: String?)? {
        let d = digits(number)
        guard d.count >= 4 else { return nil }
        let brand = brand(d)
        let name = brand ?? "Card"
        // No verdict until the number is all there.
        let full = brand == "American Express" ? 15 : brand == "Diners Club" ? 14 : 16
        if d.count < full { return (true, name, brand, nil) }
        let ok = luhn(d)
        let note = ok ? "looks right" : "check for a typo"
        return (ok, "\(name) · \(note)", brand, note)
    }

    /// What to say about an expiry date as it's typed: nil while unfinished.
    /// An expired card can still be kept, so only `blocks` stops a save. The
    /// vault makes the same checks (payment.rs, validate_expiry). `complete`
    /// says the typing is done, so "08/20" is August 2020.
    static func expiryStatus(_ text: String, now: Date = .now, complete: Bool = false) -> (ok: Bool, text: String, blocks: Bool)? {
        let parts = text.split(separator: "/", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: .whitespaces) }
        let typed = digits(text)
        let monthText = parts.count == 2 ? parts[0] : String(typed.prefix(2))
        let yearText = parts.count == 2 ? parts[1] : String(typed.dropFirst(2))
        guard monthText.count >= 2 || (parts.count == 2 && !monthText.isEmpty), let month = Int(monthText) else { return nil }
        guard (1...12).contains(month) else { return (false, "The month must be 01 to 12.", true) }
        guard yearText.count == 2 || yearText.count == 4, let typedYear = Int(yearText) else { return nil }
        // "20" is most likely the start of a four-digit year (08/2029), not
        // 2020: no verdict until the rest is typed.
        if yearText == "20" && !complete { return nil }
        let year = yearText.count == 2 ? 2000 + typedYear : typedYear
        let today = Calendar.current.dateComponents([.year, .month], from: now)
        let thisYear = today.year ?? 0
        if year > thisYear + 20 { return (false, "Check the year: \(year) is too far away.", true) }
        if year < thisYear || (year == thisYear && month < (today.month ?? 1)) {
            return (false, "This card has expired.", false)
        }
        return (true, "looks right", false)
    }

    static func routingOK(_ routing: String) -> Bool {
        let d = digits(routing).compactMap(\.wholeNumberValue)
        guard d.count == 9 else { return false }
        let sum = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
        return sum % 10 == 0
    }

    /// "MM/YY" or "MM/YYYY" from what's typed: "0827" → "08/27",
    /// "082027" → "08/2027", and "8/27" → "08/27".
    static func formatExpiry(_ s: String) -> String {
        var text = s
        // A one-digit month before a slash: pad it, so "8/27" reads as August.
        if let slash = s.firstIndex(of: "/"), digits(String(s[..<slash])).count == 1 { text = "0" + s }
        let d = digits(text).prefix(6)
        return d.count > 2 ? "\(d.prefix(2))/\(d.dropFirst(2))" : String(d)
    }
}

/// The card at the top of a card's inspector: brand, last four digits,
/// cardholder, and expiry. Never the full number.
///
/// Clicking it turns it over to the security code, which is fetched only
/// then, and it turns back by itself after 30 seconds (dropping the code).
struct CardFaceView: View {
    let face: CardFace
    let cardholder: String?
    let expiry: String?
    let revealCVV: () async -> String?
    var finish: CardFinish?

    @ViewState private var flipped = PremiumCard.startFlipped
    @ViewState private var cvv: String?
    @ViewState private var flipBack: Task<Void, Never>?
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    var body: some View {
        PremiumCard(
            content: CardContent(
                brand: face.brand,
                number: face.brand == "American Express"
                    ? "•••• •••••• •\(face.last4)"
                    : "•••• •••• •••• \(face.last4)",
                cardholder: cardholder,
                expiry: expiry,
                cvv: cvv,
                finish: finish),
            flipped: flipped)
            .frame(maxWidth: .infinity)
            .contentShape(Rectangle())
            .onTapGesture { toggle() }
            .help(flipped ? "Turn back over" : "Turn over to see the security code")
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(flipped
                ? "Security code \(cvv.map { $0.map(String.init).joined(separator: " ") } ?? "hidden")"
                : "\(face.brand) card ending in \(face.last4)")
            .accessibilityAddTraits(.isButton)
            .accessibilityHint(flipped ? "Turns the card back over" : "Shows the security code")
            .accessibilityAction { toggle() }
            .onChange(of: face) { _, _ in reset() }
            .onDisappear { reset() }
            #if DEBUG && os(iOS)
            // Simulator checks only (never in release builds): tap the card
            // after STASH_SIM_FLIP seconds.
            .task {
                guard let delay = ProcessInfo.processInfo.environment["STASH_SIM_FLIP"].flatMap(Double.init) else { return }
                try? await Task.sleep(for: .seconds(delay))
                toggle()
            }
            #endif
    }

    private func toggle() {
        if flipped { reset(); return }
        withAnimation(PremiumCard.flip(reduceMotion: reduceMotion)) { flipped = true }
        Task { @MainActor in
            let code = await revealCVV()
            if flipped { cvv = code }
        }
        flipBack?.cancel()
        flipBack = Task { @MainActor in
            try? await Task.sleep(for: .seconds(30))
            if !Task.isCancelled { reset() }
        }
    }

    private func reset() {
        flipBack?.cancel()
        flipBack = nil
        withAnimation(PremiumCard.flip(reduceMotion: reduceMotion)) { flipped = false }
        cvv = nil
    }
}
