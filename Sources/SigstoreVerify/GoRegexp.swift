// The subset of Go's regexp package that identity matching needs: does a
// pattern match anywhere in a string?
//
// Certificate identities decide whom to trust, so patterns must mean what
// they mean in sigstore-go. NSRegularExpression (ICU) differs in ways that
// accept more: `$` also matches before a final newline, `\d`, `\w`, `\s` and
// `[[:alpha:]]` match non-ASCII characters, and it backtracks, so that
// `^(a+)+$` takes exponential time on a value the certificate's owner picks.
//
// The parser follows regexp/syntax `Parse` with the `Perl` flags (Go 1.27).
// Matching simulates the automaton on all alternatives at once, as RE2 does:
// time is at most pattern size times input length. Only whether there is a
// match is computed, so greediness and captures have no effect.
//
// Patterns outside the subset are errors, never approximations: Unicode
// classes (`\p{Greek}`), non-ASCII characters under `(?i)`, nesting deeper
// than `maxHeight` and programs larger than `maxInstructions`.

import SigstoreCommon

struct GoRegexp: Sendable {
    typealias Ranges = [ClosedRange<UInt32>]

    static let maxHeight = 250
    static let maxInstructions = 100_000

    enum Assertion: Sendable {
        case beginText, endText, beginLine, endLine, wordBoundary, noWordBoundary
    }

    enum Instruction: Sendable {
        /// Consumes one character in the ranges, then continues at the next instruction.
        case set(Ranges)
        case split(Int, Int)
        case jump(Int)
        case assert(Assertion)
        case match
    }

    private let program: [Instruction]

    /// Compiles `pattern`; throws on anything Go's `regexp.Compile` rejects
    /// and on the unsupported syntax listed above.
    init(_ pattern: String) throws {
        var parser = Parser(pattern)
        var compiler = Compiler()
        try compiler.emit(parser.parse())
        try compiler.append(.match)
        program = compiler.program
    }

    /// Mirrors `Regexp.MatchString`: an unanchored search.
    func matches(_ string: String) -> Bool {
        let input = string.unicodeScalars.map(\.value)
        var current = ThreadList(capacity: program.count)
        var next = ThreadList(capacity: program.count)
        for position in 0...input.count {
            // A match may start at any position.
            if follow(from: 0, at: position, in: input, into: &current) { return true }
            guard position < input.count else { return false }
            let character = input[position]
            for pc in current.consuming {
                guard case .set(let ranges) = program[pc], ranges.contains(where: { $0.contains(character) })
                else { continue }
                if follow(from: pc + 1, at: position + 1, in: input, into: &next) { return true }
            }
            swap(&current, &next)
            next.removeAll()
        }
        return false
    }

    /// The instructions reached at one input position.
    private struct ThreadList {
        /// The reached instructions that consume a character.
        var consuming: [Int] = []
        private var visitedIn: [Int]
        private var generation = 1

        init(capacity: Int) { visitedIn = Array(repeating: 0, count: capacity) }

        /// Marks `pc` reached; false if it already was.
        mutating func visit(_ pc: Int) -> Bool {
            guard visitedIn[pc] != generation else { return false }
            visitedIn[pc] = generation
            return true
        }

        mutating func removeAll() {
            consuming.removeAll(keepingCapacity: true)
            generation += 1
        }
    }

    /// Adds every instruction reachable from `start` without consuming input.
    /// Returns whether `match` is one of them.
    private func follow(
        from start: Int, at position: Int, in input: [UInt32], into threads: inout ThreadList
    ) -> Bool {
        var pending = [start]
        while let pc = pending.popLast() {
            guard threads.visit(pc) else { continue }
            switch program[pc] {
            case .match: return true
            case .set: threads.consuming.append(pc)
            case .jump(let target): pending.append(target)
            case .split(let a, let b):
                pending.append(b)
                pending.append(a)
            case .assert(let assertion):
                if Self.holds(assertion, at: position, in: input) { pending.append(pc + 1) }
            }
        }
        return false
    }

    private static func holds(_ assertion: Assertion, at position: Int, in input: [UInt32]) -> Bool {
        let previous = position > 0 ? input[position - 1] : nil
        let next = position < input.count ? input[position] : nil
        let newline: UInt32 = 0x0A
        switch assertion {
        case .beginText: return previous == nil
        case .endText: return next == nil
        case .beginLine: return previous == nil || previous == newline
        case .endLine: return next == nil || next == newline
        case .wordBoundary: return isWord(previous) != isWord(next)
        case .noWordBoundary: return isWord(previous) == isWord(next)
        }
    }

    private static func isWord(_ character: UInt32?) -> Bool {
        guard let character else { return false }
        return Class.word.contains { $0.contains(character) }
    }
}

// MARK: - Character classes

extension GoRegexp {
    enum Class {
        static let maxScalar: UInt32 = 0x10FFFF
        static let digit: Ranges = [0x30...0x39]
        static let space: Ranges = [0x09...0x0A, 0x0C...0x0D, 0x20...0x20]
        static let word: Ranges = [0x30...0x39, 0x41...0x5A, 0x5F...0x5F, 0x61...0x7A]
        static let posix: [String: Ranges] = [
            "alnum": [0x30...0x39, 0x41...0x5A, 0x61...0x7A],
            "alpha": [0x41...0x5A, 0x61...0x7A],
            "ascii": [0x00...0x7F],
            "blank": [0x09...0x09, 0x20...0x20],
            "cntrl": [0x00...0x1F, 0x7F...0x7F],
            "digit": digit,
            "graph": [0x21...0x7E],
            "lower": [0x61...0x7A],
            "print": [0x20...0x7E],
            "punct": [0x21...0x2F, 0x3A...0x40, 0x5B...0x60, 0x7B...0x7E],
            "space": [0x09...0x0D, 0x20...0x20],
            "upper": [0x41...0x5A],
            "word": word,
            "xdigit": [0x30...0x39, 0x41...0x46, 0x61...0x66],
        ]

        static func negated(_ ranges: Ranges) -> Ranges {
            var out: Ranges = []
            var next: UInt32 = 0
            for range in ranges.sorted(by: { $0.lowerBound < $1.lowerBound }) {
                if range.lowerBound > next { out.append(next...(range.lowerBound - 1)) }
                next = max(next, range.upperBound + 1)
            }
            if next <= maxScalar { out.append(next...maxScalar) }
            return out
        }

        /// Adds the characters that `unicode.SimpleFold` makes equal to those
        /// in `ranges`, which must be ASCII.
        static func folded(_ ranges: Ranges) throws -> Ranges {
            var out = ranges
            for range in ranges {
                guard range.upperBound < 0x80 else {
                    throw SigstoreError("non-ASCII characters with (?i) are not supported")
                }
                for character in range {
                    switch character {
                    case 0x41...0x5A, 0x61...0x7A: out.append((character ^ 0x20)...(character ^ 0x20))
                    default: continue
                    }
                    if character | 0x20 == 0x6B { out.append(0x212A...0x212A) }  // k: KELVIN SIGN
                    if character | 0x20 == 0x73 { out.append(0x017F...0x017F) }  // s: LATIN SMALL LETTER LONG S
                }
            }
            return out
        }
    }
}

// MARK: - Syntax tree and parser

extension GoRegexp {
    indirect enum Node {
        case empty
        case set(Ranges)
        case assert(Assertion)
        case concat([Node])
        case alternate([Node])
        case star(Node)
        case plus(Node)
        case quest(Node)
        /// `max` nil means unbounded.
        case `repeat`(Node, min: Int, max: Int?)
    }

    struct Parser {
        private struct Flags {
            var foldCase = false
            var multiLine = false
            var dotMatchesNewline = false
        }

        /// A node with the height of its tree.
        private struct Item {
            var node: Node
            var height: Int
        }

        /// An open group: its finished alternatives, the items of the current
        /// one, and the flags to restore when it closes.
        private struct Group {
            var alternatives: [Item] = []
            var items: [Item] = []
            var outerFlags: Flags
        }

        private let input: [Unicode.Scalar]
        private var index = 0
        private var flags = Flags()
        private var groups = [Group(outerFlags: Flags())]

        init(_ pattern: String) { input = Array(pattern.unicodeScalars) }

        private func peek(_ offset: Int = 0) -> Unicode.Scalar? {
            index + offset < input.count ? input[index + offset] : nil
        }

        private func startsWith(_ text: String) -> Bool {
            input[index...].starts(with: text.unicodeScalars)
        }

        private func height(_ items: [Item]) -> Int { (items.map(\.height).max() ?? 0) + 1 }

        private mutating func push(_ node: Node) {
            groups[groups.count - 1].items.append(Item(node: node, height: 1))
        }

        private mutating func literal(_ character: Unicode.Scalar) throws {
            let ranges: Ranges = [character.value...character.value]
            push(.set(flags.foldCase ? try Class.folded(ranges) : ranges))
        }

        /// Mirrors regexp/syntax `parse`.
        mutating func parse() throws -> Node {
            var lastWasRepeat = false
            while let character = peek() {
                var isRepeat = false
                switch character {
                case "(":
                    if peek(1) == "?" {
                        try parsePerlFlags()
                    } else {
                        index += 1
                        try openGroup(flags)
                    }
                case "|":
                    index += 1
                    closeAlternative()
                case ")":
                    index += 1
                    try closeGroup()
                case "^":
                    index += 1
                    push(.assert(flags.multiLine ? .beginLine : .beginText))
                case "$":
                    index += 1
                    push(.assert(flags.multiLine ? .endLine : .endText))
                case ".":
                    index += 1
                    push(.set(flags.dotMatchesNewline ? [0...Class.maxScalar] : Class.negated([0x0A...0x0A])))
                case "[":
                    try parseClass()
                case "*", "+", "?":
                    index += 1
                    try parseRepeat(after: lastWasRepeat) { node in
                        switch character {
                        case "*": .star(node)
                        case "+": .plus(node)
                        default: .quest(node)
                        }
                    }
                    isRepeat = true
                case "{":
                    if let (min, max) = try parseBounds() {
                        try parseRepeat(after: lastWasRepeat) { .repeat($0, min: min, max: max) }
                        isRepeat = true
                    } else {
                        index += 1
                        try literal("{")
                    }
                case "\\":
                    try parseBackslash()
                default:
                    index += 1
                    try literal(character)
                }
                lastWasRepeat = isRepeat
            }
            closeAlternative()
            guard groups.count == 1 else { throw SigstoreError("missing closing )") }
            return try alternation(groups[0].alternatives).node
        }

        // MARK: Groups

        private mutating func openGroup(_ innerFlags: Flags) throws {
            guard groups.count < GoRegexp.maxHeight else { throw SigstoreError("expression nests too deeply") }
            groups.append(Group(outerFlags: flags))
            flags = innerFlags
        }

        private mutating func closeAlternative() {
            let items = groups[groups.count - 1].items
            let item =
                switch items.count {
                case 0: Item(node: .empty, height: 1)
                case 1: items[0]
                default: Item(node: .concat(items.map(\.node)), height: height(items))
                }
            groups[groups.count - 1].alternatives.append(item)
            groups[groups.count - 1].items = []
        }

        private func alternation(_ alternatives: [Item]) throws -> Item {
            let item =
                alternatives.count == 1
                ? alternatives[0] : Item(node: .alternate(alternatives.map(\.node)), height: height(alternatives))
            guard item.height <= GoRegexp.maxHeight else { throw SigstoreError("expression nests too deeply") }
            return item
        }

        private mutating func closeGroup() throws {
            guard groups.count > 1 else { throw SigstoreError("unexpected )") }
            closeAlternative()
            let group = groups.removeLast()
            flags = group.outerFlags
            groups[groups.count - 1].items.append(try alternation(group.alternatives))
        }

        /// Mirrors `parsePerlFlags`: `(?P<name>`, `(?<name>`, `(?flags)` and `(?flags:`.
        private mutating func parsePerlFlags() throws {
            if startsWith("(?P<") || startsWith("(?<") {
                index += startsWith("(?<") ? 3 : 4
                guard let end = input[index...].firstIndex(of: ">"), end > index,
                    input[index..<end].allSatisfy({ $0 == "_" || Self.isAlphanumeric($0) })
                else { throw SigstoreError("invalid named capture") }
                index = end + 1
                return try openGroup(flags)
            }
            index += 2
            var new = flags
            var value = true
            var sawFlag = false
            while let character = peek() {
                index += 1
                switch character {
                case "i":
                    new.foldCase = value
                    sawFlag = true
                case "m":
                    new.multiLine = value
                    sawFlag = true
                case "s":
                    new.dotMatchesNewline = value
                    sawFlag = true
                case "U": sawFlag = true  // greediness does not affect whether there is a match
                case "-" where value:
                    value = false
                    sawFlag = false
                case ":" where value || sawFlag:
                    return try openGroup(new)
                case ")" where value || sawFlag:
                    flags = new
                    return
                default:
                    throw SigstoreError("invalid or unsupported Perl syntax")
                }
            }
            throw SigstoreError("invalid or unsupported Perl syntax")
        }

        // MARK: Repetition

        /// Mirrors `parser.repeat`: applies an operator to the last item.
        private mutating func parseRepeat(after lastWasRepeat: Bool, _ make: (Node) -> Node) throws {
            if peek() == "?" { index += 1 }  // non-greedy
            guard !lastWasRepeat else { throw SigstoreError("invalid nested repetition operator") }
            guard let item = groups[groups.count - 1].items.popLast() else {
                throw SigstoreError("missing argument to repetition operator")
            }
            guard item.height < GoRegexp.maxHeight else { throw SigstoreError("expression nests too deeply") }
            let node = make(item.node)
            if case .repeat(_, let min, let max) = node, min >= 2 || (max ?? 0) >= 2 {
                guard Self.repeatIsValid(node, 1000) else { throw SigstoreError("invalid repeat count") }
            }
            groups[groups.count - 1].items.append(Item(node: node, height: item.height + 1))
        }

        /// Mirrors `repeatIsValid`: nested counts may multiply to at most `n`.
        private static func repeatIsValid(_ node: Node, _ n: Int) -> Bool {
            switch node {
            case .empty, .set, .assert: return true
            case .concat(let nodes), .alternate(let nodes): return nodes.allSatisfy { repeatIsValid($0, n) }
            case .star(let sub), .plus(let sub), .quest(let sub): return repeatIsValid(sub, n)
            case .repeat(let sub, let min, let max):
                let count = max ?? min
                if max == 0 { return true }
                guard count <= n else { return false }
                return repeatIsValid(sub, count > 0 ? n / count : n)
            }
        }

        /// Mirrors `parseRepeat`: `{n}`, `{n,}` or `{n,m}`. Returns nil, without
        /// consuming anything, when the text is not one; the `{` is then literal.
        private mutating func parseBounds() throws -> (min: Int, max: Int?)? {
            let start = index
            index += 1
            guard let min = parseInt() else {
                index = start
                return nil
            }
            var max: Int? = min
            if peek() == "," {
                index += 1
                if peek() == "}" {
                    max = nil
                } else if let parsed = parseInt() {
                    max = parsed
                } else {
                    index = start
                    return nil
                }
            }
            guard peek() == "}" else {
                index = start
                return nil
            }
            index += 1
            guard min <= 1000, max ?? 0 <= 1000, max ?? min >= min else { throw SigstoreError("invalid repeat count") }
            return (min, max)
        }

        /// A decimal integer without leading zeros, saturating above 1000.
        private mutating func parseInt() -> Int? {
            guard let first = Self.digit(peek(), radix: 10) else { return nil }
            if first == 0, Self.digit(peek(1), radix: 10) != nil { return nil }
            var value = 0
            while let digit = Self.digit(peek(), radix: 10) {
                value = min(value * 10 + Int(digit), 1001)
                index += 1
            }
            return value
        }

        // MARK: Escapes

        private mutating func parseBackslash() throws {
            let assertion: Assertion
            switch peek(1) {
            case "A": assertion = .beginText
            case "z": assertion = .endText
            case "b": assertion = .wordBoundary
            case "B": assertion = .noWordBoundary
            case "Q":
                index += 2
                while peek() != nil, !startsWith("\\E") {
                    try literal(input[index])
                    index += 1
                }
                if peek() != nil { index += 2 }
                return
            default:
                if let ranges = try parsePerlClass() { return push(.set(ranges)) }
                return try literal(parseEscape())
            }
            index += 2
            push(.assert(assertion))
        }

        /// `\d`, `\s`, `\w` and their negations; nil for anything else.
        private mutating func parsePerlClass() throws -> Ranges? {
            guard peek() == "\\", let letter = peek(1) else { return nil }
            let ranges: Ranges
            switch letter {
            case "d", "D": ranges = Class.digit
            case "s", "S": ranges = Class.space
            case "w", "W": ranges = Class.word
            case "p", "P": throw SigstoreError("Unicode character classes are not supported")
            default: return nil
            }
            index += 2
            return try group(ranges, negated: letter.properties.isUppercase)
        }

        private func group(_ ranges: Ranges, negated: Bool) throws -> Ranges {
            let all = flags.foldCase ? try Class.folded(ranges) : ranges
            return negated ? Class.negated(all) : all
        }

        /// Mirrors `parseEscape`: an escape for a single character.
        private mutating func parseEscape() throws -> Unicode.Scalar {
            let invalid = SigstoreError("invalid escape sequence")
            index += 1
            guard let character = peek() else { throw SigstoreError("trailing backslash at end of expression") }
            index += 1
            switch character {
            case "0"..."7":
                // A single non-zero digit is a backreference: not supported.
                if character != "0", Self.digit(peek(), radix: 8) == nil { throw invalid }
                var value = character.value - 0x30
                for _ in 0..<2 {
                    guard let digit = Self.digit(peek(), radix: 8) else { break }
                    value = value * 8 + digit
                    index += 1
                }
                guard let scalar = Unicode.Scalar(value) else { throw invalid }
                return scalar
            case "x":
                return try parseHexEscape()
            case "a": return "\u{07}"
            case "f": return "\u{0C}"
            case "n": return "\n"
            case "r": return "\r"
            case "t": return "\t"
            case "v": return "\u{0B}"
            default:
                guard character.isASCII, !Self.isAlphanumeric(character) else { throw invalid }
                return character
            }
        }

        /// `\x7F` or `\x{10FFFF}`, after the `x`.
        private mutating func parseHexEscape() throws -> Unicode.Scalar {
            let invalid = SigstoreError("invalid escape sequence")
            var value: UInt32 = 0
            if peek() == "{" {
                index += 1
                let start = index
                while let digit = Self.digit(peek(), radix: 16) {
                    value = value * 16 + digit
                    guard value <= Class.maxScalar else { throw invalid }
                    index += 1
                }
                guard index > start, peek() == "}" else { throw invalid }
                index += 1
            } else {
                for _ in 0..<2 {
                    guard let digit = Self.digit(peek(), radix: 16) else { throw invalid }
                    value = value * 16 + digit
                    index += 1
                }
            }
            // Go accepts surrogates, which no valid string contains.
            guard let scalar = Unicode.Scalar(value) else { throw invalid }
            return scalar
        }

        // MARK: Bracket expressions

        /// Mirrors `parseClass`: `[...]`.
        private mutating func parseClass() throws {
            index += 1
            var negated = false
            if peek() == "^" {
                negated = true
                index += 1
            }
            var ranges: Ranges = []
            var first = true  // ] is a literal as the first character
            while first || peek() != "]" {
                first = false
                if let named = try parseNamedClass() {
                    ranges += named
                } else if let perl = try parsePerlClass() {
                    ranges += perl
                } else {
                    let low = try parseClassCharacter()
                    var high = low
                    if peek() == "-", let next = peek(1), next != "]" {
                        index += 1
                        high = try parseClassCharacter()
                        guard low <= high else { throw SigstoreError("invalid character class range") }
                    }
                    ranges += try group([low.value...high.value], negated: false)
                }
            }
            index += 1
            push(.set(negated ? Class.negated(ranges) : ranges))
        }

        private mutating func parseClassCharacter() throws -> Unicode.Scalar {
            guard let character = peek() else { throw SigstoreError("missing closing ]") }
            if character == "\\" { return try parseEscape() }
            index += 1
            return character
        }

        /// Mirrors `parseNamedClass`: `[:alpha:]` or `[:^alpha:]`; nil when the
        /// text is not one, so that the `[` is a literal.
        private mutating func parseNamedClass() throws -> Ranges? {
            guard startsWith("[:") else { return nil }
            var end = index + 2
            while end + 1 < input.count, !(input[end] == ":" && input[end + 1] == "]") { end += 1 }
            guard end + 1 < input.count else { return nil }
            var name = input[(index + 2)..<end]
            let negated = name.first == "^"
            if negated { name.removeFirst() }
            var text = ""
            text.unicodeScalars.append(contentsOf: name)
            guard let ranges = Class.posix[text] else { throw SigstoreError("invalid character class range") }
            index = end + 2
            return try group(ranges, negated: negated)
        }

        // MARK: Characters

        private static func isAlphanumeric(_ c: Unicode.Scalar) -> Bool {
            ("0"..."9").contains(c) || ("A"..."Z").contains(c) || ("a"..."z").contains(c)
        }

        private static func digit(_ c: Unicode.Scalar?, radix: UInt32) -> UInt32? {
            guard let c else { return nil }
            let value: UInt32
            switch c {
            case "0"..."9": value = c.value - 0x30
            case "a"..."f": value = c.value - 0x61 + 10
            case "A"..."F": value = c.value - 0x41 + 10
            default: return nil
            }
            return value < radix ? value : nil
        }
    }
}

// MARK: - Compiler

extension GoRegexp {
    struct Compiler {
        private(set) var program: [Instruction] = []

        mutating func append(_ instruction: Instruction) throws {
            guard program.count < GoRegexp.maxInstructions else { throw SigstoreError("expression too large") }
            program.append(instruction)
        }

        /// Appends code that runs `node` and then continues after itself.
        mutating func emit(_ node: Node) throws {
            switch node {
            case .empty: break
            case .set(let ranges): try append(.set(ranges))
            case .assert(let assertion): try append(.assert(assertion))
            case .concat(let nodes): for sub in nodes { try emit(sub) }
            case .alternate(let nodes):
                var exits: [Int] = []
                for sub in nodes.dropLast() {
                    let split = program.count
                    try append(.split(split + 1, split + 1))
                    try emit(sub)
                    exits.append(program.count)
                    try append(.jump(0))
                    program[split] = .split(split + 1, program.count)
                }
                if let last = nodes.last { try emit(last) }
                for exit in exits { program[exit] = .jump(program.count) }
            case .star(let sub):
                let split = program.count
                try append(.split(split + 1, split + 1))
                try emit(sub)
                try append(.jump(split))
                program[split] = .split(split + 1, program.count)
            case .plus(let sub):
                let start = program.count
                try emit(sub)
                try append(.split(start, program.count + 1))
            case .quest(let sub): try emitOptional(sub, count: 1)
            case .repeat(let sub, let min, let max):
                for _ in 0..<min { try emit(sub) }
                if let max { try emitOptional(sub, count: max - min) } else { try emit(.star(sub)) }
            }
        }

        /// Up to `count` copies, each of which may be the last.
        private mutating func emitOptional(_ sub: Node, count: Int) throws {
            var splits: [Int] = []
            for _ in 0..<count {
                splits.append(program.count)
                try append(.split(program.count + 1, program.count + 1))
                try emit(sub)
            }
            for split in splits { program[split] = .split(split + 1, program.count) }
        }
    }
}
