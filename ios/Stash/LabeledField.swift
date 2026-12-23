import SwiftUI

/// A form field with its label above it, so what it holds is still named
/// once it's filled in. VoiceOver gets the label as the field's name, since it
/// doesn't read the title of a field with a prompt. Put only the field
/// inside: a button there would get the same name.
struct LabeledField<Content: View>: View {
    let label: String
    let content: Content

    init(_ label: String, @ViewBuilder content: (_ label: String) -> Content) {
        self.label = label
        self.content = content(label)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.plex(12.5, weight: .medium))
                .foregroundStyle(Color.inkSecondary)
                .accessibilityHidden(true)
            content.accessibilityLabel(label)
        }
    }
}

/// An empty field's example or hint. The system's own is too faint to read.
func fieldHint(_ text: String) -> Text {
    Text(text).foregroundStyle(Color.inkTertiary)
}
