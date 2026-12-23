import SwiftUI

/// A form field with its label above it, so what it holds is still named
/// once it's filled in. Give the field inside the same title: that's what
/// VoiceOver reads, and the label here is only for the eye.
struct LabeledField<Content: View>: View {
    let label: String
    @ViewBuilder var content: Content

    init(_ label: String, @ViewBuilder content: () -> Content) {
        self.label = label
        self.content = content()
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            Text(label)
                .font(.plex(12.5, weight: .medium))
                .foregroundStyle(Color.inkSecondary)
                .accessibilityHidden(true)
            content
        }
    }
}

/// An empty field's example or hint. The system's own is too faint to read.
func fieldHint(_ text: String) -> Text {
    Text(text).foregroundStyle(Color.inkTertiary)
}
