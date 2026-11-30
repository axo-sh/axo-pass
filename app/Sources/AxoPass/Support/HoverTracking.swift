import AppKit
import SwiftUI

extension View {
  /// Track pointer containment with an AppKit tracking area. Unlike `onHover`,
  /// this is not affected by nested hover handlers, buttons, or selectable text
  /// inside the view, which stop `onHover` from firing on newer macOS releases.
  func trackingHover(_ isHovering: Binding<Bool>) -> some View {
    background(HoverTracker(isHovering: isHovering))
  }
}

private struct HoverTracker: NSViewRepresentable {
  @Binding var isHovering: Bool

  func makeNSView(context: Context) -> TrackerView {
    let view = TrackerView()
    view.onChange = { isHovering = $0 }
    return view
  }

  func updateNSView(_ view: TrackerView, context: Context) {
    view.onChange = { isHovering = $0 }
  }

  /// Transparent view that reports enter and exit and never takes clicks.
  final class TrackerView: NSView {
    var onChange: ((Bool) -> Void)?

    override func hitTest(_ point: NSPoint) -> NSView? { nil }

    override func updateTrackingAreas() {
      super.updateTrackingAreas()
      for area in trackingAreas { removeTrackingArea(area) }
      addTrackingArea(
        NSTrackingArea(
          rect: .zero,
          options: [.mouseEnteredAndExited, .activeInKeyWindow, .inVisibleRect],
          owner: self))
    }

    override func mouseEntered(with event: NSEvent) { onChange?(true) }
    override func mouseExited(with event: NSEvent) { onChange?(false) }
  }
}
