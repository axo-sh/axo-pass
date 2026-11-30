import AppKit
import SwiftUI

extension View {
  /// Collapse column `index` of the enclosing `NavigationSplitView` if
  /// `collapsed`, and expand it otherwise.
  ///
  /// SwiftUI has no API to hide only the middle column of a three-column
  /// split view. This finds the `NSSplitViewController` that SwiftUI creates
  /// and sets `isCollapsed` on the split item. It depends on that AppKit
  /// structure, so it does nothing if the structure differs.
  ///
  /// Also stops the sidebar column from collapsing.
  ///
  /// On macOS 26 and later, column `index` extends under the floating sidebar
  /// only if `extendsUnderSidebar`. A page column that does not extend under
  /// the sidebar is also reset to zero width if it has a stale width.
  ///
  /// Pass the current sidebar width as `sidebarWidth`. SwiftUI resets split
  /// item settings on its own updates during a sidebar drag. A width change
  /// updates this view, and the settings are applied again after SwiftUI.
  func splitColumnCollapsed(
    _ collapsed: Bool, index: Int, extendsUnderSidebar: Bool = true, sidebarWidth: CGFloat = 0
  ) -> some View {
    background(
      SplitColumnCollapser(
        collapsed: collapsed, index: index, extendsUnderSidebar: extendsUnderSidebar,
        sidebarWidth: sidebarWidth))
  }
}

private struct SplitColumnCollapser: NSViewRepresentable {
  let collapsed: Bool
  let index: Int
  let extendsUnderSidebar: Bool
  // Only read by SwiftUI to update this view on each sidebar width change.
  let sidebarWidth: CGFloat

  func makeNSView(context: Context) -> AnchorView {
    AnchorView(frame: .zero)
  }

  func updateNSView(_ view: AnchorView, context: Context) {
    // Apply again when the view joins a window. The first update runs before
    // the split view hierarchy is complete, and nothing updates this view
    // again until the selection or sidebar width changes.
    view.onAttach = { [self] in apply(from: view) }
    // Apply in the same update so no frame shows the old layout.
    if view.window != nil {
      apply(from: view)
    }
  }

  /// View that reports when it is added to a window.
  final class AnchorView: NSView {
    var onAttach: (() -> Void)?

    override func viewDidMoveToWindow() {
      super.viewDidMoveToWindow()
      guard window != nil else { return }
      // The split view finishes its setup after this returns.
      DispatchQueue.main.async { [weak self] in self?.onAttach?() }
    }
  }

  private func apply(from view: NSView) {
    guard let controller = splitViewController(above: view),
      controller.splitViewItems.indices.contains(index)
    else { return }
    SplitViewPatches.observe(controller)
    let state = SplitViewPatches.state(for: controller.splitView)
    state.underSidebar = (index, extendsUnderSidebar)
    let item = controller.splitViewItems[index]
    if item.isCollapsed != collapsed {
      item.canCollapse = true
      item.isCollapsed = collapsed
    }
    SplitViewPatches.apply(controller)
    if extendsUnderSidebar {
      state.listSidebarWidth = SplitViewPatches.sidebarWidth(controller)
    } else if !collapsed {
      SplitViewPatches.resetColumn(controller, index: index)
    }
  }

  /// Nearest split view controller with three or more items above `view`.
  private func splitViewController(above view: NSView) -> NSSplitViewController? {
    var current = view.superview
    while let candidate = current {
      if let splitView = candidate as? NSSplitView,
        let controller = splitView.delegate as? NSSplitViewController,
        controller.splitViewItems.count >= 3
      {
        return controller
      }
      current = candidate.superview
    }
    return nil
  }
}

/// Patch state of one split view.
private final class PatchState {
  // Item index and whether it extends under the sidebar.
  var underSidebar: (index: Int, value: Bool)?
  // Sidebar width while a list column was last shown.
  var listSidebarWidth: CGFloat?
  // Resize observers, removed with the state.
  var observers: [NSObjectProtocol] = []

  deinit {
    for observer in observers { NotificationCenter.default.removeObserver(observer) }
  }
}

/// Split view settings that SwiftUI and AppKit reset.
///
/// SwiftUI sets `canCollapse` on the sidebar item again on its own updates.
/// Dragging the divider past the minimum width then hides the sidebar. On
/// macOS 26 and later, a divider drag collapses the sidebar even if
/// `canCollapse` is false, and the window restores that state. A collapsed
/// sidebar is expanded again.
///
/// On macOS 26 and later, SwiftUI sets `automaticallyAdjustsSafeAreaInsets`
/// on the item next to the sidebar. A zero-width item that extends under the
/// sidebar has the sidebar width, and the sidebar cannot shrink.
///
/// Both settings are applied again on each split view resize.
@MainActor
private enum SplitViewPatches {
  // State by split view. Keys are weak, so state ends with its split view.
  private static let states = NSMapTable<NSSplitView, PatchState>(
    keyOptions: .weakMemory, valueOptions: .strongMemory)

  static func state(for splitView: NSSplitView) -> PatchState {
    if let state = states.object(forKey: splitView) { return state }
    let state = PatchState()
    states.setObject(state, forKey: splitView)
    return state
  }

  static func sidebarWidth(_ controller: NSSplitViewController) -> CGFloat {
    controller.splitViewItems[0].viewController.view.frame.width
  }

  /// Collapse and expand column `index` if it is wider than zero.
  ///
  /// The zero-width page column keeps a stale width after launch or after a
  /// list column. The sidebar then cannot shrink, or takes that width. A
  /// collapse and expand sets the column width to zero. The collapse also
  /// resets the sidebar to its minimum width, so the width from before the
  /// page change is restored.
  static func resetColumn(_ controller: NSSplitViewController, index: Int) {
    guard controller.splitViewItems.indices.contains(index),
      controller.splitViewItems[index].viewController.view.frame.width > 0
    else { return }
    let item = controller.splitViewItems[index]
    let width = state(for: controller.splitView).listSidebarWidth ?? sidebarWidth(controller)
    let couldCollapse = item.canCollapse
    item.canCollapse = true
    item.isCollapsed = true
    controller.splitView.layoutSubtreeIfNeeded()
    item.isCollapsed = false
    item.canCollapse = couldCollapse
    controller.splitView.layoutSubtreeIfNeeded()
    controller.splitView.setPosition(width, ofDividerAt: 0)
    controller.splitView.layoutSubtreeIfNeeded()
  }

  static func observe(_ controller: NSSplitViewController) {
    let splitView = controller.splitView
    let state = state(for: splitView)
    guard state.observers.isEmpty else { return }
    for name in [
      NSSplitView.willResizeSubviewsNotification, NSSplitView.didResizeSubviewsNotification,
    ] {
      let observer = NotificationCenter.default.addObserver(
        forName: name, object: splitView, queue: .main
      ) { [weak controller] _ in
        MainActor.assumeIsolated {
          guard let controller else { return }
          apply(controller)
        }
      }
      state.observers.append(observer)
    }
  }

  static func apply(_ controller: NSSplitViewController) {
    if let sidebar = controller.splitViewItems.first {
      if sidebar.canCollapse { sidebar.canCollapse = false }
      if sidebar.isCollapsed { sidebar.isCollapsed = false }
    }
    guard #available(macOS 26, *),
      let setting = state(for: controller.splitView).underSidebar,
      controller.splitViewItems.indices.contains(setting.index)
    else { return }
    let item = controller.splitViewItems[setting.index]
    if item.automaticallyAdjustsSafeAreaInsets != setting.value {
      item.automaticallyAdjustsSafeAreaInsets = setting.value
    }
  }
}
