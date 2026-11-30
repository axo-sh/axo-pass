import SwiftUI

struct ContentView: View {
  @Environment(VaultsModel.self) private var model

  var body: some View {
    Group {
      if model.isAppUnlocked {
        MainView()
      } else {
        LockScreen()
      }
    }
    .titleBarHidden(!model.isAppUnlocked || model.isPageSelected)
  }
}

/// Whether pages hide the list column with a zero width instead of a collapse.
/// On macOS 26 and later, a divider next to a collapsed item only collapses or
/// expands the sidebar, so the sidebar cannot be resized.
private let usesZeroWidthPageColumn = ProcessInfo.processInfo.isOperatingSystemAtLeast(
  OperatingSystemVersion(majorVersion: 26, minorVersion: 0, patchVersion: 0))

/// Sidebar, list, and detail columns. Page destinations such as Today are
/// shown in the detail column, and the list column is hidden.
///
/// On macOS 26 and later, the list column has zero width on pages and does not
/// extend under the floating sidebar. The detail column then starts after the
/// sidebar, and the sidebar can be resized.
private struct MainView: View {
  @Environment(VaultsModel.self) private var model
  @Environment(WindowRequests.self) private var windows
  // Held here rather than inside the panes so the detail column can read the
  // same selection and key list.
  @State private var sshModel = SshModel()
  @State private var gpgModel = GpgModel()
  @State private var ageModel = AgeModel()
  @State private var deletedModel = RecentlyDeletedModel()
  @State private var sidebarWidth: CGFloat = 0

  var body: some View {
    NavigationSplitView {
      VaultsSidebar(sshModel: sshModel, gpgModel: gpgModel, ageModel: ageModel)
        .onGeometryChange(for: CGFloat.self) {
          $0.size.width
        } action: {
          sidebarWidth = $0
        }
    } content: {
      contentPane
    } detail: {
      detailPane
        .splitColumnCollapsed(
          model.isPageSelected && !usesZeroWidthPageColumn, index: 1,
          extendsUnderSidebar: !model.isPageSelected, sidebarWidth: sidebarWidth
        )
        .toolbar { searchButton }
    }
    // Vault SSH key credentials read their key entry from this model.
    .environment(sshModel)
    .onChange(of: ageModel.authExpired) { _, expired in
      if expired { model.lock() }
    }
  }

  /// Search button at the trailing end of the window toolbar. Earlier macOS
  /// versions have it in the sidebar toolbar.
  @ToolbarContentBuilder
  private var searchButton: some ToolbarContent {
    if usesSidebarToolbarItems {
      ToolbarItem(placement: .primaryAction) {
        Button {
          windows.toggleKeyWindowPalette()
        } label: {
          Label("Search", systemImage: "magnifyingglass")
        }
        .help("Search all items. ⌘K")
      }
    }
  }

  @ViewBuilder
  private var detailPane: some View {
    if case .today = model.sidebarSelection {
      TodayPane(sshModel: sshModel, gpgModel: gpgModel)
    } else if case .activity = model.sidebarSelection {
      ActivityPane(sshModel: sshModel, gpgModel: gpgModel)
    } else if case .ssh = model.sidebarSelection {
      SshKeyDetailView(model: sshModel)
    } else if case .gpg = model.sidebarSelection {
      GpgKeyDetailView(model: gpgModel)
    } else if case .age = model.sidebarSelection {
      AgeKeyDetailView(model: ageModel)
    } else if case .recentlyDeleted = model.sidebarSelection {
      RecentlyDeletedDetailView(model: deletedModel)
    } else {
      VaultDetailView()
    }
  }

  @ViewBuilder
  private var contentPane: some View {
    if model.isPageSelected {
      // Hidden while a page is shown. Split view shows the title of this
      // column in the bar, and `titleVisibility` does not hide it. An empty
      // title replaces the app name.
      if usesZeroWidthPageColumn {
        Color.clear
          .navigationTitle("")
          .navigationSplitViewColumnWidth(0)
      } else {
        Color.clear
          .navigationTitle("")
      }
    } else if model.selectedVaultKey != nil || model.selectedItemType != nil {
      ItemsPane()
    } else if case .ssh = model.sidebarSelection {
      SshPane(model: sshModel)
    } else if case .gpg = model.sidebarSelection {
      GpgPane(model: gpgModel)
    } else if case .age = model.sidebarSelection {
      AgePane(model: ageModel)
    } else if case .recentlyDeleted = model.sidebarSelection {
      RecentlyDeletedPane(model: deletedModel)
    } else {
      ContentUnavailableView("Select a section", systemImage: "sidebar.left")
        .paneBackground()
    }
  }
}
