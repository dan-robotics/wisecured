import AppKit
import Combine
import SwiftUI
import WiSecuredCore

// 0.6.0 Speed widget: a floating card with live download / upload speed (every second), a
// 60-second graph for each, and KB / MB / GB / Auto units. Same behaviour as ThermalMonitor's
// widget: floats on every Space, drag anywhere, remembers its place, right-click menu.

/// Reads the counters every second while the widget is on screen, every 5 s while it is hidden
/// (so the totals keep counting). Totals are kept across restarts until you press Reset.
@MainActor
final class SpeedMeter: ObservableObject {
    @Published private(set) var current: Speed = .zero
    @Published private(set) var history = SpeedHistory(capacity: 60)
    @Published private(set) var available = true
    @Published private(set) var totalDown: Double
    @Published private(set) var totalUp: Double
    @Published private(set) var totalsSince: Date
    private var last: ByteCounters?
    private var timer: Timer?
    private var fast = false
    private var unsaved = 0
    private let defaults = UserDefaults.standard

    init() {
        totalDown = defaults.double(forKey: "speedTotalDown")
        totalUp = defaults.double(forKey: "speedTotalUp")
        totalsSince = defaults.object(forKey: "speedTotalsSince") as? Date ?? Date()
        if defaults.object(forKey: "speedTotalsSince") == nil { defaults.set(totalsSince, forKey: "speedTotalsSince") }
        NotificationCenter.default.addObserver(forName: NSApplication.willTerminateNotification, object: nil, queue: .main) { [weak self] _ in
            MainActor.assumeIsolated { self?.saveTotals() }
        }
    }

    /// `visible`: the widget is on screen → every second; otherwise every 5 s.
    func run(visible: Bool) {
        if timer != nil, fast == visible { return }
        timer?.invalidate()
        fast = visible
        if last == nil { last = ByteCounters.read(); available = last != nil }
        let t = Timer(timeInterval: visible ? 1 : 5, repeats: true) { [weak self] _ in
            MainActor.assumeIsolated { self?.tick() }
        }
        t.tolerance = visible ? 0.1 : 1
        RunLoop.main.add(t, forMode: .common)     // keeps ticking while a menu is open
        timer = t
    }

    func resetTotals() {
        totalDown = 0
        totalUp = 0
        totalsSince = Date()
        saveTotals()
    }

    private func saveTotals() {
        defaults.set(totalDown, forKey: "speedTotalDown")
        defaults.set(totalUp, forKey: "speedTotalUp")
        defaults.set(totalsSince, forKey: "speedTotalsSince")
        unsaved = 0
    }

    private func tick() {
        guard let now = ByteCounters.read() else {
            available = false
            current = .zero
            if fast { history.append(.zero) }
            last = nil
            return
        }
        available = true
        if let last {
            let moved = Speed.bytes(last, now)
            totalDown += Double(moved.down)
            totalUp += Double(moved.up)
            if fast {
                current = Speed.between(last, now)
                history.append(current)
            }
            unsaved += 1
            if unsaved >= (fast ? 10 : 2) { saveTotals() }     // at most ~10 s lost on a crash
        }
        last = now
    }
}

/// What the widget's right-click menu can ask the app to do.
struct SpeedWidgetActions {
    var openSettings: () -> Void
    var hide: () -> Void
}

/// The widget's window: may take key status (for its menu) but never becomes the main window,
/// so the app you are working in keeps focus.
final class SpeedWidgetPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override var canBecomeMain: Bool { false }
}

@MainActor
final class SpeedWidgetController {
    static let positionKey = "speedWidgetTopLeft"
    private static let cornerInset: CGFloat = 16

    private let settings: AppSettings
    private let meter = SpeedMeter()
    private let actions: SpeedWidgetActions
    private var panel: SpeedWidgetPanel?
    private var cancellables: Set<AnyCancellable> = []
    private var placed = false

    init(settings: AppSettings, actions: SpeedWidgetActions) {
        self.settings = settings
        self.actions = actions
        meter.run(visible: false)
        settings.$widgetVisible
            .receive(on: RunLoop.main)
            .sink { [weak self] visible in MainActor.assumeIsolated { visible ? self?.show() : self?.hide() } }
            .store(in: &cancellables)
    }

    func show() {
        meter.run(visible: true)
        let panel = self.panel ?? makePanel()
        self.panel = panel
        if let view = panel.contentViewController?.view {
            view.layoutSubtreeIfNeeded()
            let fit = view.fittingSize
            if fit.width > 0, fit.height > 0 { panel.setContentSize(fit) }
        }
        if !placed {
            if let saved = savedTopLeft() { panel.setFrameTopLeftPoint(saved) } else { placeInTopRightCorner(panel) }
            placed = true
        }
        keepFullyOnScreen(panel)
        panel.orderFrontRegardless()
    }

    func hide() {
        panel?.orderOut(nil)
        meter.run(visible: false)
    }

    func resetTotals() { meter.resetTotals() }

    func resetPosition() {
        guard let panel else { return }
        placeInTopRightCorner(panel)
        saveTopLeft(panel)
    }

    private func savedTopLeft() -> NSPoint? {
        guard let xy = UserDefaults.standard.array(forKey: Self.positionKey) as? [Double], xy.count == 2 else { return nil }
        return NSPoint(x: xy[0], y: xy[1])
    }

    private func saveTopLeft(_ panel: NSPanel) {
        UserDefaults.standard.set([Double(panel.frame.minX), Double(panel.frame.maxY)], forKey: Self.positionKey)
    }

    private func makePanel() -> SpeedWidgetPanel {
        let panel = SpeedWidgetPanel(contentRect: NSRect(x: 0, y: 0, width: 220, height: 150),
                                     styleMask: [.borderless, .nonactivatingPanel],
                                     backing: .buffered, defer: false)
        panel.title = "WiSecured Speed"
        panel.isFloatingPanel = true
        panel.hidesOnDeactivate = false
        panel.worksWhenModal = true
        panel.becomesKeyOnlyIfNeeded = true
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.canJoinAllSpaces, .fullScreenAuxiliary, .stationary, .ignoresCycle]
        panel.animationBehavior = .utilityWindow
        panel.isMovableByWindowBackground = true
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = false

        let hosting = NSHostingController(rootView: SpeedWidgetView(meter: meter, settings: settings, actions: actions))
        hosting.sizingOptions = [.preferredContentSize]
        hosting.view.wantsLayer = true
        hosting.view.layer?.backgroundColor = .clear
        panel.contentViewController = hosting

        settings.$widgetOnTop
            .sink { [weak panel] onTop in MainActor.assumeIsolated { panel?.level = onTop ? .floating : .normal } }
            .store(in: &cancellables)
        settings.$widgetOpacity
            .sink { [weak panel] opacity in MainActor.assumeIsolated { panel?.alphaValue = opacity } }
            .store(in: &cancellables)
        settings.$widgetClickThrough
            .sink { [weak panel] through in MainActor.assumeIsolated { panel?.ignoresMouseEvents = through } }
            .store(in: &cancellables)

        let events: [(Notification.Name, AnyObject?, (SpeedWidgetController, NSPanel) -> Void)] = [
            (NSWindow.didResizeNotification, panel, { $0.keepFullyOnScreen($1) }),
            (NSWindow.didMoveNotification, panel, { $0.saveTopLeft($1) }),
            (NSApplication.didChangeScreenParametersNotification, nil, { $0.keepFullyOnScreen($1) }),
        ]
        for (name, object, handle) in events {
            NotificationCenter.default.publisher(for: name, object: object)
                .receive(on: RunLoop.main)
                .sink { [weak self] _ in
                    MainActor.assumeIsolated {
                        guard let self, let widget = self.panel, widget.isVisible else { return }
                        handle(self, widget)
                    }
                }
                .store(in: &cancellables)
        }
        return panel
    }

    /// Keeps the card inside the visible area of the screen it is mostly on (or the main screen).
    private func keepFullyOnScreen(_ panel: NSPanel) {
        let frame = panel.frame
        let screen = NSScreen.screens.max { a, b in
            area(a.visibleFrame.intersection(frame)) < area(b.visibleFrame.intersection(frame))
        }
        guard let target = (screen.map { area($0.visibleFrame.intersection(frame)) > 0 } == true ? screen : NSScreen.main)?.visibleFrame
        else { return }
        var origin = frame.origin
        origin.x = min(max(origin.x, target.minX), target.maxX - frame.width)
        origin.y = min(max(origin.y, target.minY), target.maxY - frame.height)
        if origin != frame.origin { panel.setFrameOrigin(origin) }
    }

    private func area(_ r: NSRect) -> CGFloat { r.isNull ? 0 : r.width * r.height }

    private func placeInTopRightCorner(_ panel: NSPanel) {
        guard let usable = (NSScreen.main ?? NSScreen.screens.first)?.visibleFrame else { return }
        panel.setFrameTopLeftPoint(NSPoint(x: usable.maxX - panel.frame.width - Self.cornerInset,
                                           y: usable.maxY - Self.cornerInset))
    }
}

/// The floating card.
struct SpeedWidgetView: View {
    @ObservedObject var meter: SpeedMeter
    @ObservedObject var settings: AppSettings
    let actions: SpeedWidgetActions
    @Environment(\.colorScheme) private var colorScheme

    static let downTint = Color(red: 0.235, green: 0.784, blue: 0.706)    // WiSecured accent
    static let upTint = Color(red: 0.36, green: 0.55, blue: 1.0)

    private var mini: Bool { settings.widgetMini }

    var body: some View {
        let card = RoundedRectangle(cornerRadius: mini ? 14 : 18, style: .continuous)
        content
            .padding(.horizontal, mini ? 12 : 14)
            .padding(.vertical, mini ? 10 : 12)
            .frame(width: mini ? 168 : 220)
            .background(card.fill(Theme.card)
                .shadow(color: .black.opacity(colorScheme == .dark ? 0.45 : 0.16), radius: 8, y: 3))
            .overlay(card.strokeBorder(Color.primary.opacity(colorScheme == .dark ? 0.16 : 0.12), lineWidth: 1))
            .modifier(SpeedDragUnlessLocked(locked: settings.widgetLocked))
            .contextMenu {
                Toggle("Show Download", isOn: $settings.widgetShowsDownload)
                Toggle("Show Upload", isOn: $settings.widgetShowsUpload)
                Toggle("Show Totals", isOn: $settings.widgetShowsTotals)
                Button("Reset Totals") { meter.resetTotals() }
                Picker("Units", selection: $settings.speedUnit) {
                    ForEach(SpeedUnit.allCases, id: \.self) { Text($0.label).tag($0) }
                }
                Toggle("Bits (Mb/s, like broadband speeds)", isOn: $settings.speedInBits)
                Divider()
                Toggle("Mini Mode", isOn: $settings.widgetMini)
                Toggle("Lock Position", isOn: $settings.widgetLocked)
                Toggle("Keep on Top", isOn: $settings.widgetOnTop)
                Divider()
                Button("Settings…", action: actions.openSettings)
                Button("Hide Widget", action: actions.hide)
            }
    }

    @ViewBuilder
    private var content: some View {
        VStack(alignment: .leading, spacing: mini ? 6 : 9) {
            if !mini {
                HStack(spacing: 6) {
                    Image(systemName: "speedometer").foregroundStyle(Self.downTint)
                    Text("Network speed").font(.system(size: 12, weight: .semibold, design: .rounded))
                    Spacer(minLength: 4)
                }
            }
            if !meter.available {
                Text("No network").font(.system(size: 12, weight: .medium)).foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, minHeight: 30)
            } else if !settings.widgetShowsDownload && !settings.widgetShowsUpload {
                Text("Right-click › Show Download / Upload").font(.system(size: 11)).foregroundStyle(.secondary)
            } else {
                if settings.widgetShowsDownload {
                    row("arrow.down", "Down", meter.current.down, tint: Self.downTint,
                        series: meter.history.samples.map(\.down))
                }
                if settings.widgetShowsUpload {
                    row("arrow.up", "Up", meter.current.up, tint: Self.upTint,
                        series: meter.history.samples.map(\.up))
                }
            }
            if settings.widgetShowsTotals { totals }
            if !mini { unitBar }
        }
    }

    private func row(_ symbol: String, _ title: String, _ value: Double, tint: Color, series: [Double]) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(spacing: 7) {
                Image(systemName: symbol).font(.system(size: mini ? 11 : 12, weight: .bold)).foregroundStyle(tint)
                    .frame(width: 14)
                if !mini { Text(title).font(.system(size: 13, weight: .semibold, design: .rounded)) }
                Spacer(minLength: 4)
                Text(settings.speedUnit.format(value, bits: settings.speedInBits))
                    .font(.system(size: mini ? 13 : 15, weight: .bold, design: .rounded)).monospacedDigit()
                    .foregroundStyle(value < 1 ? Color.secondary : tint)
            }
            if !mini { Sparkline(values: series, tint: tint).frame(height: 22) }
        }
    }

    /// Total ↓ / ↑ since the last reset (kept across restarts).
    private var totals: some View {
        HStack(spacing: 6) {
            Text(mini ? "Σ" : "Total").font(.system(size: 11, weight: .semibold, design: .rounded)).foregroundStyle(.secondary)
            Spacer(minLength: 2)
            Text("↓ \(formatTotal(meter.totalDown))").foregroundStyle(Self.downTint)
            Text("↑ \(formatTotal(meter.totalUp))").foregroundStyle(Self.upTint)
            if !mini {
                Button { meter.resetTotals() } label: { Image(systemName: "arrow.counterclockwise") }
                    .buttonStyle(.plain).foregroundStyle(.secondary)
                    .help("Reset totals")
            }
        }
        .font(.system(size: 11.5, weight: .bold, design: .rounded)).monospacedDigit()
        .help("Since \(meter.totalsSince.formatted(date: .abbreviated, time: .shortened)) · right-click › Reset Totals")
    }

    /// KB · MB · GB · Auto, right on the card.
    private var unitBar: some View {
        HStack(spacing: 4) {
            ForEach([SpeedUnit.kb, .mb, .gb, .auto], id: \.self) { unit in
                let label = settings.speedInBits ? unit.label.replacingOccurrences(of: "B", with: "b") : unit.label
                Button(label) { settings.speedUnit = unit }
                    .buttonStyle(.plain)
                    .font(.system(size: 10, weight: settings.speedUnit == unit ? .bold : .regular))
                    .padding(.horizontal, 6).padding(.vertical, 2)
                    .background(Capsule().fill(settings.speedUnit == unit ? Self.downTint.opacity(0.25) : Color.primary.opacity(0.06)))
            }
            Spacer(minLength: 0)
        }
    }
}

/// A small filled line graph of the last 60 seconds, scaled to its own peak.
struct Sparkline: View {
    let values: [Double]
    let tint: Color

    var body: some View {
        GeometryReader { geo in
            let peak = max(values.max() ?? 0, 1)
            let count = max(values.count, 2)
            let step = geo.size.width / CGFloat(59)
            let x0 = geo.size.width - CGFloat(count - 1) * step
            let points = values.enumerated().map { i, v in
                CGPoint(x: x0 + CGFloat(i) * step, y: geo.size.height * (1 - CGFloat(v / peak)))
            }
            ZStack {
                RoundedRectangle(cornerRadius: 4).fill(Color.primary.opacity(0.05))
                if points.count > 1 {
                    Path { p in
                        p.move(to: CGPoint(x: points[0].x, y: geo.size.height))
                        points.forEach { p.addLine(to: $0) }
                        p.addLine(to: CGPoint(x: points[points.count - 1].x, y: geo.size.height))
                        p.closeSubpath()
                    }.fill(tint.opacity(0.22))
                    Path { p in
                        p.move(to: points[0])
                        points.dropFirst().forEach { p.addLine(to: $0) }
                    }.stroke(tint, lineWidth: 1.4)
                }
            }
        }
    }
}

/// Drag the card from anywhere — unless locked (SwiftUI content ignores isMovableByWindowBackground).
private struct SpeedDragUnlessLocked: ViewModifier {
    let locked: Bool
    func body(content: Content) -> some View {
        if locked { content } else { content.simultaneousGesture(WindowDragGesture()) }
    }
}
