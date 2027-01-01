use dioxus::desktop::trayicon::menu::{Menu, MenuItem, PredefinedMenuItem};
use dioxus::desktop::trayicon::{Icon, init_tray_icon};

pub const MENU_SHOW_HIDE: &str = "mord_toggle_window";
pub const MENU_LAUNCH_APP: &str = "mord_launch_app";
pub const MENU_QUIT: &str = "mord_quit";

/// Initialize the native macOS menu bar / Linux StatusNotifierItem system tray icon.
/// Wrapped safely on Linux so headless or tray-less GNOME sessions never panic.
pub fn setup_tray() {
    let init = || {
        let menu = Menu::new();
        let header = MenuItem::with_id("mord_header", "Mord — Gaoler of the Sky Cells", false, None);
        let toggle = MenuItem::with_id(MENU_SHOW_HIDE, "Show / Hide Mord", true, None);
        let launch = MenuItem::with_id(MENU_LAUNCH_APP, "Cage New App…", true, None);
        let quit = MenuItem::with_id(MENU_QUIT, "Quit Mord", true, None);

        let _ = menu.append_items(&[
            &header,
            &PredefinedMenuItem::separator(),
            &toggle,
            &launch,
            &PredefinedMenuItem::separator(),
            &quit,
        ]);

        let icon = build_eyrie_crest_tray_icon().ok();
        let _tray = init_tray_icon(menu, icon);
    };

    if std::panic::catch_unwind(std::panic::AssertUnwindSafe(init)).is_err() {
        tracing::warn!("system tray host unavailable (AppIndicator/StatusNotifierItem); continuing without tray icon");
    }
}

/// Build a native window icon (used on Linux GNOME/KDE taskbars & docks).
pub fn build_window_icon() -> Option<dioxus::desktop::tao::window::Icon> {
    let (rgba, size) = render_eyrie_crest_rgba(64);
    dioxus::desktop::tao::window::Icon::from_rgba(rgba, size, size).ok()
}

/// Generate a crisp 32x32 RGBA Mord Eyrie Crest icon (bastion shield + 3 vertical Sky-Cell bars)
/// so tray mode matches Mord's brand identity on macOS, Linux GNOME, and Linux KDE.
fn build_eyrie_crest_tray_icon() -> Result<Icon, dioxus::desktop::trayicon::BadIcon> {
    let (rgba, size) = render_eyrie_crest_rgba(32);
    Icon::from_rgba(rgba, size, size)
}

fn render_eyrie_crest_rgba(size: u32) -> (Vec<u8>, u32) {
    let mut rgba = vec![0u8; (size * size * 4) as usize];

    for y in 0..size {
        for x in 0..size {
            let nx = (x as f32 + 0.5) / (size as f32) * 2.0 - 1.0;
            let ny = (y as f32 + 0.5) / (size as f32) * 2.0 - 1.0;

            let top_edge = -0.84 + 0.14 * (nx * nx);
            let max_x = if ny < 0.05 {
                0.78
            } else {
                let t = ((ny - 0.05) / 0.85).clamp(0.0, 1.0);
                0.78 * (1.0 - t * t).max(0.0)
            };

            let inside_outer = ny >= top_edge && ny <= 0.88 && nx.abs() <= max_x;
            let inner_top = top_edge + 0.17;
            let inner_max_x = (max_x - 0.17).max(0.0);
            let inside_inner = ny >= inner_top && ny <= 0.66 && nx.abs() <= inner_max_x;

            // Three vertical Sky-Cell cage bars + horizontal rail inside the shield
            let in_bar = inside_inner
                && ((nx.abs() < 0.075)
                    || ((nx - 0.30).abs() < 0.07)
                    || ((nx + 0.30).abs() < 0.07)
                    || ((ny - 0.02).abs() < 0.07));

            if (inside_outer && !inside_inner) || in_bar {
                let idx = ((y * size + x) * 4) as usize;
                // Hammered Lannister Gold gradient for tray crest
                let t = ((ny + 1.0) * 0.5).clamp(0.0, 1.0);
                rgba[idx] = (245.0 - t * 32.0) as u8;
                rgba[idx + 1] = (198.0 - t * 42.0) as u8;
                rgba[idx + 2] = (86.0 - t * 34.0) as u8;
                rgba[idx + 3] = 255;
            }
        }
    }

    (rgba, size)
}
