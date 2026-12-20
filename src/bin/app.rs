//! The AgentLeash window app (Windows first). See docs/superpowers/specs/2026-12-20-desktop-app-contract.md.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(windows))]
fn main() {
    println!("agentleash-app is only available on Windows for now. Run `agentleash run` and open the approval page it prints instead.");
}

#[cfg(windows)]
fn main() {
    app::run();
}

#[cfg(windows)]
mod app {
    use agentleash::hub::{self, Hub};
    use agentleash::{launch, registry};
    use std::collections::HashSet;
    use std::hash::{BuildHasher, Hasher};
    use std::io::{Read, Write};
    use std::net::TcpStream;
    use std::sync::Mutex;
    use std::time::Duration;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy};
    use tao::window::{Icon, WindowBuilder};
    use tray_icon::menu::{Menu, MenuEvent, MenuItem};
    use tray_icon::{TrayIconBuilder, TrayIconEvent};
    use wry::{NewWindowResponse, WebContext, WebViewBuilder};

    const ICON_PNG: &[u8] = include_bytes!("../../assets/app-icon.png");

    #[derive(Debug, Clone)]
    enum Ev {
        Show,
        /// A pending approval id we have not seen before: raise the pop-up.
        Popup,
        /// The pending list is empty again.
        Cleared,
        Menu(tray_icon::menu::MenuId),
        TrayClick,
    }

    /// 32 random bytes as hex. `RandomState` is seeded by the OS RNG; mix several draws with sha2.
    fn random_token() -> String {
        use sha2::{Digest, Sha256};
        let mut h = Sha256::new();
        for i in 0..8u64 {
            let mut s = std::collections::hash_map::RandomState::new().build_hasher();
            s.write_u64(i);
            h.update(s.finish().to_le_bytes());
        }
        h.update(std::process::id().to_le_bytes());
        h.update(
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_nanos())
                .unwrap_or(0)
                .to_le_bytes(),
        );
        hex::encode(h.finalize())
    }

    /// POST /api/show to a running hub (raw HTTP; tiny and synchronous).
    fn post_show(h: &registry::HubFile) {
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], h.port));
        if let Ok(mut s) = TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
            let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = s.set_write_timeout(Some(Duration::from_secs(3)));
            let req = format!(
                "POST /api/show HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nx-agentleash-token: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                h.port, h.token
            );
            if s.write_all(req.as_bytes()).is_ok() {
                let mut buf = Vec::new();
                let _ = s.read_to_end(&mut buf);
            }
        }
    }

    fn open_in_browser(url: &str) {
        use std::os::windows::process::CommandExt;
        let _ = std::process::Command::new("cmd")
            .args(["/C", "start", "", url])
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .spawn();
    }

    fn load_icon() -> Option<(Vec<u8>, u32, u32)> {
        let img = image::load_from_memory_with_format(ICON_PNG, image::ImageFormat::Png).ok()?;
        let rgba = img.to_rgba8();
        let (w, h) = rgba.dimensions();
        Some((rgba.into_raw(), w, h))
    }

    pub fn run() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        let minimized = args.iter().any(|a| a == "--minimized") && !args.iter().any(|a| a == "--show");

        // Single instance: if a hub already answers, ask it to show itself and leave.
        if let Some(h) = launch::hub_alive() {
            post_show(&h);
            return;
        }

        let token = random_token();
        let hub = Hub::new(token.clone());

        let event_loop = EventLoopBuilder::<Ev>::with_user_event().build();
        let proxy = event_loop.create_proxy();

        // Show callback (called from the hub's runtime thread).
        {
            let p = Mutex::new(proxy.clone());
            hub.set_show_callback(move || {
                if let Ok(p) = p.lock() {
                    let _ = p.send_event(Ev::Show);
                }
            });
        }

        // Hub runtime in a background thread.
        let (tx, rx) = std::sync::mpsc::channel::<Result<u16, String>>();
        {
            let hub = hub.clone();
            let token = token.clone();
            let proxy: EventLoopProxy<Ev> = proxy.clone();
            std::thread::spawn(move || {
                let rt = match tokio::runtime::Builder::new_multi_thread().enable_all().build() {
                    Ok(rt) => rt,
                    Err(e) => {
                        let _ = tx.send(Err(e.to_string()));
                        return;
                    }
                };
                rt.block_on(async move {
                    let listener = match tokio::net::TcpListener::bind("127.0.0.1:0").await {
                        Ok(l) => l,
                        Err(e) => {
                            let _ = tx.send(Err(e.to_string()));
                            return;
                        }
                    };
                    let port = listener.local_addr().map(|a| a.port()).unwrap_or(0);
                    let file = registry::HubFile { port, token, pid: std::process::id() };
                    if let Err(e) = registry::write_hub_file(&file) {
                        let _ = tx.send(Err(format!("cannot write hub file: {e}")));
                        return;
                    }
                    let _ = tx.send(Ok(port));

                    // Watcher: raise the pop-up when a new pending id shows up.
                    let watch_hub = hub.clone();
                    tokio::spawn(async move {
                        let mut seen: HashSet<(u32, u64)> = HashSet::new();
                        let mut was_empty = true;
                        loop {
                            tokio::time::sleep(Duration::from_secs(1)).await;
                            let pending = watch_hub.pending().await;
                            if pending.is_empty() {
                                seen.clear();
                                if !was_empty {
                                    let _ = proxy.send_event(Ev::Cleared);
                                }
                                was_empty = true;
                                continue;
                            }
                            was_empty = false;
                            let mut fresh = false;
                            for it in &pending {
                                if seen.insert((it.pid, it.id)) {
                                    fresh = true;
                                }
                            }
                            if fresh {
                                let _ = proxy.send_event(Ev::Popup);
                            }
                        }
                    });

                    if let Err(e) = hub::serve(hub, listener).await {
                        eprintln!("hub stopped: {e}");
                    }
                });
            });
        }

        let port = match rx.recv() {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => {
                eprintln!("agentleash-app: {e}");
                registry::remove_hub_file();
                return;
            }
            Err(_) => {
                registry::remove_hub_file();
                return;
            }
        };
        let origin = format!("http://127.0.0.1:{port}");
        let url = format!("{origin}/?token={token}");

        // Window.
        let icon = load_icon();
        let mut wb = WindowBuilder::new()
            .with_title("AgentLeash")
            .with_inner_size(tao::dpi::LogicalSize::new(1000.0, 720.0))
            .with_min_inner_size(tao::dpi::LogicalSize::new(640.0, 480.0))
            .with_visible(!minimized);
        if let Some((rgba, w, h)) = &icon {
            if let Ok(i) = Icon::from_rgba(rgba.clone(), *w, *h) {
                wb = wb.with_window_icon(Some(i));
            }
        }
        let window = match wb.build(&event_loop) {
            Ok(w) => w,
            Err(e) => {
                eprintln!("agentleash-app: cannot create window: {e}");
                registry::remove_hub_file();
                return;
            }
        };

        // WebView. WebView2 profile lives in our data folder (the exe folder may be read-only).
        let web_dir = registry::data_dir().join("webview");
        let _ = std::fs::create_dir_all(&web_dir);
        let mut ctx = WebContext::new(Some(web_dir));
        let nav_origin = origin.clone();
        let webview = WebViewBuilder::new_with_web_context(&mut ctx)
            .with_url(&url)
            .with_devtools(false)
            .with_navigation_handler(move |u| u == nav_origin || u.starts_with(&format!("{nav_origin}/")))
            .with_new_window_req_handler(|_, _| NewWindowResponse::Deny)
            .build(&window);
        let webview = match webview {
            Ok(w) => Some(w),
            Err(e) => {
                // Most likely the WebView2 runtime is missing: fall back to the default browser.
                eprintln!("agentleash-app: WebView2 unavailable ({e}); using the default browser");
                window.set_visible(false);
                if !minimized {
                    open_in_browser(&url);
                }
                None
            }
        };

        // Tray.
        let menu = Menu::new();
        let open_item = MenuItem::new("Open AgentLeash", true, None);
        let quit_item = MenuItem::new("Quit", true, None);
        let _ = menu.append(&open_item);
        let _ = menu.append(&quit_item);
        let open_id = open_item.id().clone();
        let quit_id = quit_item.id().clone();
        {
            let p = Mutex::new(proxy.clone());
            MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |e: MenuEvent| {
                if let Ok(p) = p.lock() {
                    let _ = p.send_event(Ev::Menu(e.id));
                }
            })));
            let p = Mutex::new(proxy.clone());
            TrayIconEvent::set_event_handler(Some(move |e: TrayIconEvent| {
                if let TrayIconEvent::DoubleClick { .. } = e {
                    if let Ok(p) = p.lock() {
                        let _ = p.send_event(Ev::TrayClick);
                    }
                }
            }));
        }
        let mut tb = TrayIconBuilder::new()
            .with_menu(Box::new(menu))
            .with_menu_on_left_click(false)
            .with_tooltip("AgentLeash");
        if let Some((rgba, w, h)) = &icon {
            if let Ok(i) = tray_icon::Icon::from_rgba(rgba.clone(), *w, *h) {
                tb = tb.with_icon(i);
            }
        }
        let tray = tb.build();
        if let Err(e) = &tray {
            eprintln!("agentleash-app: tray icon failed: {e}");
        }

        let has_webview = webview.is_some();
        let show = move |window: &tao::window::Window, popup: bool| {
            if !has_webview {
                open_in_browser(&url);
                return;
            }
            window.set_visible(true);
            window.set_minimized(false);
            if popup {
                window.set_always_on_top(true);
            }
            window.set_focus();
        };

        event_loop.run(move |event, _, flow| {
            *flow = ControlFlow::Wait;
            let _keep = (&tray, &webview, &ctx);
            match event {
                Event::UserEvent(Ev::Show) | Event::UserEvent(Ev::TrayClick) => show(&window, false),
                Event::UserEvent(Ev::Popup) => show(&window, true),
                Event::UserEvent(Ev::Cleared) => window.set_always_on_top(false),
                Event::UserEvent(Ev::Menu(id)) => {
                    if id == open_id {
                        show(&window, false);
                    } else if id == quit_id {
                        *flow = ControlFlow::Exit;
                    }
                }
                Event::WindowEvent { event: WindowEvent::CloseRequested, .. } => {
                    window.set_always_on_top(false);
                    window.set_visible(false);
                }
                Event::LoopDestroyed => registry::remove_hub_file(),
                _ => {}
            }
        });
    }
}
