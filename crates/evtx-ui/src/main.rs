use evtx_core::analysis::query_events;
use evtx_core::model::{EventRecord, PresetFilter, Severity, SigmaHit};
use evtx_core::reader::load_evtx_file;
use evtx_core::sigma::{load_sigma_rules_dir, run_sigma_rules};
use gpui::{
    actions, div, prelude::*, px, rgb, size, App, Bounds, Context, KeyBinding, PathPromptOptions,
    SharedString, TitlebarOptions, Window, WindowBounds, WindowOptions,
};
use std::path::PathBuf;

actions!(
    evtxlens,
    [NextRow, PrevRow, PageDown, PageUp, OpenFile, Quit]
);

const PRESETS: &[PresetFilter] = &[
    PresetFilter::All,
    PresetFilter::HighSeverity,
    PresetFilter::SysmonCore,
    PresetFilter::Logons,
    PresetFilter::ProcessCreation,
    PresetFilter::Persistence,
];
const CHROME_HEIGHT: f32 = 46.0 + 145.0; // top bar + inspector
const ROW_HEIGHT_BUDGET: f32 = 34.0;

struct EvtxLensApp {
    file_path: PathBuf,
    rules_dir: PathBuf,
    events: Vec<EventRecord>,
    sigma_hits: Vec<SigmaHit>,
    parse_ms: u64,
    is_loading: bool,
    error: Option<String>,
    preset: PresetFilter,
    selected: usize,
    scroll_offset: usize,
}

impl EvtxLensApp {
    fn new(file_path: Option<PathBuf>, rules_dir: PathBuf, cx: &mut Context<Self>) -> Self {
        let mut app = Self {
            file_path: file_path.clone().unwrap_or_default(),
            rules_dir,
            events: Vec::new(),
            sigma_hits: Vec::new(),
            parse_ms: 0,
            is_loading: file_path.is_some(),
            error: None,
            preset: PresetFilter::All,
            selected: 0,
            scroll_offset: 0,
        };
        if let Some(path) = file_path {
            app.start_load(path, cx);
        }
        app
    }

    fn start_load(&mut self, path: PathBuf, cx: &mut Context<Self>) {
        self.file_path = path.clone();
        self.events.clear();
        self.sigma_hits.clear();
        self.parse_ms = 0;
        self.selected = 0;
        self.scroll_offset = 0;
        self.is_loading = true;
        self.error = None;
        let rules_dir = self.rules_dir.clone();
        cx.notify();

        cx.spawn(async move |this, cx| {
            let loaded = cx
                .background_executor()
                .spawn(async move {
                    let (evs, ms) = load_evtx_file(&path, None)?;
                    let rules = load_sigma_rules_dir(&rules_dir).unwrap_or_default();
                    let hits = run_sigma_rules(&evs, &rules);
                    anyhow::Ok((evs, hits, ms))
                })
                .await;

            let _ = this.update(cx, |state, cx| {
                state.is_loading = false;
                match loaded {
                    Ok((evs, hits, ms)) => {
                        state.events = evs;
                        state.sigma_hits = hits;
                        state.parse_ms = ms;
                        state.error = None;
                    }
                    Err(e) => state.error = Some(format!("{e:#}")),
                }
                cx.notify();
            });
        })
        .detach();
    }

    fn open_file_dialog(&mut self, cx: &mut Context<Self>) {
        let receiver = cx.prompt_for_paths(PathPromptOptions {
            files: true,
            directories: false,
            multiple: false,
            prompt: Some("Select an EVTX file".into()),
        });
        cx.spawn(async move |this, cx| {
            let result = receiver.await;
            let _ = this.update(cx, |state, cx| {
                if let Ok(Ok(Some(paths))) = result {
                    if let Some(path) = paths.into_iter().next() {
                        state.start_load(path, cx);
                    }
                }
            });
        })
        .detach();
    }

    fn viewport_rows(window: &Window) -> usize {
        let available = (window.viewport_size().height - px(CHROME_HEIGHT)) / px(ROW_HEIGHT_BUDGET);
        (available.floor() as usize).max(1)
    }

    fn sigma_badge(&self, record_id: u64) -> Option<(String, u32)> {
        let rank = |level: &str| match level.to_ascii_uppercase().as_str() {
            "CRITICAL" => 0u8,
            "HIGH" | "ERROR" => 1,
            "MEDIUM" | "WARNING" => 2,
            "LOW" | "INFO" => 3,
            _ => 4,
        };
        let mut count = 0usize;
        let mut worst: Option<(u8, String)> = None;
        for hit in self.sigma_hits.iter().filter(|h| h.record_id == record_id) {
            count += 1;
            let r = rank(&hit.level);
            if worst.as_ref().is_none_or(|(best, _)| r < *best) {
                worst = Some((r, hit.level.to_ascii_uppercase()));
            }
        }
        let (r, level) = worst?;
        let color = match r {
            0 | 1 => 0xf85149,
            2 => 0xd29922,
            3 => 0x58a6ff,
            _ => 0x8b949e,
        };
        let label = if count > 1 {
            format!("SIGMA x{count}")
        } else {
            format!("SIGMA {level}")
        };
        Some((label, color))
    }

    fn sev_color(level: Severity) -> u32 {
        match level {
            Severity::Critical => 0xf85149,
            Severity::Error => 0xff7b72,
            Severity::Warning => 0xd29922,
            Severity::Info => 0x58a6ff,
            Severity::Verbose => 0x8b949e,
        }
    }
}

impl Render for EvtxLensApp {
    fn render(&mut self, window: &mut Window, cx: &mut Context<Self>) -> impl IntoElement {
        let viewport_rows = Self::viewport_rows(window);
        let filtered = query_events(&self.events, self.preset, None, None, true);
        let total_filtered = filtered.len();
        if total_filtered == 0 {
            self.selected = 0;
            self.scroll_offset = 0;
        } else {
            self.selected = self.selected.min(total_filtered - 1);
            if self.selected < self.scroll_offset {
                self.scroll_offset = self.selected;
            } else if self.selected >= self.scroll_offset + viewport_rows {
                self.scroll_offset = self.selected + 1 - viewport_rows;
            }
        }

        let current_ev = filtered.get(self.selected).copied().cloned();
        let no_file = self.file_path.as_os_str().is_empty();

        let sidebar = div()
            .w(px(230.0))
            .flex_shrink_0()
            .h_full()
            .bg(rgb(0x161b22))
            .border_r_1()
            .border_color(rgb(0x30363d))
            .flex()
            .flex_col()
            .p_3()
            .gap_2()
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(0x8b949e))
                    .child("DFIR PRESETS"),
            )
            .children(PRESETS.iter().enumerate().map(|(i, &p)| {
                let active = p == self.preset;
                div()
                    .id(("preset", i))
                    .px_2()
                    .py_1()
                    .rounded_md()
                    .bg(if active { rgb(0x1f6feb) } else { rgb(0x161b22) })
                    .text_sm()
                    .text_color(rgb(0xe6edf3))
                    .cursor_pointer()
                    .on_click(cx.listener(move |this, _, _, cx| {
                        this.preset = p;
                        this.selected = 0;
                        this.scroll_offset = 0;
                        cx.notify();
                    }))
                    .child(p.label())
            }))
            .child(
                div()
                    .mt_4()
                    .p_2()
                    .rounded_md()
                    .bg(rgb(0x0d1117))
                    .text_xs()
                    .text_color(rgb(if self.sigma_hits.is_empty() {
                        0x3fb950
                    } else {
                        0xf85149
                    }))
                    .child(format!("Sigma Hits: {}", self.sigma_hits.len())),
            )
            .child(
                div()
                    .text_xs()
                    .text_color(rgb(0x8b949e))
                    .child("Ctrl+O opens another .evtx file. Evidence is read-only."),
            );

        let title_text = if no_file {
            "evtxlens — open an .evtx file".to_string()
        } else {
            format!("evtxlens — {}", self.file_path.display())
        };

        let top_bar = div()
            .h(px(46.0))
            .flex_shrink_0()
            .px_4()
            .border_b_1()
            .border_color(rgb(0x30363d))
            .flex()
            .items_center()
            .gap_3()
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .truncate()
                    .text_sm()
                    .text_color(rgb(0xe6edf3))
                    .child(title_text),
            )
            .child(
                div()
                    .id("open-file-btn")
                    .flex_shrink_0()
                    .px_3()
                    .py_1()
                    .rounded_md()
                    .bg(rgb(0x21262d))
                    .border_1()
                    .border_color(rgb(0x30363d))
                    .text_xs()
                    .text_color(rgb(0xe6edf3))
                    .cursor_pointer()
                    .on_click(cx.listener(|this, _, _, cx| this.open_file_dialog(cx)))
                    .child("Open .evtx (Ctrl+O)"),
            )
            .child(
                div()
                    .flex_shrink_0()
                    .text_xs()
                    .text_color(rgb(0x8b949e))
                    .child(if self.is_loading {
                        "Parsing EVTX chunks across CPU cores...".to_string()
                    } else if no_file {
                        "No file open".to_string()
                    } else {
                        format!(
                            "{} / {} events | Parsed in {} ms | Up/Down/PgUp/PgDn",
                            total_filtered,
                            self.events.len(),
                            self.parse_ms
                        )
                    }),
            );

        let rows_end = (self.scroll_offset + viewport_rows).min(total_filtered);
        let table_pane = if no_file {
            div()
                .flex_1()
                .min_w(px(0.0))
                .min_h(px(0.0))
                .p_8()
                .flex()
                .flex_col()
                .gap_3()
                .child(
                    div()
                        .text_xl()
                        .text_color(rgb(0xe6edf3))
                        .child("Open a Windows Event Log (.evtx) to begin"),
                )
                .child(
                    div()
                        .max_w(px(640.0))
                        .text_sm()
                        .text_color(rgb(0x8b949e))
                        .child("evtxlens parses .evtx evidence read-only, applies the bundled Sigma rules and builds process trees. Pick a log such as Security.evtx or Sysmon.evtx; nothing leaves your machine."),
                )
                .child(
                    div()
                        .id("open-file-welcome-btn")
                        .w(px(180.0))
                        .px_4()
                        .py_2()
                        .rounded_md()
                        .bg(rgb(0x238636))
                        .text_sm()
                        .text_color(rgb(0xffffff))
                        .cursor_pointer()
                        .on_click(cx.listener(|this, _, _, cx| this.open_file_dialog(cx)))
                        .child("Open .evtx file..."),
                )
        } else if let Some(err) = &self.error {
            div()
                .flex_1()
                .min_w(px(0.0))
                .flex()
                .flex_col()
                .p_4()
                .gap_3()
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0xf85149))
                        .child(SharedString::from(err.clone())),
                )
                .child(
                    div()
                        .text_sm()
                        .text_color(rgb(0x8b949e))
                        .child("That file could not be read as an EVTX log. Choose another .evtx file with Ctrl+O or the button above."),
                )
        } else {
            div()
                .flex_1()
                .min_w(px(0.0))
                .min_h(px(0.0))
                .overflow_hidden()
                .flex()
                .flex_col()
                .p_2()
                .gap_1()
                .children((self.scroll_offset..rows_end).map(|idx| {
                    let ev = filtered[idx];
                    let is_sel = idx == self.selected;
                    let sigma_badge = self.sigma_badge(ev.record_id);
                    div()
                        .id(("ev-row", idx))
                        .px_2()
                        .py_1()
                        .rounded_sm()
                        .bg(if is_sel { rgb(0x1f6feb) } else { rgb(0x0d1117) })
                        .flex()
                        .gap_3()
                        .text_xs()
                        .cursor_pointer()
                        .on_click(cx.listener(move |this, _, _, cx| {
                            this.selected = idx;
                            cx.notify();
                        }))
                        .child(
                            div()
                                .w(px(64.0))
                                .flex_shrink_0()
                                .text_color(rgb(Self::sev_color(ev.level)))
                                .child(ev.level.as_str()),
                        )
                        .child(
                            div()
                                .w(px(54.0))
                                .flex_shrink_0()
                                .text_color(rgb(0x79c0ff))
                                .child(format!("ID:{}", ev.event_id)),
                        )
                        .child(
                            div()
                                .w(px(96.0))
                                .flex_shrink_0()
                                .flex()
                                .items_center()
                                .children(sigma_badge.map(|(label, color)| {
                                    div()
                                        .px_1()
                                        .rounded_sm()
                                        .bg(rgb(color))
                                        .text_color(rgb(0x0d1117))
                                        .child(label)
                                })),
                        )
                        .child(
                            div()
                                .w(px(160.0))
                                .flex_shrink_0()
                                .text_color(rgb(0x8b949e))
                                .child(ev.timestamp.chars().take(19).collect::<String>()),
                        )
                        .child(
                            div()
                                .flex_1()
                                .min_w(px(0.0))
                                .truncate()
                                .text_color(rgb(0xe6edf3))
                                .child(ev.summary.clone()),
                        )
                }))
        };

        let inspector = if let Some(ev) = current_ev {
            let fields_text = ev
                .event_data
                .iter()
                .take(10)
                .map(|(k, v)| format!("{k}: {v}"))
                .collect::<Vec<_>>()
                .join("  |  ");
            div()
                .h(px(145.0))
                .flex_shrink_0()
                .min_w(px(0.0))
                .p_3()
                .border_t_1()
                .border_color(rgb(0x30363d))
                .bg(rgb(0x161b22))
                .flex()
                .flex_col()
                .gap_1()
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(rgb(0x79c0ff))
                        .child(format!(
                            "Record #{} | EventID {} | {} | Host: {} | User: {}",
                            ev.record_id, ev.event_id, ev.provider, ev.computer, ev.user
                        )),
                )
                .child(
                    div()
                        .truncate()
                        .text_xs()
                        .text_color(rgb(0xc9d1d9))
                        .child(fields_text),
                )
        } else {
            div()
                .h(px(60.0))
                .p_3()
                .border_t_1()
                .border_color(rgb(0x30363d))
                .text_xs()
                .text_color(rgb(0x8b949e))
                .child(if no_file {
                    "Open a file to inspect its events."
                } else {
                    "No matching events."
                })
        };

        div()
            .size_full()
            .bg(rgb(0x0d1117))
            .flex()
            .on_action(cx.listener(|this, _: &NextRow, _, cx| {
                this.selected += 1;
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &PrevRow, _, cx| {
                this.selected = this.selected.saturating_sub(1);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &PageDown, window, cx| {
                this.selected += Self::viewport_rows(window);
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &PageUp, window, cx| {
                this.selected = this.selected.saturating_sub(Self::viewport_rows(window));
                cx.notify();
            }))
            .on_action(cx.listener(|this, _: &OpenFile, _, cx| this.open_file_dialog(cx)))
            .on_action(|_: &Quit, _, cx| cx.quit())
            .child(sidebar)
            .child(
                div()
                    .flex_1()
                    .min_w(px(0.0))
                    .min_h(px(0.0))
                    .overflow_hidden()
                    .flex()
                    .flex_col()
                    .child(top_bar)
                    .child(table_pane)
                    .child(inspector),
            )
    }
}

fn resolve_file_arg() -> Option<PathBuf> {
    if let Some(arg) = std::env::args().nth(1) {
        return Some(PathBuf::from(arg));
    }
    let cwd_candidate = PathBuf::from("Security.evtx");
    if cwd_candidate.is_file() {
        return Some(cwd_candidate);
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("Security.evtx");
            if candidate.is_file() {
                return Some(candidate);
            }
        }
    }
    None
}

fn resolve_rules_dir() -> PathBuf {
    if let Some(arg) = std::env::args().nth(2) {
        return PathBuf::from(arg);
    }
    let cwd_rules = PathBuf::from("rules");
    if cwd_rules.is_dir() {
        return cwd_rules;
    }
    if let Ok(exe) = std::env::current_exe() {
        if let Some(dir) = exe.parent() {
            let candidate = dir.join("rules");
            if candidate.is_dir() {
                return candidate;
            }
        }
    }
    cwd_rules
}

fn main() {
    let file_path = resolve_file_arg();
    let rules_dir = resolve_rules_dir();

    gpui_platform::application().run(move |cx: &mut App| {
        cx.bind_keys([
            KeyBinding::new("down", NextRow, None),
            KeyBinding::new("up", PrevRow, None),
            KeyBinding::new("pagedown", PageDown, None),
            KeyBinding::new("pageup", PageUp, None),
            KeyBinding::new("cmd-o", OpenFile, None),
            KeyBinding::new("ctrl-o", OpenFile, None),
            KeyBinding::new("cmd-q", Quit, None),
            KeyBinding::new("ctrl-q", Quit, None),
        ]);
        let bounds = Bounds::centered(None, size(px(1240.0), px(780.0)), cx);
        cx.open_window(
            WindowOptions {
                window_bounds: Some(WindowBounds::Windowed(bounds)),
                titlebar: Some(TitlebarOptions {
                    title: Some("evtxlens".into()),
                    ..Default::default()
                }),
                app_id: Some("evtxlens".to_string()),
                ..Default::default()
            },
            move |_, cx| cx.new(|cx| EvtxLensApp::new(file_path.clone(), rules_dir.clone(), cx)),
        )
        .detach_and_log_err(cx);
        cx.activate(true);
    });
}
