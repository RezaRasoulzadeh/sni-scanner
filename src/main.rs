// filename: src/main.rs
use std::env;
use std::fs;
use std::io;
use std::net::ToSocketAddrs;
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use crossterm::event::{self, Event, KeyCode};
use crossterm::execute;
use crossterm::terminal::{disable_raw_mode, enable_raw_mode, EnterAlternateScreen, LeaveAlternateScreen};
use ratatui::backend::CrosstermBackend;
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Cell, Paragraph, Row, Table, TableState};
use ratatui::Terminal;

#[derive(Clone)]
struct SniResult {
    tls13: bool,
    x25519: Option<bool>,
    tcp_connect_ms: Option<u32>,
    tls_handshake_ms: Option<u32>,
    ttfb_ms: Option<u32>,
    http_code: String,
}

#[derive(Clone)]
enum RowState {
    Pending,
    Testing,
    Done(SniResult),
}

fn read_candidates(path: &str) -> Vec<String> {
    let content = fs::read_to_string(path).unwrap_or_else(|e| panic!("failed to read {}: {}", path, e));
    content
        .lines()
        .map(|l| l.trim().to_string())
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect()
}

fn resolve_ip(domain: &str) -> Option<String> {
    let target = format!("{}:443", domain);
    target.to_socket_addrs().ok().and_then(|mut a| a.next()).map(|a| a.ip().to_string())
}

const PROXY_ENV_VARS: [&str; 8] = [
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "no_proxy",
];

fn check_tls(domain: &str) -> (bool, Option<bool>) {
    let mut cmd = Command::new("timeout");
    cmd.args(["5", "openssl", "s_client", "-connect"])
        .arg(format!("{}:443", domain))
        .args(["-servername", domain, "-tls1_3"]);
    for var in PROXY_ENV_VARS {
        cmd.env_remove(var);
    }
    let output = cmd.output();

    let stdout = match output {
        Ok(o) => String::from_utf8_lossy(&o.stdout).to_string(),
        Err(_) => return (false, None),
    };

    let tls13 = stdout.contains("TLSv1.3");
    let x25519 = if tls13 {
        Some(stdout.to_lowercase().contains("x25519"))
    } else {
        None
    };

    (tls13, x25519)
}

fn check_timing(domain: &str, ip: &str) -> Option<(u32, u32, u32, String)> {
    let resolve_arg = format!("{}:443:{}", domain, ip);
    let url = format!("https://{}/", domain);

    let mut cmd = Command::new("curl");
    cmd.args(["-o", "/dev/null", "-s", "-w"])
        .arg("%{time_connect}*%{time_appconnect}*%{time_starttransfer}*%{http_code}")
        .args(["--resolve", &resolve_arg, "--max-time", "8", "--noproxy", "*"])
        .arg(&url);
    for var in PROXY_ENV_VARS {
        cmd.env_remove(var);
    }
    let output = cmd.output().ok()?;

    let stdout = String::from_utf8_lossy(&output.stdout);
    let parts: Vec<&str> = stdout.trim().split('*').collect();
    if parts.len() != 4 {
        return None;
    }

    let tcp_connect: f64 = parts[0].parse().ok()?;
    let tls_handshake: f64 = parts[1].parse().ok()?;
    let ttfb: f64 = parts[2].parse().ok()?;
    let http_code = parts[3].to_string();

    Some((
        (tcp_connect * 1000.0).round() as u32,
        (tls_handshake * 1000.0).round() as u32,
        (ttfb * 1000.0).round() as u32,
        http_code,
    ))
}

fn test_domain(domain: &str) -> SniResult {
    let (tls13, x25519) = check_tls(domain);

    let ip = match resolve_ip(domain) {
        Some(ip) => ip,
        None => {
            return SniResult {
                tls13,
                x25519,
                tcp_connect_ms: None,
                tls_handshake_ms: None,
                ttfb_ms: None,
                http_code: "dns_fail".to_string(),
            };
        }
    };

    match check_timing(domain, &ip) {
        Some((tcp, tls, ttfb, code)) => SniResult {
            tls13,
            x25519,
            tcp_connect_ms: Some(tcp),
            tls_handshake_ms: Some(tls),
            ttfb_ms: Some(ttfb),
            http_code: code,
        },
        None => SniResult {
            tls13,
            x25519,
            tcp_connect_ms: None,
            tls_handshake_ms: None,
            ttfb_ms: None,
            http_code: "timeout".to_string(),
        },
    }
}

enum Msg {
    Progress(usize, SniResult),
    Finished,
}

struct App {
    domains: Vec<String>,
    states: Vec<RowState>,
    finished: bool,
    sorted: bool,
    spinner_frame: usize,
    started_at: Instant,
    table_state: TableState,
}

const SPINNER: [&str; 4] = ["|", "/", "-", "\\"];

impl App {
    fn new(domains: Vec<String>) -> Self {
        let states = vec![RowState::Pending; 0];
        let mut table_state = TableState::default();
        table_state.select(Some(0));
        let mut app = App {
            domains,
            states,
            finished: false,
            sorted: false,
            spinner_frame: 0,
            started_at: Instant::now(),
            table_state,
        };
        app.states = app.domains.iter().map(|_| RowState::Pending).collect();
        app
    }

    fn select_delta(&mut self, delta: isize) {
        let len = self.domains.len();
        if len == 0 {
            return;
        }
        let current = self.table_state.selected().unwrap_or(0) as isize;
        let next = (current + delta).clamp(0, len as isize - 1);
        self.table_state.select(Some(next as usize));
    }

    fn select_first(&mut self) {
        if !self.domains.is_empty() {
            self.table_state.select(Some(0));
        }
    }

    fn select_last(&mut self) {
        if !self.domains.is_empty() {
            self.table_state.select(Some(self.domains.len() - 1));
        }
    }

    fn apply_sort(&mut self) {
        let mut indexed: Vec<(usize, &RowState)> = self.states.iter().enumerate().collect();
        indexed.sort_by_key(|(_, s)| match s {
            RowState::Done(r) => (
                if r.tls13 { 0 } else { 1 },
                r.tls_handshake_ms.unwrap_or(u32::MAX),
            ),
            RowState::Testing => (2, u32::MAX),
            RowState::Pending => (3, u32::MAX),
        });
        let order: Vec<usize> = indexed.into_iter().map(|(i, _)| i).collect();
        let new_domains: Vec<String> = order.iter().map(|&i| self.domains[i].clone()).collect();
        let new_states: Vec<RowState> = order.iter().map(|&i| self.states[i].clone()).collect();
        self.domains = new_domains;
        self.states = new_states;
        self.sorted = true;
        self.table_state.select(Some(0));
    }
}

fn ms_cell(v: Option<u32>) -> String {
    match v {
        Some(v) => format!("{}", v),
        None => "-".to_string(),
    }
}

fn bool_cell(v: bool) -> (String, Color) {
    if v {
        ("yes".to_string(), Color::Green)
    } else {
        ("no".to_string(), Color::Red)
    }
}

fn opt_bool_cell(v: Option<bool>) -> (String, Color) {
    match v {
        Some(true) => ("yes".to_string(), Color::Green),
        Some(false) => ("no".to_string(), Color::Red),
        None => ("-".to_string(), Color::DarkGray),
    }
}

fn draw(f: &mut ratatui::Frame, app: &mut App) {
    let size = f.area();
    let chunks = Layout::default()
        .constraints([Constraint::Length(3), Constraint::Min(3), Constraint::Length(1)])
        .split(size);

    draw_header(f, chunks[0], &*app);
    draw_table(f, chunks[1], app);
    draw_footer(f, chunks[2], &*app);
}

fn draw_header(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let done = app
        .states
        .iter()
        .filter(|s| matches!(s, RowState::Done(_)))
        .count();
    let title = format!(
        " Reality SNI Tester — {}/{} tested — elapsed {:.0}s ",
        done,
        app.domains.len(),
        app.started_at.elapsed().as_secs_f32()
    );
    let block = Block::default().borders(Borders::ALL).title(title);
    f.render_widget(block, area);
}

fn draw_table(f: &mut ratatui::Frame, area: Rect, app: &mut App) {
    let header = Row::new(vec![
        Cell::from("status"),
        Cell::from("domain"),
        Cell::from("tls1.3"),
        Cell::from("x25519"),
        Cell::from("tcp ms"),
        Cell::from("tls ms"),
        Cell::from("ttfb ms"),
        Cell::from("http"),
    ])
    .style(Style::default().add_modifier(Modifier::BOLD));

    let spinner = SPINNER[app.spinner_frame % SPINNER.len()];

    let rows: Vec<Row> = app
        .domains
        .iter()
        .zip(app.states.iter())
        .map(|(domain, state)| match state {
            RowState::Pending => Row::new(vec![
                Cell::from(Span::styled(" . ", Style::default().fg(Color::DarkGray))),
                Cell::from(domain.clone()),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
            ])
            .style(Style::default().fg(Color::DarkGray)),
            RowState::Testing => Row::new(vec![
                Cell::from(Span::styled(format!(" {} ", spinner), Style::default().fg(Color::Yellow))),
                Cell::from(domain.clone()),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
                Cell::from("-"),
            ]),
            RowState::Done(r) => {
                let (tls13_s, tls13_c) = bool_cell(r.tls13);
                let (x25519_s, x25519_c) = opt_bool_cell(r.x25519);
                Row::new(vec![
                    Cell::from(Span::styled(" ✓ ", Style::default().fg(Color::Green))),
                    Cell::from(domain.clone()),
                    Cell::from(Span::styled(tls13_s, Style::default().fg(tls13_c))),
                    Cell::from(Span::styled(x25519_s, Style::default().fg(x25519_c))),
                    Cell::from(ms_cell(r.tcp_connect_ms)),
                    Cell::from(ms_cell(r.tls_handshake_ms)),
                    Cell::from(ms_cell(r.ttfb_ms)),
                    Cell::from(r.http_code.clone()),
                ])
            }
        })
        .collect();

    let widths = [
        Constraint::Length(5),
        Constraint::Min(24),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(8),
        Constraint::Length(9),
        Constraint::Length(6),
    ];

    let selected = app.table_state.selected().unwrap_or(0);
    let title = format!(" candidates ({}/{}) ", selected + 1, app.domains.len());

    let table = Table::new(rows, widths)
        .header(header)
        .block(Block::default().borders(Borders::ALL).title(title))
        .highlight_style(Style::default().bg(Color::DarkGray).add_modifier(Modifier::BOLD))
        .highlight_symbol("> ");

    f.render_stateful_widget(table, area, &mut app.table_state);
}

fn draw_footer(f: &mut ratatui::Frame, area: Rect, app: &App) {
    let text = if app.finished {
        "done — ↑/↓ scroll  PgUp/PgDn jump  Home/End ends  [s] sort  [q] quit"
    } else {
        "testing... ↑/↓ scroll  [q] quit"
    };
    let line = Line::from(Span::styled(text, Style::default().fg(Color::Gray)));
    f.render_widget(Paragraph::new(line), area);
}

fn main() -> io::Result<()> {
    let args: Vec<String> = env::args().collect();
    let input_path = args.get(1).map(|s| s.as_str()).unwrap_or("sni_list.txt");
    let domains = read_candidates(input_path);

    let (tx, rx) = mpsc::channel::<Msg>();
    let worker_domains = domains.clone();
    thread::spawn(move || {
        for (i, domain) in worker_domains.iter().enumerate() {
            let result = test_domain(domain);
            let _ = tx.send(Msg::Progress(i, result));
        }
        let _ = tx.send(Msg::Finished);
    });

    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(domains);
    for i in 0..app.states.len() {
        if i == 0 {
            app.states[i] = RowState::Testing;
        }
    }

    let tick_rate = Duration::from_millis(120);
    let mut last_tick = Instant::now();

    loop {
        while let Ok(msg) = rx.try_recv() {
            match msg {
                Msg::Progress(i, result) => {
                    app.states[i] = RowState::Done(result);
                    if i + 1 < app.states.len() {
                        app.states[i + 1] = RowState::Testing;
                    }
                }
                Msg::Finished => {
                    app.finished = true;
                }
            }
        }

        terminal.draw(|f| draw(f, &mut app))?;

        let timeout = tick_rate.saturating_sub(last_tick.elapsed());
        if event::poll(timeout)? {
            if let Event::Key(key) = event::read()? {
                match key.code {
                    KeyCode::Char('q') | KeyCode::Esc => break,
                    KeyCode::Char('s') => {
                        if app.finished && !app.sorted {
                            app.apply_sort();
                        }
                    }
                    KeyCode::Down | KeyCode::Char('j') => app.select_delta(1),
                    KeyCode::Up | KeyCode::Char('k') => app.select_delta(-1),
                    KeyCode::PageDown => app.select_delta(10),
                    KeyCode::PageUp => app.select_delta(-10),
                    KeyCode::Home => app.select_first(),
                    KeyCode::End => app.select_last(),
                    _ => {}
                }
            }
        }

        if last_tick.elapsed() >= tick_rate {
            app.spinner_frame = app.spinner_frame.wrapping_add(1);
            last_tick = Instant::now();
        }
    }

    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    Ok(())
}