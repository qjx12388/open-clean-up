//! Pure `ratatui` rendering for all 5 tabbed views, confirmation modal, and help overlay.

use crate::format::{
    display_path, footprint_kind_label, format_bytes, format_unix_age, tier_badge, truncate_middle,
};
use crate::tui::state::{
    AppState, AppsSubView, ConfirmModal, DupRow, LargeDupesSubView, SmartRow, Tab,
};
use ocu_safety::{DeleteMode, SafetyTier};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Tabs, Wrap,
};

const ACCENT: Color = Color::Cyan;
const BG_SELECT: Color = Color::Rgb(36, 52, 71);
const COLOR_SAFE: Color = Color::Green;
const COLOR_MOD: Color = Color::Yellow;
const COLOR_RISKY: Color = Color::Red;
const COLOR_INFO: Color = Color::Cyan;
const COLOR_MUTED: Color = Color::DarkGray;

pub fn draw(frame: &mut Frame<'_>, state: &AppState) {
    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(3), // Tab bar
            Constraint::Min(8),    // Main content
            Constraint::Length(2), // Status & progress
            Constraint::Length(1), // Keybinding footer
        ])
        .split(frame.area());

    render_tabs(frame, chunks[0], state);

    match state.tab {
        Tab::SmartCleanup => render_smart_cleanup(frame, chunks[1], state),
        Tab::AppsOrphans => render_apps_orphans(frame, chunks[1], state),
        Tab::DiskAnalyzer => render_disk_analyzer(frame, chunks[1], state),
        Tab::LargeDupes => render_large_dupes(frame, chunks[1], state),
        Tab::AuditRestore => render_audit_restore(frame, chunks[1], state),
    }

    render_status_bar(frame, chunks[2], state);
    render_footer(frame, chunks[3], state);

    if state.show_help {
        render_help_overlay(frame, frame.area());
    }
    if let Some(modal) = &state.modal {
        render_confirm_modal(frame, frame.area(), modal);
    }
}

fn render_tabs(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let titles: Vec<Line<'_>> = Tab::ALL
        .iter()
        .map(|t| {
            let style = if *t == state.tab {
                Style::default().fg(Color::Black).bg(ACCENT).add_modifier(Modifier::BOLD)
            } else {
                Style::default().fg(Color::White)
            };
            Line::from(Span::styled(format!(" {} ", t.title()), style))
        })
        .collect();

    let mode_span = match state.delete_mode {
        DeleteMode::Trash => Span::styled(" [TRASH] ", Style::default().fg(COLOR_SAFE).add_modifier(Modifier::BOLD)),
        DeleteMode::Permanent => Span::styled(" [PERMANENT] ", Style::default().fg(COLOR_RISKY).add_modifier(Modifier::BOLD)),
    };

    let tabs = Tabs::new(titles)
        .select(state.tab.index())
        .divider(Span::styled("│", Style::default().fg(COLOR_MUTED)))
        .block(
            Block::default()
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .title(Line::from(vec![
                    Span::styled(" open-clean-up ", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD)),
                    mode_span,
                ])),
        );
    frame.render_widget(tabs, area);
}

fn tier_style(tier: SafetyTier) -> Style {
    match tier {
        SafetyTier::Safe => Style::default().fg(COLOR_SAFE).add_modifier(Modifier::BOLD),
        SafetyTier::Moderate => Style::default().fg(COLOR_MOD).add_modifier(Modifier::BOLD),
        SafetyTier::Risky => Style::default().fg(COLOR_RISKY).add_modifier(Modifier::BOLD),
        SafetyTier::Manual => Style::default().fg(COLOR_INFO),
        SafetyTier::Blocked => Style::default().fg(COLOR_MUTED),
    }
}

fn render_smart_cleanup(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(56), Constraint::Percentage(44)])
        .split(area);

    let Some(report) = &state.smart_report else {
        let msg = if state.busy {
            "Scanning macOS caches, logs, developer artifacts, browser caches, and Trash…"
        } else {
            "No scan results yet. Press 's' to run a read-only Smart Cleanup scan."
        };
        let p = Paragraph::new(msg)
            .alignment(Alignment::Center)
            .block(styled_block("Smart Cleanup Candidates"));
        frame.render_widget(p, cols[0]);
        let inspector = Paragraph::new("Select an item after scanning to inspect exact paths, APFS allocated bytes, and safety warnings.")
            .wrap(Wrap { trim: true })
            .block(styled_block("Inspector"));
        frame.render_widget(inspector, cols[1]);
        return;
    };

    let selected_bytes: u64 = state
        .smart_selected
        .iter()
        .filter_map(|&idx| report.candidates.get(idx))
        .fold(0u64, |acc, c| acc.saturating_add(c.alloc_bytes));

    let items: Vec<ListItem<'_>> = state
        .smart_rows
        .iter()
        .map(|row| match *row {
            SmartRow::Candidate(idx) => {
                let c = &report.candidates[idx];
                let check = if state.smart_selected.contains(&idx) { "[x]" } else { "[ ]" };
                let badge = format!("{:<5}", tier_badge(c.tier));
                let perm = if c.permanent_only { "!" } else { " " };
                let line = Line::from(vec![
                    Span::raw(format!("{check} ")),
                    Span::styled(badge, tier_style(c.tier)),
                    Span::styled(perm, Style::default().fg(COLOR_MOD)),
                    Span::raw(format!(" {:>9}  {}", format_bytes(c.alloc_bytes), c.rule_id)),
                ]);
                ListItem::new(line)
            }
            SmartRow::Manual(idx) => {
                let m = &report.manual_items[idx];
                let line = Line::from(vec![
                    Span::styled("  - ", Style::default().fg(COLOR_MUTED)),
                    Span::styled("INFO ", tier_style(SafetyTier::Manual)),
                    Span::raw(format!("  {:>9}  {}", format_bytes(m.alloc_bytes), m.rule_id)),
                ]);
                ListItem::new(line)
            }
        })
        .collect();

    let title = format!(
        "Candidates ({} selected, {})",
        state.smart_selected.len(),
        format_bytes(selected_bytes)
    );
    let list = List::new(items)
        .block(styled_block(&title))
        .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
    let mut ls = ListState::default();
    if !state.smart_rows.is_empty() {
        ls.select(Some(state.smart_cursor.min(state.smart_rows.len() - 1)));
    }
    frame.render_stateful_widget(list, cols[0], &mut ls);

    // Right inspector pane
    let mut lines: Vec<Line<'_>> = Vec::new();
    if let Some(c) = state.current_smart_candidate() {
        lines.push(Line::from(vec![
            Span::styled(format!("[{}] ", tier_badge(c.tier)), tier_style(c.tier)),
            Span::styled(&c.rule_name, Style::default().add_modifier(Modifier::BOLD)),
        ]));
        lines.push(Line::from(format!("Rule ID:    {}", c.rule_id)));
        lines.push(Line::from(format!("Category:   {}", c.category)));
        lines.push(Line::from(format!(
            "Path:       {}",
            display_path(&c.path, Some(&state.home))
        )));
        lines.push(Line::from(format!(
            "APFS Alloc: {}  (Logical: {}, Files: {})",
            format_bytes(c.alloc_bytes),
            format_bytes(c.logical_bytes),
            c.file_count
        )));
        if c.permanent_only {
            lines.push(Line::from(Span::styled(
                "Note: permanent-only rule (press 'm' to toggle PERMANENT mode before selecting).",
                Style::default().fg(COLOR_MOD),
            )));
        }
        if let Some(w) = &c.running_app_warning {
            lines.push(Line::from(Span::styled(
                format!("WARNING: Running app detected: {w}"),
                Style::default().fg(COLOR_RISKY),
            )));
        }
        if c.fda_required {
            lines.push(Line::from(Span::styled(
                "Note: May require Full Disk Access for complete scan.",
                Style::default().fg(COLOR_INFO),
            )));
        }
        if let Some(hint) = &c.manual_hint {
            lines.push(Line::from(format!("Hint:       {hint}")));
        }
    } else if let Some(m) = state.current_smart_manual() {
        lines.push(Line::from(vec![
            Span::styled("[INFO] ", tier_style(SafetyTier::Manual)),
            Span::styled(&m.rule_name, Style::default().add_modifier(Modifier::BOLD)),
        ]));
        lines.push(Line::from(format!(
            "Path:       {}",
            display_path(&m.path, Some(&state.home))
        )));
        lines.push(Line::from(format!(
            "APFS Alloc: {}  (Logical: {}, Files: {})",
            format_bytes(m.alloc_bytes),
            format_bytes(m.logical_bytes),
            m.file_count
        )));
        lines.push(Line::from(""));
        lines.push(Line::from(m.description.clone()));
        if let Some(hint) = &m.command_hint {
            lines.push(Line::from(Span::styled(
                format!("Suggested command: {hint}"),
                Style::default().fg(COLOR_INFO),
            )));
        }
    } else {
        lines.push(Line::from("No cleanable candidates found."));
    }

    if !report.local_snapshots.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!(
                "Snapshot Warning: {} local APFS snapshot(s) active; deleted space may stay Purgeable.",
                report.local_snapshots.len()
            ),
            Style::default().fg(COLOR_MOD),
        )));
    }
    if !report.skipped_running.is_empty() {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            format!("Skipped Running ({}):", report.skipped_running.len()),
            Style::default().fg(COLOR_MUTED),
        )));
        for sr in report.skipped_running.iter().take(6) {
            lines.push(Line::from(format!("  - {} ({})", sr.rule_id, sr.running_app)));
        }
    }

    let inspector = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(styled_block("Inspection Details"));
    frame.render_widget(inspector, cols[1]);
}

fn render_apps_orphans(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    match state.apps_subview {
        AppsSubView::Apps => {
            let items: Vec<ListItem<'_>> = state
                .apps
                .iter()
                .map(|app| {
                    let tag = if app.is_system_or_restricted {
                        Span::styled("SYS  ", Style::default().fg(COLOR_MUTED))
                    } else if app.is_running {
                        Span::styled("RUN  ", Style::default().fg(COLOR_MOD))
                    } else {
                        Span::styled("APP  ", Style::default().fg(COLOR_SAFE))
                    };
                    ListItem::new(Line::from(vec![
                        tag,
                        Span::raw(format!(
                            "{:>9}  {}",
                            format_bytes(app.app_bytes),
                            truncate_middle(&app.display_name, 34)
                        )),
                    ]))
                })
                .collect();

            let list = List::new(items)
                .block(styled_block("Installed Apps (t: Orphans | Enter: Footprint)"))
                .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
            let mut ls = ListState::default();
            if !state.apps.is_empty() {
                ls.select(Some(state.apps_cursor.min(state.apps.len() - 1)));
            }
            frame.render_stateful_widget(list, cols[0], &mut ls);

            let mut lines = Vec::new();
            if let Some(fp) = &state.selected_footprint {
                let mode = if state.selected_footprint_reset { "RESET" } else { "UNINSTALL" };
                lines.push(Line::from(Span::styled(
                    format!("{mode} Footprint: {}", fp.app.display_name),
                    Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(format!(
                    "Bundle ID: {}  Team: {}",
                    if fp.app.bundle_id.is_empty() { "none" } else { &fp.app.bundle_id },
                    fp.app.team_id.as_deref().unwrap_or("none"),
                )));
                lines.push(Line::from(format!(
                    "Total: {}  Deletable: {}",
                    format_bytes(fp.total_alloc_bytes),
                    format_bytes(fp.deletable_alloc_bytes)
                )));
                lines.push(Line::from(""));
                for item in fp.items.iter().take(18) {
                    let badge = tier_badge(item.tier);
                    lines.push(Line::from(vec![
                        Span::styled(format!("[{:<5}] ", badge), tier_style(item.tier)),
                        Span::raw(format!(
                            "{:>8} {} {}",
                            format_bytes(item.alloc_bytes),
                            footprint_kind_label(item.kind),
                            truncate_middle(&display_path(&item.path, Some(&state.home)), 28),
                        )),
                    ]));
                }
                if !fp.shared_group_containers_kept.is_empty() {
                    lines.push(Line::from(""));
                    lines.push(Line::from(Span::styled(
                        format!(
                            "Preserved {} shared Team-ID Group Container(s).",
                            fp.shared_group_containers_kept.len()
                        ),
                        Style::default().fg(COLOR_SAFE),
                    )));
                }
            } else if let Some(app) = state.apps.get(state.apps_cursor) {
                lines.push(Line::from(Span::styled(
                    &app.display_name,
                    Style::default().add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(format!("Bundle ID: {}", app.bundle_id)));
                lines.push(Line::from(format!(
                    "Version:   {}",
                    app.version.as_deref().unwrap_or("?")
                )));
                lines.push(Line::from(format!(
                    "Team ID:   {}",
                    app.team_id.as_deref().unwrap_or("none")
                )));
                lines.push(Line::from(format!("Path:      {}", app.path.display())));
                lines.push(Line::from(""));
                lines.push(Line::from("Press Enter to compute Uninstall footprint, r for Reset footprint."));
                if app.is_system_or_restricted {
                    lines.push(Line::from(Span::styled(
                        "Protected system/Apple app (cannot be uninstalled).",
                        Style::default().fg(COLOR_RISKY),
                    )));
                }
            } else {
                lines.push(Line::from("Press 's' to index installed applications and orphans."));
            }
            let right = Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(styled_block("App Footprint (u: Uninstall | R: Reset)"));
            frame.render_widget(right, cols[1]);
        }
        AppsSubView::Orphans => {
            let items: Vec<ListItem<'_>> = state
                .orphans
                .iter()
                .enumerate()
                .map(|(idx, o)| {
                    let check = if !o.gate_deletable {
                        "  -"
                    } else if state.orphans_selected.contains(&idx) {
                        "[x]"
                    } else {
                        "[ ]"
                    };
                    let tier = if o.gate_deletable { SafetyTier::Risky } else { SafetyTier::Manual };
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{check} ")),
                        Span::styled(format!("{:<5} ", tier_badge(tier)), tier_style(tier)),
                        Span::raw(format!(
                            "{:>9}  {}",
                            format_bytes(o.alloc_bytes),
                            truncate_middle(&o.identifier, 30)
                        )),
                    ]))
                })
                .collect();

            let list = List::new(items)
                .block(styled_block("Orphaned Leftovers (t: Apps | Space: Toggle)"))
                .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
            let mut ls = ListState::default();
            if !state.orphans.is_empty() {
                ls.select(Some(state.orphans_cursor.min(state.orphans.len() - 1)));
            }
            frame.render_stateful_widget(list, cols[0], &mut ls);

            let mut lines = Vec::new();
            if let Some(o) = state.orphans.get(state.orphans_cursor) {
                lines.push(Line::from(Span::styled(
                    &o.identifier,
                    Style::default().fg(COLOR_RISKY).add_modifier(Modifier::BOLD),
                )));
                lines.push(Line::from(format!(
                    "Location: {}",
                    footprint_kind_label(o.location_kind)
                )));
                lines.push(Line::from(format!(
                    "Path:     {}",
                    display_path(&o.path, Some(&state.home))
                )));
                lines.push(Line::from(format!(
                    "Size:     {} ({} files)",
                    format_bytes(o.alloc_bytes),
                    o.file_count
                )));
                lines.push(Line::from(format!(
                    "Deletable via SafetyGate: {}",
                    if o.gate_deletable { "yes (Risky)" } else { "no (read-only Info)" }
                )));
            } else {
                lines.push(Line::from("No orphaned entries detected."));
            }
            let right = Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(styled_block("Orphan Details (a: Stage Selected)"));
            frame.render_widget(right, cols[1]);
        }
    }
}

fn render_disk_analyzer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let Some(tree) = &state.disk_tree else {
        let msg = if state.busy {
            format!(
                "Analyzing {} via parallel getattrlistbulk(2)…",
                display_path(&state.analyzer_root_path, Some(&state.home))
            )
        } else {
            format!(
                "Press 's' to analyze {} with Space Lens.",
                display_path(&state.analyzer_root_path, Some(&state.home))
            )
        };
        let p = Paragraph::new(msg)
            .alignment(Alignment::Center)
            .block(styled_block("Disk Analyzer (Space Lens)"));
        frame.render_widget(p, area);
        return;
    };

    let cur_node = tree.node(state.analyzer_node_id).unwrap_or_else(|| tree.root());
    let cur_path = tree.full_path(cur_node.id);
    let kids = tree.children_sorted(cur_node.id);
    let max_bytes = kids.first().map(|n| n.alloc_bytes).unwrap_or(1).max(1);
    let total_bytes = cur_node.alloc_bytes.max(1);

    let bar_w = 20usize;
    let items: Vec<ListItem<'_>> = kids
        .iter()
        .map(|k| {
            let pct = (k.alloc_bytes as f64 / total_bytes as f64) * 100.0;
            let fill = ((k.alloc_bytes as f64 / max_bytes as f64) * bar_w as f64).round() as usize;
            let bar_filled = "█".repeat(fill.min(bar_w));
            let bar_empty = "░".repeat(bar_w.saturating_sub(fill.min(bar_w)));
            let bar_color = if pct >= 40.0 {
                COLOR_RISKY
            } else if pct >= 15.0 {
                COLOR_MOD
            } else {
                ACCENT
            };
            ListItem::new(Line::from(vec![
                Span::raw(format!("{:>10}  {:>5.1}%  ", format_bytes(k.alloc_bytes), pct)),
                Span::styled(bar_filled, Style::default().fg(bar_color)),
                Span::styled(bar_empty, Style::default().fg(COLOR_MUTED)),
                Span::raw(format!("  {}/", k.name)),
            ]))
        })
        .collect();

    let title = format!(
        "Space Lens: {} ({}, {} files, {} dirs)",
        display_path(&cur_path, Some(&state.home)),
        format_bytes(cur_node.alloc_bytes),
        cur_node.file_count,
        cur_node.dir_count,
    );
    let list = List::new(items)
        .block(styled_block(&title))
        .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
    let mut ls = ListState::default();
    if !kids.is_empty() {
        ls.select(Some(state.analyzer_cursor.min(kids.len() - 1)));
    }
    frame.render_stateful_widget(list, area, &mut ls);
}

fn render_large_dupes(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let layout = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(3), Constraint::Min(6)])
        .split(area);

    let sub = match state.ld_subview {
        LargeDupesSubView::Large => "Large & Old Files",
        LargeDupesSubView::Dupes => "Duplicate Groups (>=1 copy kept)",
    };
    let filter_label = if state.filter_mode {
        format!("Filter: {}_ (Enter/Esc to finish)", state.filter_text)
    } else if state.filter_text.is_empty() {
        "Press '/' to filter, 't' to switch Large/Duplicates, 's' to scan.".to_string()
    } else {
        format!("Active filter: {:?} (press '/' to edit)", state.filter_text)
    };
    let top = Paragraph::new(format!("{sub}  │  {filter_label}"))
        .block(styled_block("Filter & Mode"));
    frame.render_widget(top, layout[0]);

    match state.ld_subview {
        LargeDupesSubView::Large => {
            let indices = state.filtered_large_indices();
            let items: Vec<ListItem<'_>> = indices
                .iter()
                .map(|&idx| {
                    let f = &state.large_files[idx];
                    let check = if state.large_selected.contains(&f.path) { "[x]" } else { "[ ]" };
                    ListItem::new(Line::from(format!(
                        "{check} {:>10}  {:>10}  {}",
                        format_bytes(f.alloc_bytes),
                        format_unix_age(f.mtime_secs),
                        truncate_middle(&display_path(&f.path, Some(&state.home)), 72),
                    )))
                })
                .collect();
            let large_title = format!(
                "Large Files ({} shown, {} selected)",
                indices.len(),
                state.large_selected.len()
            );
            let list = List::new(items)
                .block(styled_block(&large_title))
                .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
            let mut ls = ListState::default();
            if !indices.is_empty() {
                ls.select(Some(state.large_cursor.min(indices.len() - 1)));
            }
            frame.render_stateful_widget(list, layout[1], &mut ls);
        }
        LargeDupesSubView::Dupes => {
            let Some(report) = &state.dup_report else {
                let p = Paragraph::new("Press 's' to scan for byte-identical duplicate files.")
                    .alignment(Alignment::Center)
                    .block(styled_block("Duplicate Groups"));
                frame.render_widget(p, layout[1]);
                return;
            };

            let items: Vec<ListItem<'_>> = state
                .dup_rows
                .iter()
                .map(|row| match *row {
                    DupRow::GroupHeader(g_idx) => {
                        let g = &report.groups[g_idx];
                        let clone_tag = if g.has_shared_clones { " [CLONE]" } else { "" };
                        let short = &g.hash[..g.hash.len().min(10)];
                        ListItem::new(Line::from(Span::styled(
                            format!(
                                "▾ Group {} ({short}) — {} each, {} reclaimable{clone_tag}",
                                g_idx + 1,
                                format_bytes(g.size_bytes),
                                format_bytes(g.reclaimable_bytes),
                            ),
                            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
                        )))
                    }
                    DupRow::File {
                        group_idx,
                        file_idx,
                    } => {
                        let f = &report.groups[group_idx].files[file_idx];
                        let is_sel = state.dup_selected.contains(&(group_idx, file_idx));
                        let tag = if is_sel { "[x]" } else { "[ ]" };
                        ListItem::new(Line::from(format!(
                            "    {tag} {:>9}  {}",
                            format_bytes(f.alloc_bytes),
                            truncate_middle(&display_path(&f.path, Some(&state.home)), 70),
                        )))
                    }
                })
                .collect();

            let title = format!(
                "Duplicates ({} groups, {} reclaimable, {} selected)",
                report.groups.len(),
                format_bytes(report.total_reclaimable_bytes),
                state.dup_selected.len(),
            );
            let list = List::new(items)
                .block(styled_block(&title))
                .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
            let mut ls = ListState::default();
            if !state.dup_rows.is_empty() {
                ls.select(Some(state.dup_cursor.min(state.dup_rows.len() - 1)));
            }
            frame.render_stateful_widget(list, layout[1], &mut ls);
        }
    }
}

fn render_audit_restore(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(52), Constraint::Percentage(48)])
        .split(area);

    let items: Vec<ListItem<'_>> = state
        .transactions
        .iter()
        .map(|tx| {
            ListItem::new(Line::from(format!(
                "{:<24} {:<7} {:>3} ok {:>9}  rest:{}",
                truncate_middle(&tx.tx_id, 24),
                tx.mode,
                tx.succeeded,
                format_bytes(tx.reclaimed_alloc_bytes),
                tx.restorable_count,
            )))
        })
        .collect();

    let list = List::new(items)
        .block(styled_block("Audit Transactions (Enter: Records | v: Dry-Run | r: Restore)"))
        .highlight_style(Style::default().bg(BG_SELECT).add_modifier(Modifier::BOLD));
    let mut ls = ListState::default();
    if !state.transactions.is_empty() {
        ls.select(Some(state.tx_cursor.min(state.transactions.len() - 1)));
    }
    frame.render_stateful_widget(list, cols[0], &mut ls);

    let mut lines = Vec::new();
    if let Some(tx_id) = &state.tx_records_for {
        lines.push(Line::from(Span::styled(
            format!("Transaction {tx_id}"),
            Style::default().fg(ACCENT).add_modifier(Modifier::BOLD),
        )));
        for rec in state.tx_records.iter().take(24) {
            lines.push(Line::from(format!(
                "[{}] {} {}",
                rec.outcome,
                format_bytes(rec.alloc_bytes),
                truncate_middle(&display_path(&rec.original_path, Some(&state.home)), 34),
            )));
        }
    } else if let Some(tx) = state.transactions.get(state.tx_cursor) {
        lines.push(Line::from(format!("Transaction: {}", tx.tx_id)));
        lines.push(Line::from(format!("Mode:        {}", tx.mode)));
        lines.push(Line::from(format!("Timestamp:   {}", format_unix_age(tx.ts_unix_secs as i64))));
        lines.push(Line::from(format!(
            "Results:     {} succeeded, {} failed",
            tx.succeeded, tx.failed
        )));
        lines.push(Line::from(format!(
            "Restorable:  {} item(s) still in Trash",
            tx.restorable_count
        )));
        lines.push(Line::from(""));
        lines.push(Line::from("Press Enter to load records, 'v' for dry-run, 'r' to restore (RENAME_EXCL)."));
    } else {
        lines.push(Line::from("No audit transactions found yet."));
    }
    let right = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(styled_block("Transaction Details"));
    frame.render_widget(right, cols[1]);
}

fn render_status_bar(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let lines = if state.busy {
        let prog_str = match &state.last_progress {
            Some(p) => format!(
                "{} — {} entries, {} dirs, {} (Esc/c to cancel)",
                state.busy_label,
                p.entries_scanned,
                p.dirs_scanned,
                format_bytes(p.alloc_bytes),
            ),
            None => format!("{}… (Esc/c to cancel)", state.busy_label),
        };
        vec![
            Line::from(Span::styled(prog_str, Style::default().fg(COLOR_MOD).add_modifier(Modifier::BOLD))),
            Line::from(Span::styled(&state.status_msg, Style::default().fg(COLOR_MUTED))),
        ]
    } else {
        vec![
            Line::from(Span::styled(&state.status_msg, Style::default().fg(Color::White))),
            Line::from(Span::styled(
                format!("Home: {}", state.home.display()),
                Style::default().fg(COLOR_MUTED),
            )),
        ]
    };
    let p = Paragraph::new(lines);
    frame.render_widget(p, area);
}

fn render_footer(frame: &mut Frame<'_>, area: Rect, state: &AppState) {
    let text = if area.width < 88 {
        match state.tab {
            Tab::SmartCleanup => "1-5 s:Scan Spc:Sel a:Go m:Mode ?:Help q:Quit",
            Tab::AppsOrphans => "1-5 t:Orph s:Ref u:Un R:Rst ?:Help q:Quit",
            Tab::DiskAnalyzer => "1-5 s:Scan h/l:Nav d:Del o:Open q:Quit",
            Tab::LargeDupes => "1-5 t:Dup /:Flt s:Scan Spc:Sel q:Quit",
            Tab::AuditRestore => "1-5 s:Ref v:Dry r:Rest ?:Help q:Quit",
        }
    } else {
        match state.tab {
            Tab::SmartCleanup => "1-5/Tab: Tabs | s: Scan | Space: Toggle | m: Trash/Perm | a/Enter: Stage | ?: Help | q: Quit",
            Tab::AppsOrphans => "1-5/Tab: Tabs | t: Apps/Orphans | s: Refresh | Enter: Footprint | u: Uninstall | R: Reset | q: Quit",
            Tab::DiskAnalyzer => "1-5/Tab: Tabs | s: Analyze | Enter/l: Open | Bksp/h: Up | d: Trash | o: Finder | q: Quit",
            Tab::LargeDupes => "1-5/Tab: Tabs | t: Large/Dupes | /: Filter | s: Scan | Space: Toggle | a/Enter: Stage | q: Quit",
            Tab::AuditRestore => "1-5/Tab: Tabs | s: Refresh | Enter: Details | v: Dry-Run | r: Restore | ?: Help | q: Quit",
        }
    };
    let p = Paragraph::new(text)
        .style(Style::default().fg(Color::Black).bg(Color::Gray));
    frame.render_widget(p, area);
}

fn render_help_overlay(frame: &mut Frame<'_>, area: Rect) {
    let rect = centered_rect_min(64, 52, 45, 13, area);
    frame.render_widget(Clear, rect);
    let lines = vec![
        Line::from(Span::styled("open-clean-up Keybindings", Style::default().fg(ACCENT).add_modifier(Modifier::BOLD))),
        Line::from(""),
        Line::from("  1-5 / Tab / Shift+Tab   Switch between views"),
        Line::from("  j/k or Up/Down          Move cursor"),
        Line::from("  s                       Start / refresh scan for current tab"),
        Line::from("  Esc / c                 Cancel running background scan"),
        Line::from("  Space                   Toggle item selection"),
        Line::from("  m                       Toggle MOVE TO TRASH vs PERMANENT DELETE"),
        Line::from("  a / Enter               Stage selection for confirmation modal"),
        Line::from("  t                       Toggle sub-view (Apps/Orphans, Large/Dupes)"),
        Line::from("  d / o (Analyzer)        Stage dir for Trash / Reveal in Finder"),
        Line::from("  / (Large & Dupes)       Filter results by substring"),
        Line::from("  ?                       Toggle this help overlay"),
        Line::from("  q                       Quit"),
    ];
    let p = Paragraph::new(lines)
        .wrap(Wrap { trim: false })
        .block(styled_block("Help (press ? or Esc to close)"));
    frame.render_widget(p, rect);
}

fn render_confirm_modal(frame: &mut Frame<'_>, area: Rect, modal: &ConfirmModal) {
    let rect = centered_rect_min(62, 42, 44, 12, area);
    frame.render_widget(Clear, rect);

    let (count, total_bytes) = modal.action.summary_counts();
    let (badge, is_perm) = modal.action.mode_badge();
    let badge_style = if is_perm {
        Style::default().fg(Color::White).bg(COLOR_RISKY).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Black).bg(COLOR_SAFE).add_modifier(Modifier::BOLD)
    };

    let mut lines = vec![
        Line::from(Span::styled(
            modal.action.title(),
            Style::default().add_modifier(Modifier::BOLD),
        )),
    ];
    if rect.height >= 12 {
        lines.push(Line::from(""));
    }
    lines.push(Line::from(vec![
        Span::raw("Mode:  "),
        Span::styled(format!(" {badge} "), badge_style),
    ]));
    lines.push(Line::from(format!("Items: {count}")));
    if total_bytes > 0 {
        lines.push(Line::from(format!("Bytes: {} (APFS allocated)", format_bytes(total_bytes))));
    }
    if is_perm {
        lines.push(Line::from(Span::styled(
            "WARNING: PERMANENT DELETE cannot be undone!",
            Style::default().fg(COLOR_RISKY).add_modifier(Modifier::BOLD),
        )));
    }
    if modal.local_snapshot_count > 0 && count > 0 {
        lines.push(Line::from(Span::styled(
            format!(
                "Note: {} APFS local snapshot(s) exist; reclaimed space may stay Purgeable.",
                modal.local_snapshot_count
            ),
            Style::default().fg(COLOR_MOD),
        )));
    }
    if rect.height >= 12 {
        lines.push(Line::from(""));
    }

    let cancel_style = if !modal.focus_confirm {
        Style::default().fg(Color::Black).bg(Color::White).add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(Color::Gray)
    };
    let confirm_style = if modal.focus_confirm {
        Style::default()
            .fg(Color::White)
            .bg(if is_perm { COLOR_RISKY } else { COLOR_SAFE })
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default().fg(if is_perm { COLOR_RISKY } else { COLOR_SAFE })
    };

    let (cancel_lbl, confirm_lbl, gap) = if rect.width < 52 {
        (" Cancel (n) ", " Confirm (y) ", "  ")
    } else {
        ("  Cancel (n / Esc)  ", "  Confirm (y / Enter)  ", "    ")
    };
    lines.push(Line::from(vec![
        Span::raw(gap),
        Span::styled(cancel_lbl, cancel_style),
        Span::raw(gap),
        Span::styled(confirm_lbl, confirm_style),
    ]));
    if rect.height >= 13 {
        lines.push(Line::from(""));
        lines.push(Line::from(Span::styled(
            "Tab/Left/Right: switch | m: mode | y: confirm | n/Esc: cancel",
            Style::default().fg(COLOR_MUTED),
        )));
    }

    let border_color = if is_perm { COLOR_RISKY } else { ACCENT };
    let block = Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Double)
        .border_style(Style::default().fg(border_color))
        .title(" Confirmation Required ");
    let p = Paragraph::new(lines).wrap(Wrap { trim: false }).block(block);
    frame.render_widget(p, rect);
}

fn styled_block(title: &str) -> Block<'_> {
    Block::default()
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(Style::default().fg(ACCENT))
        .title(format!(" {title} "))
}

fn centered_rect_min(
    percent_x: u16,
    percent_y: u16,
    min_w: u16,
    min_h: u16,
    area: Rect,
) -> Rect {
    let w = ((u32::from(area.width) * u32::from(percent_x)) / 100)
        .max(u32::from(min_w))
        .min(u32::from(area.width)) as u16;
    let h = ((u32::from(area.height) * u32::from(percent_y)) / 100)
        .max(u32::from(min_h))
        .min(u32::from(area.height)) as u16;
    let x = area.x + area.width.saturating_sub(w) / 2;
    let y = area.y + area.height.saturating_sub(h) / 2;
    Rect::new(x, y, w, h)
}
