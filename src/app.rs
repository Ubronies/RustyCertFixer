//! Окно: переносит `view.rs` в Slint и запускает работу в фоновых потоках. Логика «данные → вид» — в `view.rs`.
use crate::{Details, KeyRow, MainWindow, YearMark};
use rcf::ops::{Action, World};
use rcf::settings::Settings;
use rcf::status::Status;
use rcf::view::{self, Axis, Filter, RevCache};
use slint::{Color, ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::HashSet;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

#[derive(Default)]
struct State {
    world: Option<Arc<World>>,
    /// план «Привести имена» на снимок: для превью в карточке и для самого действия
    rename_plan: Vec<Action>,
    cache: RevCache,
    settings: Settings,
    demo: bool,
    /// отмеченные флажком папки
    checked: HashSet<PathBuf>,
    /// индексы `world.containers` в порядке строк таблицы
    visible: Vec<usize>,
    /// выбранный контейнер (индекс в `world.containers`)
    current: Option<usize>,
    rows: Rc<VecModel<KeyRow>>,
}

thread_local! {
    static ST: RefCell<State> = RefCell::default();
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R { ST.with_borrow_mut(f) }

fn rgb(c: u32) -> Color { Color::from_argb_encoded(0xFF00_0000 | c) }

/// Строки к действию: отмеченные, а если ничего не отмечено — все видимые.
fn selection(s: &State) -> Vec<usize> {
    let Some(w) = &s.world else { return vec![] };
    let checked: Vec<usize> = (0..w.containers.len()).filter(|&i| s.checked.contains(&w.containers[i].dir)).collect();
    if checked.is_empty() { s.visible.clone() } else { checked }
}

fn key_row(r: &view::RowView, checked: bool) -> KeyRow {
    KeyRow {
        folder: r.folder.clone().into(),
        title: r.title.clone().into(),
        subtitle: r.subtitle.clone().into(),
        color: rgb(view::status_color(r.status)),
        date_color: rgb(view::date_color(r.status)),
        bar_start: r.bar.0,
        bar_end: r.bar.1,
        ghost_end: r.ghost_end.unwrap_or(0.0),
        until: r.until.clone().into(),
        note: r.note.clone().into(),
        users: r.users.clone().into(),
        checked,
    }
}

fn details(s: &State) -> Details {
    let (Some(w), Some(i)) = (&s.world, s.current) else { return Details::default() };
    let d = view::details(w, i, s.settings.soon_days, &s.cache, &s.rename_plan);
    let rn = d.rename.clone().unwrap_or_default();
    Details {
        shown: true,
        stamp: d.stamp.into(),
        color: rgb(view::status_color(d.status)),
        name: d.name.into(),
        org: d.org.into(),
        inn: d.inn.into(),
        inn_le: d.inn_le.into(),
        kpp: d.kpp.into(),
        snils: d.snils.into(),
        serial: d.serial.into(),
        key_type: d.key_type.into(),
        source: d.source.into(),
        issuer: d.issuer.into(),
        cert_until: d.cert_until.into(),
        key_until: d.key_until.into(),
        key_short: d.key_short,
        revocation: d.revocation.into(),
        has_rename: d.rename.is_some(),
        old_folder: rn.old_folder.into(),
        new_folder: rn.new_folder.into(),
        old_name: rn.old_name.into(),
        new_name: rn.new_name.into(),
        inst_n: d.inst_n as i32,
        inst_m: d.inst_m as i32,
        has_cert: d.has_cert,
        can_delete: d.status == Status::Expired,
    }
}

fn selected_text(s: &State) -> SharedString { format!("Выбрано {}", selection(s).len()).into() }

/// Пересобрать таблицу, фильтры и карточку из снимка, фильтра и поиска.
fn refresh(ui: &MainWindow) {
    with(|s| {
        let Some(w) = s.world.clone() else {
            s.rows.set_vec(vec![]);
            s.visible.clear();
            ui.set_details(Details::default());
            return;
        };
        let ax = Axis::for_containers(&w.containers, w.now);
        let rows = view::rows(&w, s.settings.soon_days, &s.cache, &ax);
        let statuses: Vec<Status> = rows.iter().map(|r| r.status).collect();
        let f = Filter::from_index(ui.get_filter().max(0) as usize);
        let q = ui.get_query();
        s.visible = (0..rows.len()).filter(|&i| f.has(statuses[i]) && view::matches_query(&w.containers[i], &q)).collect();
        s.rows.set_vec(s.visible.iter().map(|&i| key_row(&rows[i], s.checked.contains(&w.containers[i].dir))).collect::<Vec<_>>());
        ui.set_counts(ModelRc::new(VecModel::from(view::filter_counts(&statuses).map(|n| n as i32).to_vec())));
        ui.set_years(ModelRc::new(VecModel::from(ax.years().iter()
            .map(|y| YearMark { tick: y.tick, mid: y.mid, label: y.year.to_string().into() }).collect::<Vec<_>>())));
        ui.set_today(ax.frac(w.now));
        let checked_rev = w.containers.iter().filter(|c| c.cert.as_ref().is_some_and(|ci| s.cache.contains_key(&ci.thumbprint))).count();
        let mut sub = view::count_text(w.containers.len());
        if checked_rev > 0 { sub += &format!(", отзыв проверен у {checked_rev}"); }
        if !w.incomplete.is_empty() { sub += &format!(", не прочитано: {}", w.incomplete.join(", ")); }
        ui.set_subtitle(sub.into());
        if s.current.is_some_and(|c| c >= w.containers.len()) { s.current = None; }
        ui.set_current(s.current.and_then(|c| s.visible.iter().position(|&v| v == c)).map_or(-1, |p| p as i32));
        ui.set_details(details(s));
        ui.set_selected_text(selected_text(s));
    });
}

fn wire_view(ui: &MainWindow) {
    let weak = ui.as_weak();
    ui.on_row_clicked(move |i| {
        let ui = weak.unwrap();
        with(|s| {
            s.current = s.visible.get(i as usize).copied();
            ui.set_current(i);
            ui.set_details(details(s));
        });
    });
    let weak = ui.as_weak();
    ui.on_row_toggled(move |i| {
        let ui = weak.unwrap();
        with(|s| {
            let (Some(w), Some(&c)) = (&s.world, s.visible.get(i as usize)) else { return };
            let dir = w.containers[c].dir.clone();
            let on = !s.checked.remove(&dir);
            if on { s.checked.insert(dir); }
            if let Some(mut r) = s.rows.row_data(i as usize) {
                r.checked = on;
                s.rows.set_row_data(i as usize, r);
            }
            ui.set_selected_text(selected_text(s));
        });
    });
    let weak = ui.as_weak();
    ui.on_filter_changed(move || refresh(&weak.unwrap()));
    let weak = ui.as_weak();
    ui.on_query_changed(move || refresh(&weak.unwrap()));
}

/// `demo` — выдуманный снимок (`--demo` в отладочной сборке): действия не выполняются.
pub fn run(demo: Option<(World, RevCache)>) {
    let ui = MainWindow::new().unwrap();
    with(|s| {
        s.demo = demo.is_some();
        s.settings = if s.demo { Settings::default() } else { Settings::load() };
        ui.set_rows(ModelRc::from(s.rows.clone()));
    });
    ui.set_demo(demo.is_some());
    wire_view(&ui);
    if let Some((w, cache)) = demo {
        with(|s| {
            s.rename_plan = rcf::ops::plan_rename(&w, &mut |_| {});
            s.current = Some(6);
            s.checked = [&w.containers[2], &w.containers[4], &w.containers[5]].iter().map(|c| c.dir.clone()).collect();
            s.cache = cache;
            s.world = Some(Arc::new(w));
        });
        ui.set_loading(false);
        ui.set_status_line(r"03:00 — авторежим: 2 имени исправлены, 5 сертификатов установлены, копия K:\_RCF\backup\2026-12-17_030004_auto.zip".into());
        refresh(&ui);
    }
    ui.run().unwrap();
}
