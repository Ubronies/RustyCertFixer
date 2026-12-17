//! Окно: переносит `view.rs` в Slint и запускает работу в фоновых потоках. Логика «данные → вид» — в `view.rs`.
use crate::{Details, KeyRow, MainWindow, YearMark};
use rcf::archive::{self, ImportItem, TmpDir};
use rcf::keytest::KeyTest;
use rcf::ops::{self, Action, World};
use rcf::revoke::{self, Revocation};
use rcf::settings::Settings;
use rcf::status::Status;
use rcf::token::TokenContainer;
use rcf::view::{self, Axis, Filter, RevCache};
use rcf::world::LoadError;
use slint::{Color, ComponentHandle, Model, ModelRc, SharedString, VecModel};
use std::cell::RefCell;
use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;
use time::OffsetDateTime;

const ROOT: &str = r"K:\";
const AUTO_BUSY: &str = "Идёт автоматическая обработка, попробуйте позже";
const LOAD_BUSY: &str = "Идёт автоматическая обработка, данные обновятся позже";
const STALE: &str = "Данные изменились, пока ждали — проверьте и запустите снова";
const RENAME_INCOMPLETE: &str = "Имена не приводятся: не все хранилища прочитаны — привязки могли бы сломаться";

/// Мьютекс авторежима для меняющей работы; Err — текст для строки внизу.
fn lock() -> Result<rcf::auto::AutoLock, String> {
    rcf::auto::auto_lock(30_000).map_err(|e| match e {
        rcf::auto::LockError::Busy => AUTO_BUSY.to_string(),
        rcf::auto::LockError::Other(e) => format!("Мьютекс авторежима недоступен ({e}): действие не выполнено"),
    })
}

/// Идёт обновление при старте: окно не закрывается, пока exe меняется.
static UPDATING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Обновление при старте окна: под мьютексом авторежима, занят — молча пропускаем.
fn spawn_update(ui: &MainWindow) {
    UPDATING.store(true, std::sync::atomic::Ordering::SeqCst);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        struct Done;
        impl Drop for Done { fn drop(&mut self) { UPDATING.store(false, std::sync::atomic::Ordering::SeqCst); } }
        let _done = Done;
        let Ok(_lock) = rcf::auto::auto_lock(0) else { return };
        match rcf::update::check_and_apply() {
            Ok(Some(v)) => {
                log(&format!("Обновление: установлена версия {v}"));
                let _ = weak.upgrade_in_event_loop(move |ui| show(&ui, &format!("Установлена версия {v} — перезапустите RCF"), false));
            }
            Ok(None) => {}
            Err(e) => log(&format!("Обновление: {e}")),
        }
    });
}

/// Что ждёт «Выполнить» в окне подтверждения.
/// План действия по снимку и «Привести имена» к нему.
type MakePlan = fn(&World, &[Action]) -> Vec<Action>;

enum Pending {
    /// `make`, `scope`, `base` — чтобы перед выполнением собрать тот же план по свежему снимку и сверить с `plan`
    Exec { action: &'static str, label: &'static str, plan: Vec<Action>, make: MakePlan, scope: view::Scope, base: Arc<World> },
    /// `tmp` удаляет распакованное, когда Pending выброшен (отмена, замена, закрытие окна) или импорт закончен
    Import { items: Vec<ImportItem>, tmp: TmpDir },
    Token { list: Vec<TokenContainer> },
    /// только сообщение; `_tmp` держится ради Drop
    Info { _tmp: Option<TmpDir> },
}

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
    pending: Option<Pending>,
    /// включён фильтр или поиск
    filtered: bool,
    /// идёт меняющая работа: окно не закрывается
    mutating: bool,
}

thread_local! {
    static ST: RefCell<State> = RefCell::default();
}

fn with<R>(f: impl FnOnce(&mut State) -> R) -> R { ST.with_borrow_mut(f) }

fn rgb(c: u32) -> Color { Color::from_argb_encoded(0xFF00_0000 | c) }

/// Область действия: отмеченные (флажки со строк, скрытых фильтром, `refresh` снимает), иначе показанные или все.
fn scope(s: &State) -> view::Scope {
    let Some(w) = &s.world else { return view::Scope::Shown(vec![]) };
    let checked: Vec<usize> = (0..w.containers.len()).filter(|&i| s.checked.contains(&w.containers[i].dir)).collect();
    view::scope(checked, s.visible.clone(), s.filtered)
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
        on_pc: r.on_pc.clone().into(),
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
        on_pc: d.on_pc.into(),
        in_profiles: d.in_profiles as i32,
        has_cert: d.has_cert,
        can_delete: d.status == Status::Expired,
    }
}

fn selected_text(s: &State) -> SharedString { view::footer_text(&scope(s)).into() }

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
        s.filtered = f != Filter::All || !q.trim().is_empty();
        // отмеченное, но скрытое фильтром не должно незаметно попасть в действие
        let shown: HashSet<&PathBuf> = s.visible.iter().map(|&i| &w.containers[i].dir).collect();
        s.checked.retain(|d| shown.contains(d));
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

fn now() -> OffsetDateTime { OffsetDateTime::now_local().unwrap_or_else(|_| OffsetDateTime::now_utc()) }

fn log(l: &str) { rcf::applog::log(l) }

/// Строка внизу: результат или ошибка.
fn show(ui: &MainWindow, text: &str, err: bool) {
    ui.set_status_line(text.into());
    ui.set_status_kind(if err { 2 } else { 0 });
}

/// Работа в фоновом потоке; `done` — в потоке окна. Пока идёт, кнопки действий выключены.
/// `mutating` — работа меняет K или хранилища: пока идёт, окно не закрывается.
fn spawn<R: Send + 'static>(ui: &MainWindow, busy: &str, mutating: bool, job: impl FnOnce() -> R + Send + 'static,
    done: impl FnOnce(&MainWindow, R) + Send + 'static) {
    with(|s| s.mutating = mutating);
    ui.set_busy(true);
    ui.set_status_line(busy.into());
    ui.set_status_kind(1);
    let weak = ui.as_weak();
    std::thread::spawn(move || {
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(job));
        let _ = weak.upgrade_in_event_loop(move |ui| {
            with(|s| s.mutating = false);
            ui.set_busy(false);
            match r {
                Ok(r) => done(&ui, r),
                Err(_) => show(&ui, "Внутренняя ошибка: операция прервана. Проверьте результат и журнал", true),
            }
        });
    });
}

type Loaded = Result<(World, Vec<Action>), LoadError>;

/// Снимок системы и план имён к нему (для превью в карточке). Мьютекс авторежима держит вызывающий.
fn load_unlocked() -> Loaded {
    let w = rcf::world::load_world(Path::new(ROOT), now(), &mut log)?;
    let plan = ops::plan_rename(&w, &mut log);
    Ok((w, plan))
}

/// Чтение под мьютексом авторежима: кусты профилей не грузим, пока он работает. Занят — старый вид остаётся.
fn load() -> Loaded {
    let _lock = rcf::auto::auto_lock(30_000).map_err(|e| LoadError::Other(match e {
        rcf::auto::LockError::Busy => LOAD_BUSY.to_string(),
        rcf::auto::LockError::Other(e) => format!("Мьютекс авторежима недоступен ({e}): данные не прочитаны"),
    }))?;
    load_unlocked()
}

fn apply_load(ui: &MainWindow, r: Loaded) {
    ui.set_loading(false);
    let err = match r {
        Ok((w, plan)) => {
            with(|s| {
                s.checked.retain(|d| w.containers.iter().any(|c| &c.dir == d));
                // выбранная строка остаётся выбранной, если папка на месте
                let cur = s.current.and_then(|i| s.world.as_ref()?.containers.get(i).map(|c| c.dir.clone()));
                s.current = cur.and_then(|d| w.containers.iter().position(|c| c.dir == d));
                s.world = Some(Arc::new(w));
                s.rename_plan = plan;
            });
            ui.set_no_k(false);
            None
        }
        Err(LoadError::NoK) => {
            with(|s| { s.world = None; s.current = None; });
            ui.set_no_k(true);
            None
        }
        Err(LoadError::Other(e)) => Some(e),
    };
    refresh(ui);
    match err {
        Some(e) => show(ui, &e, e != LOAD_BUSY),
        None => show(ui, rcf::applog::recent(1).last().map_or("", |l| l.as_str()), false),
    }
}

fn start_load(ui: &MainWindow) { spawn(ui, "Читаю диск K и хранилища пользователей…", false, load, apply_load); }

/// Меняющая работа: мьютекс авторежима берётся и отпускается в этом же потоке. Пока ждали мьютекс, авторежим
/// мог всё поменять, поэтому `job` получает перечитанный снимок и план имён к нему; None от `job` — данные
/// изменились, ничего не делалось. После работы снимок перечитывается.
fn mutate(ui: &MainWindow, busy: &str, job: impl FnOnce(&World, &[Action]) -> Option<Result<String, String>> + Send + 'static) {
    if with(|s| s.world.is_none()) { return; }
    spawn(ui, busy, true, move || {
        let lock = match lock() { Ok(l) => l, Err(e) => return (Err(e), None) };
        let (w, rp) = match load_unlocked() { Ok(f) => f, Err(e) => return (Err(e.to_string()), Some(Err(e))) };
        let (r, reloaded) = match job(&w, &rp) {
            None => (Err(STALE.to_string()), Ok((w, rp))),
            Some(r) => (r, load_unlocked()),
        };
        drop(lock);
        (r, Some(reloaded))
    }, |ui, (r, reloaded)| {
        if r.is_ok() { with(|s| s.checked.clear()); }
        if let Some(l) = reloaded { apply_load(ui, l); }
        match r {
            Ok(m) => { log(&m); show(ui, &m, false) }
            Err(e) => { log(&e); show(ui, &e, true) }
        }
    });
}

#[allow(clippy::too_many_arguments)]
fn confirm(ui: &MainWindow, title: &str, body: &str, warn: &str, zip: &str, choices: Vec<String>, run_text: &str, p: Pending) {
    let demo = with(|s| s.demo);
    let can_run = !matches!(p, Pending::Info { .. }) && !demo;
    ui.set_confirm_title(title.into());
    ui.set_confirm_body(body.into());
    ui.set_confirm_warn(if demo && !matches!(p, Pending::Info { .. }) { "Демо-режим: действие не выполняется".into() } else { warn.into() });
    ui.set_confirm_zip(zip.into());
    ui.set_confirm_choices(ModelRc::new(VecModel::from(choices.into_iter().map(SharedString::from).collect::<Vec<_>>())));
    ui.set_confirm_choice(0);
    ui.set_confirm_run_text(run_text.into());
    ui.set_confirm_can_run(can_run);
    ui.set_confirm_visible(true);
    if let Some(old) = with(|s| s.pending.replace(p)) { drop_off_thread(old); }
}

/// Выброшенное ожидание (и его распакованная папка) удаляется не в потоке окна.
fn drop_off_thread(p: Pending) { std::thread::spawn(move || drop(p)); }

/// План действия, сужённый до выбранных строк, — в подтверждение.
fn ask_exec(ui: &MainWindow, action: &'static str, label: &'static str, make: MakePlan, only: Option<usize>, empty: &str) {
    let Some((w, plan, sc, area)) = with(|s| {
        let w = s.world.clone()?;
        let sc = only.map_or_else(|| scope(s), view::Scope::One);
        let p = view::for_scope(&w, make(&w, &s.rename_plan), &sc);
        let area = view::scope_line(&w, &sc);
        Some((w, p, sc, area))
    }) else { return };
    if action == "rename" && !w.incomplete.is_empty() {
        return confirm(ui, label, &area, &format!("{RENAME_INCOMPLETE}. Не прочитано: {}.", w.incomplete.join(", ")),
            "", vec![], "", Pending::Info { _tmp: None });
    }
    if plan.is_empty() { return show(ui, &format!("{empty}. {area}"), false); }
    let warn = if action.starts_with("delete") && !w.incomplete.is_empty() {
        format!("Не прочитано: {}. Сертификаты в этих хранилищах останутся.", w.incomplete.join(", "))
    } else { String::new() };
    let n = plan.len();
    confirm(ui, &format!("{label}: {}", view::plural(n, "действие", "действия", "действий")),
        &format!("{area}\n\n{}", ops::describe(&w, &plan)), &warn, &view::backup_hint(&w.root, action), vec![], "Выполнить",
        Pending::Exec { action, label, plan, make, scope: sc, base: w.clone() });
}

fn current_container(s: &State) -> Option<(Arc<World>, usize)> { Some((s.world.clone()?, s.current?)) }

fn explorer(arg: &str) {
    use std::os::windows::process::CommandExt;
    // explorer.exe из папки Windows, не из PATH
    let exe = rcf::winsys::system_dir().parent().map_or_else(|| PathBuf::from(r"C:\Windows"), Path::to_path_buf).join("explorer.exe");
    let _ = std::process::Command::new(exe).raw_arg(arg).spawn();
}

fn copy_from_token(w: &World, src: &TokenContainer) -> Result<String, String> {
    let cert = src.cert.as_ref().ok_or("У ключа на токене нет сертификата: копию не назвать")?;
    let taken: HashSet<String> = w.containers.iter().map(|c| c.name.clone()).collect();
    let name = rcf::naming::container_name(cert, &taken);
    let dir = rcf::token::copy_to_root(src, &w.root, &name)?;
    log(&format!("С токена {} скопирован ключ в {} ({name})", src.reader, dir.display()));
    let w2 = rcf::world::load_world(&w.root, now(), &mut log).map_err(|e| e.to_string())?;
    let plan: Vec<Action> = ops::plan_install(&w2).into_iter()
        .filter(|a| matches!(a, Action::Install { thumb, .. } if *thumb == cert.thumbprint)).collect();
    if plan.is_empty() { return Ok(format!("Готово: ключ скопирован в {}", dir.display())); }
    let zip = ops::execute(&w2, &plan, "install", &mut log)?;
    Ok(format!("Готово: ключ скопирован в {} и установлен, копия: {}", dir.display(), zip.display()))
}

fn start_import(ui: &MainWindow, path: PathBuf) {
    let Some(w) = with(|s| s.world.clone()) else { return };
    let ts = now().format(time::macros::format_description!("[year][month][day]-[hour][minute][second]")).unwrap_or_default();
    let tmp = TmpDir::new(w.root.join("_RCF").join("tmp").join(format!("import-{ts}")));
    // tmp живёт в замыкании, затем в Pending: при любом исходе (ошибка, паника, отмена, закрытие) папка удаляется
    spawn(ui, "Распаковываю и ищу ключи…", true, move || -> Result<_, String> {
        let _lock = lock()?;
        archive::extract(&path, tmp.path())?;
        let found = archive::find_containers(tmp.path());
        let (items, msgs) = archive::plan_import(&w, &found);
        Ok((items, msgs, tmp))
    }, |ui, r| match r {
        Err(e) => show(ui, &e, true),
        Ok((items, msgs, tmp)) => {
            show(ui, "", false);
            if items.is_empty() {
                let body = if msgs.is_empty() { "В архиве не найдено ни одного контейнера".into() } else { msgs.join("\n") };
                return confirm(ui, "Добавлять нечего", &body, "", "", vec![], "", Pending::Info { _tmp: Some(tmp) });
            }
            let mut body: Vec<String> = items.iter().map(|i| format!("{}: {}, до {}{}",
                i.src.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_default(),
                i.cert.cn, view::date(i.cert.expires()), if i.complete { "" } else { " (неполный)" })).collect();
            if !msgs.is_empty() { body.push(String::new()); body.push("Пропущено:".into()); body.extend(msgs); }
            let root = with(|s| s.world.as_ref().map(|w| w.root.clone())).unwrap_or_else(|| PathBuf::from(ROOT));
            confirm(ui, &format!("Добавить на K: {}", items.len()), &body.join("\n"), "", &view::backup_hint(&root, "import"),
                vec![], "Добавить", Pending::Import { items, tmp });
        }
    });
}

fn wire_actions(ui: &MainWindow) {
    let weak = ui.as_weak();
    ui.on_reload(move || start_load(&weak.unwrap()));

    let weak = ui.as_weak();
    ui.on_act_rename(move || ask_exec(&weak.unwrap(), "rename", "Привести имена", |_, rp| rp.to_vec(), None, "Имена уже в порядке"));
    let weak = ui.as_weak();
    ui.on_act_install(move || ask_exec(&weak.unwrap(), "install", "Установить на ПК", |w, _| ops::plan_install(w), None,
        "Все действующие сертификаты уже установлены"));
    let weak = ui.as_weak();
    ui.on_act_delete_expired(move || ask_exec(&weak.unwrap(), "delete-expired", "Удалить истёкшие", |w, _| ops::plan_delete_expired(w, &mut log), None,
        "Истёкших среди выбранных нет"));
    let weak = ui.as_weak();
    ui.on_delete_one(move || {
        let Some(cur) = with(|s| s.current) else { return };
        ask_exec(&weak.unwrap(), "delete", "Удалить отовсюду", |w, _| ops::plan_delete_expired(w, &mut log), Some(cur),
            "Удалять нечего: удаляются только истёкшие ключи с сертификатом в контейнере");
    });

    let weak = ui.as_weak();
    ui.on_act_revoke(move || {
        let ui = weak.unwrap();
        let mut certs: Vec<([u8; 20], Vec<u8>)> = with(|s| {
            let Some(w) = &s.world else { return vec![] };
            view::scope_indices(w, &scope(s)).iter().filter_map(|&i| w.containers[i].cert.as_ref()).map(|c| (c.thumbprint, c.der.clone())).collect()
        });
        certs.sort();
        certs.dedup_by(|a, b| a.0 == b.0);
        if certs.is_empty() { return show(&ui, "Нет сертификатов для проверки", false); }
        spawn(&ui, &format!("Проверяю отзыв: {} серт.…", certs.len()), false, move || {
            certs.into_iter().map(|(t, der)| (t, revoke::check(&der, 15_000))).collect::<Vec<_>>()
        }, |ui, res| {
            let revoked = res.iter().filter(|r| r.1 == Revocation::Revoked).count();
            let unknown = res.iter().filter(|r| matches!(r.1, Revocation::Unknown(_))).count();
            let n = res.len();
            with(|s| s.cache.extend(res));
            refresh(ui);
            show(ui, &format!("Отзыв проверен: {n}, отозвано {revoked}, не удалось проверить {unknown}"), false);
        });
    });

    let weak = ui.as_weak();
    ui.on_copy_inn(move || {
        let ui = weak.unwrap();
        let inn = with(|s| current_container(s).and_then(|(w, i)| w.containers[i].cert.as_ref()?.inn.clone()));
        if let Some(inn) = inn {
            match rcf::winsys::set_clipboard(&inn) { Ok(()) => show(&ui, "ИНН скопирован", false), Err(e) => show(&ui, &e, true) }
        }
    });
    let weak = ui.as_weak();
    ui.on_copy_thumb(move || {
        let ui = weak.unwrap();
        let t = with(|s| current_container(s).and_then(|(w, i)| w.containers[i].cert.as_ref().map(|c| view::thumb_hex(&c.thumbprint))));
        if let Some(t) = t {
            match rcf::winsys::set_clipboard(&t) { Ok(()) => show(&ui, "Отпечаток скопирован", false), Err(e) => show(&ui, &e, true) }
        }
    });
    let weak = ui.as_weak();
    ui.on_test_key(move || {
        let ui = weak.unwrap();
        if with(|s| s.demo) { return; }
        let Some((fqcn, prov_type)) = with(|s| current_container(s).and_then(|(w, i)| {
            let c = &w.containers[i];
            Some((rcf::container::reader_fqcn(&w.root, &c.name), rcf::store::prov_for(c.cert.as_ref()?, "").prov_type))
        })) else { return };
        spawn(&ui, "Проверяю ключ: введите ПИН в окне КриптоПро…", false, move || rcf::keytest::test_key(&fqcn, prov_type), |ui, r| match r {
            KeyTest::Ok => show(ui, "Ключ открывается", false),
            KeyTest::WrongPin => show(ui, "Неверный ПИН", true),
            KeyTest::Cancelled => show(ui, "Проверка ключа отменена", false),
            KeyTest::Failed(e) => show(ui, &format!("Ключ не открылся: {e}"), true),
        });
    });
    let weak = ui.as_weak();
    ui.on_show_on_k(move || {
        let ui = weak.unwrap();
        let Some(dir) = with(|s| current_container(s).map(|(w, i)| w.containers[i].dir.clone())) else { return };
        if !dir.is_dir() { return show(&ui, &format!("Папки {} нет на диске", dir.display()), true); }
        explorer(&format!("/select,\"{}\"", dir.display()));
    });
    let weak = ui.as_weak();
    ui.on_open_backups(move || {
        let ui = weak.unwrap();
        let root = with(|s| s.world.as_ref().map(|w| w.root.clone())).unwrap_or_else(|| PathBuf::from(ROOT));
        let dir = root.join("_RCF").join("backup");
        if !dir.is_dir() { return show(&ui, "Копий ещё нет: они появятся после первого действия", false); }
        explorer(&format!("\"{}\"", dir.display()));
    });

    let weak = ui.as_weak();
    ui.on_add_archive(move || {
        let ui = weak.unwrap();
        if let Some(p) = rfd::FileDialog::new().set_title("Архив с ключами").add_filter("Архив zip или rar", &["zip", "rar"]).pick_file() {
            start_import(&ui, p);
        }
    });
    let weak = ui.as_weak();
    ui.on_add_folder(move || {
        let ui = weak.unwrap();
        if let Some(p) = rfd::FileDialog::new().set_title("Папка с ключами").pick_folder() { start_import(&ui, p); }
    });
    let weak = ui.as_weak();
    ui.on_add_token(move || {
        spawn(&weak.unwrap(), "Ищу ключи на токенах…", false, rcf::token::list_token_containers, |ui, list| {
            show(ui, "", false);
            if list.is_empty() { return show(ui, "Ключей на токенах не найдено: вставьте токен и повторите", false); }
            let choices = list.iter().map(|t| match &t.cert {
                Some(c) => format!("{}: {}, до {}", t.reader, c.cn, view::date(c.expires())),
                None => format!("{}: без сертификата", t.reader),
            }).collect();
            let root = with(|s| s.world.as_ref().map(|w| w.root.clone())).unwrap_or_else(|| PathBuf::from(ROOT));
            let body = format!("Отмеченный ниже контейнер будет скопирован с токена в {} под именем по правилам, \
                затем установка на компьютер (для всех пользователей), копия в {}.\nКриптоПро спросит ПИН токена и пароль для копии.",
                root.display(), root.join("_RCF").join("backup").display());
            confirm(ui, "Скопировать ключ с токена на K", &body, "", &view::backup_hint(&root, "install"), choices, "Скопировать", Pending::Token { list });
        });
    });

    let weak = ui.as_weak();
    ui.on_confirm_cancel(move || {
        let ui = weak.unwrap();
        ui.set_confirm_visible(false);
        if let Some(p) = with(|s| s.pending.take()) { drop_off_thread(p); }
    });
    let weak = ui.as_weak();
    ui.on_confirm_run(move || {
        let ui = weak.unwrap();
        let choice = ui.get_confirm_choice().max(0) as usize;
        ui.set_confirm_visible(false);
        let Some(p) = with(|s| s.pending.take()) else { return };
        if with(|s| s.demo) { return drop_off_thread(p); }
        match p {
            Pending::Exec { action, label, plan, make, scope, base } => mutate(&ui, &format!("{label}…"), move |w, rp| {
                if action == "rename" && !w.incomplete.is_empty() { return Some(Err(RENAME_INCOMPLETE.into())); }
                let fresh = view::for_scope(w, make(w, rp), &view::rescope(&base, w, &scope));
                if fresh != plan { return None; }
                Some(ops::execute(w, &fresh, action, &mut log).map(|z| format!("Готово, копия: {}", z.display())))
            }),
            Pending::Import { items, tmp } => mutate(&ui, "Добавляю ключи…", move |w, _| {
                let _tmp = tmp; // распакованное удаляется, как только импорт закончен
                let srcs: Vec<PathBuf> = items.iter().map(|i| i.src.clone()).collect();
                let key = |v: &[ImportItem]| v.iter().map(|i| (i.src.clone(), i.cert.thumbprint, i.complete)).collect::<Vec<_>>();
                let fresh = archive::plan_import(w, &srcs).0;
                if key(&fresh) != key(&items) { return None; }
                Some(archive::import(w, &fresh, &mut log).map(|z| format!("Готово, копия: {}", z.display())))
            }),
            Pending::Token { list } => {
                let Some(src) = list.into_iter().nth(choice) else {
                    return confirm(&ui, "Ключ не выбран", "Выбранного ключа нет в списке. Нажмите «Добавить с токена…» ещё раз.",
                        "", "", vec![], "", Pending::Info { _tmp: None });
                };
                mutate(&ui, "Копирую с токена: следуйте окнам КриптоПро…", move |w, _| Some(copy_from_token(w, &src)));
            }
            p @ Pending::Info { .. } => drop_off_thread(p),
        }
    });

    let weak = ui.as_weak();
    ui.on_open_settings(move || {
        let ui = weak.unwrap();
        let st = with(|s| s.settings.clone());
        ui.set_s_auto(st.auto);
        ui.set_s_auto_delete(st.auto_delete);
        ui.set_s_auto_update(st.auto_update);
        ui.set_s_days(st.soon_days.clamp(1, 365) as i32);
        ui.set_settings_visible(true);
    });
    let weak = ui.as_weak();
    ui.on_save_settings(move || {
        let ui = weak.unwrap();
        let (old, demo) = with(|s| (s.settings.clone(), s.demo));
        if demo {
            ui.set_settings_visible(false);
            return show(&ui, "Демо-режим: настройки не сохраняются", false);
        }
        let new = Settings {
            auto: ui.get_s_auto(),
            auto_delete: ui.get_s_auto_delete(),
            auto_update: ui.get_s_auto_update(),
            soon_days: (ui.get_s_days() as i64).clamp(1, 365),
        };
        ui.set_settings_visible(false);
        if new.auto == old.auto { return save_settings(&ui, new, None); }
        let want = new.auto;
        spawn(&ui, if want { "Создаю задачи Планировщика…" } else { "Удаляю задачи Планировщика…" }, true,
            move || rcf::task::task_set(want), move |ui, r| match r {
                Ok(()) => save_settings(ui, new, None),
                // авторежим остаётся как был, остальное сохраняем
                Err(e) => save_settings(ui, Settings { auto: !want, ..new }, Some(format!("Планировщик: {e}"))),
            });
    });
}

fn save_settings(ui: &MainWindow, st: Settings, err: Option<String>) {
    ui.set_s_auto(st.auto);
    if let Err(e) = st.save() { return show(ui, &format!("Настройки не сохранены: {e}"), true); }
    log(&format!("Настройки: авторежим {}, удалять истёкшие {}, обновлять {}, порог {} дн.", st.auto, st.auto_delete, st.auto_update, st.soon_days));
    with(|s| s.settings = st);
    refresh(ui);
    match err { Some(e) => show(ui, &e, true), None => show(ui, "Настройки сохранены", false) }
}

/// `demo` — выдуманный снимок (`--demo` в отладочной сборке): действия не выполняются.
pub fn run(demo: Option<(World, RevCache)>) {
    let demo_off = demo.is_none();
    let ui = MainWindow::new().unwrap();
    with(|s| {
        s.demo = demo.is_some();
        s.settings = if s.demo { Settings::default() } else { Settings::load() };
        ui.set_rows(ModelRc::from(s.rows.clone()));
    });
    ui.set_demo(demo.is_some());
    wire_view(&ui);
    wire_actions(&ui);
    // посреди операции окно не закрывается: прерванная запись хуже ожидания
    let weak = ui.as_weak();
    ui.window().on_close_requested(move || {
        let ui = weak.unwrap();
        // чтение и проверки можно бросить; меняющую работу — нет
        if UPDATING.load(std::sync::atomic::Ordering::SeqCst) {
            show(&ui, "Идёт обновление RCF, подождите", true);
            slint::CloseRequestResponse::KeepWindowShown
        } else if with(|s| s.mutating) {
            show(&ui, "Дождитесь окончания операции: она меняет ключи", true);
            slint::CloseRequestResponse::KeepWindowShown
        } else {
            slint::CloseRequestResponse::HideWindow
        }
    });
    match demo {
        Some((w, cache)) => {
            with(|s| {
                s.rename_plan = ops::plan_rename(&w, &mut |_| {});
                s.current = Some(6);
                s.checked = [&w.containers[2], &w.containers[4], &w.containers[5]].iter().map(|c| c.dir.clone()).collect();
                s.cache = cache;
                s.world = Some(Arc::new(w));
            });
            ui.set_loading(false);
            ui.set_status_line(r"03:00 — авторежим: 2 имени исправлены, 5 сертификатов установлены, копия K:\_RCF\backup\2026-12-17_030004_auto.zip".into());
            refresh(&ui);
        }
        None => spawn(&ui, "Читаю диск K и хранилища пользователей…", false, || {
            // распакованные ключи прошлых импортов, если окно тогда упало или его закрыли
            let n = archive::sweep_import_tmp(Path::new(ROOT));
            if n > 0 { log(&format!("Удалены остатки прошлых импортов: {n}")); }
            load()
        }, apply_load),
    }
    if demo_off && with(|s| s.settings.auto_update) { spawn_update(&ui); }
    ui.run().unwrap();
    // окно закрыто с открытым подтверждением: распакованное удаляется до выхода
    drop(with(|s| s.pending.take()));
}
