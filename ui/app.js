/* Security check UI. No network, no Node: every call goes to the plugin's main part.
   Texts from the project are always set with textContent, never as HTML. */
(async () => {
  const root = document.getElementById("app");
  const bridge = window.kodaPlugin;
  if (!bridge) {
    root.textContent = "Откройте этот плагин внутри Koda Desktop.";
    return;
  }
  // A failure while drawing must not leave an empty page: show what broke.
  const showFailure = (error) => {
    if (root.childElementCount) return;
    root.textContent = `Не удалось показать плагин: ${String((error && error.message) || error)}`;
  };
  window.addEventListener("error", (e) => showFailure(e.error || e.message));
  window.addEventListener("unhandledrejection", (e) => showFailure(e.reason));
  const info = await bridge.info();
  const call = (method, params) => bridge.call(method, params);
  const listeners = {};
  const on = (event, fn) => (listeners[event] = listeners[event] || []).push(fn);
  const setTheme = (t) => (document.documentElement.dataset.theme = t === "light" ? "light" : "dark");
  setTheme(info.theme);
  let sessionId = info.sessionId;
  bridge.subscribe((event, data) => {
    if (event === "theme") setTheme(data);
    if (event === "session") sessionId = typeof data === "string" ? data : null;
    for (const fn of listeners[event] || []) fn(data);
  });
  const openWorkspace = () => call("__koda.openWorkspace", { workspaceId: "scan" });

  // ---------- DOM helpers ----------
  function h(tag, attrs, ...children) {
    const el = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === false || v === null || v === undefined) continue;
      if (k === "class") el.className = v;
      else if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
      else if (k === "style") el.setAttribute("style", v);
      else el.setAttribute(k, v === true ? "" : v);
    }
    for (const c of children.flat())
      if (c !== null && c !== undefined && c !== false) el.append(c instanceof Node ? c : String(c));
    return el;
  }
  const PATHS = {
    shield:
      '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
    shieldCheck:
      '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="m9 12 2 2 4-4"/>',
    shieldAlert:
      '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    bolt: '<path d="M4 14a1 1 0 0 1-.78-1.63l9.9-10.2a.5.5 0 0 1 .86.46l-1.92 6.02A1 1 0 0 0 13 10h7a1 1 0 0 1 .78 1.63l-9.9 10.2a.5.5 0 0 1-.86-.46l1.92-6.02A1 1 0 0 0 11 14z"/>',
    sparkles:
      '<path d="M9.94 15.5A2 2 0 0 0 8.5 14.06l-6.14-1.58a.5.5 0 0 1 0-.96L8.5 9.94A2 2 0 0 0 9.94 8.5l1.58-6.14a.5.5 0 0 1 .96 0L14.06 8.5A2 2 0 0 0 15.5 9.94l6.14 1.58a.5.5 0 0 1 0 .96L15.5 14.06a2 2 0 0 0-1.44 1.44l-1.58 6.14a.5.5 0 0 1-.96 0z"/>',
    lock: '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
    folder:
      '<path d="M20 20a2 2 0 0 0 2-2V8a2 2 0 0 0-2-2h-7.9a2 2 0 0 1-1.69-.9L9.6 3.9A2 2 0 0 0 7.93 3H4a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2Z"/>',
    check: '<path d="M20 6 9 17l-5-5"/>',
    alert: '<circle cx="12" cy="12" r="10"/><path d="M12 8v4"/><path d="M12 16h.01"/>',
    circle: '<circle cx="12" cy="12" r="9"/>',
    file: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/>',
    search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
    map: '<path d="M14.1 6.3 9.9 4.2a2 2 0 0 0-1.8 0L3.6 6.5A1 1 0 0 0 3 7.4v12.1a1 1 0 0 0 1.4.9l3.7-1.9a2 2 0 0 1 1.8 0l4.2 2.1a2 2 0 0 0 1.8 0l4.5-2.3a1 1 0 0 0 .6-.9V5.3a1 1 0 0 0-1.4-.9l-3.7 1.9a2 2 0 0 1-1.8 0Z"/><path d="M15 5.8v15"/><path d="M9 3.2v15"/>',
    plus: '<path d="M12 5v14"/><path d="M5 12h14"/>',
    pause: '<circle cx="12" cy="12" r="9"/><path d="M10 9v6"/><path d="M14 9v6"/>',
    pen: '<path d="M12 20h9"/><path d="M16.5 3.5a2.1 2.1 0 0 1 3 3L7 19l-4 1 1-4Z"/>',
    arrow: '<path d="M5 12h14"/><path d="m12 5 7 7-7 7"/>',
    chevron: '<path d="m9 18 6-6-6-6"/>',
    box: '<path d="M21 8a2 2 0 0 0-1-1.73l-7-4a2 2 0 0 0-2 0l-7 4A2 2 0 0 0 3 8v8a2 2 0 0 0 1 1.73l7 4a2 2 0 0 0 2 0l7-4A2 2 0 0 0 21 16Z"/><path d="m3.3 7 8.7 5 8.7-5"/><path d="M12 22V12"/>',
    key: '<circle cx="7.5" cy="15.5" r="5.5"/><path d="m21 2-9.6 9.6"/><path d="m15.5 7.5 3 3L22 7l-3-3"/>',
    more: '<circle cx="5" cy="12" r="1"/><circle cx="12" cy="12" r="1"/><circle cx="19" cy="12" r="1"/>',
    trash:
      '<path d="M3 6h18"/><path d="M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6"/><path d="M8 6V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/><path d="M10 11v6"/><path d="M14 11v6"/>',
    refresh:
      '<path d="M3 12a9 9 0 0 1 15-6.7L21 8"/><path d="M21 3v5h-5"/><path d="M21 12a9 9 0 0 1-15 6.7L3 16"/><path d="M8 16H3v5"/>',
  };
  const MODE_TITLES = { quick: "Быстрая", standard: "Обычная", full: "Полная" };
  function icon(name, cls) {
    const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
    svg.setAttribute("viewBox", "0 0 24 24");
    svg.setAttribute("aria-hidden", "true");
    svg.setAttribute("class", `i${cls ? ` ${cls}` : ""}`);
    svg.innerHTML = PATHS[name]; // constant markup, never data
    return svg;
  }
  const pr = new Intl.PluralRules("ru");
  const plural = (n, forms) => forms[{ one: 0, few: 1, many: 2 }[pr.select(n)] ?? 2];
  const fmtDate = (t) =>
    t
      ? new Intl.DateTimeFormat("ru", { day: "numeric", month: "long", hour: "2-digit", minute: "2-digit" }).format(
          new Date(t),
        )
      : "";
  const fmtDay = (t) =>
    t ? new Intl.DateTimeFormat("ru", { day: "numeric", month: "short" }).format(new Date(t)) : "";
  /** The last two folders of a path: enough to tell projects with the same name apart. */
  const shortPath = (p) => {
    const parts = String(p).split(/[\\/]/).filter(Boolean);
    return parts.length > 2 ? `…/${parts.slice(-2).join("/")}` : String(p);
  };
  /** From this many projects the picker shows a search field. */
  const PICKER_SEARCH_FROM = 6;
  const critWord = (n) => `${n} ${plural(n, ["критичная", "критичные", "критичных"])}`;
  const minorWord = (n) => `${n} ${plural(n, ["некритичная", "некритичные", "некритичных"])}`;
  // Accusative for «Нашли …» and «… можно поправить позже».
  const critAcc = (n) => `${n} ${plural(n, ["критичную", "критичные", "критичных"])}`;
  const minorAcc = (n) => `${n} ${plural(n, ["некритичную", "некритичные", "некритичных"])}`;
  const problemsAcc = (n) => plural(n, ["проблему", "проблемы", "проблем"]);
  /** «2 критичные и 1 некритичную проблему», without zero parts. */
  const foundText = (c, m) =>
    c && m
      ? `${critAcc(c)} и ${minorAcc(m)} ${problemsAcc(m)}`
      : c
        ? `${critAcc(c)} ${problemsAcc(c)}`
        : `${minorAcc(m)} ${problemsAcc(m)}`;
  const passedText = (n) => `Без замечаний: ${n} ${plural(n, ["проверка", "проверки", "проверок"])}.`;
  const errorText = (e) => String((e && e.message) || e).replace(/^Error:\s*/, "");

  const view = info.viewId || "scan";
  if (view.endsWith(":sidebar")) return sidebar();
  if (view === "fix") return pane();
  return workspace();

  // ================= Workspace: screens 1–3 =================
  async function workspace() {
    const s = {
      screen: "start",
      projects: [],
      projectPath: null,
      mode: "standard",
      model: null,
      project: null,
      ai: { ok: true },
      scanId: null,
      progress: null,
      scan: null,
      details: new Set(),
      menu: null,
      projectMenu: false,
      modelMenu: false,
      confirmStop: false,
      showAllPassed: false,
      showHidden: false,
      showUnsure: false,
      notice: null,
      busy: false,
      steps: [],
    };
    let mosaicEl = null;
    /** The scan last reported to the sidebar; declared before the first render. */
    let reported;
    /** Generation of the background project refresh; declared before the first loadProject. */
    let projectLoad = 0;
    /** Picker rows with the latest check of each project; null until the first answer. */
    let pickerItems = null;
    let pickerQuery = "";
    let pickerListEl = null;

    const st = await call("state");
    Object.assign(s, {
      projects: st.projects,
      projectPath: st.projectPath,
      mode: st.mode,
      model: st.model,
      steps: st.steps,
    });
    if (st.open || st.running) {
      s.scanId = st.open || st.running;
      s.scan = await call("scan.get", { scanId: s.scanId });
      s.screen = s.scan && s.scan.status !== "running" ? "results" : "scan";
    }
    // The screen appears at once; the project profile and the model list arrive in the background.
    render();
    loadProject();

    // Koda adds, renames and removes projects while this page lives: follow its list.
    on("projects", () => refreshProjects());
    document.addEventListener("mousedown", (e) => {
      if (s.projectMenu && !e.target.closest(".project-picker, .pill-change")) closePicker();
      // Closed in place, not by a redraw, so the click that closed it still reaches its card or button.
      if (s.modelMenu && !e.target.closest(".model-pick")) {
        s.modelMenu = false;
        const menu = root.querySelector(".model-menu");
        if (menu) menu.remove();
        const trigger = root.querySelector(".model-trigger");
        if (trigger) trigger.setAttribute("aria-expanded", "false");
      }
    });
    // Back to the window after asking the agent to create files: an empty project may have some now.
    window.addEventListener("focus", () => {
      if (s.screen === "start" && s.project && s.project.empty) loadProject();
    });

    on("scan.progress", (p) => {
      if (p.scanId !== s.scanId) return;
      s.progress = p;
      if (s.screen === "scan") updateScan();
    });
    on("scan.finished", async (p) => {
      if (p.scanId !== s.scanId) return;
      s.scan = await call("scan.get", { scanId: p.scanId });
      s.progress = s.progress ? { ...s.progress, percent: 100 } : null;
      if (s.screen === "scan") render();
      loadProject();
    });
    on("ui.open", async (p) => {
      call("state").catch(() => undefined); // consumes the pending open, nothing to wait for
      if (!p.scanId) {
        // «Новая проверка» in the sidebar: switch at once, refresh the project in the background.
        s.screen = "start";
        s.notice = null;
        render();
        refreshProjects();
        loadProject();
        return;
      }
      s.scanId = p.scanId;
      s.scan = await call("scan.get", { scanId: p.scanId });
      s.screen = s.scan && s.scan.status === "running" ? "scan" : "results";
      s.details.clear();
      render();
    });
    on("fix.updated", async (p) => {
      if (s.screen === "results" && p.scanId === s.scanId) {
        s.scan = await call("scan.get", { scanId: s.scanId });
        render();
      }
    });
    on("history.changed", () => s.screen === "start" && loadProject());
    // A report deleted from the sidebar: leave it for the start screen.
    on("scan.deleted", (p) => {
      if (s.screen === "start" || p.scanId !== s.scanId) return;
      s.screen = "start";
      s.scanId = null;
      s.scan = null;
      s.notice = null;
      render();
      loadProject();
    });

    /**
     * Re-reads the projects from Koda. A removed current project gives way to the first one;
     * an open picker redraws only its list, so the search keeps focus.
     */
    async function refreshProjects() {
      const list = await call("projects").catch(() => null);
      if (!Array.isArray(list)) return;
      const before = JSON.stringify(s.projects);
      pickerItems = list;
      s.projects = list.map((x) => ({ path: x.path, name: x.name }));
      if (!s.projects.some((x) => x.path === s.projectPath)) {
        s.projectPath = s.projects.length ? s.projects[0].path : null;
        s.project = null;
        s.projectMenu = false;
        if (s.screen === "start") render();
        loadProject();
        return;
      }
      if (s.screen !== "start") return;
      if (s.projectMenu && pickerListEl && pickerListEl.isConnected) {
        if (JSON.stringify(s.projects) === before) fillPickerList();
        else {
          // The search field appears or goes with the list size: redraw the menu, keep the query and focus.
          const focused = document.activeElement && document.activeElement.classList.contains("picker-search");
          render();
          const search = root.querySelector(".picker-search");
          if (focused && search) search.focus();
        }
      } else if (JSON.stringify(s.projects) !== before) render();
    }

    /**
     * Refreshes the project profile and AI availability without blocking the screen: it redraws
     * the start screen when the answers come. A later call wins over an earlier one.
     */
    function loadProject() {
      if (!s.projectPath) return Promise.resolve();
      const token = ++projectLoad;
      const projectPath = s.projectPath;
      return Promise.all([
        call("project.info", { projectPath }).catch(() => null),
        call("ai.available", { projectPath }).catch(() => ({ ok: false, reason: "Не получилось подключиться к ИИ" })),
      ]).then(([project, ai]) => {
        if (token !== projectLoad || projectPath !== s.projectPath) return;
        s.project = project;
        s.ai = ai;
        if (!ai.ok && s.mode !== "quick") s.mode = "quick";
        if (s.screen === "start") render();
      });
    }

    function render() {
      // The sidebar highlights the report shown here.
      const current = s.screen === "start" ? null : s.scanId;
      if (current !== reported) {
        reported = current;
        call("ui.current", { scanId: current }).catch(() => undefined);
      }
      mosaicEl = null;
      root.replaceChildren(
        s.screen === "scan" ? scanScreen() : s.screen === "results" ? resultsScreen() : startScreen(),
      );
      if (s.screen === "scan") updateScan();
    }

    async function startScan(mode) {
      s.busy = true;
      try {
        const r = await call("scan.start", { projectPath: s.projectPath, mode: mode || s.mode, model: s.model });
        s.scanId = r.scanId;
        s.scan = await call("scan.get", { scanId: r.scanId });
        s.progress = null;
        s.confirmStop = false;
        s.screen = "scan";
      } catch (e) {
        s.notice = errorText(e);
      }
      s.busy = false;
      render();
    }

    // ---- Screen 1 ----
    function startScreen() {
      if (!s.projects.length)
        return h(
          "div",
          { class: "wrap narrow", style: "padding-top: 96px" },
          heroSvg(),
          h("h1", { class: "h1" }, "Проверим ваш проект на уязвимости"),
          h("p", { class: "lead" }, "Откройте проект в Koda, и он появится здесь."),
        );
      const p = s.project;
      const last = p && p.last;
      const projectName = (s.projects.find((x) => x.path === s.projectPath) || {}).name || "";
      return h(
        "div",
        { class: "wrap narrow compact" },
        heroSvg("sm"),
        h(
          "div",
          { class: "stack", style: "gap: 8px; align-items: center" },
          h("h1", { class: "h1 start-title" }, "Проверим ваш проект на уязвимости"),
          h(
            "p",
            { class: "lead sm", style: "max-width: 560px" },
            "Найдём забытые ключи и пароли, устаревшие библиотеки и места, через которые посторонний может добраться до данных ваших пользователей.",
          ),
        ),
        projectPill(projectName, p),
        p && p.empty ? emptyProjectNote() : null,
        h(
          "fieldset",
          { class: "opts" },
          h("legend", {}, "Как проверить"),
          option(
            "quick",
            "bolt",
            "Быстрая",
            1,
            "Без ИИ",
            "Ищет забытые ключи и пароли, библиотеки с известными уязвимостями и опасные настройки.",
          ),
          option(
            "standard",
            "sparkles",
            "Обычная",
            2,
            "ИИ · самое важное",
            s.ai.ok
              ? "Всё из быстрой, плюс ИИ разбирает самые рискованные места: вход, права доступа, API и платежи."
              : aiUnavailable(),
            !s.ai.ok,
          ),
          option(
            "full",
            "shield",
            "Полная",
            3,
            "ИИ · весь код",
            s.ai.ok
              ? "ИИ читает каждый файл проекта. Самая тщательная, но на большом проекте идёт дольше всех. Хороша перед публикацией."
              : aiUnavailable(),
            !s.ai.ok,
          ),
        ),
        modelPicker(),
        s.notice ? h("div", { class: "k-notice error", role: "alert" }, h("span", { class: "k-dot" }), s.notice) : null,
        last
          ? h(
              "p",
              { class: "muted" },
              `Прошлая проверка ${fmtDate(last.finishedAt)}: ${last.counts.critical ? `${critWord(last.counts.critical)} ${plural(last.counts.critical, ["проблема", "проблемы", "проблем"])}` : "критичных проблем нет"}. `,
              h("button", { class: "k-btn ghost sm", type: "button", onclick: () => openScan(last.scanId) }, "Открыть"),
            )
          : null,
        h(
          "button",
          {
            class: "k-btn primary btn-lg",
            type: "button",
            style: "min-width: 260px",
            disabled: s.busy || !s.projectPath || !!(p && p.empty),
            onclick: () => startScan(),
          },
          icon("shield"),
          last ? "Проверить снова" : "Проверить проект",
        ),
        h(
          "p",
          { class: "row cap muted start-foot" },
          icon("lock"),
          "Проверка ничего не меняет в коде, и её можно остановить в любой момент.",
        ),
      );
    }

    // ---- Project picker ----
    function projectPill(projectName, p) {
      return h(
        "div",
        { class: "pill" },
        icon("folder", "muted"),
        h("span", { class: "pill-name", title: s.projectPath || "" }, projectName),
        p ? h("span", { class: "muted pill-label" }, p.empty ? "пока пусто" : p.profile.label) : null,
        h(
          "button",
          {
            class: "k-btn ghost sm pill-change",
            type: "button",
            "aria-haspopup": "dialog",
            "aria-expanded": s.projectMenu ? "true" : "false",
            onclick: () => (s.projectMenu ? closePicker() : openPicker()),
          },
          "Сменить",
        ),
        s.projectMenu ? projectMenu() : null,
      );
    }

    function emptyProjectNote() {
      return h(
        "div",
        { class: "k-notice empty-note", role: "status" },
        h("span", { class: "k-dot" }),
        h(
          "span",
          {},
          "В проекте пока нет файлов, проверять нечего. Попросите агента в чате что-нибудь сделать, и после этого запускайте проверку. ",
          h("button", { class: "k-btn ghost sm", type: "button", onclick: () => loadProject() }, "Посмотреть ещё раз"),
        ),
      );
    }

    function openPicker() {
      s.projectMenu = true;
      pickerQuery = "";
      render();
      const search = root.querySelector(".picker-search");
      if (search) search.focus();
      refreshProjects();
    }

    function closePicker() {
      if (!s.projectMenu) return;
      s.projectMenu = false;
      pickerListEl = null;
      render();
      const change = root.querySelector(".pill-change");
      if (change) change.focus();
    }

    function pickProject(projectPath) {
      s.projectMenu = false;
      pickerListEl = null;
      if (projectPath !== s.projectPath) {
        s.projectPath = projectPath;
        s.project = null;
        s.notice = null;
      }
      render();
      loadProject();
    }

    /** The menu itself; its list is redrawn in place so typing in the search keeps focus. */
    function projectMenu() {
      const items = pickerItems || s.projects;
      pickerListEl = h("div", { class: "picker-list", role: "listbox", "aria-label": "Проекты" });
      fillPickerList();
      return h(
        "div",
        {
          class: "k-menu project-picker",
          role: "dialog",
          "aria-label": "Выбор проекта",
          onkeydown: (e) => {
            if (e.key === "Escape") {
              e.stopPropagation();
              closePicker();
            }
          },
        },
        items.length > PICKER_SEARCH_FROM
          ? h("input", {
              class: "k-input picker-search",
              type: "search",
              placeholder: "Найти проект",
              "aria-label": "Найти проект",
              value: pickerQuery,
              oninput: (e) => {
                pickerQuery = e.target.value;
                fillPickerList();
              },
              onkeydown: (e) => {
                if (e.key !== "Enter") return;
                const first = filteredPickerItems()[0];
                if (first) pickProject(first.path);
              },
            })
          : null,
        pickerListEl,
        h(
          "p",
          { class: "picker-hint" },
          "Нет нужного проекта? Откройте или создайте его в Koda, и он сразу появится здесь.",
        ),
      );
    }

    function filteredPickerItems() {
      const items = pickerItems || s.projects;
      const q = pickerQuery.trim().toLowerCase();
      return q ? items.filter((x) => x.name.toLowerCase().includes(q) || x.path.toLowerCase().includes(q)) : items;
    }

    function fillPickerList() {
      if (!pickerListEl) return;
      const items = filteredPickerItems();
      pickerListEl.replaceChildren(
        ...(items.length
          ? items.map((x) =>
              h(
                "button",
                {
                  type: "button",
                  class: "picker-row",
                  role: "option",
                  title: x.path,
                  "aria-selected": x.path === s.projectPath ? "true" : "false",
                  "aria-current": x.path === s.projectPath ? "true" : "false",
                  onclick: () => pickProject(x.path),
                },
                h(
                  "span",
                  { class: "picker-main" },
                  h("span", { class: "picker-name" }, x.name),
                  h("span", { class: "picker-path" }, shortPath(x.path)),
                ),
                lastCheckBadge(x.last),
              ),
            )
          : [h("p", { class: "picker-empty" }, "Ничего не нашлось")]),
      );
    }

    /** Status of the latest check in a picker row; undefined while the list is loading. */
    function lastCheckBadge(last) {
      if (last === undefined) return null;
      const badge = (cls, text, when) =>
        h(
          "span",
          { class: "picker-status" },
          h("span", { class: cls }, text),
          when ? h("span", { class: "picker-when" }, fmtDay(when)) : null,
        );
      if (!last) return badge("muted", "Не проверялся");
      const when = last.finishedAt || last.startedAt;
      if (last.status === "running") return badge("accent", "Идёт проверка");
      if (last.status === "done" || last.status === "partial") {
        const c = last.counts || {};
        if (c.critical) return badge("crit", critWord(c.critical), when);
        if (c.minor) return badge("muted", minorWord(c.minor), when);
        if (last.status === "partial") return badge("muted", "Проверено частично", when);
        return badge("ok", "Без проблем", when);
      }
      if (last.status === "failed") return badge("muted", "Не удалась", when);
      return badge("muted", "Не закончена", when);
    }

    function aiUnavailable() {
      return `Сейчас недоступна. ${s.ai.reason || "Не получилось подключиться к ИИ"}.`;
    }

    /** A way to check: what it looks at (a depth scale of 1–3 and a short label) and what it finds. No durations: they depend on the model. */
    function option(mode, ic, title, depth, scope, desc, disabled) {
      return h(
        "label",
        { class: "opt" },
        h("input", {
          type: "radio",
          class: "k-radio",
          name: "mode",
          value: mode,
          checked: s.mode === mode,
          disabled: !!disabled,
          onchange: () => {
            s.mode = mode;
            s.modelMenu = false;
            render();
          },
        }),
        mode === "standard" && !disabled ? h("span", { class: "tag ai opt-badge" }, "Рекомендуем") : null,
        h("span", { class: "ico" }, icon(ic)),
        h("span", { class: "t" }, title),
        h(
          "span",
          { class: "scope" },
          h(
            "span",
            { class: "depth", "aria-hidden": "true" },
            [1, 2, 3].map((n) => h("i", { class: n <= depth ? "on" : "" })),
          ),
          scope,
        ),
        h("span", { class: "d" }, desc),
      );
    }

    /** Model of the AI audit: the project's model in Koda unless the user picks another one. */
    function modelPicker() {
      const models = (s.ai && s.ai.models) || [];
      if (s.mode === "quick" || !s.ai.ok || !models.length) return null;
      if (s.model && !models.some((m) => m.modelId === s.model)) s.model = null;
      if (s.model === s.ai.currentModelId) s.model = null;
      const projectModel = models.find((m) => m.modelId === s.ai.currentModelId);
      const chosen = s.model ? models.find((m) => m.modelId === s.model) : projectModel;
      return h(
        "div",
        { class: "model-box" },
        h("span", { class: "ico" }, icon("sparkles")),
        h(
          "span",
          { class: "model-text" },
          h("span", { class: "model-title", id: "model-label" }, "Модель ИИ"),
          h("span", { class: "model-sub" }, "Будет искать уязвимости. По умолчанию та же, что в проекте."),
        ),
        h(
          "div",
          { class: "model-pick" },
          h(
            "button",
            {
              class: "model-trigger",
              type: "button",
              "aria-haspopup": "listbox",
              "aria-expanded": s.modelMenu ? "true" : "false",
              "aria-labelledby": "model-label model-current",
              onclick: () => (s.modelMenu ? closeModelMenu() : openModelMenu()),
            },
            h("span", { class: "model-current", id: "model-current" }, chosen ? chosen.name : "Как в проекте"),
            !s.model && projectModel ? h("span", { class: "model-default" }, "в проекте") : null,
            icon("chevron", "model-caret"),
          ),
          s.modelMenu ? modelMenu(models) : null,
        ),
      );
    }

    function modelMenu(models) {
      const selected = s.model || s.ai.currentModelId;
      const pick = (modelId) => {
        s.model = modelId === s.ai.currentModelId ? null : modelId;
        closeModelMenu();
      };
      return h(
        "div",
        {
          class: "k-menu model-menu",
          role: "listbox",
          "aria-labelledby": "model-label",
          onkeydown: (e) => {
            if (e.key === "Escape") {
              e.stopPropagation();
              closeModelMenu();
              return;
            }
            if (e.key !== "ArrowDown" && e.key !== "ArrowUp") return;
            e.preventDefault();
            const rows = [...e.currentTarget.querySelectorAll(".model-option")];
            const i = rows.indexOf(document.activeElement);
            const next = rows[(i + (e.key === "ArrowDown" ? 1 : -1) + rows.length) % rows.length];
            if (next) next.focus();
          },
        },
        models.map((m) =>
          h(
            "button",
            {
              type: "button",
              class: "model-option",
              role: "option",
              "aria-selected": m.modelId === selected ? "true" : "false",
              "aria-current": m.modelId === selected ? "true" : "false",
              onclick: () => pick(m.modelId),
            },
            h("span", { class: "model-option-name" }, m.name),
            m.modelId === s.ai.currentModelId ? h("span", { class: "model-default" }, "в проекте") : null,
            m.modelId === selected ? icon("check", "model-check") : h("span", { class: "model-check" }),
          ),
        ),
      );
    }

    function openModelMenu() {
      s.modelMenu = true;
      render();
      const menu = root.querySelector(".model-menu");
      const row = menu && (menu.querySelector('[aria-selected="true"]') || menu.querySelector(".model-option"));
      if (row) row.focus();
    }

    function closeModelMenu() {
      if (!s.modelMenu) return;
      s.modelMenu = false;
      render();
      const trigger = root.querySelector(".model-trigger");
      if (trigger) trigger.focus();
    }

    function heroSvg(size) {
      const svg = document.createElementNS("http://www.w3.org/2000/svg", "svg");
      svg.setAttribute("viewBox", "0 0 120 120");
      svg.setAttribute("class", size ? `hero ${size}` : "hero");
      svg.setAttribute("aria-hidden", "true");
      svg.innerHTML =
        '<circle cx="60" cy="60" r="58" fill="none" style="stroke: var(--border)"/><circle cx="60" cy="60" r="44" fill="none" style="stroke: var(--border)"/><circle cx="60" cy="60" r="30" fill="none" style="stroke: var(--border-strong)"/><circle cx="98" cy="38" r="3.5" style="fill: var(--accent-text)"/><circle cx="5.5" cy="40" r="2.5" style="fill: var(--text-subtle)"/><circle cx="45" cy="101" r="2.5" style="fill: var(--text-subtle)"/><g transform="translate(43.2 43.2) scale(1.4)" fill="none" style="stroke: var(--text); stroke-width: 1.3; stroke-linecap: round; stroke-linejoin: round">' +
        PATHS.shieldCheck +
        "</g>";
      return svg;
    }

    async function openScan(scanId) {
      s.scanId = scanId;
      s.scan = await call("scan.get", { scanId });
      s.screen = s.scan && s.scan.status === "running" ? "scan" : "results";
      render();
    }

    // ---- Screen 2 ----
    function scanScreen() {
      const wrap = h("div", { class: "wrap" });
      wrap.append(
        h(
          "div",
          { class: "stack", style: "gap: 12px" },
          h(
            "div",
            { class: "row", style: "align-items: flex-end; gap: 16px" },
            h(
              "div",
              { class: "stack", style: "gap: 4px; min-width: 0" },
              h("h1", { class: "h1", id: "scan-title" }),
              h("p", { class: "muted", id: "scan-step", style: "font-size: 14px", "aria-live": "polite" }),
            ),
            h("span", { class: "spacer" }),
            h("span", { class: "h1", id: "scan-pct", style: "font-variant-numeric: tabular-nums" }),
          ),
          h(
            "div",
            {
              class: "bar",
              role: "progressbar",
              "aria-label": "Ход проверки",
              "aria-valuemin": "0",
              "aria-valuemax": "100",
              id: "scan-bar",
            },
            h("span"),
          ),
        ),
      );
      mosaicEl = h("div", { class: "mosaic", role: "img", "aria-label": "Файлы проекта" });
      wrap.append(
        h(
          "section",
          { class: "panel", "aria-label": "Файлы проекта" },
          mosaicEl,
          h(
            "div",
            { class: "row cap muted", style: "gap: 20px; flex-wrap: wrap" },
            legend("background: var(--border-strong)", "проверено"),
            legend("background: var(--accent-text)", "проверяется сейчас"),
            legend("background: var(--danger)", "критично"),
            legend("box-shadow: inset 0 0 0 2px var(--danger)", "некритично"),
            h("span", { class: "spacer" }),
            h("span", {}, "Каждый квадрат обозначает несколько файлов"),
          ),
        ),
        h(
          "div",
          { class: "split" },
          h("section", { "aria-label": "Что делаю" }, h("div", { class: "steps", id: "scan-steps" })),
          h(
            "section",
            { class: "card", "aria-label": "Уже нашли", style: "gap: 14px" },
            h("span", { style: "font-weight: 600" }, "Уже нашли"),
            h(
              "div",
              { class: "row" },
              h("span", { class: "tag crit" }, icon("alert"), "Критично"),
              h("span", { class: "spacer" }),
              h("b", { class: "num", id: "n-crit" }, "0"),
            ),
            h(
              "div",
              { class: "row" },
              h("span", { class: "tag minor" }, icon("circle"), "Некритично"),
              h("span", { class: "spacer" }),
              h("b", { class: "num", id: "n-minor" }, "0"),
            ),
            h("p", { class: "cap muted" }, "Что это значит и как исправить, расскажем после проверки."),
          ),
        ),
        h("section", { class: "card ai-now", id: "scan-ai", "aria-label": "Что сейчас делает ИИ", hidden: true }),
        h("div", { class: "actions", id: "scan-actions", style: "min-height: 48px" }),
      );
      return wrap;
    }

    /**
     * «ИИ-аудит» block of the scan screen. Its height never changes while the scan runs: one slot
     * per agent (free slots say so) and a journal of exactly six rows, empty ones kept as space.
     */
    const JOURNAL_ROWS = 6;
    const ROLE_ICON = { Картограф: "map", Аудитор: "search", Проверяющий: "check", "Автор текстов": "pen" };
    const KIND_ICON = { read: "file", search: "search", write: "pen", think: "sparkles", other: "sparkles" };
    function drawAiNow(p, finished) {
      const box = document.getElementById("scan-ai");
      if (!box) return;
      const ai = p && p.ai;
      const step = p && (p.steps || []).find((x) => x.id === "ai");
      if (finished || !ai || !step) {
        box.hidden = true;
        return;
      }
      box.hidden = false;
      const started = step.status !== "wait";
      // Why a free slot waits, by the stage of the AI step.
      const IDLE = {
        waiting: ["Ждёт своей очереди", "Начнёт после проверки ключей и библиотек"],
        map: ["Ждёт карту проверки", "Получит свою область, когда картограф разделит проект"],
        audit: ["Свободен", "Возьмёт следующую область или находку"],
        texts: ["Закончил", "Свои области проверил"],
      };
      const idle = IDLE[started ? ai.phase || "audit" : "waiting"] || IDLE.audit;
      const lane = (a) =>
        a
          ? h(
              "div",
              { class: "lane" },
              h("span", { class: "lane-ico" }, icon(ROLE_ICON[a.role] || "sparkles")),
              h(
                "div",
                { class: "lane-body" },
                h("div", { class: "lane-title" }, h("b", {}, a.role), h("span", { class: "muted" }, a.task)),
                h("div", { class: "lane-action" }, icon(KIND_ICON[a.kind] || "sparkles"), h("span", {}, a.action)),
              ),
            )
          : h(
              "div",
              { class: "lane idle" },
              h("span", { class: "lane-ico" }, h("i", { class: "hollow" })),
              h(
                "div",
                { class: "lane-body" },
                h("div", { class: "lane-title" }, h("span", { class: "muted" }, idle[0])),
                h("div", { class: "lane-action" }, h("span", {}, idle[1])),
              ),
            );
      const rows = (ai.feed || []).slice().reverse().slice(0, JOURNAL_ROWS);
      const journal = [];
      for (let i = 0; i < JOURNAL_ROWS; i++) {
        const f = rows[i];
        journal.push(
          f
            ? h(
                "div",
                { class: `journal-row${i === 0 ? " latest" : ""}` },
                icon(KIND_ICON[f.kind] || "sparkles"),
                h("span", { class: "journal-text" }, f.text),
                h("span", { class: "journal-role" }, f.role),
              )
            : h(
                "div",
                { class: "journal-row empty", "aria-hidden": "true" },
                i === 0 && !rows.length
                  ? h("span", { class: "journal-text" }, "Здесь появятся файлы, которые читает ИИ")
                  : null,
              ),
        );
      }
      box.replaceChildren(
        h(
          "div",
          { class: "ai-head" },
          h(
            "div",
            { class: "stack", style: "gap: 2px; min-width: 0" },
            h("b", {}, "ИИ-аудит"),
            h(
              "span",
              { class: "cap muted" },
              "Агенты читают код как специалист по безопасности и ничего в нём не меняют",
            ),
          ),
        ),
        h("div", { class: "lanes" }, (ai.lanes || []).map(lane)),
        h(
          "div",
          { class: "journal", "aria-label": "Журнал действий ИИ" },
          h("span", { class: "journal-label" }, "Журнал"),
          journal,
        ),
      );
    }

    function legend(style, text) {
      return h("span", { class: "row", style: "gap: 6px" }, h("span", { class: "key", style }), text);
    }

    function updateScan() {
      const scan = s.scan;
      const p = s.progress;
      const status = scan ? scan.status : "running";
      const finished = status !== "running";
      const name = (p && p.projectName) || (scan && scan.projectName) || "";
      const title = document.getElementById("scan-title");
      if (!title) return;
      title.textContent = finished
        ? {
            done: "Проверка завершена",
            partial: "Проверка завершена частично",
            cancelled: "Проверка остановлена",
            interrupted: "Проверка прервалась",
            failed: "Проверка не удалась",
          }[status] || "Проверка завершена"
        : `Проверяем ${name}`;
      document.getElementById("scan-step").textContent = finished
        ? name
        : (p && p.stepText) || "Смотрим, из чего состоит проект";
      const pct =
        finished && status !== "cancelled" && status !== "interrupted"
          ? 100
          : (p && p.percent) || (scan && scan.percent) || 0;
      document.getElementById("scan-pct").textContent = `${pct}%`;
      const bar = document.getElementById("scan-bar");
      bar.setAttribute("aria-valuenow", String(pct));
      bar.firstChild.style.width = `${pct}%`;
      // Mosaic: real tiles from the main part.
      const tiles = (p && p.tiles) || "";
      if (mosaicEl) {
        const n = Math.max(tiles.length, 28);
        while (mosaicEl.children.length < n) mosaicEl.append(h("i"));
        while (mosaicEl.children.length > n) mosaicEl.lastChild.remove();
        for (let i = 0; i < n; i++) {
          const t = finished && tiles[i] === "s" ? "d" : tiles[i] || "w";
          mosaicEl.children[i].className = t === "w" ? "" : t;
        }
        const c = [...tiles].filter((x) => x === "c").length;
        mosaicEl.setAttribute(
          "aria-label",
          `Файлы проекта: проверено ${pct}%, ${c ? `с критичными проблемами: ${c}` : "критичных проблем нет"}`,
        );
      }
      const steps =
        (p && p.steps) ||
        s.steps.filter((x) => !(scan && scan.mode === "quick" && x.id === "ai")).map((x) => ({ ...x, status: "wait" }));
      const box = document.getElementById("scan-steps");
      box.replaceChildren(
        ...steps.map((st) => {
          const state = finished && st.status === "running" ? "wait" : st.status;
          const ic =
            state === "done"
              ? icon("check")
              : state === "running"
                ? h("i", { class: "spin" })
                : state === "failed"
                  ? icon("alert", "muted")
                  : h("i", { class: "hollow" });
          return h(
            "div",
            { class: `step ${state}` },
            h("span", { class: "s-ico" }, ic),
            h(
              "span",
              {},
              st.label,
              state === "failed" ? h("span", { class: "why" }, `Не удалось: ${st.reason || "ошибка"}`) : null,
            ),
          );
        }),
      );
      const counts = finished && scan ? scan.counts : (p && p.counts) || { critical: 0, minor: 0 };
      document.getElementById("n-crit").textContent = String(counts.critical);
      document.getElementById("n-minor").textContent = String(counts.minor);
      drawAiNow(p, finished || (scan && scan.mode === "quick"));
      const actions = document.getElementById("scan-actions");
      if (!finished) {
        actions.replaceChildren(
          ...(s.confirmStop
            ? [
                h("span", {}, "Остановить проверку? Найденное сохранится."),
                h(
                  "button",
                  {
                    class: "k-btn danger",
                    type: "button",
                    onclick: () => ((s.confirmStop = false), call("scan.cancel", { scanId: s.scanId })),
                  },
                  "Остановить",
                ),
                h(
                  "button",
                  { class: "k-btn", type: "button", onclick: () => ((s.confirmStop = false), updateScan()) },
                  "Продолжить",
                ),
              ]
            : [
                h(
                  "button",
                  { class: "k-btn", type: "button", onclick: () => ((s.confirmStop = true), updateScan()) },
                  "Остановить",
                ),
                h(
                  "span",
                  { class: "cap muted" },
                  "Можно уйти в чат, проверка продолжится. Когда закончим, придёт уведомление.",
                ),
              ]),
        );
      } else if (status === "done" || status === "partial") {
        actions.replaceChildren(
          h(
            "button",
            { class: "k-btn primary btn-xl", type: "button", onclick: () => ((s.screen = "results"), render()) },
            "Смотреть результат",
            icon("arrow"),
          ),
          h(
            "span",
            { class: "cap muted" },
            counts.critical || counts.minor
              ? `Готово. Нашли ${foundText(counts.critical, counts.minor)}.`
              : status === "partial"
                ? "Часть проверок не завершилась."
                : "Готово. Проблем не нашли.",
          ),
        );
      } else {
        actions.replaceChildren(
          status === "interrupted"
            ? h(
                "button",
                {
                  class: "k-btn primary",
                  type: "button",
                  onclick: async () => (
                    await call("scan.resume", { scanId: s.scanId }),
                    (s.scan.status = "running"),
                    render()
                  ),
                },
                "Продолжить",
              )
            : h(
                "button",
                { class: "k-btn primary", type: "button", onclick: () => ((s.screen = "results"), render()) },
                "Смотреть найденное",
              ),
          h("button", { class: "k-btn", type: "button", onclick: () => startScan(scan && scan.mode) }, "Начать заново"),
        );
      }
    }

    // ---- Screen 3 ----
    function resultsScreen() {
      const scan = s.scan;
      if (!scan)
        return h(
          "div",
          { class: "wrap" },
          h("p", {}, "Проверка не найдена."),
          h("button", { class: "k-btn", type: "button", onclick: () => ((s.screen = "start"), render()) }, "Назад"),
        );
      const visible = scan.findings.filter((f) => f.status !== "dismissed");
      const crit = visible.filter((f) => f.severity === "critical");
      const minor = visible.filter((f) => f.severity === "minor");
      // Candidates the AI could not confirm: worth a look, but not mixed with real findings.
      const unsure = minor.filter((f) => f.source === "ai" && f.verdict === "uncertain");
      const sure = minor.filter((f) => !unsure.includes(f));
      const openCrit = crit.filter((f) => f.status !== "fixed");
      const hidden = scan.findings.filter((f) => f.status === "dismissed");
      const nC = scan.counts.critical,
        nM = scan.counts.minor,
        nP = scan.passed.length;
      const incomplete =
        scan.status === "failed" ||
        scan.status === "cancelled" ||
        scan.status === "interrupted" ||
        scan.status === "partial";
      const title = nC
        ? `Нашли ${critAcc(nC)} ${problemsAcc(nC)}`
        : incomplete
          ? "Проверка завершена не полностью"
          : nM
            ? "Критичных проблем нет"
            : "Проблем не нашли";
      const passedLine = nP ? ` ${passedText(nP)}` : "";
      const lead = nC
        ? `${nC === 1 ? "Её" : "Их"} стоит исправить до публикации.${nM ? ` Ещё ${minorAcc(nM)} ${problemsAcc(nM)} можно поправить позже.` : ""}${passedLine}`
        : nM
          ? `Нашли ${minorAcc(nM)} ${problemsAcc(nM)}, ${nM === 1 ? "её" : "их"} можно поправить позже.${passedLine}`
          : incomplete
            ? "Подробности о пропущенных проверках собраны ниже."
            : `${nP ? `${passedText(nP)} ` : ""}Это не гарантия полной безопасности, но явных проблем нет.`;
      const head = h(
        "header",
        { class: "row", style: "align-items: flex-start; gap: 16px" },
        h("span", { class: "ico lg" }, icon(nC ? "shieldAlert" : "shieldCheck")),
        h(
          "div",
          { class: "stack", style: "gap: 8px; min-width: 0" },
          h("h1", { class: "h1" }, title),
          h("p", { class: "lead" }, lead),
          h(
            "p",
            { class: "cap muted" },
            `${MODE_TITLES[scan.mode] || "Полная"} проверка`,
            scan.mode !== "quick" && scan.modelId
              ? ` · модель ${(((s.ai && s.ai.models) || []).find((m) => m.modelId === scan.modelId) || {}).name || scan.modelId}`
              : "",
            scan.finishedAt ? ` · ${fmtDate(scan.finishedAt)}` : "",
          ),
          h(
            "div",
            { class: "actions", style: "margin-top: 8px" },
            openCrit.length
              ? h(
                  "button",
                  { class: "k-btn primary", type: "button", onclick: () => fix(openCrit.map((f) => f.id)) },
                  icon("sparkles"),
                  "Исправить критичные с ИИ",
                )
              : null,
            h(
              "button",
              { class: "k-btn", type: "button", onclick: () => startScan(scan.mode) },
              icon("refresh"),
              "Проверить снова",
            ),
            h(
              "button",
              {
                class: "k-btn ghost",
                type: "button",
                onclick: () => ((s.screen = "start"), render(), loadProject()),
              },
              "К началу",
            ),
          ),
        ),
      );
      const notices = [];
      if (scan.status === "failed")
        notices.push(
          h(
            "div",
            { class: "k-notice", role: "status" },
            scan.notChecked.find((line) => line.id === "storage" || line.id === "failed")?.text ||
              "Не удалось завершить проверку",
          ),
        );
      if (s.notice)
        notices.push(h("div", { class: "k-notice", role: "status" }, h("span", { class: "k-dot" }), s.notice));
      if (scan.mode === "quick")
        notices.push(
          h(
            "div",
            { class: "k-notice" },
            h("span", { class: "k-dot" }),
            "Это была быстрая проверка. С ИИ агенты ещё поищут уязвимости в логике кода. ",
            h(
              "button",
              { class: "k-btn ghost sm", type: "button", onclick: () => startScan("standard") },
              "Запустить обычную",
            ),
          ),
        );
      else if (scan.mode === "standard" && scan.status !== "running")
        notices.push(
          h(
            "div",
            { class: "k-notice" },
            h("span", { class: "k-dot" }),
            "Это была обычная проверка: ИИ прочитал самые рискованные части кода. Полная охватит больше файлов, это дольше. ",
            h(
              "button",
              { class: "k-btn ghost sm", type: "button", onclick: () => startScan("full") },
              "Запустить полную",
            ),
          ),
        );
      const aiStage = scan.stages.find((x) => x.id === "ai");
      if (scan.mode !== "quick" && aiStage && aiStage.status === "failed")
        notices.push(
          h(
            "div",
            { class: "k-notice error" },
            h("span", { class: "k-dot" }),
            "ИИ не закончил проверку, поэтому здесь только результаты быстрой части. ",
            h(
              "button",
              {
                class: "k-btn ghost sm",
                type: "button",
                onclick: async () => (
                  await call("scan.resume", { scanId: scan.id }),
                  (s.screen = "scan"),
                  (s.scan.status = "running"),
                  render()
                ),
              },
              "Повторить",
            ),
          ),
        );
      // Areas the AI did not get to: the findings here are not the whole picture, and the check can
      // go on with just those areas.
      const missed = scan.notChecked.filter((c) => c.id.startsWith("area:"));
      if (scan.mode !== "quick" && missed.length && !(aiStage && aiStage.status === "failed")) {
        const names = missed.map((c) => (/«(.+)»/.exec(c.text) || [])[1]).filter(Boolean);
        const shown = names
          .slice(0, 3)
          .map((n) => `«${n}»`)
          .join(", ");
        const more = names.length > 3 ? ` и ещё ${names.length - 3}` : "";
        notices.push(
          h(
            "div",
            { class: "k-notice error", role: "status" },
            h("span", { class: "k-dot" }),
            `Проверка неполная: ИИ не проверил ${missed.length} ${plural(missed.length, ["область", "области", "областей"])}` +
              `${shown ? ` (${shown}${more})` : ""}. Найденное здесь не вся картина. `,
            h(
              "button",
              {
                class: "k-btn ghost sm",
                type: "button",
                onclick: async () => (
                  await call("scan.resume", { scanId: scan.id }),
                  (s.screen = "scan"),
                  (s.scan.status = "running"),
                  render()
                ),
              },
              "Проверить пропущенное",
            ),
          ),
        );
      }
      const right = h(
        "div",
        { class: "col" },
        sure.length && crit.length ? minorSection(sure) : null,
        unsure.length && crit.length ? unsureSection(unsure) : null,
        okSection(scan, hidden),
      );
      const body = crit.length
        ? h(
            "div",
            { class: "results" },
            h(
              "section",
              { class: "col", "aria-label": "Критично" },
              colHead("crit", "Критично", "лучше исправить до публикации"),
              crit.map(card),
            ),
            right,
          )
        : h(
            "div",
            { class: "results" },
            h(
              "div",
              { class: "col" },
              sure.length ? minorSection(sure) : null,
              unsure.length ? unsureSection(unsure) : null,
            ),
            right,
          );
      return h("div", { class: "wrap" }, head, notices, body);
    }

    function colHead(kind, label, note) {
      const ic = kind === "crit" ? "alert" : kind === "ok" ? "check" : "circle";
      return h(
        "div",
        { class: "col-head" },
        h("span", { class: `tag ${kind}` }, icon(ic), label),
        h("span", { class: "cap muted" }, note),
      );
    }

    function statusBadge(f) {
      const map = {
        fixing: ["accent", "ИИ исправляет"],
        fixed: ["success", "Исправлено"],
        needs_you: ["accent", "Ждёт ваших действий"],
        not_fixed: ["danger", "Не исправлено"],
      };
      const b = map[f.status];
      return b ? h("span", { class: `k-badge ${b[0]}` }, b[1]) : null;
    }

    /** A critical finding: what is wrong, why it matters, what the AI will do, and one main action. */
    function card(f) {
      const open = s.details.has(f.id);
      const ic = f.category === "dependency" ? "box" : f.category === "secret_exposure" ? "key" : "shieldAlert";
      return h(
        "article",
        { class: "finding" },
        h(
          "div",
          { class: "finding-head" },
          h("span", { class: "finding-ico" }, icon(ic)),
          h(
            "div",
            { class: "finding-title" },
            h("h3", {}, f.human.title),
            h(
              "div",
              { class: "finding-meta" },
              h("span", { class: "where" }, f.human.where),
              f.verdict === "uncertain" ? h("span", { class: "k-badge" }, "Не подтверждено") : null,
              statusBadge(f),
            ),
          ),
          dismissMenu(f, true),
        ),
        f.human.risk ? h("p", { class: "finding-risk" }, f.human.risk) : null,
        f.dev.downgrade
          ? h(
              "p",
              { class: "finding-note" },
              h("b", {}, f.dev.downgrade.kind === "doubted" ? "Под сомнением: " : "Не критично: "),
              f.dev.downgrade.reason,
            )
          : null,
        f.human.aiWillDo
          ? h(
              "div",
              { class: "finding-fix" },
              h("span", { class: "finding-fix-label" }, icon("sparkles"), "Что сделает ИИ"),
              h("span", {}, f.human.aiWillDo, manualHint(f.human.manualSteps.length)),
            )
          : null,
        open ? devDetails(f) : null,
        h(
          "div",
          { class: "finding-actions" },
          f.status !== "fixed"
            ? h(
                "button",
                { class: "k-btn primary", type: "button", onclick: () => fix([f.id]) },
                icon("sparkles"),
                f.status === "not_fixed" ? "Попросить ИИ ещё раз" : "Исправить с ИИ",
              )
            : null,
          h(
            "button",
            {
              class: "k-btn ghost details-toggle",
              type: "button",
              "aria-expanded": open ? "true" : "false",
              onclick: () => (open ? s.details.delete(f.id) : s.details.add(f.id), render()),
            },
            open ? "Скрыть детали" : "Технические детали",
            icon("chevron"),
          ),
        ),
      );
    }

    /** Tail of the «ИИ сделает» line when something is left for the user outside the code. */
    function manualHint(n) {
      if (!n) return "";
      return n === 1
        ? " Потом останется один шаг вне кода, ИИ подскажет, что сделать."
        : ` Потом останется ${n} ${plural(n, ["шаг", "шага", "шагов"])} вне кода, ИИ подскажет, что сделать.`;
    }

    function devDetails(f) {
      const loc = f.locations.map((l) => `${l.file}${l.startLine ? `:${l.startLine}` : ""}`).join(", ");
      return h(
        "div",
        { class: "dev" },
        h("div", {}, h("b", {}, "Где: "), loc),
        h(
          "div",
          {},
          h("b", {}, "Правило: "),
          f.ruleId || f.category,
          f.dev.cwe ? ` · ${f.dev.cwe}` : "",
          ` · ${f.source === "ai" ? "нашёл ИИ" : "автоматическая проверка"}`,
          f.verdict === "confirmed" ? ", подтверждено" : f.verdict === "uncertain" ? ", не подтверждено" : "",
        ),
        h("div", {}, f.dev.summary),
        f.dev.attack && f.dev.attack !== f.dev.summary ? h("div", {}, h("b", {}, "Путь атаки: "), f.dev.attack) : null,
        f.evidence.excerpt ? h("pre", {}, f.evidence.excerpt) : null,
        f.evidence.trace.length
          ? h(
              "div",
              {},
              h("b", {}, "Цепочка: "),
              f.evidence.trace.map((t) => `${t.file}:${t.line} ${t.note}`).join("; "),
            )
          : null,
        f.dev.outsideProject ? h("div", {}, h("b", {}, "Проверить вне кода: "), f.dev.outsideProject) : null,
        f.fix && f.fix.lastReason ? h("div", {}, h("b", {}, "Перепроверка: "), f.fix.lastReason) : null,
        f.dev.references.length ? h("div", {}, h("b", {}, "Ссылки: "), f.dev.references.join(", ")) : null,
      );
    }

    /** «Это не проблема» with its reasons; `compact` puts it behind a «⋯» button in a card's corner. */
    function dismissMenu(f, compact) {
      const open = s.menu === f.id;
      return h(
        "div",
        { class: "menu-host" },
        h(
          "button",
          {
            class: compact ? "k-btn ghost sm more-btn" : "k-btn ghost",
            type: "button",
            title: compact ? "Ещё" : null,
            "aria-label": compact ? "Ещё действия" : null,
            "aria-haspopup": "menu",
            "aria-expanded": open ? "true" : "false",
            onclick: () => ((s.menu = open ? null : f.id), render()),
          },
          compact ? icon("more") : "Это не проблема",
        ),
        open
          ? h(
              "div",
              { class: "k-menu", role: "menu" },
              compact ? h("div", { class: "group" }, "Это не проблема") : null,
              ["Это тестовые данные", "Так задумано", "Проверка ошиблась"].map((reason) =>
                h(
                  "button",
                  {
                    type: "button",
                    role: "menuitem",
                    onclick: async () => {
                      s.menu = null;
                      await call("finding.dismiss", { scanId: s.scanId, findingId: f.id, reason });
                      s.scan = await call("scan.get", { scanId: s.scanId });
                      render();
                    },
                  },
                  reason,
                ),
              ),
            )
          : null,
      );
    }

    function minorSection(minor) {
      return h(
        "section",
        { class: "col", "aria-label": "Некритично" },
        colHead("minor", "Некритично", "можно поправить позже"),
        h("div", { class: "list" }, minorRows(minor)),
      );
    }

    /** AI candidates nobody could confirm, folded: they need a person to look, not a fix right away. */
    function unsureSection(unsure) {
      return h(
        "details",
        { class: "list unsure", open: s.showUnsure, ontoggle: (e) => (s.showUnsure = e.currentTarget.open) },
        h(
          "summary",
          {},
          h("span", { class: "unsure-title" }, `Стоит проверить вручную · ${unsure.length}`),
          h("span", { class: "cap muted" }, "ИИ не смог ни подтвердить, ни опровергнуть"),
        ),
        minorRows(unsure),
      );
    }

    function minorRows(minor) {
      const rows = [];
      for (const f of minor.slice(0, 20)) {
        const open = s.details.has(f.id);
        rows.push(
          h(
            "div",
            {
              class: "list-row clickable",
              onclick: (e) =>
                e.target.closest("button") || (open ? s.details.delete(f.id) : s.details.add(f.id), render()),
            },
            h(
              "span",
              {},
              h("b", {}, f.human.title, " ", statusBadge(f)),
              h("span", { class: "d" }, f.human.risk || f.human.where),
            ),
            f.status !== "fixed"
              ? h("button", { class: "k-btn sm", type: "button", onclick: () => fix([f.id]) }, "Исправить")
              : null,
          ),
        );
        if (open)
          rows.push(
            h(
              "div",
              { class: "details" },
              h(
                "span",
                { class: "where" },
                icon("file"),
                f.human.where,
                f.verdict === "uncertain" ? h("span", { class: "k-badge" }, "Не подтверждено") : null,
              ),
              f.human.aiWillDo ? h("div", { class: "ai-line" }, icon("sparkles", "muted"), f.human.aiWillDo) : null,
              devDetails(f),
              h("div", { class: "actions" }, h("span", { class: "spacer" }), dismissMenu(f)),
            ),
          );
      }
      if (minor.length > 20 && !s.showAllMinor)
        rows.push(
          h(
            "div",
            { class: "list-row" },
            h(
              "button",
              { class: "k-btn ghost sm", type: "button", onclick: () => ((s.showAllMinor = true), render()) },
              `Показать ещё ${minor.length - 20}`,
            ),
          ),
        );
      if (s.showAllMinor)
        for (const f of minor.slice(20))
          rows.push(
            h(
              "div",
              { class: "list-row" },
              h("span", {}, h("b", {}, f.human.title), h("span", { class: "d" }, f.human.where)),
              h("button", { class: "k-btn sm", type: "button", onclick: () => fix([f.id]) }, "Исправить"),
            ),
          );
      return rows;
    }

    function okSection(scan, hidden) {
      const passed = s.showAllPassed ? scan.passed : scan.passed.slice(0, 3);
      const rows = passed.map((p) =>
        h("div", { class: "list-row" }, h("span", { class: "row" }, icon("check"), p.text)),
      );
      if (scan.passed.length > 3 && !s.showAllPassed)
        rows.push(
          h(
            "div",
            { class: "list-row" },
            h(
              "button",
              { class: "k-btn ghost sm", type: "button", onclick: () => ((s.showAllPassed = true), render()) },
              `Показать ещё ${scan.passed.length - 3}`,
            ),
          ),
        );
      const parts = [];
      if (scan.passed.length)
        parts.push(
          colHead(
            "ok",
            "В порядке",
            `${scan.passed.length} ${plural(scan.passed.length, ["проверка", "проверки", "проверок"])}`,
          ),
          h("div", { class: "list" }, rows),
        );
      const cov = scan.coverage || {};
      if (cov.codeFiles)
        parts.push(
          h(
            "p",
            { class: "cap muted", style: "padding: 0 4px" },
            cov.codeRead >= cov.codeFiles
              ? `ИИ проверил все файлы с поддерживаемым кодом: ${cov.codeFiles.toLocaleString("ru")} ${plural(cov.codeFiles, ["файл", "файла", "файлов"])}.`
              : `ИИ прочитал ${(cov.codeRead || 0).toLocaleString("ru")} из ${cov.codeFiles.toLocaleString("ru")} ${plural(cov.codeFiles, ["файла", "файлов", "файлов"])} с кодом${scan.mode === "standard" ? ": самые рискованные части" : ""}.`,
          ),
        );
      if (scan.notChecked.length)
        parts.push(
          h(
            "details",
            { class: "list", style: "padding: 12px 16px" },
            h("summary", { class: "muted" }, `Не проверили · ${scan.notChecked.length}`),
            scan.notChecked.map((c) =>
              h("p", { class: "cap", style: "margin-top: 8px" }, `${c.text}${c.reason ? `: ${c.reason}` : ""}`),
            ),
          ),
        );
      if (hidden.length)
        parts.push(
          h(
            "details",
            { class: "list", style: "padding: 12px 16px", open: s.showHidden },
            h(
              "summary",
              { class: "muted", onclick: () => (s.showHidden = !s.showHidden) },
              `Скрытые · ${hidden.length}`,
            ),
            hidden.map((f) =>
              h(
                "div",
                { class: "row", style: "margin-top: 8px" },
                h(
                  "span",
                  { style: "flex: 1" },
                  f.human.title,
                  h("span", { class: "cap muted" }, ` · ${f.dismissed ? f.dismissed.reason : ""}`),
                ),
                h(
                  "button",
                  {
                    class: "k-btn ghost sm",
                    type: "button",
                    onclick: async () => {
                      await call("finding.restore", { scanId: s.scanId, findingId: f.id });
                      s.scan = await call("scan.get", { scanId: s.scanId });
                      render();
                    },
                  },
                  "Вернуть",
                ),
              ),
            ),
          ),
        );
      return h("section", { class: "col", "aria-label": "В порядке" }, parts);
    }

    async function fix(findingIds) {
      try {
        const r = await call("fix.start", { scanId: s.scanId, findingIds });
        s.notice = r.needsChat
          ? "Откройте чат этого проекта, а в нём панель «Проверка безопасности» справа сверху. Нажмите там «Исправить с ИИ»."
          : r.sent
            ? "Отправили задачу ИИ в новый чат. Следить за исправлением можно здесь или в панели чата."
            : "Открыли чат с задачей. Проверьте текст и нажмите «Отправить».";
      } catch (e) {
        s.notice = errorText(e);
      }
      s.scan = await call("scan.get", { scanId: s.scanId });
      render();
    }
  }

  // ================= Sidebar: history =================
  async function sidebar() {
    document.body.classList.add("sidebar-page");
    let items = [];
    let current = null;
    /** The row asking «Удалить проверку?», and an error of the last delete. */
    let confirming = null;
    let deleting = false;
    let deleteError = null;
    const progress = {};
    const load = async () => {
      const [list, st] = await Promise.all([call("history.list", {}).catch(() => []), call("state").catch(() => null)]);
      items = list;
      if (st) current = st.current;
      draw();
    };
    const timeFmt = new Intl.DateTimeFormat("ru", { hour: "2-digit", minute: "2-digit" });
    const dayFmt = new Intl.DateTimeFormat("ru", { day: "numeric", month: "long" });
    const dayFmtYear = new Intl.DateTimeFormat("ru", { day: "numeric", month: "long", year: "numeric" });
    const when = (it) => it.finishedAt || it.startedAt || null;
    /** «Сегодня», «Вчера» or the date: the same grouping as chats in Koda. */
    const dayLabel = (t) => {
      if (!t) return "Раньше";
      const d = new Date(t);
      const today = new Date();
      const start = (x) => new Date(x.getFullYear(), x.getMonth(), x.getDate()).getTime();
      const diff = Math.round((start(today) - start(d)) / 86_400_000);
      if (diff === 0) return "Сегодня";
      if (diff === 1) return "Вчера";
      return (d.getFullYear() === today.getFullYear() ? dayFmt : dayFmtYear).format(d);
    };
    /** Status icon and the one-line summary of a scan. */
    const describe = (it) => {
      if (it.status === "running") return { cls: "running", icon: h("i", { class: "spin" }), text: null };
      if (it.status === "cancelled" || it.status === "interrupted")
        return {
          cls: "stopped",
          icon: icon("pause"),
          text: [h("span", {}, it.status === "cancelled" ? "Остановлена" : "Прервалась")],
        };
      if (it.status === "failed") return { cls: "stopped", icon: icon("alert"), text: [h("span", {}, "Не удалась")] };
      const { critical = 0, minor = 0 } = it.counts || {};
      if (critical)
        return {
          cls: "crit",
          icon: icon("shieldAlert"),
          text: [
            h("span", { class: "crit-text" }, critWord(critical)),
            minor ? h("span", {}, ` · ${minorWord(minor)}`) : null,
          ],
        };
      // The shield icon already says «no critical»: the narrow sidebar keeps only the count.
      if (minor) return { cls: "minor", icon: icon("shieldCheck"), text: [h("span", {}, minorWord(minor))] };
      if (it.status === "partial")
        return { cls: "stopped", icon: icon("alert"), text: [h("span", {}, "Проверено частично")] };
      return { cls: "clean", icon: icon("shieldCheck"), text: [h("span", {}, "Проблем не нашли")] };
    };
    const askDelete = (it) => {
      confirming = it.scanId;
      deleteError = null;
      draw();
      const cancel = root.querySelector?.(".hist-confirm .k-btn.ghost");
      if (cancel) cancel.focus();
    };
    const cancelDelete = () => {
      confirming = null;
      deleteError = null;
      draw();
    };
    const confirmDelete = async (it) => {
      deleting = true;
      draw();
      try {
        await call("history.delete", { scanId: it.scanId });
        items = items.filter((x) => x.scanId !== it.scanId);
        if (current === it.scanId) current = null;
        confirming = null;
      } catch (error) {
        deleteError = (error && error.message) || "Не получилось удалить";
      }
      deleting = false;
      draw();
    };
    /** The row turns into the question, so it is clear which scan goes. */
    const confirmRow = (it) => {
      const t = when(it);
      return h(
        "div",
        {
          class: "hist-confirm",
          role: "group",
          "aria-label": "Удаление проверки",
          onkeydown: (e) => e.key === "Escape" && cancelDelete(),
        },
        h("p", { class: "hist-confirm-title" }, "Удалить проверку?"),
        h(
          "p",
          { class: "hist-confirm-text" },
          `${it.projectName}${t ? `, ${dayLabel(t).toLowerCase()} в ${timeFmt.format(new Date(t))}` : ""}. Отчёт удалится насовсем.`,
        ),
        deleteError ? h("p", { class: "hist-confirm-error" }, deleteError) : null,
        h(
          "div",
          { class: "hist-confirm-actions" },
          h(
            "button",
            { class: "k-btn danger sm", type: "button", disabled: deleting, onclick: () => confirmDelete(it) },
            deleting ? "Удаляем…" : "Удалить",
          ),
          h("button", { class: "k-btn ghost sm", type: "button", disabled: deleting, onclick: cancelDelete }, "Отмена"),
        ),
      );
    };
    const row = (it) => {
      if (confirming === it.scanId) return confirmRow(it);
      const canDelete = it.status !== "running";
      return h(
        "div",
        { class: `hist-item${canDelete ? " deletable" : ""}` },
        rowButton(it),
        canDelete
          ? h(
              "button",
              {
                class: "hist-del",
                type: "button",
                title: "Удалить проверку",
                "aria-label": `Удалить проверку ${it.projectName}`,
                onclick: () => askDelete(it),
              },
              icon("trash"),
            )
          : null,
      );
    };
    const rowButton = (it) => {
      const d = describe(it);
      const t = when(it);
      const pct = progress[it.scanId] ?? 0;
      return h(
        "button",
        {
          class: `hist-row ${d.cls}${it.scanId === current ? " selected" : ""}`,
          type: "button",
          "aria-current": it.scanId === current ? "page" : "false",
          title: it.projectPath || it.projectName,
          onclick: () => {
            current = it.scanId;
            draw();
            call("ui.open", { scanId: it.scanId });
          },
        },
        h("span", { class: "hist-ico" }, d.icon),
        h(
          "span",
          { class: "hist-body" },
          h(
            "span",
            { class: "hist-top" },
            h("span", { class: "hist-name" }, it.projectName),
            h(
              "span",
              { class: "hist-time" },
              it.status === "running" ? `${pct}%` : t ? timeFmt.format(new Date(t)) : "",
            ),
          ),
          it.status === "running"
            ? h(
                "span",
                {
                  class: "hist-progress",
                  role: "progressbar",
                  "aria-valuenow": String(pct),
                  "aria-label": "Идёт проверка",
                },
                h("span", { style: `width: ${pct}%` }),
              )
            : h(
                "span",
                { class: "hist-sub" },
                d.text,
                it.mode === "quick" || it.mode === "standard"
                  ? h("span", { class: "hist-mode" }, ` · ${MODE_TITLES[it.mode].toLowerCase()}`)
                  : null,
              ),
        ),
      );
    };
    const draw = () => {
      const groups = [];
      for (const it of items) {
        const label = it.status === "running" ? "Сейчас" : dayLabel(when(it));
        const last = groups.at(-1);
        if (last && last.label === label) last.items.push(it);
        else groups.push({ label, items: [it] });
      }
      root.replaceChildren(
        h(
          "nav",
          { class: "side", "aria-label": "Проверки безопасности" },
          h(
            "button",
            {
              class: `hist-new${current === null ? " selected" : ""}`,
              type: "button",
              "aria-current": current === null ? "page" : "false",
              onclick: () => {
                current = null;
                draw();
                call("ui.open", { scanId: null });
              },
            },
            icon("plus"),
            h("span", {}, "Новая проверка"),
          ),
          groups.length
            ? groups.map((g) =>
                h(
                  "section",
                  { class: "hist-group", "aria-label": g.label },
                  h("div", { class: "hist-label" }, g.label),
                  g.items.map(row),
                ),
              )
            : h(
                "div",
                { class: "hist-empty" },
                h("span", { class: "hist-label" }, "История"),
                h("p", {}, "Здесь появятся ваши проверки."),
              ),
        ),
      );
    };
    on("history.changed", load);
    // A removed project takes its reports out of the list.
    on("projects", load);
    on("ui.current", (p) => {
      current = p.scanId;
      draw();
    });
    on("scan.progress", (p) => {
      progress[p.scanId] = p.percent;
      if (items.some((i) => i.scanId === p.scanId && i.status === "running")) draw();
    });
    await load();
  }

  // ================= Chat pane: screen 4 =================
  async function pane() {
    let st = null;
    let error = null;
    const load = async () => {
      st = await call("fix.state", { sessionId }).catch((e) => ((error = errorText(e)), null));
      draw();
    };
    const fixNext = async (findingId) => {
      try {
        if (st && st.current) await call("fix.next", { sessionId, findingId });
        else await call("fix.start", { scanId: st.scan.id, findingIds: [findingId], sessionId });
        error = null;
      } catch (e) {
        error = errorText(e);
      }
      await load();
    };
    const draw = () => {
      if (!sessionId)
        return root.replaceChildren(h("div", { class: "pane" }, h("p", { class: "muted" }, "Откройте чат проекта.")));
      if (!st || !st.scan)
        return root.replaceChildren(
          h(
            "div",
            { class: "pane" },
            h("b", {}, "Проверка безопасности"),
            h(
              "p",
              { class: "muted" },
              "Этот проект ещё не проверяли. После проверки здесь появятся найденные проблемы, и их можно будет исправить прямо в чате.",
            ),
            h("button", { class: "k-btn primary", type: "button", onclick: openWorkspace }, "Проверить проект"),
          ),
        );
      const done = st.critical.filter((c) => c.status === "fixed" || c.status === "needs_you").length;
      const cur = st.current;
      const parts = [
        h(
          "div",
          { class: "row" },
          h("b", {}, "Проверка безопасности"),
          h("span", { class: "spacer" }),
          h(
            "button",
            {
              class: "k-btn ghost sm",
              type: "button",
              onclick: () => openWorkspace().then(() => call("ui.open", { scanId: st.scan.id })),
            },
            "Все результаты",
          ),
        ),
      ];
      if (error) parts.push(h("div", { class: "k-notice error", role: "alert" }, h("span", { class: "k-dot" }), error));
      if (st.critical.length)
        parts.push(
          h(
            "div",
            { class: "stack", style: "gap: 8px" },
            h(
              "div",
              { class: "row cap" },
              h("span", {}, "Критичные"),
              h("span", { class: "spacer" }),
              h("span", { class: "muted" }, `Исправлено ${done} из ${st.critical.length}`),
            ),
            h(
              "div",
              {
                class: "segs",
                role: "img",
                "aria-label": `Исправлено ${done} из ${st.critical.length} критичных проблем`,
              },
              st.critical.map((c) =>
                h("span", { class: c.status === "fixed" || c.status === "needs_you" ? "on" : "" }),
              ),
            ),
          ),
        );
      if (cur) {
        const label = {
          fixing: ["", "ИИ исправляет"],
          fixed: ["ok", "Исправлено и перепроверено"],
          needs_you: ["ok", "Код исправлен, ждёт ваших действий"],
          not_fixed: ["crit", "Не исправлено"],
          open: ["", "Ждёт исправления"],
        }[cur.status] || ["", ""];
        parts.push(
          h(
            "article",
            { class: "card", style: "padding: 16px" },
            h("span", { class: `status-line ${label[0]}` }, label[1]),
            h("b", {}, cur.human.title),
            cur.status === "not_fixed" && cur.fix && cur.fix.lastReason ? h("p", {}, cur.fix.lastReason) : null,
            cur.status === "not_fixed"
              ? h(
                  "div",
                  {},
                  h(
                    "button",
                    { class: "k-btn primary sm", type: "button", onclick: () => fixNext(cur.id) },
                    "Попросить ИИ ещё раз",
                  ),
                )
              : null,
            cur.human.manualSteps.length &&
              (cur.status === "needs_you" || cur.status === "fixed" || cur.status === "fixing")
              ? h(
                  "div",
                  { class: "stack", style: "gap: 8px; border-top: 1px solid var(--border); padding-top: 12px" },
                  h("span", { class: "cap muted" }, "Что осталось сделать вам"),
                  cur.human.manualSteps.map((m) =>
                    h(
                      "label",
                      { class: "checkline" },
                      h("input", {
                        type: "checkbox",
                        class: "k-check",
                        checked: m.done,
                        onchange: async (e) => {
                          await call("fix.manualStep", {
                            scanId: st.scan.id,
                            findingId: cur.id,
                            stepId: m.id,
                            done: e.target.checked,
                          });
                          await load();
                        },
                      }),
                      h("span", {}, m.text),
                    ),
                  ),
                  h(
                    "small",
                    { class: "muted" },
                    cur.human.manualSteps.length === 1
                      ? "Отметьте, когда сделаете, и проблема закроется."
                      : "Когда отметите все шаги, проблема закроется.",
                  ),
                )
              : null,
          ),
        );
      }
      const nextFinding = st.next;
      if (nextFinding)
        parts.push(
          h(
            "article",
            { class: "card", style: "padding: 16px" },
            h("span", { class: "status-line crit" }, cur ? "Следующая критичная" : "Критично"),
            h("b", {}, nextFinding.human.title),
            nextFinding.human.aiWillDo ? h("p", {}, nextFinding.human.aiWillDo) : null,
            h(
              "div",
              {},
              h(
                "button",
                { class: "k-btn primary sm", type: "button", onclick: () => fixNext(nextFinding.id) },
                icon("sparkles"),
                "Исправить с ИИ",
              ),
            ),
          ),
        );
      if (!cur && !nextFinding && !st.critical.length)
        parts.push(h("p", { class: "muted" }, st.scan.counts.minor ? "Критичных проблем нет." : "Проблем не нашли."));
      if (st.minorOpen)
        parts.push(
          h(
            "button",
            {
              class: "list list-row clickable",
              type: "button",
              style: "text-align: left; color: inherit",
              onclick: () => openWorkspace().then(() => call("ui.open", { scanId: st.scan.id })),
            },
            h(
              "span",
              {},
              h("b", {}, "Некритично"),
              h("span", { class: "d" }, `${st.minorOpen} ${problemsAcc(st.minorOpen)} можно поправить позже`),
            ),
            icon("chevron", "muted"),
          ),
        );
      root.replaceChildren(h("div", { class: "pane" }, parts));
    };
    on("session", () => load());
    on("fix.updated", () => load());
    on("history.changed", () => load());
    await load();
  }
})();
