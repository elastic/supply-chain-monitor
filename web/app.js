"use strict";

// Supply chain monitor dashboard. Package names, versions, analyses, errors and diffs
// come from untrusted registries/LLM output: they are only ever rendered via
// textContent, and only https:// URLs become links.
(() => {
  const PAGE_SIZE = 50;
  const REFRESH_MS = 30000;
  const JOB_REFRESH_MS = 2500;
  const SEARCH_DEBOUNCE_MS = 300;
  const STALE_AFTER_SECONDS = 30 * 60;
  const STATUS_ORDER = ["malicious", "unknown", "error", "benign", "skipped", "processing"];
  const KNOWN_STATUSES = new Set(STATUS_ORDER);
  const RELEASE_HASH = /^#release-(\d{1,12})$/;
  const VIEWS = ["overview", "watchlist", "run", "library", "releases", "notifications"];

  const state = {
    meta: null,
    offset: 0,
    tab: "overview",
    detailId: null,
    releasesSeq: 0,
    library: null,
    catalogOffset: 0,
    libraryOffset: 0,
    librarySeq: 0,
    librarySearchTimer: null,
    lastFocus: null,
    searchTimer: null,
    watchesSeq: 0,
    choicesSeq: 0,
    watches: [],
    watchId: "",
    versions: [],
    versionsSeq: 0,
    versionWatch: "",
    reviewProvider: "",
    maxParts: 1,
    previewKey: "",
    submitting: false,
    jobs: [],
    jobsSeq: 0,
    jobsKey: "",
    jobsTimer: null,
    preferences: null,
    saving: false,
    settingsSeq: 0,
  };

  const $ = (selector) => document.querySelector(selector);

  function el(tag, attrs, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(attrs || {})) {
      if (value === null || value === undefined || value === false) continue;
      if (key === "class") node.className = value;
      else if (key.startsWith("on")) node.addEventListener(key.slice(2), value);
      else node.setAttribute(key, value === true ? "" : String(value));
    }
    for (const child of children.flat(Infinity)) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child instanceof Node ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function safeLink(url, text) {
    if (typeof url === "string" && url.startsWith("https://")) {
      return el("a", { href: url, target: "_blank", rel: "noopener noreferrer" }, text);
    }
    return document.createTextNode(text);
  }

  function field(form, name) {
    return form.elements.namedItem(name);
  }

  function setMessage(selector, text, kind = "") {
    const node = $(selector);
    node.className = `message ${kind}`.trim();
    node.replaceChildren(...(Array.isArray(text) ? text : [text]));
    node.hidden = !text;
  }

  function replaceKeepingFocus(parent, ...children) {
    const focused = parent.contains(document.activeElement) ? document.activeElement : null;
    const previous = focused || (state.lastFocus && parent.contains(state.lastFocus) ? state.lastFocus : null);
    parent.replaceChildren(...children);
    const key = previous && previous.dataset.focusKey;
    if (!key) return;
    const target = Array.from(parent.querySelectorAll("[data-focus-key]")).find((node) => node.dataset.focusKey === key);
    if (focused) (target || $(`#heading-${state.tab}`)).focus({ preventScroll: true });
    if (previous === state.lastFocus) state.lastFocus = target || null;
  }

  // -- formatting -----------------------------------------------------------------

  function label(ecosystem) {
    return (state.meta && state.meta.labels[ecosystem]) || ecosystem;
  }

  function statusClass(status) {
    return KNOWN_STATUSES.has(status) ? status : "";
  }

  function parseTs(ts) {
    const t = ts ? Date.parse(ts) : NaN;
    return Number.isNaN(t) ? null : t;
  }

  function fmtTs(ts) {
    return ts ? String(ts).replace("T", " ").replace("Z", "") : "—";
  }

  function ago(ts) {
    const t = parseTs(ts);
    if (t === null) return "";
    const s = Math.max(0, Math.round((Date.now() - t) / 1000));
    if (s < 60) return `${s}s ago`;
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    return `${Math.floor(s / 86400)}d ago`;
  }

  function timeEl(ts) {
    const t = parseTs(ts);
    const title = t === null ? null : `${ago(ts)} · ${new Date(t).toLocaleString()} local`;
    return el("span", { class: "nowrap", title }, fmtTs(ts));
  }

  function fmtDuration(ms) {
    if (ms === null || ms === undefined) return "—";
    if (ms < 1000) return `${ms} ms`;
    if (ms < 60000) return `${(ms / 1000).toFixed(1)} s`;
    return `${Math.floor(ms / 60000)}m ${Math.round((ms % 60000) / 1000)}s`;
  }

  function fmtBytes(n) {
    if (!n) return "0 B";
    if (n < 1024) return `${n} B`;
    if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
    return `${(n / 1024 / 1024).toFixed(1)} MB`;
  }

  function watchedAs(item) {
    const parts = [];
    if (item.rank) parts.push(`#${Number(item.rank).toLocaleString()}`);
    if (item.selected) parts.push("selected");
    return parts.length ? parts.join(" · ") : "—";
  }

  function badge(status) {
    return el("span", { class: `badge ${statusClass(status)}` }, status);
  }

  function sum(counts) {
    return Object.values(counts || {}).reduce((a, b) => a + b, 0);
  }

  // -- API -----------------------------------------------------------------------------

  async function api(path, options = {}) {
    const headers = { Accept: "application/json", ...(options.headers || {}) };
    const response = await fetch(path, { cache: "no-store", ...options, headers });
    if (!response.ok) {
      let message = `${response.status} ${response.statusText}`;
      try {
        const body = await response.json();
        if (body && typeof body.error === "string") message = body.error;
      } catch (_) {
        // Not a JSON error body; keep the HTTP status text.
      }
      const error = new Error(message);
      error.status = response.status;
      throw error;
    }
    if (response.status === 204) return null;
    const type = response.headers.get("Content-Type") || "";
    return type.startsWith("application/json") ? response.json() : response.text();
  }

  function showGlobalError(message) {
    const banner = $("#global-error");
    banner.textContent = message;
    banner.hidden = false;
  }

  function unavailable(body, columns, what) {
    if (!body.querySelector("td:not(.empty)")) {
      body.replaceChildren(el("tr", null, el("td", { class: "empty", colspan: columns }, `${what} unavailable. Use Refresh to retry.`)));
    }
  }

  function reportError(error) {
    showGlobalError(`Could not load data: ${error.message}`);
  }

  // -- summary -------------------------------------------------------------------------

  function initMeta(data) {
    state.meta = data;
    const filters = $("#filters");
    const addForm = $("#add-watch");
    for (const eco of data.ecosystems) {
      field(filters, "ecosystem").append(el("option", { value: eco }, label(eco)));
      field($("#library-search"), "ecosystem").append(el("option", { value: eco }, label(eco)));
      field(addForm, "ecosystem").append(el("option", { value: eco }, label(eco)));
    }
    const statuses = STATUS_ORDER.filter((s) => data.statuses.includes(s))
      .concat(data.statuses.filter((s) => !KNOWN_STATUSES.has(s)));
    for (const status of statuses) {
      field(filters, "status").append(el("option", { value: status }, status));
    }
  }

  async function loadSummary() {
    const data = await api("/api/summary");
    if (!state.meta) initMeta(data);
    else state.meta = data;
    replaceKeepingFocus($("#summary"), ...(data.ecosystems.length ? data.ecosystems.map((eco) => summaryCard(eco, data))
      : [el("p", { class: "muted" }, "No ecosystems configured.")]));
  }

  function pollHealth(poll) {
    if (!poll || !poll.last_poll_at) {
      return { cls: "idle", text: "not polled yet", title: "The monitor has not polled this ecosystem yet" };
    }
    const success = parseTs(poll.last_success_at);
    const errorAt = parseTs(poll.last_error_at);
    if (errorAt !== null && (success === null || errorAt > success)) {
      return { cls: "failing", text: `poll failing (${ago(poll.last_error_at)})`, title: poll.last_error || "" };
    }
    if ((Date.now() - success) / 1000 > STALE_AFTER_SECONDS) {
      return {
        cls: "stale",
        text: `last poll ${ago(poll.last_success_at)}`,
        title: "No successful poll in the last 30 minutes (monitor stopped, or a --once run)",
      };
    }
    return { cls: "ok", text: `polled ${ago(poll.last_success_at)}`, title: "" };
  }

  function summaryCard(eco, data) {
    const counts = data.counts[eco] || {};
    const total = counts.total || {};
    const day = counts.last_24h || {};
    const week = counts.last_7d || {};
    const poll = data.polls[eco];
    const health = pollHealth(poll);

    const badges = el("div", { class: "counts" });
    for (const status of STATUS_ORDER) {
      const n = total[status] || 0;
      if (!n) continue;
      badges.append(el("button", {
        type: "button",
        class: `badge ${status}`,
        "data-focus-key": `${eco}-${status}`,
        title: `Show ${status} ${label(eco)} releases`,
        onclick: () => applyFilter({ ecosystem: eco, status }),
      }, `${status} ${n.toLocaleString()}`));
    }
    if (!badges.childElementCount) badges.append(el("span", { class: "muted" }, "No releases recorded yet"));

    const windowText = (c) => `${sum(c).toLocaleString()} analyzed · ${(c.malicious || 0).toLocaleString()} malicious`;
    const rows = [
      ["Last 24h", windowText(day)],
      ["Last 7 days", windowText(week)],
      ["Selected libraries", (data.selected[eco] || 0).toLocaleString()],
      ["Last poll", poll && poll.last_poll_at ? [timeEl(poll.last_poll_at), ` (${ago(poll.last_poll_at)})`] : "—"],
    ];
    if (poll && poll.position) rows.push(["Position", poll.position]);
    if (poll && poll.last_error) {
      const text = poll.last_error.length > 300 ? `${poll.last_error.slice(0, 300)}…` : poll.last_error;
      rows.push(["Last error", el("span", { class: "poll-error", title: poll.last_error }, `${fmtTs(poll.last_error_at)}: ${text}`)]);
    }

    return el("article", { class: total.malicious ? "card alert" : "card" },
      el("h2", null, label(eco), el("span", { class: `health ${health.cls}`, title: health.title || null }, health.text)),
      badges,
      el("dl", null, rows.map(([k, v]) => [el("dt", null, k), el("dd", null, v)])));
  }

  // -- releases ------------------------------------------------------------------------

  function filterParams() {
    const form = $("#filters");
    const params = new URLSearchParams();
    const ecosystem = field(form, "ecosystem").value;
    const status = field(form, "status").value;
    const query = field(form, "q").value.trim();
    if (ecosystem) params.set("ecosystem", ecosystem);
    if (status) params.set("status", status);
    if (field(form, "selected").checked) params.set("selected", "1");
    if (query) params.set("q", query);
    return params;
  }

  function applyFilter({ ecosystem, status }) {
    const form = $("#filters");
    field(form, "ecosystem").value = ecosystem || "";
    field(form, "status").value = status || "";
    state.offset = 0;
    showTab("releases");
  }

  async function loadReleases() {
    const seq = ++state.releasesSeq;
    const params = filterParams();
    params.set("limit", String(PAGE_SIZE));
    params.set("offset", String(state.offset));
    let data;
    try {
      data = await api(`/api/releases?${params}`);
    } catch (error) {
      if (seq !== state.releasesSeq) return;
      unavailable($("#releases tbody"), 8, "Releases");
      throw error;
    }
    if (seq !== state.releasesSeq) return;
    if (!data.items.length && state.offset > 0 && data.total > 0) {
      state.offset = Math.floor((data.total - 1) / PAGE_SIZE) * PAGE_SIZE;
      await loadReleases();
      return;
    }
    const filtered = [...filterParams().keys()].length > 0;
    renderReleases($("#releases tbody"), data, filtered
      ? "No releases match these filters." : "No releases recorded yet. Start monitor.py to collect results.");
    renderPager("", data);
  }

  function releaseRow(item) {
    const row = el("tr", { class: item.status === "malicious" ? "row-malicious" : null },
      el("td", null, timeEl(item.detected_at)),
      el("td", null, label(item.ecosystem)),
      el("td", { class: "pkg" },
        el("button", { type: "button", class: "link", "data-focus-key": `release-${item.id}`, onclick: () => openDetail(item.id) }, item.package)),
      el("td", { class: "pkg mono" }, item.version,
        item.previous_version ? el("div", { class: "muted small" }, `from ${item.previous_version}`) : null),
      el("td", null, badge(item.status)),
      el("td", { class: "nowrap" }, watchedAs(item)),
      el("td", null, item.notified ? String(item.notified).split(",").join(", ") : "—"),
      el("td", { class: "num" }, fmtDuration(item.duration_ms)));
    row.addEventListener("click", (event) => {
      if (!event.target.closest("a, button")) openDetail(item.id);
    });
    return row;
  }

  function renderReleases(body, data, emptyText) {
    if (!data.items.length) {
      replaceKeepingFocus(body, el("tr", null, el("td", { class: "empty", colspan: 8 }, emptyText)));
    } else {
      replaceKeepingFocus(body, ...data.items.map(releaseRow));
    }
  }

  function renderPager(prefix, data) {
    const first = data.items.length ? data.offset + 1 : 0;
    const last = data.offset + data.items.length;
    $(`#${prefix}page-info`).textContent = `${first.toLocaleString()}–${last.toLocaleString()} of ${data.total.toLocaleString()}`;
    $(`#${prefix}prev-page`).disabled = data.offset === 0;
    $(`#${prefix}next-page`).disabled = last >= data.total;
  }

  // -- library results -----------------------------------------------------------------

  function chooseLibrary(library) {
    state.library = library;
    state.libraryOffset = 0;
    $("#library-picker").hidden = !!library;
    $("#library-history").hidden = !library;
    if (library) $("#library-title").textContent = `${label(library.ecosystem)} / ${library.package}`;
    clearLibraryPage();
    showTab("library");
    (library ? $("#library-title") : field($("#library-search"), "q")).focus();
  }

  function clearLibraryPage() {
    const history = !!state.library;
    const prefix = history ? "library-" : "catalog-";
    $(history ? "#library-releases tbody" : "#library-catalog tbody").replaceChildren();
    $(`#${prefix}page-info`).textContent = "Loading…";
    $(`#${prefix}prev-page`).disabled = true;
    $(`#${prefix}next-page`).disabled = true;
  }

  async function loadLibraryResults() {
    const seq = ++state.librarySeq;
    const library = state.library;
    const offsetKey = library ? "libraryOffset" : "catalogOffset";
    const params = new URLSearchParams({ limit: PAGE_SIZE, offset: state[offsetKey] });
    if (library) {
      params.set("ecosystem", library.ecosystem);
      params.set("package", library.package_key);
    } else {
      const form = $("#library-search");
      for (const name of ["ecosystem", "q"]) {
        const value = field(form, name).value.trim();
        if (value) params.set(name, value);
      }
    }
    let data;
    try {
      data = await api(`/api/${library ? "releases" : "libraries"}?${params}`);
    } catch (error) {
      if (seq !== state.librarySeq) return;
      unavailable($(library ? "#library-releases tbody" : "#library-catalog tbody"), library ? 8 : 2, "Results");
      $(library ? "#library-page-info" : "#catalog-page-info").textContent = "Could not load results.";
      throw error;
    }
    if (seq !== state.librarySeq) return;
    if (!data.items.length && data.offset > 0) {
      state[offsetKey] = Math.max(0, Math.floor((data.total - 1) / PAGE_SIZE) * PAGE_SIZE);
      return loadLibraryResults();
    }
    if (library) {
      renderReleases($("#library-releases tbody"), data, "No releases recorded for this library yet.");
    } else {
      const rows = data.items.map((item) => el("tr", null,
        el("td", null, label(item.ecosystem)),
        el("td", { class: "pkg" }, el("button", {
          type: "button", class: "link", "data-focus-key": `${item.ecosystem}/${item.package_key}`, onclick: () => chooseLibrary(item),
        }, item.package))));
      replaceKeepingFocus($("#library-catalog tbody"), ...(rows.length ? rows : [
        el("tr", null, el("td", { colspan: 2, class: "empty" }, "No libraries match this search.")),
      ]));
    }
    renderPager(library ? "library-" : "catalog-", data);
  }

  // -- release detail -------------------------------------------------------------------

  function openDetail(id) {
    const hash = `#release-${id}`;
    if (!RELEASE_HASH.test(hash)) return;
    if (location.hash !== hash) history.pushState({ releaseFrom: state.tab }, "", hash);
    showDetail(Number(id));
  }

  function releaseLink(id, key) {
    const hash = `#release-${id}`;
    if (!RELEASE_HASH.test(hash)) return null;
    return el("a", {
      href: hash, "data-focus-key": key,
      onclick: (event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        openDetail(id);
      },
    }, `Release #${id}`);
  }

  function closeDetail() {
    if (history.state && history.state.releaseFrom === state.tab) {
      history.back();
      return;
    }
    history.replaceState(null, "", $(`#tab-${state.tab}`).hash);
    hideDetail();
  }

  function hideDetail(restoreFocus = true) {
    if ($("#detail").hidden) return;
    state.detailId = null;
    $("#detail").hidden = true;
    $("#detail-backdrop").hidden = true;
    for (const node of document.querySelectorAll(".topbar, .layout, .skip-link")) node.inert = false;
    if (restoreFocus) {
      const target = state.lastFocus && state.lastFocus !== document.body && document.contains(state.lastFocus)
        ? state.lastFocus : $(`#heading-${state.tab}`);
      target.focus();
    }
    state.lastFocus = null;
  }

  function route(initial = false) {
    const match = RELEASE_HASH.exec(location.hash);
    if (match) {
      const origin = history.state && history.state.releaseFrom;
      const name = VIEWS.includes(origin) ? origin : initial ? "releases" : state.tab;
      if (initial || name !== state.tab) showTab(name, { push: false, focus: false, load: !initial });
      showDetail(Number(match[1]));
      return;
    }
    const name = VIEWS.find((view) => $(`#tab-${view}`).hash === location.hash) || "overview";
    const closing = !$("#detail").hidden && state.tab === name;
    hideDetail(closing);
    if (!closing) showTab(name, { push: false, focus: !initial, load: !initial });
  }

  async function showDetail(id) {
    state.detailId = id;
    $("#detail-title").textContent = `Release #${id}`;
    const body = $("#detail-body");
    body.replaceChildren(el("p", { class: "muted" }, "Loading…"));
    if ($("#detail").hidden) {
      state.lastFocus = document.activeElement;
      for (const node of document.querySelectorAll(".topbar, .layout, .skip-link")) node.inert = true;
      $("#detail").hidden = false;
      $("#detail-backdrop").hidden = false;
      $("#detail-close").focus();
    }
    try {
      const release = await api(`/api/releases/${id}`);
      if (state.detailId === id) renderDetail(release);
    } catch (error) {
      if (state.detailId === id) body.replaceChildren(el("p", { class: "message error" }, error.message));
    }
  }

  function diffSection(release) {
    const section = el("section", null, el("h3", null, "Diff"));
    if (!release.has_diff) {
      const why = release.diff_bytes ? "Purged after the retention period." : "No diff was stored for this release.";
      section.append(el("p", { class: "muted" }, why));
      return section;
    }
    const size = `${fmtBytes(release.diff_bytes)}${release.diff_truncated ? ", truncated" : ""}`;
    const output = el("div");
    const button = el("button", { type: "button" }, `Show diff (${size})`);
    button.addEventListener("click", async () => {
      button.disabled = true;
      output.replaceChildren(el("p", { class: "muted" }, "Loading diff…"));
      try {
        const text = await api(`/api/releases/${release.id}/diff`);
        output.replaceChildren(el("pre", { class: "block diff" }, text));
        button.hidden = true;
      } catch (error) {
        output.replaceChildren(el("p", { class: "message error" }, error.message));
        button.disabled = false;
      }
    });
    const raw = el("a", { href: `/api/releases/${Number(release.id)}/diff`, target: "_blank", rel: "noopener" }, "open as text");
    section.append(el("p", null, button, " ", raw), output);
    return section;
  }

  function notificationsSection(items) {
    const section = el("section", null, el("h3", null, "Notifications"));
    if (!items || !items.length) {
      section.append(el("p", { class: "muted" }, "No notifications were sent for this release."));
      return section;
    }
    const rows = items.map((n) => el("tr", null,
      el("td", null, n.channel),
      el("td", null, badge(n.verdict)),
      el("td", null, timeEl(n.sent_at)),
      el("td", null, n.success ? "sent" : "failed"),
      el("td", { class: "pkg" }, n.error || "")));
    section.append(el("div", { class: "table-wrap" }, el("table", { class: "data" },
      el("thead", null, el("tr", null, ["Channel", "Verdict", "Time (UTC)", "Result", "Error"].map((h) => el("th", { scope: "col" }, h)))),
      el("tbody", null, rows))));
    return section;
  }

  function renderDetail(release) {
    $("#detail-title").textContent = `${release.package} ${release.version}`;
    const facts = [
      ["Verdict", badge(release.status)],
      ["Ecosystem", label(release.ecosystem)],
      ["Release", safeLink(release.package_url, `${release.package} ${release.version}`)],
      ["Previous version", release.previous_version ? safeLink(release.previous_url, release.previous_version) : "—"],
      ["Watched as", watchedAs(release)],
      ["Detected (UTC)", timeEl(release.detected_at)],
      ["Completed (UTC)", timeEl(release.completed_at)],
      ["Duration", fmtDuration(release.duration_ms)],
      ["Provider", release.provider], ["Model", release.model || "Provider default (model ID not recorded)"],
    ];
    const sections = [el("dl", null, facts.map(([k, v]) => [el("dt", null, k), el("dd", null, v)]))];
    if (release.error) {
      sections.push(el("section", null, el("h3", null, "Error"), el("pre", { class: "block" }, release.error)));
    }
    if (release.analysis) {
      sections.push(el("section", null, el("h3", null, "Analysis"), el("pre", { class: "block" }, release.analysis)));
    }
    sections.push(notificationsSection(release.notifications), diffSection(release));
    $("#detail-body").replaceChildren(...sections);
  }

  // -- selected libraries ---------------------------------------------------------------

  async function loadWatchlist() {
    const seq = ++state.watchesSeq;
    let data;
    try {
      data = await api("/api/watchlist");
    } catch (error) {
      if (seq !== state.watchesSeq) return;
      unavailable($("#watchlist tbody"), 6, "Selected libraries");
      throw error;
    }
    if (seq !== state.watchesSeq) return;
    const body = $("#watchlist tbody");
    if (!data.items.length) {
      replaceKeepingFocus(body, el("tr", null, el("td", { class: "empty", colspan: 6 },
        "No selected libraries yet. Add one above or list them in the watchlist file.")));
      return;
    }
    replaceKeepingFocus(body, ...data.items.map(watchRow));
  }

  function watchRow(watch) {
    let action;
    if (watch.source === "ui") {
      action = el("button", {
        type: "button",
        class: "danger",
        "data-focus-key": `remove-${watch.id}`,
        onclick: () => removeWatch(watch),
      }, "Remove");
    } else {
      action = el("span", { class: "muted small", title: "Edit the watchlist file to remove this entry" }, "managed in file");
    }
    return el("tr", null,
      el("td", null, label(watch.ecosystem)),
      el("td", { class: "pkg" }, safeLink(watch.package_url, watch.package),
        el("div", null, el("button", {
          type: "button", class: "link", "data-focus-key": `view-${watch.id}`, onclick: () => chooseLibrary(watch),
        }, "View results"))),
      el("td", null, watch.source === "ui"
        ? el("span", { class: "badge" }, "dashboard")
        : el("span", { class: "badge locked" }, "watchlist file")),
      el("td", { class: "pkg" }, watch.note || ""),
      el("td", null, timeEl(watch.added_at)),
      el("td", null, el("div", { class: "watch-actions" },
        el("button", {
          type: "button", "data-analyse-watch": watch.id, "data-focus-key": `analyse-${watch.id}`,
          onclick: () => {
            chooseWatch(String(watch.id));
            showTab("run");
          },
        }, "Analyse"), action)));
  }

  function showWatchMessage(text, kind) {
    const message = $("#watch-message");
    message.textContent = text;
    message.className = `message ${kind || ""}`.trim();
    message.hidden = !text;
  }

  async function removeWatch(watch) {
    if (!window.confirm(`Stop monitoring ${watch.package} (${label(watch.ecosystem)}) as a selected library?`)) return;
    try {
      await api(`/api/watchlist/${Number(watch.id)}`, { method: "DELETE" });
      showWatchMessage(`Removed ${watch.package} (${label(watch.ecosystem)}).`, "ok");
    } catch (error) {
      showWatchMessage(error.message, "error");
    }
    await Promise.all([loadWatchlist(), loadSummary()]).catch(reportError);
  }

  async function addWatch(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const submit = form.querySelector("button[type=submit]");
    const payload = {
      ecosystem: field(form, "ecosystem").value,
      package: field(form, "package").value.trim(),
      note: field(form, "note").value.trim() || null,
    };
    if (!payload.package) return;
    submit.disabled = true;
    showWatchMessage(`Checking ${label(payload.ecosystem)} for ${payload.package}…`, "");
    try {
      const watch = await api("/api/watchlist", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(payload),
      });
      let text = `Now monitoring ${watch.package} (${label(watch.ecosystem)}).`;
      if (watch.ecosystem === "nuget") text += " Its current versions become the baseline; later releases are analyzed.";
      showWatchMessage(text, "ok");
      field(form, "package").value = "";
      field(form, "note").value = "";
    } catch (error) {
      showWatchMessage(error.message, "error");
    } finally {
      submit.disabled = false;
    }
    await Promise.all([loadWatchlist(), loadSummary()]).catch(reportError);
  }

  // -- manual analysis -----------------------------------------------------------------

  function chooseWatch(id) {
    ++state.versionsSeq;
    state.watchId = id;
    state.versionWatch = "";
    state.versions = [];
    $("#analysis-version").replaceChildren(el("option", { value: "" }, id ? "Loading versions…" : "Choose a library first"));
    $("#analysis-force").checked = false;
    setMessage("#analysis-message", "");
    renderAnalysis();
  }

  function analysisHelp(text, error = false) {
    const node = $("#analysis-help");
    node.textContent = text;
    node.className = error ? "message error" : "muted";
  }

  async function loadAnalysisWatches(reloadVersions) {
    const seq = ++state.choicesSeq;
    const select = $("#analysis-watch");
    try {
      const { items } = await api("/api/watchlist");
      if (seq !== state.choicesSeq) return;
      state.watches = items;
      if (state.watchId && !items.some((watch) => String(watch.id) === state.watchId)) chooseWatch("");
      select.replaceChildren(el("option", { value: "" }, items.length ? "Choose a library" : "No selected libraries"),
        ...items.map((w) => el("option", { value: w.id }, `${label(w.ecosystem)} / ${w.package}`)));
      select.value = state.watchId;
      select.disabled = !items.length || state.submitting;
      if (!state.watchId) {
        analysisHelp(items.length ? "Choose a library to load its published versions." : "No selected libraries. ");
        if (!items.length) $("#analysis-help").append(el("a", { href: $("#tab-watchlist").hash }, "Add a library first."));
      } else if (reloadVersions || state.versionWatch !== state.watchId) {
        await loadVersions();
      }
    } catch (error) {
      if (seq !== state.choicesSeq) return;
      state.watches = [];
      chooseWatch(state.watchId);
      select.replaceChildren(el("option", { value: "" }, "Libraries unavailable"));
      select.disabled = true;
      analysisHelp(`Could not load selected libraries: ${error.message}. Use Refresh to retry.`, true);
    }
  }

  async function loadVersions() {
    const id = state.watchId;
    if (!id) return;
    const seq = ++state.versionsSeq;
    const select = $("#analysis-version");
    const previousSelection = state.versionWatch === id ? select.value : "";
    state.versionWatch = id;
    state.versions = [];
    select.replaceChildren(el("option", { value: "" }, "Loading versions…"));
    $("#analysis-force").checked = false;
    analysisHelp("Loading versions from the registry…");
    renderAnalysis();
    try {
      const { items, provider, max_parts } = await api(`/api/analysis/versions?${new URLSearchParams({ watch_id: id })}`);
      if (seq !== state.versionsSeq) return;
      state.reviewProvider = provider;
      state.maxParts = max_parts;
      $("#analysis-provider").textContent = max_parts > 1 ? `${provider} (up to ${max_parts} requests for large diffs)` : provider;
      state.versions = items;
      const newest = items.find((item) => parseTs(item.published) !== null);
      const options = items.map((item) => el("option", { value: item.version },
        `${item.version} — ${item.published ? fmtTs(item.published) : "date unknown"}${item === newest ? " (newest published)" : ""}`));
      if (!newest) options.unshift(el("option", { value: "" }, items.length ? "Choose an exact version" : "No versions available"));
      select.replaceChildren(...options);
      select.value = items.some((v) => v.version === previousSelection) ? previousSelection : newest ? newest.version : "";
      analysisHelp(!items.length ? "The registry returned no versions for this library."
        : newest ? "The newest published version is the default. You can choose an older release."
        : "Publication dates are unavailable. Choose an exact version; none is selected automatically.");
    } catch (error) {
      if (seq !== state.versionsSeq) return;
      state.versionWatch = "";
      select.replaceChildren(el("option", { value: "" }, "Versions unavailable"));
      analysisHelp(`Could not load versions: ${error.message}. Use Refresh to retry.`, true);
    }
    renderAnalysis();
  }

  function selectedVersion() {
    return state.versions.find((item) => item.version === $("#analysis-version").value);
  }

  function isActive(job) {
    return job.state === "queued" || job.state === "running";
  }

  function sameTarget(job, item) {
    const watch = state.watches.find((w) => String(w.id) === state.watchId);
    return watch && job.ecosystem === watch.ecosystem && job.version === item.version
      && (job.package === watch.package || (job.package_key && job.package_key === watch.package_key));
  }

  function renderAnalysis() {
    const item = selectedVersion();
    const activeJob = item && state.jobs.find((job) => isActive(job) && sameTarget(job, item));
    const active = activeJob || (item && item.status === "processing");
    const existing = !!(item && item.release_id);
    const comparable = !!(item && item.previous_version);
    const confirm = $("#analysis-force");
    $("#analysis-version").disabled = !state.versions.length || state.submitting;
    $("#analysis-watch").disabled = !state.watches.length || state.submitting;
    $("#analysis-force-label").hidden = !existing || !!active || !comparable;
    confirm.disabled = !existing || !!active || !comparable || state.submitting;
    if (!existing || active || !comparable) confirm.checked = false;
    const button = $("#analysis-submit");
    button.textContent = state.submitting ? "Submitting…" : existing ? "Re-analyse" : "Analyse";
    button.disabled = !comparable || !!active || state.submitting || (existing && !confirm.checked);
    const preview = $("#analysis-preview");
    if (!item) {
      state.previewKey = "";
      preview.replaceChildren();
      return;
    }
    const previewKey = JSON.stringify([state.watchId, item, activeJob && activeJob.id, activeJob && activeJob.state]);
    if (previewKey === state.previewKey) return;
    state.previewKey = previewKey;
    const facts = [
      ["Exact version", item.version],
      ["Published (UTC)", item.published ? timeEl(item.published) : "Date unknown"],
      ["Previous version", item.previous_version || "No predecessor — this version cannot be analysed because there is no previous version to compare."],
    ];
    if (existing) facts.push(["Recorded result", [releaseLink(item.release_id, "preview-release"), " · ", badge(item.status || "unknown")]]);
    if (active) facts.push(["Progress", activeJob ? `Job #${activeJob.id}: ${activeJob.state}` : "Analysis in progress"]);
    replaceKeepingFocus(preview, el("dl", null, facts.map(([key, value]) => [el("dt", null, key), el("dd", null, value)])));
  }

  async function submitAnalysis(event) {
    event.preventDefault();
    const item = selectedVersion();
    if (!item || $("#analysis-submit").disabled || state.submitting) return;
    const id = state.watchId;
    const payload = { watch_id: Number(id), version: item.version, expected_provider: state.reviewProvider,
      expected_max_parts: state.maxParts, force: !!item.release_id && $("#analysis-force").checked };
    state.submitting = true;
    renderAnalysis();
    setMessage("#analysis-message", `Submitting ${item.version}…`);
    try {
      const result = await api("/api/analysis/jobs", {
        method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(payload),
      });
      if (result.job) state.jobs = [result.job, ...state.jobs.filter((j) => j.id !== result.job.id)];
      if (state.watchId === id) {
        const job = result.job;
        const releaseId = job ? job.release_id : result.release_id;
        const message = job ? `Job #${job.id} for ${item.version}: ${job.state}.`
          : result.active ? "This release is already being analysed." : "This release already has a recorded result. No new job was started.";
        setMessage("#analysis-message", releaseId ? [message, " ", releaseLink(releaseId, "submitted-release")] : message, "ok");
        $("#analysis-force").checked = false;
        if (!job || !isActive(job)) await loadVersions();
      }
      await loadJobs();
    } catch (error) {
      if (state.watchId === id) setMessage("#analysis-message", error.status === 429
        ? `The analysis queue is full. Try again after a job starts. ${error.message}` : error.message, "error");
    } finally {
      state.submitting = false;
      renderAnalysis();
    }
  }

  function scheduleJobs() {
    clearTimeout(state.jobsTimer);
    if (state.tab === "run" && !document.hidden && $("#auto-refresh").checked && state.jobs.some(isActive)) {
      state.jobsTimer = setTimeout(loadJobs, JOB_REFRESH_MS);
    }
  }

  function jobRow(job) {
    const result = el("td", { class: "wrap" });
    if (job.release_status) result.append(badge(job.release_status), " ");
    const link = releaseLink(job.release_id, `job-${job.id}`);
    if (link) result.append(link);
    if (job.error) result.append(el("div", null, job.error));
    if (!result.hasChildNodes()) result.textContent = isActive(job) ? "Pending" : "No recorded result";
    return el("tr", null, el("td", null, `#${job.id}`),
      el("td", { class: "pkg" }, job.package, el("div", { class: "muted small" }, label(job.ecosystem))),
      el("td", { class: "mono pkg" }, job.version), el("td", null, badge(job.state)), result);
  }

  async function loadJobs() {
    const seq = ++state.jobsSeq;
    clearTimeout(state.jobsTimer);
    const summary = $("#jobs-summary");
    try {
      const { items, capacity } = await api("/api/analysis/jobs");
      if (seq !== state.jobsSeq) return;
      const item = selectedVersion();
      const finished = item && state.jobs.some((old) => isActive(old) && sameTarget(old, item)
        && !items.some((job) => job.id === old.id && isActive(job)));
      state.jobs = items;
      const active = items.filter(isActive);
      const queued = active.filter((job) => job.state === "queued").length;
      const recent = items.filter((job) => !isActive(job));
      const text = `${active.length - queued} running · ${queued} queued (capacity ${capacity}) · ${recent.length} recent`;
      if (summary.textContent !== text) summary.textContent = text;
      summary.className = "muted";
      const key = JSON.stringify(items);
      if (state.jobsKey !== key) {
        state.jobsKey = key;
        replaceKeepingFocus($("#analysis-jobs tbody"), ...(items.length ? [...active, ...recent].map(jobRow)
          : [el("tr", null, el("td", { colspan: 5, class: "empty" }, "No manual analysis jobs yet."))]));
      }
      if (finished && state.tab === "run") await loadVersions();
      else renderAnalysis();
    } catch (error) {
      if (seq !== state.jobsSeq) return;
      summary.className = "message error";
      summary.textContent = `Could not update jobs: ${error.message}. Use Refresh to retry.`;
      if (!state.jobs.length) {
        state.jobsKey = "";
        unavailable($("#analysis-jobs tbody"), 5, "Jobs");
      }
    } finally {
      if (seq === state.jobsSeq) scheduleJobs();
    }
  }

  // -- channel preferences -------------------------------------------------------------

  const CHANNELS = ["mail", "slack"];

  function settingsEdited() {
    return state.preferences && CHANNELS.some((c) => $(`#notifications-${c}`).checked !== state.preferences.saved[c]);
  }

  function renderPreferences(data) {
    state.preferences = data;
    for (const channel of CHANNELS) {
      $(`#notifications-${channel}`).checked = data.saved[channel];
      const override = data.overrides[channel];
      $(`#${channel}-effective`).textContent = `Saved: ${data.saved[channel] ? "on" : "off"} · Effective: ${data.effective[channel] ? "on" : "off"}${override ? " (command-line override)" : ""}`;
    }
    $("#notification-channels").disabled = false;
    $("#notifications-save").disabled = true;
  }

  async function loadSettings() {
    if (state.saving || settingsEdited()) return;
    const seq = ++state.settingsSeq;
    try {
      const data = await api("/api/settings/notifications");
      if (seq !== state.settingsSeq || settingsEdited()) return;
      renderPreferences(data);
      setMessage("#notifications-message", "");
    } catch (error) {
      if (seq !== state.settingsSeq || settingsEdited()) return;
      $("#notification-channels").disabled = true;
      setMessage("#notifications-message", `Could not load preferences: ${error.message}. Use Refresh to retry.`, "error");
    }
  }

  async function saveSettings(event) {
    event.preventDefault();
    if (state.saving || !settingsEdited()) return;
    ++state.settingsSeq;
    state.saving = true;
    $("#notification-channels").disabled = true;
    $("#notifications-save").disabled = true;
    setMessage("#notifications-message", "Saving preferences…");
    try {
      const data = await api("/api/settings/notifications", {
        method: "POST", headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ mail: $("#notifications-mail").checked, slack: $("#notifications-slack").checked }),
      });
      renderPreferences(data);
      setMessage("#notifications-message", "Notification preferences saved.", "ok");
    } catch (error) {
      setMessage("#notifications-message", `Could not save preferences: ${error.message}`, "error");
    } finally {
      state.saving = false;
      $("#notification-channels").disabled = false;
      $("#notifications-save").disabled = !settingsEdited();
    }
  }

  // -- navigation and refresh -----------------------------------------------------------

  function setMenu(expanded) {
    $("#sidebar").classList.toggle("expanded", expanded);
    $("#nav-toggle").setAttribute("aria-expanded", String(expanded));
  }

  function showTab(name, { push = true, focus = true, load = true } = {}) {
    clearTimeout(state.librarySearchTimer);
    ++state.librarySeq;
    clearTimeout(state.jobsTimer);
    const hash = $(`#tab-${name}`).hash;
    if (push && hash !== location.hash) history.pushState(null, "", hash);
    hideDetail(false);
    state.tab = name;
    setMenu(false);
    $("#global-error").hidden = true;
    for (const tab of VIEWS) {
      const active = tab === name;
      const link = $(`#tab-${tab}`);
      if (active) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
      $(`#panel-${tab}`).hidden = !active;
    }
    if (focus) $(`#heading-${name}`).focus();
    if (load) loadActiveTab(true).catch((error) => { if (state.tab === name) reportError(error); });
  }

  function loadActiveTab(reloadVersions) {
    switch (state.tab) {
      case "library": return loadLibraryResults();
      case "releases": return loadReleases();
      case "watchlist": return loadWatchlist();
      case "run": return Promise.all([loadAnalysisWatches(reloadVersions && !state.submitting), loadJobs()]);
      case "notifications": return loadSettings();
      default: return loadSummary();
    }
  }

  async function refresh(reloadVersions = false) {
    $("#global-error").hidden = true;
    try {
      await loadSummary();
    } catch (error) {
      if (!state.meta) $("#summary").textContent = "Summary unavailable. Use Refresh to retry.";
      reportError(error);
    }
    try {
      if (state.tab !== "overview") await loadActiveTab(reloadVersions);
    } catch (error) {
      reportError(error);
    }
    $("#last-updated").textContent = $("#global-error").hidden ? `Updated ${new Date().toLocaleTimeString()}` : "Refresh incomplete";
  }

  function reloadReleasesFromStart() {
    state.offset = 0;
    loadReleases().catch(reportError);
  }

  function wireEvents() {
    $("#nav-toggle").addEventListener("click", () => setMenu(!$("#sidebar").classList.contains("expanded")));
    $(".skip-link").addEventListener("click", (event) => {
      event.preventDefault();
      setMenu(false);
      $("#main-content").focus();
    });
    for (const name of VIEWS) {
      $(`#tab-${name}`).addEventListener("click", (event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
        event.preventDefault();
        showTab(name);
      });
    }
    $("#analysis-watch").addEventListener("change", (event) => {
      chooseWatch(event.target.value);
      if (state.watchId) loadVersions();
      else analysisHelp("Choose a library to load its published versions.");
    });
    $("#analysis-version").addEventListener("change", () => {
      $("#analysis-force").checked = false;
      setMessage("#analysis-message", "");
      renderAnalysis();
    });
    $("#analysis-force").addEventListener("change", renderAnalysis);
    $("#analysis-form").addEventListener("submit", submitAnalysis);
    $("#notifications-form").addEventListener("submit", saveSettings);
    $("#notifications-form").addEventListener("change", () => {
      const edited = settingsEdited();
      $("#notifications-save").disabled = !edited;
      setMessage("#notifications-message", edited ? "Unsaved changes." : "");
    });
    const filters = $("#filters");
    filters.addEventListener("submit", (event) => event.preventDefault());
    filters.addEventListener("change", (event) => {
      if (event.target.name !== "q") reloadReleasesFromStart();
    });
    field(filters, "q").addEventListener("input", () => {
      clearTimeout(state.searchTimer);
      state.searchTimer = setTimeout(reloadReleasesFromStart, SEARCH_DEBOUNCE_MS);
    });
    $("#prev-page").addEventListener("click", () => {
      state.offset = Math.max(0, state.offset - PAGE_SIZE);
      loadReleases().catch(reportError);
    });
    $("#next-page").addEventListener("click", () => {
      state.offset += PAGE_SIZE;
      loadReleases().catch(reportError);
    });
    $("#library-releases").prepend($("#releases thead").cloneNode(true));
    $("#choose-library").addEventListener("click", () => chooseLibrary(null));
    const librarySearch = $("#library-search");
    function searchLibraries(delay) {
      clearTimeout(state.librarySearchTimer);
      ++state.librarySeq;
      state.catalogOffset = 0;
      clearLibraryPage();
      state.librarySearchTimer = setTimeout(() => loadLibraryResults().catch(reportError), delay);
    }
    librarySearch.addEventListener("submit", (event) => {
      event.preventDefault();
      searchLibraries(0);
    });
    field(librarySearch, "ecosystem").addEventListener("change", () => searchLibraries(0));
    field(librarySearch, "q").addEventListener("input", () => searchLibraries(SEARCH_DEBOUNCE_MS));
    for (const [prefix, offsetKey] of [["library", "libraryOffset"], ["catalog", "catalogOffset"]]) {
      for (const [direction, delta] of [["prev", -PAGE_SIZE], ["next", PAGE_SIZE]]) {
        $(`#${prefix}-${direction}-page`).addEventListener("click", () => {
          state[offsetKey] = Math.max(0, state[offsetKey] + delta);
          clearLibraryPage();
          loadLibraryResults().catch(reportError);
        });
      }
    }
    $("#add-watch").addEventListener("submit", addWatch);
    $("#refresh-now").addEventListener("click", () => refresh(true));
    $("#auto-refresh").addEventListener("change", () => {
      if ($("#auto-refresh").checked) refresh();
      else clearTimeout(state.jobsTimer);
    });
    $("#detail-close").addEventListener("click", closeDetail);
    $("#detail-backdrop").addEventListener("click", closeDetail);
    document.addEventListener("keydown", (event) => {
      if (!$("#detail").hidden) {
        if (event.key === "Escape") closeDetail();
        if (event.key === "Tab") {
          const targets = Array.from($("#detail").querySelectorAll("a[href], button:not(:disabled)")).filter((node) => !node.hidden);
          const first = targets[0], last = targets[targets.length - 1];
          if (event.shiftKey && document.activeElement === first) { event.preventDefault(); last.focus(); }
          else if (!event.shiftKey && document.activeElement === last) { event.preventDefault(); first.focus(); }
        }
      } else if (event.key === "Escape" && $("#sidebar").classList.contains("expanded")) {
        setMenu(false);
        $("#nav-toggle").focus();
      }
    });
    window.addEventListener("hashchange", () => route());
    document.addEventListener("visibilitychange", () => {
      if (!document.hidden && $("#auto-refresh").checked) refresh();
      else clearTimeout(state.jobsTimer);
    });
    setInterval(() => {
      if (!document.hidden && $("#auto-refresh").checked) refresh();
    }, REFRESH_MS);
  }

  wireEvents();
  route(true);
  refresh();
})();
