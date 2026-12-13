import { createSignal, onCleanup } from "solid-js";
import { render } from "solid-js/web";
import h from "solid-js/h";
import {
  startAuthentication,
  startRegistration,
} from "@simplewebauthn/browser";

const [stage, setStage] = createSignal("login");
const [message, notify] = createSignal("");
const [busy, setBusy] = createSignal(false);
const [results, setResults] = createSignal();
const [selected, select] = createSignal();
const [shown, show] = createSignal(new Map());
const [current, setCurrent] = createSignal(0);
let worker, timer, groups, search, request;
let deadline = 0;
const expirations = new Set();

function lock() {
  request?.abort();
  worker?.terminate();
  worker = groups = search = request = null;
  clearTimeout(timer);
  for (const id of expirations) clearTimeout(id);
  expirations.clear();
  show(new Map());
  select(null);
  setResults(null);
  notify("");
  setBusy(false);
  setStage("login");
  document.querySelectorAll("input").forEach((field) => {
    field.value = "";
  });
}
function activity() {
  if (!worker) return;
  if (deadline && Date.now() >= deadline) return lock();
  deadline = Date.now() + 120000;
  clearTimeout(timer);
  timer = setTimeout(lock, 120000);
}
for (const event of ["pointerdown", "keydown", "wheel", "touchstart"])
  window.addEventListener(event, activity, { passive: true });
window.addEventListener("pagehide", lock);
document.addEventListener("visibilitychange", () => {
  if (document.hidden && worker) lock();
});
async function post(action, body, signal) {
  const response = await fetch("/access/" + action, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    credentials: "omit",
    redirect: "error",
    cache: "no-store",
    signal,
  });
  if (!response.ok) throw new Error(String(response.status));
  return response;
}
async function authenticate(action) {
  if (busy() || stage() !== (action === "enroll" ? "enroll" : "login")) return;
  const field = document.getElementById("site");
  if (action !== "login" && !field.reportValidity()) return;
  setBusy(true);
  notify("");
  const controller = new AbortController();
  request = controller;
  try {
    let response = post(
      action,
      action === "login" ? {} : { password: field.value },
      controller.signal,
    );
    field.value = "";
    response = await response;
    if (action !== "password") {
      const { ticket, options } = await response.json();
      const credential = await (
        action === "login" ? startAuthentication : startRegistration
      )({ optionsJSON: options });
      response = await post(
        "finish",
        { ticket, credential },
        controller.signal,
      );
      if (action === "enroll") {
        setStage("login");
        notify("Passkey added. Sign in with it now.");
        return;
      }
    }
    const bytes = await response.arrayBuffer();
    if (controller.signal.aborted || document.hidden) return;
    if (response.headers.get("content-type") !== "application/octet-stream")
      throw Error();
    worker = new Worker("/reader.js");
    worker.onmessage = receive;
    worker.onerror = () => {
      lock();
      notify("The reader could not start.");
    };
    worker.postMessage({ type: "load", bytes }, [bytes]);
    deadline = 0;
    activity();
    setStage("unlock");
  } catch (error) {
    if (!controller.signal.aborted)
      notify(
        {
          409: "No available passkey. Use the site password.",
          429: "Too many attempts. Try again in a minute.",
          503: "The vault is not ready. Check the server setup.",
        }[error.message] || "Sign-in failed or cancelled. Try again.",
      );
  } finally {
    if (controller === request) setBusy(false);
  }
}
function unlock() {
  if (busy()) return;
  const field = document.getElementById("master");
  if (!field.reportValidity()) return;
  notify("");
  setBusy(true);
  worker.postMessage({ type: "unlock", password: field.value });
  field.value = "";
}
function find(offset = 0) {
  select(null);
  show(new Map());
  worker.postMessage({
    type: "search",
    query: search?.value || "",
    group: current(),
    offset,
  });
}
function keepSelectionVisible() {
  if (selected())
    document
      .querySelector('.rows [aria-current="true"]')
      ?.scrollIntoView({ block: "nearest" });
}
window.addEventListener("resize", keepSelectionVisible);
function receive({ data }) {
  if (this !== worker) return;
  if (Date.now() >= deadline) return lock();
  switch (data.type) {
    case "error":
      setBusy(false);
      notify(
        data.action === "unlock"
          ? "Cannot unlock. Check the master password and database format."
          : "This item could not be opened.",
      );
      break;
    case "open":
      setBusy(false);
      groups = data.groups;
      setCurrent(0);
      setStage("browse");
      find();
      break;
    case "results":
      setResults(data);
      break;
    case "detail":
      show(new Map());
      select(data);
      keepSelectionVisible();
      notify("");
      break;
    case "value": {
      if (selected()?.id !== data.id) return;
      show(new Map(shown()).set(data.name, data.value));
      const handle = setTimeout(
        () => {
          expirations.delete(handle);
          if (selected()?.id === data.id) hide(data.name);
        },
        Math.min(20000, (data.expires || Infinity) - Date.now()),
      );
      expirations.add(handle);
      break;
    }
    case "file": {
      const link = document.createElement("a");
      link.download = data.name.replace(/[\\/]/g, "_");
      link.href = URL.createObjectURL(
        new Blob([data.bytes], { type: "application/octet-stream" }),
      );
      link.click();
      setTimeout(() => URL.revokeObjectURL(link.href), 1000);
      break;
    }
  }
}
function hide(name) {
  const next = new Map(shown());
  next.delete(name);
  show(next);
}
function inputKey(action) {
  return (e) => {
    if (e.key === "Enter" && !e.isComposing) action();
  };
}
function navigate(view) {
  notify("");
  setStage(view);
}
function navigation() {
  const view = stage();
  const link = (target, label) => (
    <button
      class="nav-link"
      aria-current={view === target ? "page" : null}
      disabled={busy}
      onClick={() => navigate(target)}
    >
      {label}
    </button>
  );
  return view === "browse" || view === "unlock" ? (
    <button class="primary" onClick={lock}>
      Lock
    </button>
  ) : (
    <nav aria-label="Vault">
      {link("login", "login")}
      {link("enroll", "add a passkey")}
      {link("help", "help")}
    </nav>
  );
}
function header() {
  return (
    <header>
      <strong>
        vault<span>.</span>sacha<span>.</span>house
      </strong>
      <select
        class="theme"
        aria-label="Theme"
        onChange={(event) => {
          document.documentElement.dataset.theme = event.currentTarget.value;
        }}
      >
        <option value="system">System</option>
        <option value="light">Light</option>
        <option value="dark">Dark</option>
      </select>
      {navigation}
    </header>
  );
}
function login(enroll) {
  const submit = () => authenticate(enroll ? "enroll" : "password");
  return (
    <section class="narrow">
      <h1>{enroll ? "add a passkey" : "vault login"}</h1>
      {enroll ? (
        <p>
          Enter your site password, then follow the browser prompt. Only
          register a passkey on a device you own.
        </p>
      ) : null}
      <label for="site">Site password</label>
      <input
        id="site"
        type="password"
        autocomplete="current-password"
        required
        maxlength="1024"
        onKeyDown={inputKey(submit)}
      />
      <button class="primary" disabled={busy} onClick={submit}>
        {enroll ? "Register passkey" : "Log in with password"}
      </button>
      {enroll
        ? null
        : [
            <p class="or">or</p>,
            <button disabled={busy} onClick={() => authenticate("login")}>
              Log in with a passkey
            </button>,
          ]}
    </section>
  );
}
function master() {
  return (
    <section class="narrow">
      <h1>KeePass</h1>
      <label for="master">Master password</label>
      <input
        id="master"
        type="password"
        autocomplete="off"
        data-kpxc-skip="true"
        required
        onKeyDown={inputKey(unlock)}
      />
      <button class="primary" disabled={busy} onClick={unlock}>
        {() => (busy() ? "Unlocking…" : "Unlock database")}
      </button>
      <p class="note">Your browser unlocks the database locally.</p>
    </section>
  );
}
function help() {
  return (
    <section class="narrow">
      <h1>vault help</h1>
      <h2>Which password?</h2>
      <p>
        Use your site password or a passkey to download the encrypted database.
        Then enter your KeePass master password to open it in this browser.
      </p>
      <h2>On a borrowed computer</h2>
      <p>
        Only unlock on a computer you trust. Locking does not remove downloaded
        files or clear the clipboard.
      </p>
      <h2>When does it lock?</h2>
      <p>
        Switching tabs or leaving the vault idle for two minutes locks it. Use
        Lock to close it immediately.
      </p>
    </section>
  );
}
function highlighted(parts) {
  return parts.map((part, index) => (index % 2 ? <mark>{part}</mark> : part));
}
function list() {
  const page = results();
  if (!page) return null;
  const paged = page.total > 50;
  return (
    <div class="results">
      <div class="bar">
        <span>
          {paged
            ? `${page.offset + 1}–${page.offset + page.hits.length} of ${page.total}`
            : `${page.total} ${page.total === 1 ? "entry" : "entries"}`}
        </span>
        {paged
          ? [
              <button
                disabled={page.offset === 0}
                onClick={() => find(page.offset - 50)}
              >
                Previous
              </button>,
              <button
                disabled={page.offset + 50 >= page.total}
                onClick={() => find(page.offset + 50)}
              >
                Next
              </button>,
            ]
          : null}
      </div>
      <div class="columns" aria-hidden="true">
        <span>Title</span>
        <span>Username</span>
        <span>Group</span>
      </div>
      <div class="rows">
        {page.hits.map((item) => (
          <button
            class="row"
            aria-current={() => (selected()?.id === item.id ? "true" : null)}
            onClick={() => worker.postMessage({ type: "select", id: item.id })}
          >
            <span>
              <strong>{highlighted(item.title)}</strong>
              {item.context.map((parts) => (
                <span class="context">{highlighted(parts)}</span>
              ))}
            </span>
            <span>{highlighted(item.username)}</span>
            <span class={item.group.length > 1 ? "matched" : "group"}>
              {highlighted(item.group)}
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}
function detail() {
  const item = selected();
  if (!item) return null;
  return (
    <article>
      <button
        class="back"
        onClick={() => {
          const row = document.querySelector('.rows [aria-current="true"]');
          select(null);
          show(new Map());
          row?.focus({ preventScroll: true });
          row?.scrollIntoView({ block: "nearest" });
        }}
      >
        ← All results
      </button>
      <h2>{item.title}</h2>
      <p class="path">{item.groupName}</p>
      {item.tags.length ? <p class="tags">{item.tags.join(" · ")}</p> : null}
      {item.fields.map((field) => {
        const value = () => field.value ?? shown().get(field.name);
        return (
          <section class="field">
            <strong>
              {field.otp
                ? "One-time code"
                : field.name === "UserName"
                  ? "Username"
                  : field.name}
            </strong>
            <div class="content">{() => value() ?? "••••••••"}</div>
            <div class="actions">
              {field.value == null ? (
                <button
                  onClick={() =>
                    value() != null
                      ? hide(field.name)
                      : worker.postMessage({
                          type: "reveal",
                          id: item.id,
                          name: field.name,
                        })
                  }
                >
                  {() => (value() != null ? "Hide" : "Show")}
                </button>
              ) : null}
              <button
                disabled={() => value() == null}
                onClick={async () => {
                  try {
                    await navigator.clipboard.writeText(value());
                    notify("Copied. Locking does not clear the clipboard.");
                  } catch {
                    notify("Clipboard unavailable.");
                  }
                }}
              >
                Copy
              </button>
            </div>
          </section>
        );
      })}
      {item.files.map((name) => (
        <button
          class="row"
          onClick={() =>
            worker.postMessage({ type: "file", id: item.id, name })
          }
        >
          Download · {name}
        </button>
      ))}
    </article>
  );
}
function browse() {
  const compact = matchMedia("(width < 68rem)");
  const [treeOpen, setTreeOpen] = createSignal(!compact.matches);
  const resize = () => setTreeOpen(!compact.matches);
  compact.addEventListener("change", resize);
  onCleanup(() => compact.removeEventListener("change", resize));

  let toggle;
  function closeTree() {
    setTreeOpen(false);
    toggle.focus();
  }
  function choose(id) {
    setCurrent(id);
    if (compact.matches) closeTree();
    find();
  }
  function branch(id) {
    const group = groups[id];
    const children =
      id === 0 && group.children.length === 1
        ? groups[group.children[0]].children
        : group.children;
    const [expanded, setExpanded] = createSignal(id === 0);
    return (
      <li>
        <div class="tree-line">
          {children.length ? (
            <button
              class="twisty"
              aria-label={() =>
                `${expanded() ? "Collapse" : "Expand"} ${group.name}`
              }
              aria-expanded={() => String(expanded())}
              onClick={() => setExpanded(!expanded())}
            />
          ) : (
            <span class="leaf" aria-hidden="true" />
          )}
          <button
            class="group-link"
            aria-current={() => (current() === id ? "true" : null)}
            onClick={() => choose(id)}
          >
            <svg
              aria-hidden="true"
              width="18"
              height="18"
              viewBox="0 0 20 20"
              fill="none"
              stroke="currentColor"
              stroke-width="1.5"
            >
              <path
                d={() =>
                  id === 0
                    ? "M2 2h6v6H2z M12 2h6v6h-6z M2 12h6v6H2z M12 12h6v6h-6z"
                    : expanded()
                      ? "M2 16V4h6l2 2h7v3 M2 16l2.5-7H19l-2.5 7z"
                      : "M2 16V4h6l2 2h8v10z"
                }
              />
            </svg>
            <span>{group.name}</span>
            <span class="count" aria-hidden="true">
              {group.count}
            </span>
          </button>
        </div>
        {() =>
          expanded() && children.length ? <ul>{children.map(branch)}</ul> : null
        }
      </li>
    );
  }
  return (
    <section
      class="browser"
      aria-label="Entries"
      onKeyDown={(event) => {
        if (event.key === "Escape" && treeOpen() && compact.matches)
          closeTree();
      }}
    >
      <aside
        class="folders"
        id="folders"
        aria-label="Groups"
        hidden={() => !treeOpen()}
      >
        <div class="tree-head">
          <strong>Groups</strong>
          <button
            class="nav-link"
            onClick={closeTree}
            aria-label="Close groups"
          >
            ×
          </button>
        </div>
        <ul class="tree">{branch(0)}</ul>
      </aside>
      <div class={() => (selected() ? "workspace split" : "workspace")}>
        <section class="entries">
          <div class="filters">
            <button
              ref={(el) => {
                toggle = el;
              }}
              class="toggle"
              aria-controls="folders"
              aria-expanded={() => String(treeOpen())}
              aria-label="Toggle groups"
              onClick={() => {
                setTreeOpen(!treeOpen());
                if (treeOpen() && compact.matches)
                  document.querySelector(".tree-head button").focus();
              }}
            >
              <svg
                aria-hidden="true"
                class="folder-icon"
                width="18"
                height="18"
                viewBox="0 0 20 20"
                fill="none"
                stroke="currentColor"
                stroke-width="1.7"
              >
                <path d="M1 3h18v14H1z M7 3v14" />
              </svg>
              <span class="folder-name">
                {() => (current() === 0 ? "Groups" : groups[current()].name)}
              </span>
            </button>
            <input
              ref={(el) => {
                search = el;
              }}
              type="search"
              aria-label="Search"
              placeholder="Search entries…"
              autocomplete="off"
              onInput={() => find()}
            />
          </div>
          {list}
        </section>
        {detail}
      </div>
    </section>
  );
}
function screen() {
  switch (stage()) {
    case "login":
      return login(false);
    case "enroll":
      return login(true);
    case "help":
      return help();
    case "unlock":
      return master();
    case "browse":
      return browse();
  }
}
render(
  () => (
    <div class={() => (stage() === "browse" ? "site browsing" : "site")}>
      {header()}
      <main>
        {screen}
        <div role="status">{message}</div>
      </main>
      <footer>
        <strong>© {new Date().getFullYear()} sacha.house</strong>
        <span>
          {() =>
            stage() === "browse" || stage() === "unlock"
              ? "locks on tab switch or after 2 min idle"
              : "read-only KeePass viewer"
          }
        </span>
      </footer>
    </div>
  ),
  document.getElementById("vault"),
);
