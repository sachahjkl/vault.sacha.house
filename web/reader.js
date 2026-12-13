import { DOMParser, XMLSerializer } from "@xmldom/xmldom";
import { CryptoEngine, Credentials, Kdbx, ProtectedValue } from "kdbxweb";
import { argon2id, argon2d } from "hash-wasm";
import { URI, TOTP } from "otpauth";

Object.assign(self, { DOMParser, XMLSerializer });
CryptoEngine.setArgon2Impl(
  async (
    password,
    salt,
    memorySize,
    iterations,
    hashLength,
    parallelism,
    type,
    version,
  ) => {
    if (
      version !== 19 ||
      memorySize > 524288 ||
      iterations > 100 ||
      parallelism > 32
    )
      throw Error();
    const derive = type === 2 ? argon2id : argon2d;
    return derive({
      password: new Uint8Array(password),
      salt: new Uint8Array(salt),
      memorySize,
      iterations,
      hashLength,
      parallelism,
      outputType: "binary",
    });
  },
);

let encrypted,
  rows = [],
  groups = [],
  selected;
const text = (v) => (typeof v === "string" ? v : (v?.getText() ?? ""));
const fold = (s) => s.normalize("NFKD").replace(/\p{M}/gu, "").toLowerCase();
function index(db) {
  function visit(group, parent, ancestors) {
    if (group.uuid.equals(db.meta.recycleBinUuid)) return;
    const name = group.name || "Untitled";
    const path = [...ancestors, name];
    const groupName = path.join(" / ");
    const id = groups.length;
    const node = { name, children: [], count: 0 };
    parent.children.push(id);
    groups.push(node);
    const start = rows.length;
    for (const entry of group.entries) {
      const field = (key) => text(entry.fields.get(key));
      const title = field("Title") || "Untitled";
      const username = field("UserName");
      const search = fold(
        [title, username, field("URL"), groupName, ...entry.tags].join(" "),
      );
      rows.push({ entry, title, username, groupName, groupId: id, search });
    }
    for (const child of group.groups) visit(child, node, path);
    node.count = rows.length - start;
    node.end = groups.length;
  }
  const root = { name: "All groups", children: [] };
  groups.push(root);
  for (const group of db.groups) visit(group, root, []);
  root.count = rows.length;
  root.end = groups.length;
  rows.sort((a, b) => a.title.localeCompare(b.title));
}
const graphemes = new Intl.Segmenter();
function highlight(value, words) {
  if (!words.length) return [value];
  const normalized = fold(value);
  const matches = new Uint8Array(normalized.length);
  for (const word of words) {
    for (
      let i = normalized.indexOf(word);
      i !== -1;
      i = normalized.indexOf(word, i + 1)
    ) {
      matches.fill(1, i, i + word.length);
    }
  }
  if (!matches.includes(1)) return [value];

  // A single visible character can expand to several search characters.
  const parts = [""];
  let offset = 0;
  let marked = false;
  for (const { segment } of graphemes.segment(value)) {
    const end = offset + fold(segment).length;
    const match = matches.subarray(offset, end).includes(1);
    if (marked !== match) parts.push("");
    parts[parts.length - 1] += segment;
    marked = match;
    offset = end;
  }
  return parts;
}
function result(id, { title, username, entry, groupName }, words) {
  const context = [];
  const visible = fold(title + " " + username + " " + groupName);
  let missing = words.filter((word) => !visible.includes(word));
  if (missing.length) {
    const url = entry.fields.get("URL");
    const host =
      typeof url === "string" && URL.canParse(url) ? new URL(url).hostname : "";
    for (const value of [...entry.tags, host]) {
      const normalized = fold(value);
      const remaining = missing.filter((word) => !normalized.includes(word));
      if (remaining.length !== missing.length)
        context.push(highlight(value, words));
      missing = remaining;
      if (!missing.length) break;
    }
  }
  return {
    id,
    title: highlight(title, words),
    username: highlight(username, words),
    group: highlight(groupName, words),
    context,
  };
}
function find({ query, group, offset }) {
  const words = fold(query).split(/\s+/).filter(Boolean);
  const hits = [];
  let total = 0;
  for (const [id, row] of rows.entries()) {
    // Depth-first IDs keep each subtree in one range even after sorting entries.
    if (row.groupId < group || row.groupId >= groups[group].end) continue;
    if (!words.every((word) => row.search.includes(word))) continue;
    if (total++ >= offset && hits.length < 50)
      hits.push(result(id, row, words));
  }
  postMessage({ type: "results", hits, total, offset });
}
function detail(id) {
  selected = id;
  const { entry, title, groupName } = rows[id];
  const fields = [];
  for (const [name, value] of entry.fields) {
    if (
      name === "Title" ||
      !value ||
      /^KPEX_|^Passkey|^TimeOtp-|^HmacOtp-|^TOTP /i.test(name)
    )
      continue;
    if (name.toLowerCase() === "otp") {
      fields.push({ name, otp: true });
      continue;
    }
    const hidden = name === "Password" || value instanceof ProtectedValue;
    fields.push({ name, hidden, value: hidden ? null : text(value) });
  }
  postMessage({
    type: "detail",
    id,
    title,
    groupName,
    fields,
    tags: entry.tags,
    files: [...entry.binaries.keys()],
  });
}
self.onmessage = async ({ data }) => {
  try {
    if (data.type === "load") {
      encrypted = data.bytes;
      return;
    }
    if (data.type === "unlock") {
      const credentials = new Credentials(
        ProtectedValue.fromString(data.password),
      );
      data.password = "";
      const db = await Kdbx.load(encrypted.slice(0), credentials);
      encrypted = null;
      index(db);
      postMessage({ type: "open", groups });
      return;
    }
    if (data.type === "search") return find(data);
    if (data.type === "select") return detail(data.id);
    if (selected !== data.id) return;
    const { entry } = rows[selected];
    if (data.type === "file") {
      const file = entry.binaries.get(data.name);
      const value = file.value ?? file;
      const bytes =
        value instanceof ProtectedValue
          ? value.getBinary()
          : new Uint8Array(value);
      postMessage({ type: "file", name: data.name, bytes });
    } else if (data.type === "reveal") {
      const value = text(entry.fields.get(data.name));
      if (data.name.toLowerCase() === "otp") {
        const token = URI.parse(value);
        if (!(token instanceof TOTP)) throw Error();
        postMessage({
          type: "value",
          id: selected,
          name: data.name,
          value: token.generate(),
          expires: Date.now() + token.remaining(),
        });
      } else {
        postMessage({ type: "value", id: selected, name: data.name, value });
      }
    }
  } catch {
    postMessage({ type: "error", action: data.type });
  }
};
