import fs from "node:fs/promises";
import vm from "node:vm";

import { ESLint } from "eslint";
import { describe, expect, it } from "vitest";

/**
 * The plugin page is plain JS without a build step, so nothing checks it before it runs in Koda.
 * Two blank screens came from a `let` read before its declaration during start-up. This test runs
 * the real script against a tiny DOM and a fake `kodaPlugin` bridge for every view.
 */

class FakeNode {
  parent: FakeElement | null = null;
}
class FakeText extends FakeNode {
  constructor(public data: string) {
    super();
  }
  get textContent() {
    return this.data;
  }
}
class FakeElement extends FakeNode {
  children: FakeElement[] = [];
  nodes: FakeNode[] = [];
  attributes = new Map<string, string>();
  listeners = new Map<string, Array<(event: unknown) => void>>();
  style: Record<string, string> = {};
  dataset: Record<string, string> = {};
  className = "";
  innerHTML = "";
  /** Set on the page root: elements under it are in the document. */
  connected = false;
  private ownText = "";
  classList = {
    add: (name: string) => (this.className = `${this.className} ${name}`.trim()),
    contains: (name: string) => this.className.split(" ").includes(name),
  };
  constructor(public tagName: string) {
    super();
  }
  setAttribute(name: string, value: string) {
    if (name === "class") this.className = value;
    this.attributes.set(name, String(value));
  }
  getAttribute(name: string) {
    return this.attributes.get(name) ?? null;
  }
  addEventListener(type: string, listener: (event: unknown) => void) {
    this.listeners.set(type, [...(this.listeners.get(type) ?? []), listener]);
  }
  append(...items: Array<FakeNode | string>) {
    for (const item of items) {
      const node = typeof item === "string" ? new FakeText(item) : item;
      node.parent = this;
      this.nodes.push(node);
      if (node instanceof FakeElement) this.children.push(node);
    }
  }
  replaceChildren(...items: Array<FakeNode | string>) {
    this.nodes = [];
    this.children = [];
    this.ownText = "";
    this.append(...items);
  }
  remove() {
    if (!this.parent) return;
    this.parent.nodes = this.parent.nodes.filter((n) => n !== this);
    this.parent.children = this.parent.children.filter((n) => n !== this);
  }
  get firstChild(): FakeElement | null {
    return this.children[0] ?? null;
  }
  get lastChild(): FakeElement | null {
    return this.children.at(-1) ?? null;
  }
  get isConnected(): boolean {
    let top: FakeElement = this;
    while (top.parent) top = top.parent;
    return top.connected;
  }
  focus() {}
  /** Only `.class` selectors. */
  querySelector(selector: string): FakeElement | null {
    return this.find((el) => el.classList.contains(selector.replace(/^\./, "")));
  }
  get childElementCount() {
    return this.children.length;
  }
  get textContent(): string {
    return this.ownText + this.nodes.map((n) => (n as FakeElement | FakeText).textContent).join("");
  }
  set textContent(value: string) {
    this.replaceChildren();
    this.ownText = value;
  }
  find(predicate: (el: FakeElement) => boolean): FakeElement | null {
    for (const child of this.children) {
      if (predicate(child)) return child;
      const deep = child.find(predicate);
      if (deep) return deep;
    }
    return null;
  }
  click() {
    for (const listener of this.listeners.get("click") ?? []) listener({ target: { closest: () => null } });
  }
}

const finding = (id: string, severity: string, title: string) => ({
  id,
  fingerprint: id,
  source: "rule",
  ruleId: "stripe-secret",
  category: "secret_exposure",
  severity,
  verdict: "rule",
  impact: "money",
  attacker: "anyone",
  status: "open",
  locations: [{ file: "src/pay.ts", startLine: 2, endLine: 2 }],
  evidence: { excerpt: "", trace: [] },
  human: { title, where: "src/pay.ts", risk: "Риск", aiWillDo: "Исправит", manualSteps: [] },
  dev: { summary: "s", references: [], fixGuide: "g" },
});
const scan = (id: string, findings: unknown[], counts: object) => ({
  id,
  projectName: "my-shop",
  projectPath: "/p/my-shop",
  mode: "quick",
  status: "done",
  percent: 100,
  stages: [],
  counts: { passed: 1, dismissed: 0, ...counts },
  findings,
  passed: [{ id: "secrets", text: "В коде нет ключей и паролей" }],
  notChecked: [],
  modelId: null,
  finishedAt: 1,
});
const SCANS: Record<string, unknown> = {
  s1: scan("s1", [finding("a", "critical", "Секретный ключ Stripe записан в коде")], { critical: 1, minor: 0 }),
  s2: scan("s2", [finding("b", "minor", "Пароль можно подбирать бесконечно")], { critical: 0, minor: 1 }),
  // A full check where the model service failed for a part of the areas.
  s3: {
    ...scan("s3", [finding("c", "critical", "Секретный ключ Stripe записан в коде")], { critical: 1, minor: 0 }),
    mode: "full",
    status: "partial",
    modelId: "m",
    stages: [{ id: "ai", status: "done" }],
    notChecked: ["src, часть 1", "src/billing, часть 1", "src/billing, часть 2", "postgres/init"].map((title, i) => ({
      id: `area:a${i}`,
      text: `Не успели проверить область «${title}»`,
      reason: "сервис модели не отвечал",
    })),
  },
};

async function runPage(
  viewId: string,
  state: Record<string, unknown> = {},
  extra: Record<string, (params: any) => unknown> = {},
) {
  const source = await fs.readFile("ui/app.js", "utf8");
  const root = new FakeElement("div");
  root.connected = true;
  const errors: unknown[] = [];
  const subscribers: Array<(event: string, data: unknown) => void> = [];
  const calls: string[] = [];
  const handlers: Record<string, (params: any) => unknown> = {
    state: () => ({
      projects: [{ path: "/p/my-shop", name: "my-shop" }],
      projectPath: "/p/my-shop",
      mode: "quick",
      model: null,
      running: null,
      open: null,
      current: null,
      steps: [],
      ...state,
    }),
    "project.info": () => ({ profile: { label: "Next.js" }, last: null }),
    "ai.available": () => ({ ok: true, currentModelId: "m", models: [{ modelId: "m", name: "M" }] }),
    "scan.get": (p) => SCANS[p.scanId] ?? null,
    "history.list": () => [
      { scanId: "s1", projectName: "my-shop", status: "done", finishedAt: 1, counts: { critical: 1, minor: 0 } },
    ],
    "fix.state": () => ({ scan: null }),
    ...extra,
  };
  const window = {
    kodaPlugin: {
      info: async () => ({
        pluginId: "dev.koda.security",
        viewId,
        language: "ru",
        theme: "dark",
        sessionId: viewId === "fix" ? "chat-a" : null,
      }),
      call: async (method: string, params: unknown) => {
        calls.push(method);
        return handlers[method] ? handlers[method](params) : null;
      },
      subscribe: (listener: (event: string, data: unknown) => void) => (subscribers.push(listener), () => undefined),
    },
    addEventListener: () => undefined,
  };
  const document = {
    getElementById: (id: string) => (id === "app" ? root : root.find((el) => el.getAttribute("id") === id)),
    createElement: (tag: string) => new FakeElement(tag),
    createElementNS: (_ns: string, tag: string) => new FakeElement(tag),
    documentElement: new FakeElement("html"),
    body: new FakeElement("body"),
    activeElement: null,
    addEventListener: () => undefined,
  };
  const context = vm.createContext({
    window,
    document,
    Node: FakeNode,
    Intl,
    setTimeout,
    clearTimeout,
    Promise,
    console,
  });
  const onRejection = (reason: unknown) => errors.push(reason);
  process.on("unhandledRejection", onRejection);
  try {
    vm.runInContext(source, context, { filename: "app.js" });
    await new Promise((resolve) => setTimeout(resolve, 30));
  } finally {
    process.off("unhandledRejection", onRejection);
  }
  const emit = async (event: string, data: unknown) => {
    for (const s of subscribers) s(event, data);
    await new Promise((resolve) => setTimeout(resolve, 30));
  };
  return { root, errors, emit, calls };
}

describe("security plugin page script", () => {
  it("follows the project list of Koda and keeps an empty project from a useless check", async () => {
    let projects = [{ path: "/p/my-shop", name: "my-shop" }];
    const lastShop = { scanId: "s1", status: "done", finishedAt: 1, counts: { critical: 1, minor: 0 } };
    const page = await runPage(
      "scan",
      {},
      {
        projects: () => projects.map((p) => ({ ...p, last: p.path === "/p/my-shop" ? lastShop : null })),
        "project.info": (p) =>
          p.projectPath === "/p/new"
            ? { profile: { label: "" }, last: null, empty: true }
            : { profile: { label: "Next.js" }, last: null, empty: false },
      },
    );
    const button = (text: string) => page.root.find((el) => el.tagName === "button" && el.textContent.includes(text));
    // One project is enough to show «Сменить»: a project added later must stay reachable.
    expect(button("Сменить")).not.toBeNull();

    projects = [{ path: "/p/new", name: "Новый проект" }, ...projects];
    await page.emit("projects", projects);
    button("Сменить")!.click();
    await new Promise((resolve) => setTimeout(resolve, 30));
    const menu = page.root.querySelector(".project-picker")!;
    expect(menu.textContent).toContain("Новый проект");
    expect(menu.textContent).toContain("Не проверялся");
    expect(menu.textContent).toContain("1 критичная");

    button("Новый проект")!.click();
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(page.root.querySelector(".project-picker")).toBeNull();
    expect(page.root.querySelector(".pill")!.textContent).toContain("пока пусто");
    expect(page.root.textContent).toContain("В проекте пока нет файлов");
    expect(button("Проверить проект")!.getAttribute("disabled")).toBe("");
    expect(page.errors).toEqual([]);
  });

  it("starts every view without errors", async () => {
    for (const view of ["scan", "scan:sidebar", "fix"]) {
      const page = await runPage(view);
      expect(page.errors, view).toEqual([]);
      expect(page.root.childElementCount, view).toBeGreaterThan(0);
      expect(page.root.textContent, view).not.toContain("Не удалось показать плагин");
    }
  });

  it("switches the workspace when the sidebar opens a report or a new check", async () => {
    const page = await runPage("scan");
    expect(page.root.textContent).toContain("Проверим ваш проект на уязвимости");
    await page.emit("ui.open", { scanId: "s1" });
    expect(page.root.textContent).toContain("Нашли 1 критичную проблему");
    await page.emit("ui.open", { scanId: "s2" });
    expect(page.root.textContent).toContain("Критичных проблем нет");
    expect(page.root.textContent).toContain("Нашли 1 некритичную проблему, её можно поправить позже");
    await page.emit("ui.open", { scanId: null });
    expect(page.root.textContent).toContain("Проверим ваш проект на уязвимости");
    expect(page.errors).toEqual([]);
  });

  it("says up front that the AI skipped areas and checks just those on request", async () => {
    const resumed: unknown[] = [];
    const page = await runPage("scan", { open: "s3" }, { "scan.resume": (p) => (resumed.push(p), { scanId: "s3" }) });
    expect(page.root.textContent).toContain(
      "Проверка неполная: ИИ не проверил 4 области («src, часть 1», «src/billing, часть 1», «src/billing, часть 2» и ещё 1). Найденное здесь не вся картина.",
    );
    const button = page.root.find((el) => el.tagName === "button" && el.textContent.includes("Проверить пропущенное"));
    button!.click();
    await new Promise((resolve) => setTimeout(resolve, 30));
    expect(resumed).toEqual([{ scanId: "s3" }]);
    expect(page.errors).toEqual([]);
  });

  it("opens the report the workspace was asked for before it loaded", async () => {
    const page = await runPage("scan", { open: "s2" });
    expect(page.root.textContent).toContain("Критичных проблем нет");
  });

  it("has no undefined globals", async () => {
    const source = await fs.readFile("ui/app.js", "utf8");
    const eslint = new ESLint({
      overrideConfigFile: true,
      overrideConfig: {
        languageOptions: {
          ecmaVersion: 2022,
          sourceType: "script",
          globals: {
            window: "readonly",
            document: "readonly",
            Node: "readonly",
            Intl: "readonly",
            navigator: "readonly",
          },
        },
        rules: { "no-undef": "error" },
      },
    });
    const [result] = await eslint.lintText(source, { filePath: "app.js" });
    expect(result.messages.map((m) => `${m.line}:${m.column} ${m.message}`)).toEqual([]);
  });
});
