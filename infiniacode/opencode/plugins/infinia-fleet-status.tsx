/** @jsxImportSource @opentui/solid */
//
// Infinia Workspace — fleet/harness status line for the opencode TUI (infiniacode).
//
// One animated status line pinned to the bottom of the app (app_bottom slot):
//
//   FLEETSMITH HARNESS ACTIVE (current agent belongs to a compiled fleet)
//   ⠙ harness-init · pipeline/subagents · ▶domain-analyst»○fleet-architect─○skill-smith─○harness-qa
//     · ✦ domain-decomposition · ▤ 1/4 · ⇄ 2
//   (fleet name · pattern/execution · handover chain with the active agent lit,
//    the active agent's skill, ledger phase progress, handoffs written)
//
//   NO FLEET — active skill + live tools, animated
//   ⠹ ◈ build · ✦ pptx · $ bash×3 ≡ read×12 ⌕ grep×4 ✎ edit×2
//
// Static structure comes from the compiled fleetsmith agent files (global +
// project scope) and _fleet/ workspace on disk; live state comes from
// api.state + the event bus. Disk is re-read on a slow tick with a TTL cache —
// the fast tick only animates glyphs.
//
// Toggle: command palette → "Toggle harness status line" (persisted in KV).
//
// Installed by scripts/configure.sh to ~/.config/opencode/plugins/ and loaded
// via tui.json: { "plugin": ["./plugins/infinia-fleet-status.tsx"] }

import { createSignal, createMemo, createEffect, onCleanup, For, Show } from "solid-js"
import { readFileSync, existsSync, readdirSync } from "node:fs"
import { join } from "node:path"
import type { TuiPlugin, TuiPluginModule } from "@opencode-ai/plugin/tui"

// ---------------------------------------------------------------- fs scanning

type AgentInfo = {
  name: string
  fleet: string
  primary: boolean
  skills: string[]
}

type FleetInfo = {
  name: string
  pattern: string
  execution: string
  orchestrator: string
  chain: string[]
  byAgent: Map<string, AgentInfo>
}

function readText(p: string): string | null {
  try {
    return existsSync(p) ? readFileSync(p, "utf8") : null
  } catch {
    return null
  }
}

function agentDirs(projectDir: string): string[] {
  const home = process.env.HOME || ""
  return [
    join(home, ".config", "opencode", "agent"),
    join(home, ".config", "opencode", "agents"),
    join(projectDir, ".opencode", "agent"),
    join(projectDir, ".opencode", "agents"),
  ]
}

/**
 * Parse one compiled fleetsmith agent file. Fleet membership is the
 * "<name> agent of the *X* fleet" / "Orchestrator for the **X** fleet" line;
 * skills come from the "load your skill(s): **a**, **b**" line.
 */
function scanAgentDir(dir: string, agents: Map<string, AgentInfo>, edges: Set<string>) {
  let entries: string[] = []
  try {
    entries = readdirSync(dir)
  } catch {
    return
  }
  for (const f of entries) {
    if (!f.endsWith(".md")) continue
    const name = f.replace(/\.md$/, "")
    if (agents.has(name)) continue // earlier dir wins (agent/ over agents/)
    const body = readText(join(dir, f))
    if (!body) continue
    const fleet = body.match(/(?:of|for) the \*{0,2}([a-z0-9][\w-]*)\*{0,2} fleet/i)?.[1]
    if (!fleet) continue
    const primary = /^mode:\s*primary\s*$/m.test(body)
    const skills = [...body.matchAll(/load your skills?\s*(?:\(s\))?:?\s*\*{2}([^*]+)\*{2}/gi)].flatMap((m) =>
      m[1]
        .split(/,\s*/)
        .map((s) => s.trim())
        .filter(Boolean),
    )
    // Handover edges, from both shapes fleetsmith compiles:
    //   handoff filenames  "…/{seq}-<from>-to-<to>.md"
    //   orchestrator bullets  "- `<from>`: … Hands off to `<to>`"
    for (const m of body.matchAll(/handoffs\/(?:\{seq\}|\d+)-([\w]+(?:-[\w]+)*?)-to-([\w-]+)\.md/g)) {
      edges.add(`${m[1]} ${m[2]}`)
    }
    for (const m of body.matchAll(/^- `([\w-]+)`:.*Hands off to `([\w-]+)`/gm)) {
      edges.add(`${m[1]} ${m[2]}`)
    }
    agents.set(name, { name, fleet, primary, skills })
  }
}

/** Order the fleet's subagents by following handover edges (Kahn-ish walk). */
function orderChain(fl: FleetInfo, edges: Set<string>) {
  const names = [...fl.byAgent.keys()].filter((n) => n !== fl.orchestrator)
  const out = new Map<string, string[]>()
  const indeg = new Map<string, number>()
  for (const n of names) {
    out.set(n, [])
    indeg.set(n, 0)
  }
  for (const e of edges) {
    const [from, to] = e.split(" ")
    if (out.has(from) && indeg.has(to)) {
      out.get(from)!.push(to)
      indeg.set(to, (indeg.get(to) ?? 0) + 1)
    }
  }
  const queue = names.filter((n) => (indeg.get(n) ?? 0) === 0)
  const chain: string[] = []
  const seen = new Set<string>()
  while (queue.length) {
    const n = queue.shift()!
    if (seen.has(n)) continue
    seen.add(n)
    chain.push(n)
    for (const to of out.get(n) ?? []) {
      indeg.set(to, (indeg.get(to) ?? 1) - 1)
      if ((indeg.get(to) ?? 0) <= 0 && !seen.has(to)) queue.push(to)
    }
  }
  for (const n of names) if (!seen.has(n)) chain.push(n)
  fl.chain = chain
}

function buildRegistry(projectDir: string): Map<string, FleetInfo> {
  const agents = new Map<string, AgentInfo>()
  const edges = new Set<string>()
  for (const dir of agentDirs(projectDir)) scanAgentDir(dir, agents, edges)

  const fleets = new Map<string, FleetInfo>()
  for (const a of agents.values()) {
    let fl = fleets.get(a.fleet)
    if (!fl) {
      fl = { name: a.fleet, pattern: "", execution: "", orchestrator: "", chain: [], byAgent: new Map() }
      fleets.set(a.fleet, fl)
    }
    fl.byAgent.set(a.name, a)
    if (a.primary && !fl.orchestrator) fl.orchestrator = a.name
  }

  for (const fl of fleets.values()) {
    // Pattern + execution from the orchestrator's playbook line, else fleet.yaml.
    let body: string | null = null
    if (fl.orchestrator) {
      for (const dir of agentDirs(projectDir)) {
        body = readText(join(dir, `${fl.orchestrator}.md`))
        if (body) break
      }
    }
    const m = body?.match(/Pattern:\s*\*{0,2}([\w-]+)\*{0,2}\s*·\s*Execution:\s*\*{0,2}([\w-]+)\*{0,2}/i)
    if (m) {
      fl.pattern = m[1]
      fl.execution = m[2]
    }
    if (!fl.pattern) {
      const y = readText(join(projectDir, "fleet.yaml"))
      if (y) {
        fl.pattern = y.match(/^\s+pattern:\s*(\S+)/m)?.[1] ?? ""
        fl.execution = y.match(/^\s+execution:\s*(\S+)/m)?.[1] ?? ""
      }
    }
    orderChain(fl, edges)
  }
  return fleets
}

// Disk reads happen at most once per TTL; the slow tick just re-checks the clock.
const REGISTRY_TTL = 5000
let registryCache: { at: number; dir: string; fleets: Map<string, FleetInfo> } | null = null
function scanFleetRegistry(projectDir: string): Map<string, FleetInfo> {
  if (registryCache && registryCache.dir === projectDir && Date.now() - registryCache.at < REGISTRY_TTL) {
    return registryCache.fleets
  }
  const fleets = buildRegistry(projectDir)
  registryCache = { at: Date.now(), dir: projectDir, fleets }
  return fleets
}

function ledgerProgress(projectDir: string): { phases: number; done: number; currentPhase: string } {
  const ledger =
    readText(join(projectDir, "_fleet", "LEDGER.md")) ?? readText(join(projectDir, "_fleet", "local", "LEDGER.md"))
  if (!ledger) return { phases: 0, done: 0, currentPhase: "" }
  const rows = ledger.split("\n").filter((l) => /^\|\s*\d+\s*\|/.test(l))
  const done = rows.filter((l) => /\|\s*done\s*\|/i.test(l)).length
  const cur = rows.find((l) => /\|\s*in_progress\s*\|/i.test(l))
  const currentPhase = cur ? (cur.split("|")[2] ?? "").trim() : ""
  return { phases: rows.length, done, currentPhase }
}

function handoffsDone(projectDir: string): number {
  for (const dir of [join(projectDir, "_fleet", "handoffs"), join(projectDir, "_fleet", "local", "handoffs")]) {
    try {
      if (existsSync(dir)) {
        return readdirSync(dir).filter((f) => f.endsWith(".md") && !/template/i.test(f)).length
      }
    } catch {
      /* next candidate */
    }
  }
  return 0
}

// ------------------------------------------------------------- live session

type ToolUse = { name: string; count: number; running: boolean }
type Live = {
  agent: string
  subagent: string | null
  tools: ToolUse[]
  skills: string[]
  busy: boolean
}

const EMPTY_LIVE: Live = { agent: "", subagent: null, tools: [], skills: [], busy: false }

function toolGlyph(name: string): string {
  const n = name.toLowerCase()
  if (n.includes("skill")) return "✦"
  if (n === "task") return "◉"
  if (n === "bash") return "$"
  if (n === "read") return "≡"
  if (n === "edit" || n === "write" || n === "patch") return "✎"
  if (n === "grep" || n === "glob" || n === "list") return "⌕"
  if (n === "webfetch" || n === "websearch") return "☁"
  if (n === "todowrite" || n === "todoread") return "☑"
  return "◇"
}

/** Walk the session newest→oldest and aggregate agent, subagent, skills, tools. */
function collectLive(api: any, sessionID: string): Live {
  const live: Live = { agent: "", subagent: null, tools: [], skills: [], busy: false }
  try {
    const status = api.state.session.status(sessionID)
    live.busy = status?.type === "busy" || status?.type === "retry"
    const messages = (api.state.session.messages(sessionID) ?? []) as any[]
    let walked = 0
    for (let i = messages.length - 1; i >= 0 && walked < 40; i--) {
      const m = messages[i]
      if (m?.role !== "assistant") continue
      walked++
      if (!live.agent && (m.agent || m.mode)) live.agent = String(m.agent || m.mode)
      const parts = (api.state.part(m.id) ?? []) as any[]
      for (const p of parts) {
        if (p.type === "tool") {
          const name = String(p.tool ?? "?")
          const st = p.state?.status
          const existing = live.tools.find((t) => t.name === name)
          if (existing) {
            existing.count++
            if (st === "running" || st === "pending") existing.running = true
          } else {
            live.tools.push({ name, count: 1, running: st === "running" || st === "pending" })
          }
          const input = p.state?.input ?? {}
          if (name.toLowerCase().includes("skill")) {
            const s = String(input.name ?? input.skill ?? input.id ?? "").trim()
            if (s && !live.skills.includes(s)) live.skills.push(s)
          }
          if (name === "task" && !live.subagent) {
            const t = String(input.subagent_type ?? input.agent ?? "").trim()
            if (t) live.subagent = t
          }
        } else if (p.type === "subtask" && !live.subagent) {
          const n = String(p.agent ?? "").trim()
          if (n) live.subagent = n
        }
      }
    }
    live.tools.sort((a, b) => b.count - a.count)
  } catch {
    /* keep whatever was collected */
  }
  return live
}

// ---------------------------------------------------------------- component

const SPINNER = ["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"]
const FLOW = ["»", "›", "─", "›"] // connector into the active stage, animated
const DOT_DONE = "●"
const DOT_ACTIVE = "▶"
const DOT_TODO = "○"

function FleetStatusLine(props: {
  api: any
  projectDir: string
  sessionID: () => string | null
  hidden: () => boolean
}) {
  const theme = () => props.api.theme.current

  // Fast tick: glyph animation only (runs fast while busy, slows when idle).
  const [tick, setTick] = createSignal(0)
  // liveVersion: bumped by server events (throttled) — drives session state reads.
  const [liveVersion, setLiveVersion] = createSignal(0)
  // slowVersion: drives disk reads (_fleet/, agent files via TTL cache).
  const [slowVersion, setSlowVersion] = createSignal(0)

  let lastBump = 0
  let trailing: ReturnType<typeof setTimeout> | null = null
  const bumpLive = () => {
    const now = Date.now()
    if (now - lastBump > 250) {
      lastBump = now
      setLiveVersion((v) => v + 1)
    } else if (!trailing) {
      trailing = setTimeout(() => {
        trailing = null
        lastBump = Date.now()
        setLiveVersion((v) => v + 1)
      }, 300)
    }
  }
  for (const type of ["message.part.updated", "message.updated", "session.updated", "session.status"]) {
    try {
      const off = props.api.event.on(type, bumpLive)
      onCleanup(off)
    } catch {
      /* event type not known to this host version */
    }
  }
  const slow = setInterval(() => setSlowVersion((v) => v + 1), 2500)
  onCleanup(() => {
    clearInterval(slow)
    if (trailing) clearTimeout(trailing)
  })

  const live = createMemo<Live>(() => {
    void liveVersion()
    const sid = props.sessionID()
    return sid ? collectLive(props.api, sid) : EMPTY_LIVE
  })

  const activeAgentName = () => live().subagent || live().agent || ""

  const fleet = createMemo<FleetInfo | null>(() => {
    void slowVersion()
    const reg = scanFleetRegistry(props.projectDir)
    if (reg.size === 0) return null
    for (const name of [live().subagent, live().agent]) {
      if (!name) continue
      for (const fl of reg.values()) if (fl.byAgent.has(name)) return fl
    }
    return null
  })

  const ledger = createMemo(() => {
    void slowVersion()
    return fleet() ? ledgerProgress(props.projectDir) : { phases: 0, done: 0, currentPhase: "" }
  })
  const handoffCount = createMemo(() => {
    void slowVersion()
    return fleet() ? handoffsDone(props.projectDir) : 0
  })

  // Skill shown: the fleet agent's compiled skill(s), else live skill invocations.
  const activeSkills = () => {
    const fl = fleet()
    const name = activeAgentName()
    if (fl && name && fl.byAgent.get(name)?.skills.length) return fl.byAgent.get(name)!.skills
    return live().skills
  }

  createEffect(() => {
    const ms = live().busy ? 120 : 1200
    const t = setInterval(() => setTick((v) => v + 1), ms)
    onCleanup(() => clearInterval(t))
  })

  const spinner = () => SPINNER[tick() % SPINNER.length]
  const flow = () => (live().busy ? FLOW[tick() % FLOW.length] : "─")

  return (
    <Show when={!props.hidden()}>
      <box flexDirection="row" gap={1} paddingLeft={1} paddingRight={1}>
        <Show
          when={fleet()}
          fallback={
            /* ── no fleetsmith harness: animated active skill + live tools ── */
            <box flexDirection="row" gap={1}>
              <text fg={live().busy ? theme().success : theme().textMuted} selectable={false}>
                {live().busy ? spinner() : "·"}
              </text>
              <Show when={live().agent}>
                <text fg={theme().primary} selectable={false}>
                  ◈ {live().agent}
                </text>
              </Show>
              <For each={live().skills.slice(0, 2)}>
                {(s, i) => (
                  <text fg={i() === 0 ? theme().accent : theme().info} selectable={false}>
                    {i() === 0 && live().busy ? (tick() % 2 ? "✦" : "✧") : "✦"} {s}
                  </text>
                )}
              </For>
              <For each={live().tools.slice(0, 5)}>
                {(t) => (
                  <text fg={t.running ? theme().warning : theme().textMuted} selectable={false}>
                    {t.running ? spinner() : toolGlyph(t.name)} {t.name}
                    {t.count > 1 ? `×${t.count}` : ""}
                  </text>
                )}
              </For>
              <Show when={!live().busy && !live().agent && live().tools.length === 0}>
                <text fg={theme().textMuted} selectable={false}>
                  infiniacode · idle
                </text>
              </Show>
            </box>
          }
        >
          {(fl) => (
            <box flexDirection="row" gap={1}>
              {/* fleet identity + compiled pattern */}
              <text fg={live().busy ? theme().success : theme().accent} selectable={false}>
                {live().busy ? spinner() : "⛓"} {fl().name}
              </text>
              <Show when={fl().pattern}>
                <text fg={theme().textMuted} selectable={false}>
                  {fl().pattern}
                  {fl().execution ? `/${fl().execution}` : ""}
                </text>
              </Show>
              {/* handover chain: ● done ▶ active ○ pending, animated connector */}
              <Show when={fl().chain.length > 0}>
                <box flexDirection="row">
                  <For each={fl().chain}>
                    {(name, i) => {
                      const activeIdx = () => fl().chain.indexOf(activeAgentName())
                      const isActive = () => name === activeAgentName()
                      const isPast = () => activeIdx() >= 0 && i() < activeIdx()
                      return (
                        <box flexDirection="row">
                          <Show when={i() > 0}>
                            <text fg={isActive() ? theme().success : theme().borderSubtle} selectable={false}>
                              {isActive() ? flow() : "─"}
                            </text>
                          </Show>
                          <text
                            fg={isActive() ? theme().success : isPast() ? theme().info : theme().textMuted}
                            selectable={false}
                          >
                            {isActive() ? (live().busy ? spinner() : DOT_ACTIVE) : isPast() ? DOT_DONE : DOT_TODO}
                          </text>
                          <text fg={isActive() ? theme().text : theme().textMuted} selectable={false}>
                            {name}
                          </text>
                        </box>
                      )
                    }}
                  </For>
                </box>
              </Show>
              <Show when={activeSkills().length > 0}>
                <text fg={theme().accent} selectable={false}>
                  ✦ {activeSkills().slice(0, 2).join(", ")}
                </text>
              </Show>
              <Show when={ledger().phases > 0}>
                <text fg={theme().textMuted} selectable={false}>
                  ▤ {ledger().done}/{ledger().phases}
                  {ledger().currentPhase ? ` · ${ledger().currentPhase}` : ""}
                </text>
              </Show>
              <Show when={handoffCount() > 0}>
                <text fg={theme().textMuted} selectable={false}>
                  ⇄ {handoffCount()}
                </text>
              </Show>
            </box>
          )}
        </Show>
      </box>
    </Show>
  )
}

// ------------------------------------------------------------------ plugin

const KV_HIDDEN = "infinia.fleetline.hidden"

const tui: TuiPlugin = async (api) => {
  const [hidden, setHidden] = createSignal<boolean>(false)
  try {
    setHidden(Boolean(api.kv.get(KV_HIDDEN, false)))
  } catch {}

  // Command-palette toggle ("option" to show/hide the line), persisted.
  try {
    api.command?.register?.(() => [
      {
        title: "Toggle harness status line",
        value: "infinia.fleetline.toggle",
        description: "Show/hide the fleetsmith harness / skill / tool status line",
        category: "Infinia",
        slash: { name: "harness-line" },
        onSelect: () => {
          const next = !hidden()
          setHidden(next)
          try {
            api.kv.set(KV_HIDDEN, next)
          } catch {}
        },
      },
    ])
  } catch {}

  const sessionID = () => {
    try {
      const route = (api.route as any).current
      if (route?.name === "session") return String(route.params?.sessionID ?? "") || null
    } catch {}
    return null
  }

  api.slots.register({
    order: 999,
    slots: {
      app_bottom() {
        return (
          <FleetStatusLine
            api={api}
            projectDir={api.state?.path?.worktree || api.state?.path?.directory || process.cwd()}
            sessionID={sessionID}
            hidden={hidden}
          />
        )
      },
    },
  })
}

const plugin = { id: "infinia.fleet-status", tui } as TuiPluginModule & { id: string }
export default plugin
