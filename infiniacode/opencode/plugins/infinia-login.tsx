/** @jsxImportSource @opentui/solid */
//
// Infinia Workspace — in-session Atlas sign-in for the opencode TUI (infiniacode).
//
// /login (command palette → "Sign in to Atlas"): the moment a session starts
// failing with 401s is the worst moment to tell the user to quit and run
// `infiniacode login` from a shell. This drives the exact same broker device
// flow (RFC 8628) inside the TUI:
//
//   mint grant (broker login --device-print)
//     → open the verification page in the browser (detached, no terminal I/O)
//     → show the one-time code in a dialog, live status while waiting
//     → poll via one-shot `login --device-poll` calls (interval + slow_down,
//       bounded by the grant's expires_in)
//     → approved: broker sync-opencode refreshes the provider block
//
// The broker stays the only rotator; this plugin only orchestrates it.
// Signed-in users get a provider-config refresh instead of a new login — the
// "session says 401 but the token is fine" case.
//
// Installed by scripts/configure.sh to ~/.config/opencode/plugins/ and loaded
// via tui.json: { "plugin": ["./plugins/infinia-login.tsx"] }

import { createSignal, Show } from "solid-js"
import { execFile, spawn } from "node:child_process"
import { existsSync, readFileSync } from "node:fs"
import { homedir } from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import type { TuiPlugin, TuiPluginModule } from "@opencode-ai/plugin/tui"

const execFileAsync = promisify(execFile)

// ---------------------------------------------------------------- broker

/**
 * Locate the broker. PATH is unreliable under GUI launches (the reason the
 * install writes ~/.config/infinia-workspace/broker-path) — same resolution
 * order as the vision bridge and the desktop bridge.
 */
function resolveBroker() {
  const home = process.env.INFINIA_WORKSPACE_HOME || join(homedir(), ".config", "infinia-workspace")
  try {
    const p = readFileSync(join(home, "broker-path"), "utf8").trim()
    if (p && existsSync(p)) return p
  } catch { /* fall through */ }
  for (const p of [
    join(homedir(), ".local", "bin", "infinia-atlas"),
    "/usr/local/bin/infinia-atlas",
    "/opt/homebrew/bin/infinia-atlas",
  ]) if (existsSync(p)) return p
  return "infinia-atlas"
}

async function runBroker(broker, args, timeoutMs) {
  try {
    const { stdout, stderr } = await execFileAsync(broker, args, {
      timeout: timeoutMs,
      encoding: "utf8",
      maxBuffer: 1 << 20,
    })
    return { code: 0, stdout: String(stdout ?? ""), stderr: String(stderr ?? "") }
  } catch (err) {
    return { code: err?.code ?? 1, stdout: String(err?.stdout ?? ""), stderr: String(err?.stderr ?? err?.message ?? "") }
  }
}

function parseJson(text) {
  try { return JSON.parse(String(text ?? "").trim()) } catch { return null }
}

/** Open a URL in the default browser without touching the terminal the TUI owns. */
function openBrowser(url) {
  const opener = process.platform === "darwin" ? "open" : "xdg-open"
  try {
    spawn(opener, [url], { stdio: "ignore", detached: true }).unref()
  } catch { /* the code + URL are on screen; the user can open it themselves */ }
}

// ---------------------------------------------------------------- plugin

const tui: TuiPlugin = async (api) => {
  const theme = () => api.theme.current
  let inFlight = false

  const toast = (variant, title, message, duration) => {
    try { api.ui.toast({ variant, title, message, ...(duration ? { duration } : {}) }) } catch {}
  }

  api.command?.register?.(() => [
    {
      title: "Sign in to Atlas",
      value: "infinia.atlas.login",
      description: "Sign in to Infinia (Atlas) — a one-time code in your browser",
      category: "Infinia",
      slash: { name: "login" },
      onSelect: async () => {
        if (inFlight) {
          toast("info", "Atlas sign-in", "Already waiting for approval — approve the code in your browser.")
          return
        }
        inFlight = true
        try {
          await runSignIn()
        } catch (err) {
          toast("error", "Atlas sign-in", `failed: ${err?.message || err}`)
        } finally {
          inFlight = false
        }
      },
    },
  ])

  async function runSignIn() {
    const broker = resolveBroker()

    // Signed in already? The useful fix is refreshing the provider block (a
    // mid-session 401 usually means the config's key aged out), not a new login.
    const st = await runBrokerOrDie(broker, ["status", "--json"], 30_000)
    const status = parseJson(st.stdout)
    if (st.code === 0 && status?.signedIn) {
      await syncProvider(broker)
      toast("info", "Atlas", `already signed in as ${status.email || "?"} — provider config refreshed; restart infiniacode if this session still reports auth errors`, 8000)
      return
    }

    // Mint the device grant.
    const g = await runBrokerOrDie(broker, ["login", "--device-print"], 30_000)
    const grant = parseJson(g.stdout)
    if (!grant?.device_code || !grant?.user_code || !grant?.verification_uri_complete) {
      toast("error", "Atlas sign-in", `could not start the device flow: ${g.stderr?.trim() || "no grant returned"}`)
      return
    }

    openBrowser(grant.verification_uri_complete)

    // Live dialog while the human approves. Closing it does not cancel the
    // poll — the grant lives on Atlas's side; the outcome still arrives as a
    // toast.
    const [phase, setPhase] = createSignal("waiting")
    const [note, setNote] = createSignal("")
    let dialogOpen = false
    try {
      api.ui.dialog.replace(() => (
        <box flexDirection="column" gap={1} padding={2}>
          <text fg={theme().accent}>Sign in to Atlas</text>
          <text fg={theme().textMuted}>Open this page in any browser (SSO completes there too):</text>
          <text selectable>{grant.verification_uri}</text>
          <box paddingTop={1} flexDirection="row">
            <text fg={theme().textMuted}>One-time code: </text>
            <text selectable fg={theme().accent}>{grant.user_code}</text>
          </box>
          <Show when={phase() === "waiting"}>
            <text fg={theme().textMuted}>{note() || `Waiting for approval — expires in ${Math.round((grant.expires_in || 600) / 60)} min.`}</text>
          </Show>
          <Show when={phase() === "approved"}>
            <text fg={theme().accent}>Signed in.</text>
          </Show>
          <Show when={phase() === "failed"}>
            <text fg={theme().textMuted}>{note()}</text>
          </Show>
        </box>
      ))
      dialogOpen = true
    } catch {
      // No dialog API on this build — put the essentials in a long toast.
      toast("info", "Atlas sign-in", `code ${grant.user_code} — open ${grant.verification_uri}`, 15_000)
    }

    const outcome = await pollToCompletion(broker, grant, setPhase, setNote)
    if (dialogOpen) {
      try { api.ui.dialog.clear() } catch {}
    }
    switch (outcome.kind) {
      case "approved": {
        await syncProvider(broker)
        const me = parseJson((await runBroker(broker, ["status", "--json"], 30_000)).stdout)
        toast("success", "Atlas", `signed in as ${me?.email || "you"} — provider config refreshed. If this session still reports auth errors, restart infiniacode.`, 10_000)
        break
      }
      case "expired":
        toast("warning", "Atlas sign-in", "the code expired before it was approved — run /login again", 8000)
        break
      case "denied":
        toast("warning", "Atlas sign-in", "sign-in was denied on the approval page", 8000)
        break
      default:
        toast("error", "Atlas sign-in", outcome.message || "sign-in did not complete", 8000)
    }
  }

  async function runBrokerOrDie(broker, args, timeoutMs) {
    const r = await runBroker(broker, args, timeoutMs)
    if (r.code === 127 || r.code === "ENOENT") {
      throw new Error(`Atlas broker not found (${broker}) — re-run the Infinia Workspace installer`)
    }
    if (!r.stdout && r.code !== 0) throw new Error(r.stderr.trim() || `broker exited ${r.code}`)
    return r
  }

  async function syncProvider(broker) {
    // Writes the infinia-atlas provider block into opencode.json (and the
    // INFINIAWORK desktop runtime file when present) — the same thing
    // `infiniacode login` does after a shell sign-in.
    await runBroker(broker, ["sync-opencode", "--quiet"], 60_000)
  }

  /**
   * Poll until the grant resolves. Mirrors the broker's own loop: honour
   * interval, widen 5 s on slow_down, stop at expires_in; tolerate transient
   * one-shot failures but bail after a few in a row.
   */
  async function pollToCompletion(broker, grant, setPhase, setNote) {
    const deadline = Date.now() + (Number(grant.expires_in) || 600) * 1000
    let intervalMs = Math.max(1, Number(grant.interval) || 5) * 1000
    let failures = 0
    for (;;) {
      const remainingMs = deadline - Date.now()
      if (remainingMs <= 0) {
        setPhase("failed")
        setNote("expired before approval.")
        return { kind: "expired" }
      }
      await new Promise((r) => setTimeout(r, Math.min(intervalMs, remainingMs)))
      const poll = parseJson((await runBroker(broker, ["login", "--device-poll", "--device-code", grant.device_code], 30_000)).stdout)
      if (!poll || typeof poll.status !== "string") {
        if (++failures >= 3) {
          setPhase("failed")
          setNote("could not reach Atlas while waiting.")
          return { kind: "error", message: "could not reach Atlas while waiting for approval" }
        }
        continue
      }
      failures = 0
      switch (poll.status) {
        case "approved":
          setPhase("approved")
          return { kind: "approved" }
        case "slow_down":
          intervalMs += 5_000
          break
        case "expired":
          setPhase("failed")
          setNote("expired before approval.")
          return { kind: "expired" }
        case "denied":
          setPhase("failed")
          setNote("sign-in was denied on the approval page.")
          return { kind: "denied" }
        default: {
          const mins = Math.max(1, Math.round((deadline - Date.now()) / 60_000))
          setNote(`Waiting for approval — expires in ${mins} min.`)
        }
      }
    }
  }
}

const plugin = { id: "infinia.login", tui } as TuiPluginModule & { id: string }
export default plugin
