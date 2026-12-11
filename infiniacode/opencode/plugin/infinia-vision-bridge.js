// Infinia Workspace — vision bridge plugin for opencode.
//
// Many chat models are text-only and 400 with "not a multimodal model" when a
// request carries an image. This plugin lets you keep working with those
// models on tasks that involve screenshots/diagrams: when the active model
// can't see images, it sends each attached image to a vision-capable model,
// then replaces the image with the model's textual description before the
// request reaches the text-only model.
//
// Covers both image paths: user-attached image parts (session `context` hook,
// which fires right before a model request) and images pulled in via the `read`
// tool (tool `execute.after` hook). Vision-capable models are left untouched —
// they receive the raw image as usual.
//
// This is an OpenCode V2 plugin. The active model is read from the hook event
// itself (`event.model`), not captured from a separate `chat.message` hook as
// in the old V1 implementation.
//
// Which models are vision-capable is read from what the backend actually
// serves, not a hardcoded list: in Atlas mode the provider block the broker
// writes carries `attachment` per model straight from the live
// /v1/llm/models `multimodal` flag (entitlement-filtered, per-org). A model
// the brand list calls vision-capable but Atlas serves as text-only (it
// happened: atlas-galaxy) is bridged rather than let to 400. The describer is
// likewise picked from the served multimodal set, preferring brand.json's
// vision_model. Token-factory mode keeps the static brand.json list.
//
// Install: drop this file in ~/.config/opencode/plugin/ (auto-loaded by both
// the CLI and INFINIAWORK). Configure via env:
//   INFINIA_VISION_MODEL      describer model (else derived from what the
//                             backend serves, else brand.json vision_model)
//   INFINIA_VISION_MODELS     comma list of models that DON'T need bridging
//   INFINIA_TF_BASE_URL       Token Factory override (token-factory mode only)
//
// The describer call is a real inference request, so it must go wherever the
// rest of the session goes. In Atlas mode that means through Atlas, carrying
// the user's identity, or it is spend that no quota ever sees.

import { execFile } from "node:child_process"
import { readFileSync } from "node:fs"
import { readFile } from "node:fs/promises"
import os from "node:os"
import { join } from "node:path"
import { promisify } from "node:util"
import { Plugin } from "@opencode/plugin"

const execFileAsync = promisify(execFile)

// Endpoints, model ids and the vision-capable list all come from brand.json.
// brand.json is installed to $INFINIA_WORKSPACE_HOME by configure.sh precisely
// so a plugin running far from the checkout can still read it.
const WS_HOME = process.env.INFINIA_WORKSPACE_HOME
  || join(os.homedir(), ".config", "infinia-workspace")

function brand() {
  for (const p of [join(WS_HOME, "brand.json"),
                   join(os.homedir(), ".local", "share", "infinia-workspace", "brand.json")]) {
    const b = readJson(p)
    if (b) return b
  }
  return {}
}

/** The workspace env file, so a GUI launch with no login shell still knows the mode. */
function readEnvFile() {
  try {
    const out = {}
    for (const line of readFileSync(join(WS_HOME, "env"), "utf8").split("\n")) {
      const m = line.match(/^\s*export\s+([A-Z0-9_]+)="?([^"]*)"?\s*$/)
      if (m) out[m[1]] = m[2]
    }
    return out
  } catch { return {} }
}

const DESCRIBE_PROMPT =
  "You are describing an image for a coding assistant that cannot see it. " +
  "Transcribe ALL visible text and code verbatim (preserve exact spelling, " +
  "casing, punctuation, and line breaks). Then describe UI layout, diagrams, " +
  "charts, tables, error messages, colors, and anything structurally relevant. " +
  "Be thorough and factual; do not speculate."

function readJson(path) {
  try { return JSON.parse(readFileSync(path, "utf8")) } catch { return null }
}

// The Atlas access token rotates every 12 h and sync-opencode rewrites the
// provider block in place, so the backend has to be re-read rather than
// captured once at plugin init. A short memo keeps the per-request guard from
// stat-ing three files on every model call.
function resolveBroker() {
  if (process.env.INFINIA_ATLAS_BROKER) return process.env.INFINIA_ATLAS_BROKER
  for (const p of [join(WS_HOME, "broker-path"),
                   join(os.homedir(), ".local", "share", "infinia-workspace", "broker-path")]) {
    try {
      const p2 = readFileSync(p, "utf8").trim()
      if (p2) return p2
    } catch { /* next */ }
  }
  for (const p of [
    join(os.homedir(), ".local", "bin", "infinia-atlas"),
    "/usr/local/bin/infinia-atlas",
    "/opt/homebrew/bin/infinia-atlas",
  ]) { try { readFileSync(p) ; return p } catch { /* next */ } }
  return "infinia-atlas"
}

/**
 * Fresh Atlas credential straight from the rotator. Used when the token
 * cached in opencode.json has aged past its 12 h between syncs — the describer
 * call is the one place a stale key surfaces as a describe 401 mid-session.
 * Never throws; a null means "keep using what we had".
 */
async function brokerToken() {
  try {
    const { stdout } = await execFileAsync(resolveBroker(), ["token", "--json"], {
      timeout: 30_000,
      maxBuffer: 1 << 20,
    })
    const t = JSON.parse(stdout)
    if (t?.access_token && t?.base_url) {
      return { baseURL: String(t.base_url).replace(/\/+$/, ""), apiKey: t.access_token, mode: "atlas" }
    }
  } catch { /* broker absent or signed out — caller keeps the cached value */ }
  return null
}

let memo = { at: 0, val: null }
const MEMO_MS = 30_000

function resolveBackend() {
  if (memo.val && Date.now() - memo.at < MEMO_MS) return memo.val

  const B = brand()
  const env = readEnvFile()
  const mode = process.env.INFINIA_AUTH_MODE || env.INFINIA_AUTH_MODE || "token-factory"
  const home = os.homedir()
  const configDir = process.env.XDG_CONFIG_HOME || join(home, ".config")
  const dataDir = process.env.XDG_DATA_HOME || join(home, ".local", "share")
  const cfgPath = process.env.OPENCODE_CONFIG || join(configDir, "opencode", "opencode.json")
  const cfg = readJson(cfgPath) || {}

  let baseURL = "", apiKey = "", providerModels = null
  if (mode === "atlas") {
    // Atlas mode: the credential and the endpoint both live in the provider
    // block the broker maintains. There is deliberately NO fallback — sending
    // an image straight to an upstream would be unmetered spend, so if the
    // block is missing the right answer is to do nothing and let the user
    // sign in.
    const id = B.atlas_provider_id || "infinia-atlas"
    const prov = cfg?.provider?.[id] || {}
    baseURL = prov?.options?.baseURL || ""
    apiKey = prov?.options?.apiKey || ""
    // The block's model map carries `attachment` per model, mirrored from the
    // live /v1/llm/models multimodal flag at sync time — entitlement-filtered.
    providerModels = prov?.models && typeof prov.models === "object" ? prov.models : null
  } else {
    const id = B.provider_id || "infinia-token-factory"
    const prov = cfg?.provider?.[id] || {}
    baseURL = process.env.INFINIA_TF_BASE_URL || prov?.options?.baseURL || B.default_base_url || ""
    const auth = readJson(join(dataDir, "opencode", "auth.json")) || {}
    apiKey = auth?.[id]?.key || prov?.options?.apiKey || process.env.INFINIA_TF_API_KEY || ""
  }

  memo = { at: Date.now(), val: { baseURL: baseURL.replace(/\/+$/, ""), apiKey, mode, providerModels } }
  return memo.val
}

// V2 image detection. The `context` hook hands AI-SDK-style message parts, so
// an image appears as a `file` part carrying a MIME type and either base64
// `data` or a `url`. Accept the mime under any of the common names.
function isImagePart(p) {
  if (!p || typeof p !== "object") return false
  if (p.type === "file") {
    const mime = (p.mimeType ?? p.mediaType ?? p.mime ?? "") || ""
    return typeof mime === "string" && mime.startsWith("image/")
  }
  return false
}

const IMAGE_EXT_MIME = {
  png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif",
  webp: "image/webp", bmp: "image/bmp", tif: "image/tiff", tiff: "image/tiff",
  heic: "image/heic", heif: "image/heif", avif: "image/avif",
}
const imageMimeFromPath = (p) => IMAGE_EXT_MIME[String(p).split(".").pop()?.toLowerCase()] || null

// Resolve an AI-SDK file part to a single data URL the describer can send.
async function partToDataUrl(part) {
  const mime = String(part.mimeType ?? part.mediaType ?? part.mime ?? "image/png")
  if (part.data) {
    if (typeof part.data === "string" && part.data.startsWith("data:")) return part.data
    const buf = Buffer.isBuffer(part.data) ? part.data : Buffer.from(part.data, "base64")
    return `data:${mime};base64,${buf.toString("base64")}`
  }
  const url = part.url || ""
  if (url.startsWith("data:")) return url
  try {
    const path = url.startsWith("file://") ? new URL(url).pathname : url
    const buf = await readFile(path)
    return `data:${mime};base64,${buf.toString("base64")}`
  } catch {
    return url // http(s) or unreadable — hand it to the model as-is
  }
}

// Which models see images natively, and which one describes for the rest.
// Memoised alongside resolveBackend: the provider block is rewritten by
// sync-opencode and entitlements differ per org, so this is derived, not
// captured. Env overrides always win.
let vMemo = { at: 0, val: null }
function visionConfig() {
  if (vMemo.val && Date.now() - vMemo.at < MEMO_MS) return vMemo.val
  const B = brand()
  const { mode, providerModels } = resolveBackend()
  let visionModels = []
  let describeModel = ""
  if (mode === "atlas" && providerModels) {
    // Atlas truth: only models the live catalogue marks multimodal.
    visionModels = Object.keys(providerModels).filter((id) => providerModels[id]?.attachment)
    const served = visionModels
    const preferred = [B.vision_model, "atlas-nova", "atlas-health"].filter(Boolean)
    describeModel = preferred.find((m) => served.includes(m)) || served[0] || ""
  }
  if (!visionModels.length) {
    // Token-factory mode, or an Atlas install whose provider block has not
    // been synced yet: the static brand list is the best we know.
    visionModels = B.vision_capable_models || []
    if (!describeModel) describeModel = B.vision_model || ""
  }
  if (process.env.INFINIA_VISION_MODELS) {
    visionModels = process.env.INFINIA_VISION_MODELS.split(",").map((s) => s.trim()).filter(Boolean)
  }
  if (process.env.INFINIA_VISION_MODEL) describeModel = process.env.INFINIA_VISION_MODEL
  vMemo = { at: Date.now(), val: { visionModels: new Set(visionModels), describeModel, mode } }
  return vMemo.val
}

const isVisionCapable = (modelID) => visionConfig().visionModels.has(modelID)

async function describe(dataUrl) {
  // The per-model-call cache keeps repeated images from re-incurring inference.
  let cache = (globalThis.__infiniaVisionCache ??= new Map())
  if (cache.has(dataUrl)) return cache.get(dataUrl)
  // Resolved per call: in Atlas mode this token rotates every 12 h.
  let { baseURL, apiKey, mode } = resolveBackend()
  const vc = visionConfig()
  const describeModel = vc.describeModel
  if (!baseURL || !apiKey) {
    throw new Error(mode === "atlas"
      ? "not signed in to Atlas — run: infiniacode login"
      : "no backend configured — run: infiniacode configure")
  }
  if (!describeModel) throw new Error("no multimodal model is served to this account — cannot describe images")

  const call = (token) => fetch(`${baseURL}/chat/completions`, {
    method: "POST",
    headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
    body: JSON.stringify({
      model: describeModel,
      max_tokens: 1024,
      messages: [
        {
          role: "user",
          content: [
            { type: "text", text: DESCRIBE_PROMPT },
            { type: "image_url", image_url: { url: dataUrl } },
          ],
        },
      ],
    }),
    signal: globalThis.__infiniaDescribeSignal,
  })

  let res = await call(apiKey)
  // The token cached in opencode.json can age out between syncs — go to the
  // rotator once and retry before giving up.
  if (res.status === 401 && mode === "atlas") {
    const fresh = await brokerToken()
    if (fresh) {
      memo = { at: Date.now(), val: fresh }
      baseURL = fresh.baseURL
      res = await call(fresh.apiKey)
    }
  }
  if (!res.ok) throw new Error(`describe HTTP ${res.status}: ${(await res.text()).slice(0, 160)}`)
  const j = await res.json()
  const text = j?.choices?.[0]?.message?.content?.trim() || "(vision model returned no text)"
  cache.set(dataUrl, text)
  return text
}

export default Plugin.define({
  id: "infinia-vision-bridge",
  async setup(ctx) {
    // When the agent reads an image file for a text-only model, replace the
    // tool's output with a description so the model gets usable text instead
    // of image content it can't process.
    await ctx.tool.hook("execute.after", async (event) => {
      try {
        if (event.status !== "completed") return
        if (!resolveBackend().apiKey) return
        if (String(event.tool || "").toLowerCase() !== "read") return
        if (isVisionCapable(event.model?.id)) return
        const args = event.input?.args || event.input || {}
        const raw = args.filePath || args.path || args.file || args.filepath || ""
        if (!raw) return
        const filePath = raw.startsWith("file://") ? new URL(raw).pathname : raw
        const mime = imageMimeFromPath(filePath)
        if (!mime) return
        const buf = await readFile(filePath)
        const desc = await describe(`data:${mime};base64,${buf.toString("base64")}`)
        const mentioned = String(args.filename || args.filePath || args.path || filePath)
        event.result = {
          ...event.result,
          output:
            `[Image ${mentioned} described by ${visionConfig().describeModel} — the active model ` +
            `(${event.model?.id || "unknown"}) can't see images]\n${desc}`,
          content: [
            ...((event.result?.content || []).filter((c) => c?.type !== "file")),
            { type: "text", text:
              `[Image ${mentioned} described by ${visionConfig().describeModel} — the active model ` +
              `(${event.model?.id || "unknown"}) can't see images]\n${desc}` },
          ],
        }
      } catch (err) {
        try {
          event.result = {
            ...event.result,
            output:
              String(event.result?.output || "") +
              `\n[Image at ${argsPath(event)} could not be described: ${err?.message || err}]`,
          }
        } catch { /* keep whatever the tool produced */ }
      }
    })

    // Rewrite image parts to text for models that can't see them, right before
    // each model request.
    await ctx.session.hook("context", async (event) => {
      if (!resolveBackend().apiKey) return
      if (isVisionCapable(event.model?.id)) return // vision model: keep the image
      const describeModel = visionConfig().describeModel
      for (const msg of event.messages || []) {
        const parts = msg?.parts
        if (!Array.isArray(parts)) continue
        for (let i = 0; i < parts.length; i++) {
          const p = parts[i]
          if (!isImagePart(p)) continue
          try {
            const desc = await describe(await partToDataUrl(p))
            parts[i] = {
              id: p.id,
              type: "text",
              synthetic: true,
              text:
                `[Image${p.filename || p.name ? ` "${p.filename || p.name}"` : ""} described by ${describeModel} ` +
                `— the active model (${event.model?.id || "unknown"}) can't see images]\n${desc}`,
            }
          } catch (err) {
            parts[i] = {
              id: p.id,
              type: "text",
              synthetic: true,
              text: `[Image could not be described: ${err?.message || err}]`,
            }
          }
        }
      }
    })
  },
})

function argsPath(event) {
  try {
    const args = event.input?.args || event.input || {}
    return args.filePath || args.path || args.file || args.filepath || "unknown"
  } catch { return "unknown" }
}