/** @jsxImportSource @opentui/solid */
//
// Infinia Workspace — TUI branding plugin for opencode.
//
// Replaces the "opencode" wordmark on the home screen with "infiniacode"
// (rendered in the same half-block style, two-tone: "infinia" in the theme
// accent, "code" muted) and adds a "powered by opencode" tagline beneath it.
//
// Loaded via ~/.config/opencode/tui.json:
//   { "plugin": ["<abs-path>/infinia-brand.tsx"] }
//
// The home_logo slot is declared `mode="replace"` by the host, so registering
// it here overrides the stock logo. No fork or rebuild of opencode required.

import type { TuiPlugin, TuiPluginModule } from "@opencode-ai/plugin/tui"

// "infinia" and "code" as equal-width half-block rows (pagga style).
const INFINIA = [
  " ▀█▀ █▀█ █▀▀ ▀█▀ █▀█ ▀█▀ █▀█",
  "  █  █ █ █▀▀  █  █ █  █  █▀█",
  " ▀▀▀ ▀ ▀ ▀   ▀▀▀ ▀ ▀ ▀▀▀ ▀ ▀",
]
const CODE = [
  " █▀▀ █▀█ █▀▄ █▀▀",
  " █   █ █ █ █ █▀▀",
  " ▀▀▀ ▀▀▀ ▀▀  ▀▀▀",
]

const tui: TuiPlugin = async (api) => {
  const theme = () => api.theme.current

  // White-label the terminal window/tab title to "infiniacode".
  // opencode's own title updates are turned off via OPENCODE_DISABLE_TERMINAL_TITLE
  // (set by the infiniacode launcher), so this set is not overwritten on
  // route/session changes.
  try {
    api.renderer?.setTerminalTitle?.("infiniacode")
  } catch {}

  api.slots.register({
    order: 0,
    slots: {
      home_logo() {
        return (
          <box alignItems="center">
            {INFINIA.map((line, i) => (
              <box flexDirection="row">
                <text fg={theme().accent} selectable={false}>
                  {line}
                </text>
                <text fg={theme().textMuted} selectable={false}>
                  {CODE[i]}
                </text>
              </box>
            ))}
            <box paddingTop={1}>
              <text fg={theme().textMuted} selectable={false}>
                powered by opencode
              </text>
            </box>
          </box>
        )
      },
    },
  })
}

const plugin: TuiPluginModule & { id: string } = {
  id: "infinia.brand",
  tui,
}

export default plugin
