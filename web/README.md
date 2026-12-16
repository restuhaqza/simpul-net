# Simpul web panel

This directory contains the React + Vite control panel. The Go binary embeds
`dist/` through `web/embed.go`, so production still ships one binary and one
container.

## Development

Run the Go server in one terminal:

```sh
go run ./cmd/simpul serve --config simpul-serve.yaml
```

Run Vite in another:

```sh
npm --prefix web run dev
```

Open `http://127.0.0.1:5173/app/`. Vite proxies `/v1`, `/login`, and `/logout`
to `http://127.0.0.1:8080`. Override the backend with `SIMPUL_DEV_SERVER`.

The five screens are Overview at `/app/`, Tunnels, Groups, Plan, and Audit.
They read live data from `/v1/session`, `/v1/overview`, `/v1/tunnels`,
`/v1/groups`, `/v1/plan`, and `/v1/audit`. Apply starts from Plan and sends the
plan id, reason, and the session's `X-CSRF-Token` to `/v1/apply`. A read-only
session sees the apply control disabled with the server-provided reason. The
old server-rendered panel routes are gone; only `/login` and `/logout` remain
server-rendered.

## Build and embed

```sh
npm --prefix web run build
go build -o simpul ./cmd/simpul
```

Vite builds to `web/dist`; `go:embed` includes that directory in the next Go
build. The built files are ignored by git. A committed
`web/dist/placeholder` keeps `go:embed` valid in a clean checkout before npm
runs, and the build recreates it after Vite empties the output directory.

## Typography and colour

Design-system tokens live in `src/styles/tokens.css` as CSS custom properties.
Components consume those variables; no component hard-codes a colour. The type
scale runs from an 11px uppercase label to a 16px section title, 15px body, 14px
table data, and a 28px page title, so dense operational data stays readable next
to headings.

## UX principles

- One primary thing per screen. Overview leads with the device status answer,
  then the specific issues, then supporting detail.
- State changes carry a label and a mark, not colour alone. Status pills and
  banners always include words.
- Status colour never also means clickable. Brand green is for primary actions
  and healthy states; links use their own colour and underline on hover.
- Errors say what happened, what to do next, and offer a retry action.
- Loading uses a quiet skeleton rather than a spinner alone; empty states say
  what will appear there or what to do next.
- Keyboard focus is visible on every interactive control, with a skip link to
  the main content.
- No horizontal page overflow at 390px; wide tables scroll inside their wrapper.
- Motion is only for feedback, under 200ms, with an ease-out curve, and respects
  `prefers-reduced-motion`.
- Page eyebrows follow the single taxonomy in `src/screens.ts`: Observe for
  Overview, Tunnels, and Groups; Change for Plan; Audit for Audit. Run
  `npm test` to verify the mapping.
