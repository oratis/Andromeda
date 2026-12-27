# Release video for v0.2.2

The source of the film published for the v0.2.2 beta: https://youtu.be/YTWzRqEoVV4

It runs 2 minutes 45 seconds at 1920×1080 and 30 frames a second. The text on
screen is English with one line of Chinese subtitles. There is no voice-over;
the music is synthesized. The title, description and settings used on YouTube
are in [youtube.md](./youtube.md), and the release it presents is described in
[the v0.2.2 notes](../../releases/v0.2.2.md).

## Build

```sh
./build.sh          # every scene, the soundtrack, then the film
./build.sh small    # a copy under 10 MB, for upload tools that cap the size
```

This needs Node 22 or later, ffmpeg with libx264, and Google Chrome. The
`small` step also needs libsvtav1 and Apple's AAC encoder, so it runs on macOS
only. Nothing is installed from npm. The results go to `out/`, which git
ignores. A full render takes about 15 minutes on a quiet machine.

`./build.sh render s6` renders one scene again, and `./build.sh mux` joins the
scenes and the sound without rendering. `./sheet.sh name 4,8,12,14` makes a
sheet of four stills for a quick look.

## How it is made

The film is one web page. Every frame is a function of its time alone:
`seek(t)` in `engine.js` places the animations, the starfield and the typed
terminal text for that moment.

| File | What it holds |
|---|---|
| `index.html`, `style.css` | The ten scenes and their look |
| `timeline.js` | Scene times, subtitles and the terminal scripts |
| `engine.js` | The sky, the terminals and `seek(t)` |
| `render.mjs` | Drives headless Chrome over the DevTools protocol and pipes each frame to ffmpeg |
| `audio.mjs` | Synthesizes the soundtrack, bar-aligned to the scenes |
| `build.sh` | Renders the scenes in parallel, then joins them with the sound |

`render.mjs` starts Chrome again and carries on from the same frame when
Chrome stops answering. That happened under memory pressure while this film
was rendered.

## Where the terminal text comes from

The terminal scenes show output from the published v0.2.2 image
(`ghcr.io/oratis/andromeda@sha256:9c6e8dfff2a4e836280b51cd25e2be5a4f1d571a72db61b0c834976741bd44e2`),
shortened to fit the screen. The unedited output is in [captures/](./captures/),
next to the scripts that produced it. Those scripts are a record of the
session. They wrote into a `cap/` folder beside themselves, and the files were
moved here afterwards.

The recording differs from the quick start in the README in three ways:

- `/workspace` was a tmpfs mount. The host ran Docker through Colima, where a
  named volume at `/workspace` was hidden from the tool account and
  `andromeda exec --cwd /workspace` was refused.
- No provider key was set. `andromeda doctor` therefore reports one failed
  check, and the film shows that line.
- No model took part. The agent's side of the approval and change scenes was
  driven by `captures/flow.py` and `captures/changeflow.py`, which speak to the
  real MCP server as the `lisa` account in a session made over the daemon's
  socket. The gate, the approvals, the generations and the audit records are
  the product's own.
