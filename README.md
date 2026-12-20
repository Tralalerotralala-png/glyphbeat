# Glyphbeat

Turn text or code into music, entirely in your browser.

Open **index.html** offline, enter text, choose a style and adjust filtering. **Ctrl+Enter** (or **⌘+Enter**) generates. **Go to playback** moves keyboard focus without starting or stopping audio.

- **Hear raw input** compares unfiltered notes and ignores the mix. Hiding the tab stops playback until you restart it.
- **Source note** → **Show source note** finds the source character for the current raw or melody note without moving focus or changing playback.
- **Track mix** levels, mute, and solo affect composition playback and WAV only. Changing the mix stops composition playback. The arrangement switches also apply to MIDI and Score JSON.
- **Advanced instruments** sets the Melody, Harmony, and Bass waveforms for playback and WAV. **Reset to style defaults** restores the current style’s voices. Score JSON retains waveform choices. MIDI keeps the style’s default presets or approximates customized waveforms with General MIDI instruments, so MIDI may sound different.
- **Save settings** and **Load settings** use a local JSON file for settings only, not your pasted text or score notes. Nothing saves automatically.

No installation, account, uploads, or autosave. Exports omit source text and fingerprints, but the music still comes from your input and is not anonymized.

## Development

**Slow-turn directive.** Slowness is a bug. After an interactive turn with 10+ minutes of active work, diagnose avoidable delay. Make only safe, verified, reversible improvements to a recurring default path; preserve accuracy, verification and scope. If no improvement is safe, say so and stop. Never count passive waits as work or claim the `slow-turn-retro` hook is active unless it has been installed and verified. Scheduled, headless and subagent runs do not trigger a retro. See the project's restricted master prompt for the hook specification.

The application lives in one HTML file. Run `node --test .github/check.mjs` with Node.js 20 or newer. The included GitHub workflow runs the same checks when used on GitHub.

Keep the six-file layout. Never commit personal examples, recordings, exports, credentials, or environment files. Use a public alias and a GitHub noreply address for both commit identities.

Preview, not a final release. [MIT + NO CLAUDE License (`MITNC-1.0`)](LICENSE).
