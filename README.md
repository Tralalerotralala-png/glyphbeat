# Glyphbeat

Turn text or code into music, entirely in your browser.

Open **index.html**, enter text, adjust the filtering, then play or export MIDI, WAV, or score JSON. No installation, API key, or network access is needed for the downloaded app.

Five styles, recurring Unicode-aware motifs, voice-led chords, four instrument tracks, and volume control in 1% steps. Long inputs retain delimiter context and recover sparse content missed by sampling. Filtering at 0% preserves the raw mapping; higher values favor musical structure. **Hear raw input** compares the untreated notes against the current composition in its own piano roll without changing your settings. Playback stops when the page becomes hidden and must be restarted manually.

Input stays in memory. Exports omit source text and fingerprints. Music is still derived from your input and is not an anonymization method.

## Development

The application lives in one HTML file. Run `node --test .github/check.mjs` with Node.js 20 or newer. The included GitHub workflow runs the same checks when used on GitHub.

Keep the six-file layout. Never commit personal examples, recordings, exports, credentials, or environment files. Use a public alias and a GitHub noreply address for both commit identities.

v0.4 preview, not a final release: quality varies by input, chord choices remain discrete, and MIDI carries the master volume as channel volume while preserving note velocities; playback sound and loudness depend on your synthesizer. The browser UI, raw A/B playback, and exports have been exercised in Chromium; Windows, Safari, and physical mobile audio still require independent testing. MIT license.
