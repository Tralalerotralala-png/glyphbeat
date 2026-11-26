# Glyphbeat

Turn text or code into music, entirely in your browser.

Open **index.html**, enter text, adjust the filtering, then play or export MIDI, WAV, or score JSON. No installation, API key, or network access is needed for the downloaded app.

Five styles, recurring motifs, four instrument tracks, and volume control in 1% steps. Filtering at 0% preserves the raw mapping; higher values favor musical structure.

Input stays in memory. Exports omit source text and fingerprints. Music is still derived from your input and is not an anonymization method.

## Development

The application lives in one HTML file. Run `node --test .github/check.mjs` with Node.js 20 or newer. The included GitHub workflow runs the same checks when used on GitHub.

Keep the six-file layout. Never commit personal examples, recordings, exports, credentials, or environment files. Use a public alias and a GitHub noreply address for both commit identities.

Early prototype. Chord choices remain discrete; MIDI sound depends on the synthesizer, and identical-pitch overlaps retrigger. MIT license.
