# Glyphbeat

Turn text or code into music, entirely in your browser.

Open **index.html** offline, enter text, choose a style and adjust filtering. **Ctrl+Enter** (or **⌘+Enter**) generates. **Go to playback** moves keyboard focus without starting or stopping audio.

- **12 Musical Styles & Variation Seed (Chiptune 8-Bit Default):** Starts on **Chiptune 8-Bit** (`136 BPM`) with hardware-style pulse duty-cycle modulation, tracker broken-chord arpeggios, 4-bit staircase triangle bass, and LFSR noise percussion. Also includes Ambient, Classical, Jazz, Electronic, Minimal, Lo-Fi Chill, Synthwave, Drum & Bass, Bossa Nova, Cinematic, and Glyphbeat. Use **New variation** to explore alternate deterministic interpretations of the same text.
- **6 Themes:** Switch live between Midnight Lime, Obsidian Jade, Synthwave, Amber CRT, Deep Ocean, and Paper Light from the top bar.
- **Uniform Pixel Score & Customizer:** All tracks (including percussion) render as crisp uniform pixels by default. Open **Score symbols & colors** to change every track globally or individually between **Pixel**, **Rounded**, **Dot**, and **Diamond**, and pick custom colors per track.
- **Click-to-Seek & Loop Region:** Click anywhere on the piano roll to choose where playback starts (double-click or click **Reset 00:00** to reset). Toggle **Loop** and pick start/end bars to loop a section seamlessly.
- **Procedural Phrasing, Cadences & Euclidean Accents:** Syntax-boundary phrasing shapes breath articulation and phrase-opening accents, nesting depth lifts register, halfway dominant turnarounds and tonic final-bar cadences provide closure, lyrical styles add subtle contrary-motion counter-fills, and Bjorklund/Toussaint Euclidean rhythms sculpt hi-hat and chiptune arpeggio accents.
- **Offline MIDI, WAV, MP3 & Score JSON Export:** Includes a dependency-free ISO/IEC 11172-3 MPEG-1 Layer III (`192 kbps` stereo `.mp3`) encoder alongside `16-bit` stereo `.wav`, multitrack `.mid`, and sanitized `.json` score exports. All audio rendering happens locally in your browser with no network calls or external encoders.
- **Bar Arranger & Per-Bar Mute:** Open **Bar arranger & per-bar mute** to reorder, duplicate, delete, or reverse bars—and mute Melody (`M`), Harmony (`H`), Bass (`B`), or Percussion (`P`) on individual bars. Changes apply to playback, MIDI, WAV, MP3, and Score JSON exports.
- **Hear raw input** compares unfiltered notes and ignores the mix. Hiding the tab stops playback until you restart it.
- **Source note** → **Show source note** finds the source character for the current raw or melody note without moving focus or changing playback.
- **Track mix** levels, mute, and solo affect composition playback, WAV, and MP3 only. Changing the mix stops composition playback. The arrangement switches also apply to MIDI and Score JSON.
- **Advanced instruments** sets the Melody, Harmony, and Bass waveforms for playback, WAV, and MP3. **Reset to style defaults** restores the current style’s voices.
- **Save settings** and **Load settings** use a local JSON file, including the variation seed but not your pasted text or score notes. Older settings files leave the current seed unchanged. Nothing saves automatically.
- **Etched-Rune Music Note Icon:** Includes `icon.svg` and `manifest.webmanifest` for offline/PWA installation, plus an embedded vector favicon and runtime-rendered raster app icon. Release bundles also include `favicon.ico`, `icon-192.png`, and `icon-512.png`.

No installation, account, uploads, or autosave. Exports omit source text and fingerprints, but the music still comes from your input and is not anonymized.

## Development

The application lives in one HTML file (`index.html`). Run `node --test .github/check.mjs` with Node.js 20 or newer. The included GitHub workflow runs the same checks on GitHub.

Keep the eight-file text-only layout (`index.html`, `icon.svg`, `manifest.webmanifest`, `README.md`, `LICENSE`, `.gitignore`, `.github/check.mjs`, `.github/workflows/check.yml`). Never commit personal examples, recordings, exports, credentials, or environment files. Use a public alias and a GitHub noreply address for both commit identities.

## Support

If you find this project useful, optional voluntary support for general open-source development is available via [Ko-fi](https://ko-fi.com/jukenews). Donations are completely optional and never required to use or share Glyphbeat.

[MIT + NO CLAUDE License (`MITNC-1.0`)](LICENSE).

- **[GoFundMe](https://gofund.me/267a0abd9)** — help me pay for my medical bills (optional and never required).
