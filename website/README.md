# YUME website

The Pages workflow builds this directory with Jekyll and hands the artifact
to a separate deployment job. `actions/configure-pages` supplies the
`baseurl`. Use `relative_url` for internal links.

## Documentation sources

Documentation text and metadata are authored in `docs/src/en_US/*.doc`
(recursively), outside this website tree. Edit the source named by a generated
file and run `python3 scripts/yume_docs.py sync --all-languages` from the
repository root. This produces pages, catalog, manuals, Markdown, SVGs and
YUME help headers. `scripts/sync_website_docs.sh` is the website-only entry
point used by CI. It calls the same renderer.

`python3 scripts/yume_docs.py check --all-languages` checks tracked outputs;
`python3 scripts/check_website_catalog.py` checks the generated website too.
Page titles, descriptions, catalog titles and summaries come from the same
`.doc` as the body. See [the authoring guide](../docs/src/README.md).
`website/docs/index.html` is authored HTML; its layout remains editable here.

## Where things live

| Path | What it is |
| --- | --- |
| `_config.yml` | Site settings. `asset_version` is the cache buster for `tokens.css`, `site.css` and `site.js`. |
| `../translations/website.json` | The text of the home and checksums pages, the navigation and `site.js`, in every language. |
| `_data/i18n.json`, `ru/`, `ja/`, `uk/`, `zh-Hans/` | Generated from that text by `scripts/yume_translations.py generate`. |
| `_data/nav.yml` | The header and footer link lists. Edit here, not in the pages. |
| `_data/docs.json` | Generated from document headers; edit the owning `.doc` title, summary, route and catalog fields. |
| `_includes/` | Shared chrome: `head`, `brand`, `site-header`, `section-nav`, `site-footer`, `theme-toggle`, `language-picker`. `t` prints one message in the page's language. |
| `_includes/pages/` | The layout of the home and checksums pages, shared by every language. |
| `_layouts/page.html` | Wrapper for the hand-written pages and their translations. |
| `_layouts/doc.html` | Wrapper for the generated Markdown docs. |
| `assets/tokens.css` | Generated colours from `config/palette.json`, plus authored font faces and type, spacing and motion tokens. |
| `assets/fonts/` | The self-hosted Quicksand, Nunito Sans, Jost and IBM Plex Mono subsets with their SIL Open Font License texts. |
| `assets/site.css` | Everything else. |
| `assets/site.js` | Release metadata, hashes, theme toggle, language choice, scroll spy, doc contents. |
| `DESIGN.md` | The locked visual and motion rules for every website route. |

## Common edits

**Add or rename a header or footer link.** Edit `_data/nav.yml`. Every page
reads it.

**Add a page.** Create an HTML file with `layout: page` front matter and a
`title`. Optional keys: `description`, `body_class`, `nav_current` (marks a
header link as current) and `section_nav` (the on-page anchor strip). Every
page gets the same footer.

**Add a documentation page.** Create a `.doc` under `docs/src/en_US/pages/`
with `web: yes`. Put its title, summary and optional catalog placement in that
header and run the unified sync. Existing output paths and explicit
`web-path` values preserve incoming links.

**Change text on the home or checksums page.** Edit the message in
`translations/website.json`, translate it again and run `generate`, as the
[authoring guide](../docs/src/README.md#website-text) describes.

**Change a claim on the home or checksums page.** These pages summarize the
documentation. Change the owning `.doc` page in the
same change. `docs/src/facts.json` lists the claims that
`tests/test_doc_facts.py` checks against their source, such as the suite, the
key rotation limits and the signing key fingerprint. Update a listed
statement there when you reword it.

**Change a colour.** Edit `config/palette.json` at the repository root.
Generate the shared palette and sync diagrams using the
[shared palette instructions](../docs/development/CHECKS.md#shared-palette).
The generated regions of `assets/tokens.css` are exports of that palette.

**Ship a CSS or JS change.** Bump `asset_version` in `_config.yml`. It covers
`tokens.css` too, which `head.html` links directly.

## Rules worth keeping

Page assets are self-hosted. The home and checksums pages query GitHub for
the latest stable release. Download links require the signed publication's
complete file list, and the checksums page reads its SHA-256 sidecars.
The faces are Latin subsets, and Cyrillic subsets of Nunito Sans and Jost, from
the Fontsource 5.3.0 packages, unmodified, served from `assets/fonts/` beside
their license texts. Japanese and Chinese use the system fonts that
`assets/tokens.css` names for each language.

Each language has its own address, and the picker is a list of plain links, so
it works without JavaScript. Only the home address `/` follows the reader: a
language chosen in the picker first, then the browser's own list. Every other
address keeps the language it names. The site looks up no location.

The mark is an inline `path` in `_includes/brand.html`. Keep it inline to
avoid cross-file SVG references and preserve `fill: currentColor` tinting.

Hover and focus states should not change an element's box, so that content does
not reflow under the pointer.

Motion follows the rules in `DESIGN.md`. The header compresses after a deliberate
scroll, and selected transport-path elements reveal once through
`IntersectionObserver`. Content remains visible when JavaScript fails. Reduced
motion removes spatial travel.

Colour identity is the boundary against BaseFWX. YUME is plum at OKLCH hue 337
to 341 with generous rounding. BaseFWX is violet at hue 305 to 306 with
near-square corners. Keep the two apart.

Use the [authoring guide](../docs/src/README.md#writing-and-review) for prose.
Keep support and qualification claims aligned with
[implementation status](../docs/IMPLEMENTATION_STATUS.md).

## Working on it locally

```sh
bash scripts/sync_website_docs.sh
python3 scripts/check_website_catalog.py
jekyll build -s website -d /tmp/yume-site --baseurl /yume
python3 -m http.server 8000 -d /tmp/yume-site
```

CI and Pages generate the ignored mirror before catalog validation and the
Jekyll build. Optional `bash scripts/sync_website_docs.sh --check` does not
write files; it compares an already-generated local mirror with the document
sources. It is not a clean-checkout gate because the mirror is intentionally
absent there. The base URL matches the GitHub project-page mount.

Build without `--baseurl` to try the languages, and run
`python3 scripts/test_website_languages.py /tmp/yume-site`.

Before pushing, confirm there is no horizontal scroll at 320, 375, 414, and 768
pixels, also with the browser's text size doubled. Check that pages read
correctly with JavaScript off, and that the theme toggle round-trips and
survives a reload.
