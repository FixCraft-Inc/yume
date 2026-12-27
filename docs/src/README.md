# Documentation sources

Edit a document under `en_US/`, then run these commands from the repository
root. They work in both YUME and the separate BaseFWX checkout:

```sh
python3 scripts/yume_docs.py sync --all-languages
python3 scripts/yume_docs.py check --all-languages
python3 scripts/check_website_catalog.py
```

`sync` renders the Markdown, roff manuals, website pages, website catalog,
and enabled diagram SVGs. In YUME it also renders the CLI help and Bash completion
headers. `check` compares all tracked outputs without writing. YUME's website
mirror is ignored; BaseFWX's is tracked. `check_website_catalog.py` checks the
complete website mirror after it has been generated, including titles and
summaries. CI checks tracked outputs **before** generating ignored site files.

A generated Markdown or manual file opens with its editable source path. A
website page records `doc_source` in its front matter. Keep generated outputs
in the same change as their sources; readers and builds need no Python to use
the checked-in Markdown, manuals, SVGs, or help headers.

When removing or renaming a document, diagram or locale, remove its retired
outputs in the same change. Use `list` before removing the source, and review
`docs/diagrams/` and `website/_data/` for obsolete SVGs and locale catalogs.
The unified sync does not silently delete retired files.

## Ownership

| Edit | Owner |
| --- | --- |
| A document's text, heading, summary and publication settings | One `en_US/pages/<aspect>.doc` or `en_US/man/<command>.doc` |
| A fact repeated by several documents | One `en_US/parts/shared/<aspect>.part`, included by those documents |
| A value or claim that several documents state in their own words | Its entry in `docs/src/facts.json`, described under [repeated facts](#repeated-facts) |
| A diagram's topology, labels, accessible title and caption, per-part notes and their sources | One `docs/diagrams/<name>.json` |
| Where a diagram appears | `@diagram <name>` in the document; no second target list |
| Website page title | `title:`; optional `web-title:` in the same document for a different web heading |
| Website card title | The web title; optional `catalog-title:` in the same document for a shorter navigation label |
| Website card summary and page description | `summary:` in the document |
| Catalog grouping and order | `catalog-group:`, optional `catalog-home:`, and `catalog-order:` in the document |
| Available catalog groups and repository-specific output policy | `docs/src/site.json` |
| Shared colors and diagram role colors | `config/palette.json`; `scripts/yume_palette.py` exports them to the apps and `website/assets/tokens.css`, which the SVG renderer reads |
| README banner layout and lettering | `docs/assets/readme-banner.svg.in`; `scripts/yume_palette.py` combines it with the canonical mark in `src/gui/assets/icon.svg` and shared palette colors to generate `docs/assets/readme-banner.svg` |
| Diagram fonts | `website/assets/tokens.css` |
| Home and checksums page text, navigation labels, every language | `translations/website.json` |
| Site navigation and page layout | `website/_data/nav.yml`, HTML pages and `_includes/` |
| YUME option help and completion metadata | `@opt` and `@cli` entries in its manual sources |

The README banner is a palette output. After editing its template or mark,
run `python3 scripts/yume_palette.py generate`, then
`python3 scripts/yume_palette.py generate --check`. Its lettering is stored
as paths so GitHub needs no installed or remote font.

The root README's `title:` contains a centered banner image with an explicit
480 px width and the project name as its alternative text. Keep the width
on the HTML image so GitHub does not expand the SVG to fill the page.
A README published on the website can keep a plain `web-title:` for that
page and its catalog entry.

BaseFWX currently publishes generated ASCII figures. Its own animated SVG
style is deferred; keep diagram `targets.web` false until that work is
reviewed. The common rendering modules can be extended without changing
source ownership, document placement, or translations.

The `.doc` source is the home of an aspect. Keep its sections together unless
a fragment has several consumers. Do not split a document merely to meet a
line-count target: that multiplies the files a translator or agent must edit.
`list` prints each document's source, included fragments, and outputs.

The generators synchronize presentation. They cannot establish that a security
claim agrees with executable code. Verify changed claims against source and
focused tests. Preserve YUME's independent product, wire, schema, ABI and
evidence-profile versions, and BaseFWX's runtime and format compatibility limits.
An intentional web title may clarify those boundaries; do not replace it with
a filename-derived title.

The format guide, diagram guide and website design guides are edited
directly. Product documents and changelogs are
`.doc` sources. The home and checksums pages keep their text in
`translations/website.json`; review its
claims with a behavior change. BaseFWX's native help is runtime code, while
its manual and web reference share a source. The tooling does not claim to
derive either project's parser behavior from documentation.

## Repeated facts

Some facts appear in several documents, each worded for its own reader: the
cryptographic suite, the key rotation limits, queue budgets. A `.part` cannot
hold them because the sentences differ. `docs/src/facts.json` lists each such
fact with the source text that decides it, usually a constant, and every place
that states it. Run:

```sh
python3 tests/test_doc_facts.py
```

It fails when a source no longer contains its text, and the message lists
every statement of that fact to revisit. It also fails when a document no
longer contains a listed statement. Matching ignores line breaks and repeated
spaces.

When you change a listed value, update every statement the failure names and
then the entry. When you state a listed fact somewhere new, add that place.
Add an entry when a value appears in more than one document or on the website
landing page. A statement must be in a `.doc`, `.part`, `.cli`, diagram JSON,
`translations/website.json` or a hand-written website page, never in generated
output.

## Writing and review

Lead with the operation or fact the reader needs. Name the actor, input,
result and relevant trust boundary. Distinguish implemented behavior,
requirements, proposals and measured results, and link each claim to its
owning contract or test.

Explain a mechanism where it is owned. On another page, give the reader the
fact they need for the decision at hand and link to the full explanation.
Cut repeated introductions, status caveats and generic assurances.
Keep limits where they affect a reader's decision, such as who can read
traffic or which permissions a command needs. Current qualification belongs
in implementation status; historical behavior belongs in the changelog.

Use short, complete sentences and consistent technical terms. Avoid idioms,
rhetorical contrasts and sentence fragments that depend on adjacent UI or
diagram text. Keep identifiers, commands, paths, protocol labels and links
stable when editing prose. This gives translators context without making
them reconstruct a sentence from separate pieces.

## Source format

```text
#!yume-doc 1
name: security
kind: page
title: Security model
summary: Authentication, recovery and publication boundaries.
markdown: docs/SECURITY.md
web: yes
catalog-group: Reference
catalog-order: 30
---
## Authentication

Text with **bold**, *italic*, `code`, [links](OTHER.md), and
man:basefwx(1) references.
```

`name` matches the filename and uses lowercase letters, digits, and underscores.
Header keys and directives are closed: an unknown spelling fails generation.

| Header | Meaning |
| --- | --- |
| `kind` | `page` or `man` |
| `title`, `summary` | Required text; a manual's NAME section also comes from these |
| `markdown` | Public repository-relative `.md` output path |
| `man` | `docs/man/<name>.<section>` for `kind: man`; reference-runtime manuals use their explicit binary names |
| `web` | `yes` publishes a page; requires a Markdown output |
| `web-path` | Optional path under `website/docs/`, written as `docs/<name>.md`; preserves routes such as BaseFWX's `SECURITY_MODEL` |
| `web-title` | Optional web H1 and browser title, co-located with the document title |
| `catalog-title` | Optional card title; defaults to the web title |
| `catalog-group`, `catalog-home`, `catalog-order` | Index placement; omit them for a published page without a card |
| `man-section` | `1`, `3`, `5`, `7`, or `8` |
| `man-date` | `YYYY-MM-DD` or `Month YYYY` |
| `man-source`, `man-manual` | Product/version and manual collection strings |

A manual requires all `man-*` fields and exactly one leading `@synopsis`.
Its level-two headings are uppercase. It may also declare `markdown` and
`web: yes`; BaseFWX's native CLI and library references use this form.

## Body blocks

Headings use `##`, `###`, and `####`. Paragraphs, lists and block quotes use
Markdown punctuation. Directives start at column zero. Containers close with
`@end`; `@diagram` and `@include` are single-line directives.

| Directive | Markdown / web | Manual |
| --- | --- | --- |
| `@code bash` (or another supported language) | Tagged fenced example | Literal region with roff escapes protected |
| `@table` | Pipe table | Aligned text columns |
| `@options` with `@opt **--flag** *argument*` | Option list | Hanging `.TP` entries |
| `@synopsis` | SYNOPSIS heading and invocation forms | SYNOPSIS with one invocation per paragraph |
| `@synopsis literal` | Fenced synopsis | Literal include/build or command examples |
| `@diagram <name>` | SVG and expandable ASCII | ASCII from the same topology |
| `@include shared/<aspect>.part` | Shared parsed blocks | The same blocks |
| `@only markdown`, `@only web`, `@only man` | Content addressed to that layer | Content addressed to that layer |

`@only` closes with `@end` and may name several layers. It does not nest.
Web pages are rendered from the parsed source with the `web` filter, then
links are rewritten by the common website renderer. Markdown-only syntax is
never used as roff input. Code examples keep their bytes, including links and
Liquid expressions that Jekyll must not evaluate.

Use `\|` for a literal pipe in a table cell, even in backticks. Escape a
literal asterisk or backtick when it could become a font marker. Manuals set
code spans in bold and links as their label. Do not rely on a hidden link
target for information a terminal reader needs.

An included `.part` contains body blocks and no header. Includes are resolved
under the locale's `parts/`; traversal, symlink escapes, cycles, and chains
beyond four open files fail. Errors identify the offending file and line.

An indented `@code` may sit within a numbered step. Keep the directive,
example and `@end` at that step's text indent. A hand-drawn diagram may remain
in `@code text` when its geometry is not an ordered flow, such as a package
dependency branch or a field-layout table. Do not turn those into a chain and
change what their arrows mean.

## YUME command-line help

The manual's `@opt` signature owns option spellings. Directly following `@cli`
lines supply short help and completion details:

```text
@opt **--completion** *shell*
@cli values: bash
@cli spell: --completion <shell>
@cli help: Print the shell completion script and exit

Print the completion script for *shell*, which must be **bash**, and exit.
```

`flags`, `file` (`yes`/`no`), and `values` describe completion. `spell` starts
a printed entry; repeated `help` lines supply its text. `indent`, `column`,
and `continuation` may adjust columns. Printed flags must belong to the
option. Help text is constant, so a `{{name}}` template fails generation.
Use `complete: no` for a documented, rejected option that should not be
suggested by the shell; it cannot also declare file or value completions.

`en_US/cli/*.cli` owns help grouping and free text, referencing options by
flag. Every printed option must be referenced exactly once. Each layout
generates one header of two string constants, the help text and the Bash
completion script: `src/runtime/yume_help_text.hpp`,
`src/runtime/yumed_help_text.hpp` and `src/gui/yume_gui_help_text.hpp`. Each
program prints its help for `--help` and its completion for
`--completion bash`. The native parsers support only the
options documented in these layouts. Use
`python3 scripts/yume_cli.py render yume --layer help` to preview the help,
and `--layer completion` for the completion script.

## Languages

`en_US` is the only active locale. The directory structure supports later
translations. The website offers languages for its home and checksums pages
only, and the native CLI has no language selection. Do not advertise another
language until its content and user navigation have been reviewed.

A translated source lives at the same relative path under a sibling locale.
Translate `title`, `summary`, optional title overrides, and body text. Keep its
name, kind, declared output paths and web publication boundary unchanged.

| Declared output | `en_US` | Example `de_DE` output |
| --- | --- | --- |
| `docs/SECURITY.md` | `docs/SECURITY.md` | `docs/de_DE/SECURITY.md` |
| `docs/protocol/YTP_1.md` | `docs/protocol/YTP_1.md` | `docs/de_DE/protocol/YTP_1.md` |
| `README.md` | `README.md` | `docs/de_DE/root/README.md` |
| `docs/man/yume.1` | `docs/man/yume.1` | `docs/man/de_DE/yume.1` |

The root namespace prevents `README.md` and `docs/README.md` translations
from claiming the same path. Website paths receive the locale under `/docs/`.
Website links prefer a translated target when one exists and otherwise use
the source-language page. Diagram image paths are relative to the actual
localized Markdown location.

Only diagram strings are translated, in one `docs/src/<locale>/diagrams.json`
per locale. The topology remains in `docs/diagrams/*.json`. Missing fragments
and diagram strings use the `en_US` source and are reported by:

```sh
python3 scripts/yume_docs.py translations --language de_DE
python3 scripts/yume_diagrams.py translations --language de_DE
```

A locale records which source text each page and fragment was translated from
in `docs/src/<locale>/translated_from.json`. After translating a file, or after
checking that an edited source still says the same, record it by its path under
the locale:

```sh
python3 scripts/yume_docs.py confirm --language de_DE pages/security.doc
```

When the source text changes afterwards, `translations` and
`check --all-languages` name the outdated file and fail. Changing a header
line that is not translated, such as `man-date`, does not count. The record
shows that a person confirmed the file, not that the translation is right.
Diagram strings have no such record, so review them when a diagram changes.
No second locale is committed.

## Validation and shared tooling

```sh
python3 scripts/test_yume_docs.py
python3 scripts/test_yume_doc_pipeline.py
python3 scripts/yume_docs.py check --all-languages
python3 scripts/check_website_catalog.py
```

YUME also runs `scripts/test_yume_cli.py` and `scripts/test_yume_diagrams.py`.
BaseFWX runs `scripts/test_doc_diagrams.py`. Render manuals through `groff`
or `man` when changing formatting, and build Jekyll when changing web output.
Compare the displayed words and code examples, not only raw roff bytes.

YUME and BaseFWX carry identical common tooling so either standalone checkout
works. With a BaseFWX checkout in `basefwx/`,
`python3 scripts/check_doc_tooling_parity.py` checks the shared modules and
tests. It reports a skip if that checkout is absent; it does not claim cross-repository parity in that case.
Update both copies together. Product-specific CLI generation and site policy
remain in their owning repository.

## UI translations

`translations/catalog.json` is the canonical UI catalog shared by the desktop
and Android consumers. Each message has a stable ID, source text, owner and
translator notes; the maintained Russian, Japanese, Ukrainian and Simplified
Chinese values are kept beside it. The source text is separate from each translation, and
placeholder signatures, protected technical terms and simple markup signatures
are checked before generation. A maintained language may not contain letters
of a script it is not written in, such as Cyrillic in Japanese. Terms such as
`Ethernet`, `SOCKS5`, protocol-shaped values and placeholder-only labels can
remain language-neutral; mark each such entry explicitly with
`language_neutral`.

A gettext/TS-first catalog was considered and rejected as the canonical source.
Qt TS has useful context support, but making Kotlin consume TS plural and
formatting rules would add an adapter and a second set of merge-sensitive
metadata. The structured JSON catalog keeps IDs, ownership, notes and
placeholder requirements in one reviewable diff, uses only the Python standard
library, and emits deterministic Qt and Kotlin views.

Run the workflow from the repository root:

```sh
python3 scripts/yume_translations.py add network.example "Example %s" \
  --context "Network card" --owner "desktop.gui.NetworkCard" \
  --notes "Keep %s unchanged."
python3 scripts/yume_translations.py export ru --output ru.json
# Fill each "translation" in ru.json, and do the same for the other languages.
python3 scripts/yume_translations.py import ru.json
python3 scripts/yume_translations.py validate
python3 scripts/yume_translations.py generate
python3 tests/test_yume_translations.py
```

`translated_from` holds, for each language, a short hash of the English text
the translation was made from. After an English edit, `validate` fails until
every maintained language has a new translation. A community language does not
fail. `validate` lists its outdated messages, and the apps show them in English,
because an old translation can say the opposite of the new text.

`export LANGUAGE` writes a language's missing and outdated messages with their
English text, context, notes, requirements and the glossary, and the outdated
translation where there is one. `import FILE...` runs every translation check on
the filled files and writes nothing if one message fails or its English has
changed since the export. Messages left empty are counted and stay missing.
When an English edit does not change the meaning, such as a typo, record that
with `confirm ID --language ru --language ja`. Name only languages in which
you have compared the two texts.

`glossary` lists the established term for each concept in every maintained
language, with notes where a word is easily confused. `avoid` names replaced
words, and `validate` refuses a translation that uses one.

`requirements.placeholders` is checked in every translation. A
`character_limit` applies to the English text and every translation, counted
in characters. Rendered width differs by script, so long text still needs a
layout review. `multiline` and `plural: count` are
translator hints. The generators emit one string per message and language,
with no Qt numerus or Kotlin plural-form selection. Count-sensitive copy must
work in that form until plural support is implemented in both consumers.

### Website text

`translations/website.json` holds the text of the home and checksums pages, the
navigation and the messages `website/assets/site.js` shows. It uses the same
message form, languages, glossary and checks as the catalog, in the maintained
languages only. Add `--set website` to `add`, `rename`, `export` and `confirm`.
An imported file names its own set. `validate` covers both sets, and also fails
when a page names a message that does not exist or a message is used nowhere.

A message may hold inline HTML. Its translations must carry exactly the same
tags, in any order that stays well nested, because the page shows them as HTML.
Links start at the site root, as in `href="/docs/QUICKSTART/"`.

`generate` writes `website/_data/i18n.json` and one page per language and route,
such as `website/ja/hashes/index.html`. The layouts in
`website/_includes/pages/` serve every language. After a Jekyll build, check the
languages in a browser:

```sh
python3 scripts/test_website_languages.py /tmp/yume-site
```

### Generated application views

`generate` writes Qt TS files under `src/gui/translations/` and the desktop
loads the compiled catalog of the system language when one exists, with the
generated English catalog providing the default text.

A language tag is a lowercase two- or three-letter code, with a script
subtag where one language is written in more than one script, and never a
region. Chinese must name its script, `zh-Hans` or `zh-Hant`, because one
catalog cannot serve readers of both. Both apps map `zh-CN` and `zh-SG` to
`zh-Hans` and `zh-TW`, `zh-HK` and `zh-MO` to `zh-Hant`. A tagged language's
generated files keep the tag (`yume_zh-Hans.ts`) or join its parts
(`LanguageZhHans.kt`).
Android's generated
Kotlin maps and `TranslationCatalog.kt` are produced into the Android checkout
with `--android-root /path/to/Yume`; they must not be edited by hand. Use
`rename OLD NEW` for an ID rename so generated outputs cannot retain an
obsolete ID. Maintained languages require a non-empty translation and matching
format signature. Machine-translated languages are optional and are never
counted as maintained coverage.

Every language names who translated it, because a maintained language is one
the team accepts and trusts, not necessarily one it wrote.
`maintained_language_details` gives each maintained language its own name and
`credits`, in the same form as a community language's. The Android language
picker shows maintained languages as "Native", above "Community" and
automatic translations, each with its translators' names, and the desktop
Credits page lists every language's translators.

### Community translations

A volunteer or studio can add a language that the team does not maintain.
Give it an entry in `community_languages`, keyed by its language tag, with
its own name, the date it started and at least one credit:

```json
"community_languages": {
  "de": {"name": "Deutsch", "since": "2026-10-13", "credits": [
    {"name": "Example Studio", "kind": "studio", "url": "https://example.org"},
    {"name": "A. Translator", "kind": "person"}]}
}
```

`kind` is `person` or `studio`, and `url` is optional and must be https.
Then add the language's text under its code in each message's
`translations`. AI may draft a translation, and every message is reviewed
before it is merged (`policy.review`). A person who reads the language
reviews community languages. For a maintained language with no such reader
on the team, the maintainer may accept an AI review instead, as for Japanese
and Simplified Chinese today. A message may be left out, and the app shows it in English. `validate` lists each community language's coverage of the messages
it may translate and refuses one below `policy.community_minimum_coverage`
(80 %). Placeholders, markup, protected terms and the English-copy check apply
as for maintained languages.

Messages marked `maintainer_review` stay English in community languages, and
`validate` refuses a community translation of one. They are the texts a user
acts on for their safety or privacy: accepting a shorter route, the expert
settings warning, what the server can see and the limits of a measurement. A
wrong translation there would change what someone agrees to, so only
maintained languages translate them.

`generate` writes a TS file per community language with only the messages it
translates, `src/gui/translations/translation_credits.json` for the desktop
Credits page, and on Android a bundle per language plus `TranslationCredits.kt`,
which the Settings language list reads for its groups and credit names. It removes the
generated files of a language that left the catalog. Only maintained languages
are release gates.
