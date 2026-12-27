#!/usr/bin/env python3
"""Drift and contract checks for the shared UI message catalog."""
from __future__ import annotations
import importlib.util
from pathlib import Path
import tempfile
import argparse
import json

ROOT = Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location("yume_translations", ROOT / "scripts/yume_translations.py")
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec); spec.loader.exec_module(mod)

def with_community(data: dict, coverage: float = 1.0) -> dict:
    """A copy of the catalog with a synthetic German community language that
    translates the given share of the messages it may translate."""
    import copy
    changed = copy.deepcopy(data)
    changed["community_languages"] = {"de": {"name": "Deutsch", "since": "2026-10-13", "credits": [
        {"name": "Example Studio", "kind": "studio", "url": "https://example.org"},
        {"name": "A. Translator", "kind": "person"}]}}
    eligible = [m for m in changed["messages"] if not m.get("maintainer_review")]
    for m in eligible[:int(len(eligible) * coverage)]:
        if not m.get("language_neutral"):
            m["translations"]["de"] = m["translations"]["ru"]
            m["translated_from"]["de"] = mod.source_hash(m["source"])
    return changed


def check_community_languages(data: dict) -> None:
    reviewed = [m for m in data["messages"] if m.get("maintainer_review")]
    if not any(m["id"] == "desktop.accept.this.route" for m in reviewed):
        raise SystemExit("route consent must stay maintainer_review text")
    # ru text has ru terminology and placeholders, so it passes as German here.
    full = with_community(data)
    errors = mod.validate(full)
    if errors:
        raise SystemExit("a complete community language was refused:\n" + "\n".join(errors[:5]))
    if abs(mod.community_coverage(full, "de") - 1.0) > 1e-9:
        raise SystemExit("complete community coverage is not 100%")
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        partial = with_community(data, 0.92)
        assert not mod.validate(partial)
        mod.generate_qt(partial, out / "qt")
        mod.generate_android(partial, out / "android")
        ts = (out / "qt/yume_de.ts").read_text()
        missing = next(m for m in partial["messages"] if not m.get("language_neutral") and "de" not in m["translations"])
        if f'id="{missing["id"]}"' in ts or 'id="desktop.accept.this.route"' in ts:
            raise SystemExit("untranslated or reviewed text entered the community catalog instead of English")
        listing = (out / "android/TranslationCredits.kt").read_text()
        percent = int(mod.community_coverage(partial, "de") * 100)
        if not 90 <= percent < 100:
            raise SystemExit(f"partial community coverage is {percent}%")
        for needed in (f'CommunityLanguage("de", "Deutsch", {percent},', 'TranslationCredit.Kind.Studio, "https://example.org"',
                       'TranslationCredit("A. Translator", TranslationCredit.Kind.Person, null)', '"de" to LanguageDe'):
            if needed not in listing:
                raise SystemExit(f"generated community listing lacks {needed}")
        desktop = {entry["tag"]: entry for entry in json.loads((out / "qt/translation_credits.json").read_text())["languages"]}
        if (desktop["de"]["coverage"] != percent or desktop["de"]["group"] != "community"
                or desktop["de"]["credits"][0]["kind"] != "studio"):
            raise SystemExit("desktop community listing differs from the catalog")
        if [desktop[tag]["group"] for tag in mod.catalog_languages(partial)] != ["maintained"] * len(mod.catalog_languages(partial)):
            raise SystemExit("maintained languages are missing from the desktop credits")
        if '"ru" to listOf(TranslationCredit("FixCraft Inc.", TranslationCredit.Kind.Studio, null))' not in listing:
            raise SystemExit("maintained credits are missing from the Android listing")
        orphan = ROOT / "src/gui/translations/yume_de.ts"
        if not any(view == orphan for _, view in mod.generated_pairs(data, out, None)) and orphan.exists():
            raise SystemExit("a stale community view is not reported")

    def refused(change, needle: str) -> None:
        candidate = with_community(data)
        change(candidate)
        if not any(needle in error for error in mod.validate(candidate)):
            raise SystemExit(f"community catalog accepted a case that must fail: {needle}")
    refused(lambda d: [m for m in d["messages"] if m["id"] == "desktop.accept.this.route"][0]["translations"].update(de="Annehmen"),
            "cannot translate maintainer_review text")
    refused(lambda d: d["messages"][0]["translations"].update(xx="x"), "neither a maintained nor a community language")
    refused(lambda d: d["community_languages"]["de"]["credits"][0].update(url="http://example.org"), "an https URL")
    refused(lambda d: d["community_languages"]["de"].update(credits=[]), "at least one translator")
    refused(lambda d: d["community_languages"].update(ru=d["community_languages"]["de"]), "already a maintained language")
    refused(lambda d: d["community_languages"].update(en=d["community_languages"].pop("de")), "and not English")
    refused(lambda d: d["maintained_language_details"]["ru"].update(credits=[]), "at least one translator")
    refused(lambda d: d["maintained_language_details"].pop("uk"), "cover exactly the maintained languages")
    refused(lambda d: [m for m in d["messages"] if m["id"] == "desktop.1.hops"][0]["translations"].update(de="Hops"), "placeholders")
    check_language_tags(data)
    low = with_community(data, 0.5)
    if not any("below the 80% floor" in error for error in mod.validate(low)):
        raise SystemExit("a community language under the coverage floor was listed")


def rename_language(entry: dict, old: str, new: str) -> None:
    for values in (entry["translations"], entry.get("translated_from", {})):
        if old in values: values[new] = values.pop(old)


def check_language_tags(data: dict) -> None:
    """A tag is a language code with an optional script subtag and no region,
    and Chinese names its script, since one catalog cannot serve readers of
    both. A script-tagged language generates under its own names."""
    import copy
    if "zh-Hans" not in mod.catalog_languages(data):
        raise SystemExit("Simplified Chinese is not a maintained language")
    for tag in ("zh", "zh-CN", "zh-hans", "zh-Hans-CN", "zh-Latn", "ZH", "deu-"):
        candidate = with_community(data)
        candidate["community_languages"][tag] = candidate["community_languages"].pop("de")
        for m in candidate["messages"]:
            rename_language(m, "de", tag)
        if not any(f"community_languages.{tag}:" in error for error in mod.validate(candidate)):
            raise SystemExit(f"community language tag {tag!r} was accepted")
    candidate = copy.deepcopy(data)
    candidate["maintained_languages"] = [("zh" if t == "zh-Hans" else t) for t in candidate["maintained_languages"]]
    candidate["maintained_language_details"]["zh"] = candidate["maintained_language_details"].pop("zh-Hans")
    for m in candidate["messages"]:
        rename_language(m, "zh-Hans", "zh")
    for entry in candidate["glossary"]:
        rename_language(entry, "zh-Hans", "zh")
    if not any("zh must name its script" in error for error in mod.validate(candidate)):
        raise SystemExit("a maintained Chinese language without a script was accepted")
    traditional = with_community(data)
    traditional["community_languages"] = {"zh-Hant": traditional["community_languages"].pop("de")}
    for m in traditional["messages"]:
        rename_language(m, "de", "zh-Hant")
    if errors := mod.validate(traditional):
        raise SystemExit("a Traditional Chinese community language was refused:\n" + "\n".join(errors[:5]))
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        mod.generate_qt(traditional, out / "qt")
        mod.generate_android(traditional, out / "android")
        if '<TS version="2.1" language="zh_Hans">' not in (out / "qt/yume_zh-Hans.ts").read_text():
            raise SystemExit("the zh-Hans TS file does not name its language the Qt way")
        if "internal object LanguageZhHans : LanguageBundle" not in (out / "android/translations/LanguageZhHans.kt").read_text():
            raise SystemExit("the zh-Hans Kotlin bundle is not named LanguageZhHans")
        if '"zh-Hant" to LanguageZhHant,' not in (out / "android/TranslationCredits.kt").read_text():
            raise SystemExit("a script-tagged community bundle is not listed")


def check_language_scripts(data: dict) -> None:
    """A maintained language contains no letter of a script it is not written
    in. Text pasted from the wrong language keeps its placeholders, so only
    this check refuses it."""
    import copy
    for lang, text in (("ja", "%1 Мбит/с"), ("ru", "%1 メガビット"), ("uk", "%1 兆"),
                       ("zh-Hans", "%1 メガビット/秒"), ("zh-Hans", "%1 Мбит/с")):
        candidate = copy.deepcopy(data)
        [m for m in candidate["messages"] if m["id"] == "desktop.mbit.s"][0]["translations"][lang] = text
        if not any(f"{lang} contains the" in error for error in mod.validate(candidate)):
            raise SystemExit(f"{lang} text in another language's script was accepted: {text!r}")


def check_desktop_preset_texts(data: dict) -> None:
    """The desktop maps each English text of the tuning table to the catalog
    message with that exact source (src/gui/qml/Labels.js). An edited table
    text or message must fail here instead of showing English or a stale
    translation."""
    import re
    labels = (ROOT / "src/gui/qml/Labels.js").read_text(encoding="utf-8")
    table = re.search(r"const presetMessages = \{(.*?)\n\}", labels, re.S)
    if not table:
        raise SystemExit("Labels.js has no presetMessages table")
    mapping = dict(re.findall(r'^\s*"((?:[^"\\]|\\.)*)": "([a-z0-9.]+)",?$', table.group(1), re.M))
    presets = json.loads((ROOT / "config/tuning_presets.json").read_text(encoding="utf-8"))
    shown = list(presets["levels"].values()) + [field["label"] for field in presets["fields"]]
    for measurement in presets["measurements"].values():
        shown += [measurement["metric"], measurement["conditions"], measurement["limitation"]]
    by_id = {m["id"]: m for m in data["messages"]}
    errors = [f"tuning text has no presetMessages entry: {text!r}" for text in shown if text not in mapping]
    for text, message_id in mapping.items():
        if text not in shown:
            errors.append(f"presetMessages entry is not in tuning_presets.json: {text!r}")
        elif by_id.get(message_id, {}).get("source") != text:
            errors.append(f"presetMessages maps {text!r} to {message_id}, whose source differs")
    if errors:
        raise SystemExit("desktop tuning texts drifted:\n" + "\n".join(errors))


def refusal(action) -> str:
    try:
        action()
    except SystemExit as error:
        return str(error)
    raise SystemExit("a translation command accepted input it must refuse")


def check_outdated_translations(data: dict) -> None:
    """A translation of an older English text is not shown as current. The
    placeholders of a reversed sentence still match, so only the recorded
    English can reveal it."""
    import copy
    def reverse(catalog: dict, message_id: str) -> dict:
        message = next(m for m in catalog["messages"] if m["id"] == message_id)
        message["source"] = "The server cannot see which addresses you reach. Use any server."
        return message
    changed = copy.deepcopy(data)
    message = reverse(changed, "posture.server.summary")
    errors = mod.validate(changed)
    if len(errors) != 4 or not all("posture.server.summary" in e and "older English text" in e for e in errors):
        raise SystemExit("a reversed English sentence did not fail every maintained language:\n" + "\n".join(errors))

    # Exporting, translating and importing one language settles that language.
    package = mod.export_messages(changed, "ru")
    item = package["messages"][0]
    if (len(package["messages"]) != 1 or item["source"] != message["source"] or item["translation"] or
            item["outdated_translation"] != message["translations"]["ru"] or not item["notes"] or not package["glossary"]):
        raise SystemExit("the export does not carry what a translator needs")
    if mod.import_messages(changed, package)[1:] != (0, 1):
        raise SystemExit("an empty translation was not reported as left empty")
    item["translation"] = "Сервер не видит, к каким адресам вы обращаетесь. Подойдёт любой."
    imported, taken, empty = mod.import_messages(changed, package)
    if (taken, empty) != (1, 0) or len(mod.validate(imported)) != 3 or mod.export_messages(imported, "ru")["messages"]:
        raise SystemExit("an imported translation did not become current")
    if len(mod.validate(changed)) != 4:
        raise SystemExit("import changed the catalog it was given")
    if mod.validate(mod.confirm_messages(changed, [message["id"]], list(mod.catalog_languages(data)))):
        raise SystemExit("a confirmed translation is not current")

    def refused(needle: str, **values) -> None:
        candidate = copy.deepcopy(package)
        candidate["messages"][0].update(values)
        if needle not in refusal(lambda: mod.import_messages(changed, candidate)):
            raise SystemExit(f"import did not refuse: {needle}")
    refused("the English changed since", source_hash="0" * 12)
    refused("unknown id", id="no.such.message")
    refused("contains the kana letter", translation="サーバー")
    refused("placeholders", translation="Сервер %1")
    refused("the glossary says", translation="Этот комплект")
    refused("English fallback", translation=message["source"])
    twice = copy.deepcopy(package)
    twice["messages"] *= 2
    if "listed twice" not in refusal(lambda: mod.import_messages(changed, twice)):
        raise SystemExit("import accepted one message twice")

    unrecorded = copy.deepcopy(data)
    del unrecorded["messages"][0]["translated_from"]["ja"]
    if not any("ja does not record the English" in e for e in mod.validate(unrecorded)):
        raise SystemExit("a translation of unknown origin was accepted")

    # A community language keeps passing and shows English for that message.
    community = with_community(data)
    edited = next(m for m in community["messages"] if m["id"] == "nav.back")
    edited["source"] = "Go back"
    for lang in mod.catalog_languages(data):
        edited["translated_from"][lang] = mod.source_hash("Go back")
    if mod.validate(community) or mod.outdated_messages(community, "de") != ["nav.back"]:
        raise SystemExit("an outdated community translation is not reported on its own")
    with tempfile.TemporaryDirectory() as tmp:
        mod.generate_qt(community, Path(tmp))
        if 'id="nav.back"' in (Path(tmp) / "yume_de.ts").read_text():
            raise SystemExit("an outdated community translation was generated")
    if any(m["id"] == "desktop.accept.this.route" for m in mod.export_messages(community, "de")["messages"]):
        raise SystemExit("maintainer_review text was exported to a community language")


def check_website() -> None:
    """The website's messages follow the catalog's rules, their HTML stays the
    source's, and the generated pages are current."""
    import copy
    website = mod.load_set("website")
    if errors := mod.website_errors(website):
        raise SystemExit("website catalog errors:\n" + "\n".join(errors))
    with tempfile.TemporaryDirectory() as tmp:
        mod.generate_website(website, Path(tmp))
        for fresh, view in mod.website_pairs(website, Path(tmp)):
            if not fresh.is_file() or not view.is_file() or fresh.read_bytes() != view.read_bytes():
                raise SystemExit(f"stale generated website file: {view}")

    source = 'Read the <a href="/docs/">guide</a> for <code>yume</code>.'
    for value, changed in ((source, False), ('<code>yume</code>: <a href="/docs/">guide</a>', False),
                           ('<a href="/docs/"><code>yume</code></a>', False),
                           ('<a href="//example.org/">guide</a> <code>yume</code>', True),
                           ('<a href="/docs/">guide <code>yume</a></code>', True),
                           ('<a href="/docs/">guide</a> yume', True),
                           (source + "<script>alert(1)</script>", True), (source + " <!-- x -->", True),
                           (source + " <", True)):
        if mod.markup_changed(value, source) != changed:
            raise SystemExit(f"translated markup judged wrongly: {value}")

    unused = copy.deepcopy(website)
    unused["messages"].append({**copy.deepcopy(unused["messages"][0]), "id": "home.unused", "source": "Unused"})
    if not any("home.unused is used by no page" in error for error in mod.website_errors(unused)):
        raise SystemExit("an unused website message was accepted")
    missing = copy.deepcopy(website)
    missing["messages"] = [m for m in missing["messages"] if m["id"] != "nav.skip"]
    if not any("unknown message ID nav.skip" in error for error in mod.website_errors(missing)):
        raise SystemExit("a page may name a website message that does not exist")


def check_text_rules(data: dict) -> None:
    """Length limits and replaced glossary words apply to translations."""
    import copy
    long = copy.deepcopy(data)
    next(m for m in long["messages"] if m["id"] == "nav.back")["translations"]["ru"] = "Назад" * 5
    if not any("ru has 25 characters" in e for e in mod.validate(long)):
        raise SystemExit("a translation over its character_limit was accepted")
    for lang, word in (("ru", "Комплект"), ("uk", "контур"), ("uk", "Open-source")):
        candidate = copy.deepcopy(data)
        next(m for m in candidate["messages"] if m["id"] == "close")["translations"][lang] = word
        if not any("the glossary says" in e for e in mod.validate(candidate)):
            raise SystemExit(f"a replaced glossary word was accepted: {lang} {word}")


def check_route_cost_texts(data: dict) -> None:
    """The route-consent dialog shows a shorter route's cost in the interface
    language by the code yume sends (src/runtime/circuit_status.hpp). Every
    runtime code needs a case in Labels.js routeCost(), each case's message
    must be maintainer_review text whose source is the runtime's English, and
    the dialog must not know a code the runtime does not send."""
    import re
    def literal(parts: str) -> str:
        return "".join(json.loads(f'"{part}"') for part in re.findall(r'"((?:[^"\\]|\\.)*)"', parts))
    def cases(function: str) -> dict[str, str]:
        body = re.search(rf"{function}\(ShorterRouteCost cost\) noexcept \{{(.*?)\n\}}", header, re.S)
        if not body:
            raise SystemExit(f"circuit_status.hpp has no {function}")
        return {name: literal(value) for name, value in
                re.findall(r"case ShorterRouteCost::(\w+):\s*return((?:\s*\"(?:[^\"\\]|\\.)*\")+);", body.group(1))}
    header = (ROOT / "src/runtime/circuit_status.hpp").read_text(encoding="utf-8")
    codes, texts = cases("shorter_route_cost_code"), cases("shorter_route_cost_text")
    enum = re.search(r"enum class ShorterRouteCost : std::uint8_t \{(.*?)\};", header, re.S)
    members = re.findall(r"^\s*(\w+),", enum.group(1), re.M) if enum else []
    errors = []
    if not members or set(codes) != set(members) or set(texts) != set(members):
        errors.append(f"every ShorterRouteCost needs a code and a text: {members} {sorted(codes)} {sorted(texts)}")
    labels = (ROOT / "src/gui/qml/Labels.js").read_text(encoding="utf-8")
    function = re.search(r"function routeCost\(proposal\) \{(.*?)\n\}", labels, re.S)
    shown = dict(re.findall(r'case "([a-z_]+)":\s*return qsTrId\("([a-z0-9.]+)"\)', function.group(1))) if function else {}
    by_id = {m["id"]: m for m in data["messages"]}
    for member, code in codes.items():
        message = by_id.get(shown.get(code, ""))
        if message is None:
            errors.append(f"Labels.js routeCost() does not translate {code}")
        elif message["source"] != texts.get(member):
            errors.append(f"{message['id']} source differs from the runtime's {code} text")
        elif not message.get("maintainer_review"):
            errors.append(f"{message['id']} must be maintainer_review text")
    errors += [f"Labels.js routeCost() maps {code}, which the runtime never sends"
               for code in shown if code not in codes.values()]
    if errors:
        raise SystemExit("route consent texts drifted:\n" + "\n".join(errors))


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--android-root", type=Path)
    args = parser.parse_args()
    data = mod.load()
    errors = mod.validate(data)
    errors += mod.runtime_source_errors(data)
    if args.android_root:
        errors += mod.android_source_errors(data, args.android_root)
    if errors:
        raise SystemExit("translation catalog errors:\n" + "\n".join(errors))
    # Generate into a private directory and compare the checked-in desktop
    # views. This catches hand edits, missing IDs, and nondeterministic order.
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        mod.generate_qt(data, out)
        if (out / "translation_credits.json").read_bytes() != (ROOT / "src/gui/translations/translation_credits.json").read_bytes():
            raise SystemExit("stale generated desktop translation credits")
        for lang in mod.qt_languages(data):
            expected = out / f"yume_{lang}.ts"
            actual = ROOT / "src/gui/translations" / expected.name
            if not actual.is_file() or actual.read_bytes() != expected.read_bytes():
                raise SystemExit(f"stale generated desktop catalog: {actual}")
            if "GENERATED by scripts/yume_translations.py; do not edit." not in actual.read_text():
                raise SystemExit(f"missing generated banner: {actual}")
    if args.android_root:
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)
            mod.generate_android(data, out)
            for lang in mod.catalog_languages(data):
                expected = out / "translations" / f"Language{mod.language_symbol(lang)}.kt"
                actual = args.android_root / "app/src/main/java/com/fixcraft/yume/i18n/translations" / expected.name
                if not actual.is_file() or actual.read_bytes() != expected.read_bytes():
                    raise SystemExit(f"stale generated Android catalog: {actual}")
            expected = out / "TranslationCatalog.kt"
            actual = args.android_root / "app/src/main/java/com/fixcraft/yume/i18n/TranslationCatalog.kt"
            if not actual.is_file() or actual.read_bytes() != expected.read_bytes():
                raise SystemExit(f"stale Android ID catalog: {actual}")

    # The desktop shows an ID the catalog lacks as it stands.
    with tempfile.TemporaryDirectory() as tmp:
        gui = Path(tmp) / "src/gui"
        gui.mkdir(parents=True)
        (gui / "page.qml").write_text('text: qsTrId("nav.back")\ntext: qsTrId("no.such.message")\n')
        (gui / "store.cpp").write_text('error = qtTrId(\n    "no.such.reason");\n')
        if mod.runtime_source_errors(data, Path(tmp)) != [
                "src/gui/page.qml:2: unknown message ID no.such.message",
                "src/gui/store.cpp:1: unknown message ID no.such.reason"]:
            raise SystemExit("an unknown desktop message ID was accepted")

    # English edits keep typed identities stable; a removed ID must fail validation.
    import copy
    changed = copy.deepcopy(data)
    original_id = changed["messages"][0]["id"]
    changed["messages"][0]["source"] = "An edited English message"
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp)
        mod.generate_android(changed, out)
        generated = (out / "TranslationCatalog.kt").read_text()
        assert f'{mod.message_symbol(original_id)}("{original_id}", "An edited English message")' in generated
        fake = out / "app/src/main/java/com/fixcraft/yume/i18n"
        fake.mkdir(parents=True)
        (fake / "AppStrings.kt").write_text("val text = t(MessageId.REMOVED_ID)")
        assert mod.android_source_errors(data, out)
        (fake / "AppStrings.kt").write_text('val text = t("Back")')
        assert mod.android_source_errors(data, out)

    by_id = {m["id"]: m for m in data["messages"]}
    required = {"nav.back", "preparing.language", "posture.server.detail", "accessibility.copy.value"}
    missing = required - by_id.keys()
    if missing:
        raise SystemExit("representative catalog IDs missing: " + ", ".join(sorted(missing)))
    if not by_id["posture.server.detail"]["requirements"].get("multiline"):
        raise SystemExit("technical explanation must declare multiline formatting")

    check_community_languages(data)
    check_language_scripts(data)
    check_desktop_preset_texts(data)
    check_route_cost_texts(data)
    check_outdated_translations(data)
    check_text_rules(data)
    check_website()

    ids = [m["id"] for m in data["messages"]]
    if len(ids) != len(set(ids)):
        raise SystemExit("duplicate IDs survived validation")
    print(f"translation catalog: {len(ids)} IDs, {len(mod.catalog_languages(data))} maintained languages, generated desktop and requested Android outputs match")
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
