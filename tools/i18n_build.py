#!/usr/bin/env python3
"""Builds the English and Russian dashboards and alert rules from the Turkish sources.

    python3 tools/i18n_build.py            # write grafana/dashboards/<lang>/ and grafana/alerting/<lang>.yml
    python3 tools/i18n_build.py --check    # only report untranslated texts (exit 1 if any)
    python3 tools/i18n_build.py --missing ru   # print untranslated texts of one language as JSON

Sources (edit these): grafana/dashboards/tr/*.json, grafana/alerting/tr.yml
Translations:         grafana/i18n/<lang>.json
    "strings": whole display texts (titles, descriptions, legends, column names, alert texts)
    "values":  label values that queries filter on but the exporter translates (e.g. "(gizli)")
Generated files carry a header and must not be edited by hand.
No third-party modules: runs with a plain python3.
"""
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LANGS = ["en", "ru"]
DASH_SRC = ROOT / "grafana/dashboards/tr"
RULES_SRC = ROOT / "grafana/alerting/tr.yml"
I18N = ROOT / "grafana/i18n"

# Dashboard JSON keys whose string values are shown to people
DISPLAY_KEYS = {"title", "description", "text", "legendFormat", "label", "displayName", "content",
                "tooltip", "placeholder", "noValue"}
# Sütun adına başvuran anahtarlar (yeniden adlandırılan sütunla birlikte çevrilir)
REF_KEYS = {"field", "fieldName", "alias"}
LETTER = re.compile(r"[^\W\d_]")
TEMPLATE = re.compile(r"\{\{[^}]*\}\}|\$\{[^}]*\}|\$__\w+")


def translatable(s):
    return bool(LETTER.search(TEMPLATE.sub("", s)))


class Translator:
    def __init__(self, lang):
        self.lang = lang
        path = I18N / f"{lang}.json"
        data = json.loads(path.read_text()) if path.exists() else {}
        self.strings = data.get("strings", {})
        self.values = data.get("values", {})
        self.missing = {}

    def __call__(self, s):
        if not translatable(s):
            return s
        if s in self.strings:
            return self.strings[s]
        self.missing[s] = None
        return s

    def ref(self, s):
        """Bir sütun adına başvuru (eşleştirici, sıralama, süzgeç): ad çevrildiyse aynı çeviri."""
        return self.strings.get(s, s)

    def expr(self, s):
        for tr, out in self.values.items():
            s = s.replace(f'"{tr}"', f'"{out}"')
        return s


def walk(o, tr, key=None):
    if isinstance(o, dict):
        out = {}
        for k, v in o.items():
            if k == "renameByName" and isinstance(v, dict):
                out[k] = {a: tr(b) if isinstance(b, str) else b for a, b in v.items()}
            elif k == "expr" and isinstance(v, str):
                out[k] = tr.expr(v)
            elif k in REF_KEYS and isinstance(v, str):
                out[k] = tr.ref(v)
            elif k == "matcher" and isinstance(v, dict) and v.get("id") == "byName":
                out[k] = dict(v, options=tr.ref(v["options"])) if isinstance(v.get("options"), str) else v
            elif k == "properties" and isinstance(v, list):
                out[k] = [dict(p, value=tr(p["value"])) if p.get("id") == "displayName"
                          and isinstance(p.get("value"), str) else walk(p, tr) for p in v]
            else:
                out[k] = walk(v, tr, k)
        # Özel değişken "Görünen : değer" çiftleri
        if out.get("type") == "custom" and isinstance(out.get("query"), str) and " : " in out["query"]:
            out["query"] = ",".join(
                f"{tr(a.strip())} : {b.strip()}" for a, b in (x.split(" : ", 1) for x in out["query"].split(",")))
        return out
    if isinstance(o, list):
        return [walk(v, tr, key) for v in o]
    if isinstance(o, str) and key in DISPLAY_KEYS:
        return tr(o)
    return o


YAML_TITLE = re.compile(r"^(\s*title: )(.+)$")
YAML_QUOTED = re.compile(r'^(\s*(?:summary|description): )"(.*)"$')
YAML_TEMPLATE_TEXT = "✅ Düzeldi: "


def rules(text, tr):
    out = [f"# GENERATED from tr.yml by tools/i18n_build.py ({tr.lang}); edit tr.yml and rebuild.", ""]
    for line in text.splitlines():
        if re.match(r"^\s*#", line):
            continue  # kaynak dosyanın yorumları Türkçe; üretilen dosyaya alınmaz
        if m := YAML_TITLE.match(line):
            line = m.group(1) + tr(m.group(2))
        elif m := YAML_QUOTED.match(line):
            val = m.group(2).replace('\\"', '"')
            line = m.group(1) + '"' + tr(val).replace('"', '\\"') + '"'
        elif YAML_TEMPLATE_TEXT in line:
            line = line.replace(YAML_TEMPLATE_TEXT, tr(YAML_TEMPLATE_TEXT.strip()) + " ")
        out.append(line)
    return "\n".join(out) + "\n"


def build(lang, write):
    tr = Translator(lang)
    dash_out = ROOT / f"grafana/dashboards/{lang}"
    files = {}
    for src in sorted(DASH_SRC.glob("*.json")):
        files[dash_out / src.name] = json.dumps(walk(json.loads(src.read_text()), tr), ensure_ascii=False,
                                                indent=2) + "\n"
    rules_text = RULES_SRC.read_text()
    # PromQL ifadeleri çok satırlı (>-) olabilir; değer çevirisi tüm metne uygulanır
    files[ROOT / f"grafana/alerting/{lang}.yml"] = tr.expr(rules(rules_text, tr))
    if write:
        dash_out.mkdir(parents=True, exist_ok=True)
        for path, content in files.items():
            path.write_text(content)
    return tr.missing


def main():
    args = sys.argv[1:]
    if args[:1] == ["--missing"]:
        missing = build(args[1], False)
        print(json.dumps({k: "" for k in missing}, ensure_ascii=False, indent=2))
        return 0
    check = "--check" in args
    bad = 0
    for lang in LANGS:
        missing = build(lang, not check)
        if missing:
            bad += len(missing)
            print(f"{lang}: {len(missing)} untranslated text(s); see --missing {lang}", file=sys.stderr)
        elif not check:
            print(f"{lang}: ok")
    return 1 if bad and check else 0


if __name__ == "__main__":
    sys.exit(main())
