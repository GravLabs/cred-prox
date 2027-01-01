#!/usr/bin/env python3
"""M66 item 1: the configuration reference, generated from the code.

Reflects every options type CredProx binds under the CredProx configuration
section (and the Operations sections bound under it) plus the dictionary-bound
sections (Callers, Connections, Credentials, Destinations, Presets, Secrets,
KillSwitch) and the credential types. Defaults, types and allowed ranges come
from the source: property initialisers and setter validation for the options
classes, the validator messages for the ranges, the binder literals for the
dictionary sections. Nothing is typed by hand.

Modes:
  (default)  write docs/reference/configuration.md
  --check    regenerate and fail (exit 1) if the committed file differs

Run from the repo root:  python3 build/config-reference.py [--check]
"""
import os
import re
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "src")
OUT = os.path.join(ROOT, "docs", "reference", "configuration.md")


def read(path):
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def cs_files():
    for base, _dirs, files in os.walk(SRC):
        for name in files:
            if name.endswith(".cs"):
                yield os.path.join(base, name)


# ---------------------------------------------------------------- options classes

CLASS_RE = re.compile(
    r"public\s+(?:sealed\s+)?(?:class|record)\s+(\w*(?:Options|LoginExchangeCredentials))\b([^{]*)\{")
# A bindable auto-property: { get; set; } or { get; init; } with or without an
# initialiser, or a get-only collection with an initialiser (the binder fills it).
PROP_RE = re.compile(
    r"public\s+([\w<>\?\[\],\s]+?)\s+(\w+)\s*\{\s*get;\s*(?P<setter>set;|init;)?\s*\}"
    r"(?:\s*=\s*(?P<init>[^;]+);)?")
COLLECTION_RE = re.compile(r"^(?:Dictionary|IDictionary|List|IList|ICollection)<")
REQUIRED_SUMMARY_RE = re.compile(r"\bRequired[.:]")  # not "Required when ..."
VALUE_TYPE_DEFAULTS = {"int": "0", "long": "0", "double": "0", "decimal": "0",
                       "bool": "false", "TimeSpan": "TimeSpan.Zero"}
BACKING_RE = re.compile(
    r"private\s+([\w<>\?\[\],\s]+?)\s+_(\w+)\s*=\s*(?P<init>[^;]+);")
SUMMARY_RE = re.compile(r"/// <summary>\s*(.*?)\s*</summary>", re.S)
RANGE_RE = re.compile(r'"([^"\n]*(?:must be|must not|cannot be)[^"\n]*)"')


def cref_name(cref):
    """The last segment of a cref (T:Ns.Type.Member(args) -> Member), as code."""
    cref = re.sub(r"^\w:", "", cref)
    cref = re.sub(r"\(.*\)$", "", cref)
    cref = re.sub(r"\{.*\}", "", cref)
    return "`" + cref.split(".")[-1] + "`"


def clean_summary(text):
    text = re.sub(r"^\s*///\s?", "", text, flags=re.M)
    # <see cref="X">text</see> keeps its text; a self-closing cref or langword
    # renders as code so the sentence keeps its noun
    text = re.sub(r"<see\s+cref=\"[^\"]*\"\s*>(.*?)</see>", r"\1", text, flags=re.S)
    text = re.sub(r"<see\s+cref=\"([^\"]*)\"\s*/>", lambda m: cref_name(m.group(1)), text)
    text = re.sub(r"<see\s+langword=\"([^\"]*)\"\s*/>", r"`\1`", text)
    text = re.sub(r"<(?:type)?paramref\s+name=\"([^\"]*)\"\s*/>", r"`\1`", text)
    text = re.sub(r"</?see[^>]*>", "", text)
    text = re.sub(r"<c>(.*?)</c>", r"\1", text)
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"\s*\n\s*", " ", text)
    text = re.sub(r"\s*Default \.(?=\s|$)", "", text)
    return text.strip()


_VALIDATOR_FILES = None


def validator_files():
    """Every source file that validates options: an IValidateOptions<T> or a file
    that collects failure messages. Indexed once; located by content, not by name."""
    global _VALIDATOR_FILES
    if _VALIDATOR_FILES is None:
        _VALIDATOR_FILES = []
        for path in sorted(cs_files()):
            text = read(path)
            if ("IValidateOptions<" in text or "failures.Add(" in text
                    or "errors.Add(" in text):
                _VALIDATOR_FILES.append((path, text))
    return _VALIDATOR_FILES


def validator_text_for(class_name, owners=()):
    """The validator source for an options class, wherever its files live.

    A validator counts when it names the class (IValidateOptions<T>, a parameter or
    a local of that type), or names a class that owns this one through a property
    (a per-cluster override type is validated by its parent's validator)."""
    names = [class_name] + list(owners)
    texts = []
    for path, text in validator_files():
        if any(re.search(r"\b" + re.escape(n) + r"\b", text) for n in names):
            # the class's own declaration file is not its validator unless it validates
            if re.search(r"(?:class|record)\s+" + re.escape(class_name) + r"\b", text) \
                    and "IValidateOptions<" not in text:
                continue
            texts.append(text)
    return "\n".join(texts)


def owner_map(raw_classes):
    """class name -> names of classes that hold it as a property type (direct parents)."""
    owners = {}
    for parent, info in raw_classes.items():
        for prop in info["props"]:
            ptype = prop[1].rstrip("?").strip()
            m = re.match(r"(?:I?Dictionary)<\s*string\s*,\s*(\w+)\s*>$", ptype)
            child = m.group(1) if m else ptype
            if child in raw_classes and child != parent:
                owners.setdefault(child, []).append(parent)
    return owners


def doc_summary_before(text, pos):
    """The <summary> of the doc comment directly above pos (attributes allowed between)."""
    m = re.search(r"((?:[ \t]*///[^\n]*\n)+)(?:[ \t]*\[[^\n]*\]\s*\n)*[ \t]*$",
                  text[:pos])
    if not m:
        return ""
    sm = SUMMARY_RE.findall(m.group(1))
    return clean_summary(sm[-1]) if sm else ""


def tidy_range(msg):
    # "at most {OperationsTimerLimit.MaxSpan} (about 49.7 days, ...)" -> "at most about 49.7 days"
    return re.sub(r"\{\w+\.\w+\} \(about ([^,)]*)[^)]*\)", r"about \1", msg)


TIMESPAN_UNITS = {"Milliseconds": 0.001, "Seconds": 1, "Minutes": 60, "Hours": 3600,
                  "Days": 86400}


def timespan_text(expr, constants):
    """A TimeSpan expression as .NET prints it ("c" format), or the expression itself."""
    expr = constants.get(expr, expr).strip()
    if expr == "TimeSpan.Zero":
        seconds = 0.0
    else:
        m = re.match(r"TimeSpan\.From(\w+)\((\d+(?:\.\d+)?)\)$", expr)
        if not m or m.group(1) not in TIMESPAN_UNITS:
            return expr
        seconds = float(m.group(2)) * TIMESPAN_UNITS[m.group(1)]
    days, rest = divmod(round(seconds * 10_000_000), 864_000_000_000)
    hours, rest = divmod(rest, 36_000_000_000)
    minutes, rest = divmod(rest, 600_000_000)
    secs, ticks = divmod(rest, 10_000_000)
    text = "%02d:%02d:%02d" % (hours, minutes, secs)
    if days:
        text = "%d.%s" % (days, text)
    if ticks:
        text += ".%07d" % ticks
    return text


def split_args(text):
    """Top-level comma split of a C# argument or parameter list."""
    parts, depth, cur = [], 0, ""
    for ch in text:
        if ch in "([<":
            depth += 1
        elif ch in ")]>":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append(cur.strip())
            cur = ""
        else:
            cur += ch
    if cur.strip():
        parts.append(cur.strip())
    return parts


def helper_ranges(vtext):
    """Bounds stated by validator helpers that check a value by path.

    A helper such as CheckSpan(failures, "X:Y", value) or CheckWindow(..., min,
    exclusiveMin: true) adds "{path} must ..." messages; each call is rendered with its
    own arguments (TimeSpan constants resolved), giving path -> message."""
    constants = dict(re.findall(
        r"static readonly TimeSpan (\w+)\s*=\s*([^;]+);", vtext))
    helpers = {}
    for m in re.finditer(
            r"private static void (\w+)\(([^)]*\bstring path\b[^)]*)\)(.*?)\n    \}",
            vtext, re.S):
        params = [p.split()[-1] for p in split_args(m.group(2))]
        msgs = re.findall(r'failures\.Add\(\$"(\{path\}[^\n]*)"\);', m.group(3))
        if msgs:
            helpers[m.group(1)] = (params, msgs)
    found = {}
    for call in re.finditer(r"\b(\w+)\(\s*failures,(.*?)\);", vtext, re.S):
        if call.group(1) not in helpers:
            continue
        params, msgs = helpers[call.group(1)]
        args = split_args("failures," + call.group(2))
        values = {}
        for i, arg in enumerate(args):
            named = re.match(r"(\w+):\s*(.*)$", arg)
            if named and named.group(1) in params:
                values[named.group(1)] = named.group(2)
            elif i < len(params):
                values[params[i]] = arg
        path = values.get("path", "").lstrip("$").strip('"')
        rendered = []
        for msg in msgs:
            def ternary(t):
                return t.group(2) if values.get(t.group(1)) == "true" else t.group(3)
            msg = re.sub(r'\{\((\w+) \? "([^"]*)" : "([^"]*)"\)\}', ternary, msg)
            msg = re.sub(r"\{\w+\.\w+\} \(about ([^,)]*)[^)]*\)", r"about \1", msg)
            msg = re.sub(r"\{(\w+)\}",
                         lambda v: path if v.group(1) == "path" else timespan_text(
                             values.get(v.group(1), v.group(1)), constants), msg)
            rendered.append(msg)
        found[path] = " ".join(rendered)
    return found


def range_from_validator(vtext, pname, per_cluster=False):
    """The allowed-range message naming this property, from the validator.

    Per-cluster override classes prefer the message for the Clusters path; the
    top-level class prefers a message that does not name Clusters."""
    if not vtext:
        return ""
    word = re.compile(r"\b" + re.escape(pname) + r"\b")
    found = []
    for m in RANGE_RE.finditer(vtext):
        msg = m.group(1)
        if "{path}" not in msg and "{(" not in msg and word.search(msg):
            found.append(tidy_range(msg))
    for path, msg in helper_ranges(vtext).items():
        if path.endswith(":" + pname):
            found.append(msg)
    if not found:
        return ""
    preferred = [f for f in found if ("Clusters" in f) == per_cluster]
    return (preferred or found)[0]


def required_by_validator(vtext, pname):
    """True when the validator refuses a missing value unconditionally."""
    return bool(vtext) and re.search(
        r'"' + re.escape(pname) + r' is required(?:\.|:| \()', vtext) is not None


def default_for(ptype, init, summary, required):
    """The default shown for a property: its initialiser, else what binding leaves."""
    if init:
        return init
    if required or REQUIRED_SUMMARY_RE.search(summary):
        return "required"
    return VALUE_TYPE_DEFAULTS.get(ptype, "no default")


def parse_options_classes():
    """class name -> {file, summary, props: [(name, type, default, summary, range)]}.

    Two passes: the first reads every class and its properties wherever the class
    lives; the second finds each class's validators by content (see
    validator_text_for), so a type moved into its own file keeps its bounds."""
    raw = {}
    for path in cs_files():
        text = read(path)
        for match in CLASS_RE.finditer(text):
            name = match.group(1)
            start = match.end()
            # class body: up to the next top-level class or end of file
            nxt = text.find("\npublic ", start)
            body = text[start:nxt if nxt != -1 else len(text)]
            head = text[max(0, match.start() - 2000):match.start()]
            summaries = SUMMARY_RE.findall(head)
            cls_summary = clean_summary(summaries[-1]) if summaries else ""
            props = []  # (name, type, init, summary, setter range, is auto-property)
            # auto-properties, with or without an initialiser
            for pm in PROP_RE.finditer(body):
                ptype, pname, init = pm.group(1).strip(), pm.group(2), pm.group("init")
                if not pm.group("setter") and not (init and COLLECTION_RE.match(ptype)):
                    continue  # get-only and not a binder-filled collection
                summary = doc_summary_before(body, pm.start())
                if init and COLLECTION_RE.match(ptype):
                    init = "empty"
                props.append((pname, ptype, (init or "").strip(), summary, "", True))
            # private-backing properties with validation setters
            for bm in BACKING_RE.finditer(body):
                ptype, fname, init = bm.group(1).strip(), bm.group(2), bm.group("init")
                pname = fname[0].upper() + fname[1:]
                if any(p[0] == pname for p in props):
                    continue
                # the property declaration (its doc comment) and its setter validation
                decl = re.search(
                    r"public\s+[\w<>\?\[\],\s]+?\s+" + pname + r"\s*\{", body)
                summary = doc_summary_before(body, decl.start()) if decl else ""
                rng = ""
                if decl:
                    end = body.find("\n    }", decl.start())
                    setter = body[decl.start():end if end != -1 else len(body)]
                    rng = " ".join(m.group(1) for m in RANGE_RE.finditer(setter))
                props.append((pname, ptype, init, summary, rng, False))
            raw[name] = {"file": os.path.relpath(path, ROOT),
                         "summary": cls_summary, "props": props}

    owners = owner_map(raw)
    classes = {}
    for name, info in raw.items():
        vtext = validator_text_for(name, owners.get(name, ()))
        per_cluster = "Cluster" in name
        props = []
        for pname, ptype, init, summary, setter_rng, auto in info["props"]:
            if auto:
                props.append((pname, ptype,
                              default_for(ptype, init, summary,
                                          required_by_validator(vtext, pname)),
                              summary,
                              "" if COLLECTION_RE.match(ptype)
                              else range_from_validator(vtext, pname, per_cluster)))
            else:
                props.append((pname, ptype, init, summary,
                              setter_rng or range_from_validator(vtext, pname, per_cluster)))
        classes[name] = {"file": info["file"], "summary": info["summary"], "props": props}
    return classes


# ---------------------------------------------------------------- section bindings

def parse_section_bindings():
    """section -> options class name, from the binding sites in the code."""
    sections = {}
    for path in cs_files():
        text = read(path)
        # BindAtStartup<T>(configuration, "CredProx:X"[, new TValidator() | typeof(T)]) and the
        # section binders' Bind<T>(configuration, "CredProx[:X]"[, new TValidator()])
        for m in re.finditer(
                r'(?:BindAtStartup|\bBind)(?:<(\w+)>)?\(\s*configuration,\s*"(CredProx[^"]*)"'
                r'(?:,\s*(?:new\s+(\w+Validator)\(\)|typeof\((\w+)\)))?', text):
            typ = m.group(1) or m.group(3) or m.group(4)
            if typ and typ.endswith("Validator"):
                typ = typ[: -len("Validator")]
                if not typ.endswith("Options"):
                    typ += "Options"
            if typ:
                sections[m.group(2)] = typ
        # new TypeOptions(); ... GetSection("CredProx:X") ... Bind(<var>)
        for m in re.finditer(
                r'new\s+(\w+Options)\(\);(.{0,1200}?)'
                r'GetSection\("(CredProx[^"]*)"\)(.{0,1200}?)\.Bind\(', text, re.S):
            sections[m.group(3)] = m.group(1)
        # var x = new Type(); ... GetSection("CredProx:X").Bind(x);
        for m in re.finditer(
                r'var\s+(\w+)\s*=\s*new\s+(\w+Options)\(\);(.{0,1200}?)'
                r'GetSection\("(CredProx[^"]+)"\)\.Bind\(\1\)', text, re.S):
            sections[m.group(4)] = m.group(2)
    return sections


def parse_credential_types():
    """Type name -> options class, from AddCredProxCredentialType calls."""
    types = {}
    for path in cs_files():
        for m in re.finditer(
                r'AddCredProxCredentialType<(\w+),\s*(\w+)>\("(\w+)"\)', read(path)):
            types[m.group(3)] = m.group(2)
    return types


def parse_core_sections():
    """The allowed CredProx subsection names, from the CoreSections set."""
    text = read(os.path.join(
        SRC, "CredProx", "CredProxReverseProxyBuilderExtensions.cs"))
    m = re.search(r"CoreSections\s*=\s*new HashSet<string>\([^)]*\)\s*\{(.*?)\};",
                  text, re.S)
    if not m:
        return []
    return sorted(set(re.findall(r'"(\w+)"', m.group(1))))


# ---------------------------------------------------------------- dictionary sections

DICT_BINDERS = {
    "Connections": ["src/CredProx/Connections/ConnectionBinder.cs"],
    "Destinations": ["src/CredProx/Destinations/DestinationBinder.cs",
                     "src/CredProx/Destinations/PartitionSourceBinding.cs"],
    "Presets": ["src/CredProx/Presets/ConfigurationPresetSource.cs",
                "src/CredProx/Presets/PresetConfiguration.cs"],
    "Secrets": ["src/CredProx/Secrets/ConfigurationSecretSource.cs",
                "src/CredProx/Secrets/SecretReferenceValidator.cs"],
}

# Callers: the binder's allow-lists of keys, per level of a caller section.
# (allow-list field, file, key path under CredProx:Callers:<caller-id>)
CALLER_KEY_SETS = [
    ("CallerLevelKeys", "src/CredProx/Callers/CallerBinder.cs", ""),
    ("KeyEntryKeys", "src/CredProx/CallerKeys/Callers/CallerKeyRules.cs", "Keys:<n>"),
    ("OperationEntryKeys", "src/CredProx/Callers/CallerBinder.cs", "Operations:<n>"),
    ("LimitsKeys", "src/CredProx/Callers/CallerBinder.cs", "Limits"),
    ("ClusterLimitsEntryKeys", "src/CredProx/Callers/CallerBinder.cs",
     "Limits:Clusters:<cluster-id>"),
]

KILL_SWITCH_BINDER = "src/CredProx/KillSwitch/KillSwitchBinder.cs"

DICT_SUMMARIES = {
    "Connections": "Named outbound connections (one sub-section per connection "
                   "name).",
    "Destinations": "Named destinations (one sub-section per destination name); "
                    "each carries its partition and connection settings.",
    "Presets": "Named vendor presets (one sub-section per preset name); a "
               "credential may reference one with `Preset`.",
    "Secrets": "Named secrets (one sub-section per secret name) referenced from "
               "credentials and callers as `secret:<name>`.",
}


def hashset_keys(rel, field):
    """The string members of a static HashSet allow-list field."""
    text = read(os.path.join(ROOT, rel))
    m = re.search(field + r"\s*=\s*new\([^)]*\)\s*\{([^}]*)\}", text, re.S)
    if not m:
        raise SystemExit("config-reference: allow-list %s not found in %s" % (field, rel))
    return re.findall(r'"(\w+)"', m.group(1))


def kill_switch_keys():
    """(key, type) pairs from the kill switch binder's AllowedKeys."""
    text = read(os.path.join(ROOT, KILL_SWITCH_BINDER))
    keys = re.findall(r'\["(\w+)"\]\s*=\s*typeof\(([^)]*)\)', text)
    if not keys:
        raise SystemExit("config-reference: kill switch keys not found")
    return keys


def render_callers(lines):
    lines.append("### `CredProx:Callers`")
    lines.append("")
    lines.append("Caller identities: one sub-section per caller id. The binder accepts "
                 "exactly these keys at each level; any other key refuses startup and "
                 "reload. `<n>` is a list index.")
    lines.append("")
    lines.append("| Path | Keys |")
    lines.append("| ---- | ---- |")
    for field, rel, path in CALLER_KEY_SETS:
        full = "CredProx:Callers:<caller-id>" + (":" + path if path else "")
        lines.append("| `%s` | %s |" % (
            full, ", ".join("`" + k + "`" for k in hashset_keys(rel, field))))
    lines.append("")


def render_kill_switch(lines):
    lines.append("### `CredProx:KillSwitch`")
    lines.append("")
    keys = kill_switch_keys()
    lines.append("Takes exactly %s keys, each a list of ids: %s. A request whose YARP "
                 "cluster id is under `Clusters` answers `503 credprox.vendor_disabled`; "
                 "an authenticated caller whose id is under `Callers` answers "
                 "`503 credprox.caller_disabled`. Neither is forwarded. Changes apply on "
                 "configuration reload. Any other key, a single value instead of a list, "
                 "or a blank entry refuses startup and reload." % (
                     ["zero", "one", "two", "three"][len(keys)] if len(keys) < 4 else len(keys),
                     ", ".join("`%s` (`%s`)" % (k, t) for k, t in keys)))
    lines.append("")


def dict_keys(rel_paths):
    keys = set()
    for rel in rel_paths:
        path = os.path.join(ROOT, rel)
        if not os.path.exists(path):
            continue
        text = read(path)
        for m in re.finditer(r'(?:section|Section)\["(\w+)"\]', text):
            keys.add(m.group(1))
        for m in re.finditer(r'GetSection\("(\w+)"\)', text):
            keys.add(m.group(1))
    return sorted(keys)


# ---------------------------------------------------------------- rendering

def fmt_default(default):
    if not default:
        return "(none)"
    if default in ("required", "no default", "empty"):
        return default
    return "`" + default.strip() + "`"


def nested_class(ptype, classes):
    """(options class, is-dictionary) for a property that binds a nested options type."""
    t = ptype.rstrip("?").strip()
    m = re.match(r"(?:I?Dictionary)<\s*string\s*,\s*(\w+)\s*>$", t)
    if m and m.group(1) in classes:
        return m.group(1), True
    if t in classes:
        return t, False
    return None, False


def prop_rows(classes, prefix, props, depth=0):
    """Table rows for a property list, expanding nested and per-key options types."""
    rows = []
    for pname, ptype, default, summary, rng in props:
        key = prefix + pname
        rows.append("| `%s` | %s | %s | %s | %s |" % (
            key, ptype, fmt_default(default),
            ("`" + rng + "`") if rng else "—", summary))
        sub, is_dict = nested_class(ptype, classes)
        if sub and depth < 2:
            placeholder = "<cluster-id>" if pname == "Clusters" else "<name>"
            sub_prefix = key + ":" + (placeholder + ":" if is_dict else "")
            rows.extend(prop_rows(classes, sub_prefix, classes[sub]["props"], depth + 1))
    return rows


def render(classes, sections, cred_types, core_sections):
    lines = []
    lines.append("# Configuration reference")
    lines.append("")
    lines.append("This page lists every key CredProx reads from configuration, with "
                 "its type, default, allowed values and meaning. It is generated from "
                 "the source code by `build/config-reference.py`, so the types, "
                 "defaults and limits are the ones the code binds and validates. CI "
                 "fails when this page differs from the code.")
    lines.append("")
    lines.append("All keys live under the `CredProx` section. The subsections are "
                 "fixed: " + ", ".join("`CredProx:" + s + "`" for s in core_sections) +
                 ", plus the root keys in the first table. Any other key under `CredProx` "
                 "stops startup.")
    lines.append("")

    # root options
    root = sections.get("CredProx")
    lines.append("## `CredProx` (root)")
    lines.append("")
    if root and root in classes:
        lines.append(classes[root]["summary"] or "")
        lines.append("")
        lines.append("| Key | Type | Default | Allowed | Description |")
        lines.append("| --- | ---- | ------- | ------- | ----------- |")
        lines.extend(prop_rows(classes, "CredProx:", classes[root]["props"]))
    else:
        lines.append("Root-level keys bind the core options type.")
    lines.append("")

    # options sections
    for section in sorted(sections):
        if section == "CredProx":
            continue
        typ = sections[section]
        if not typ or typ not in classes:
            continue
        info = classes[typ]
        lines.append("## `" + section + "`")
        lines.append("")
        if info["summary"]:
            lines.append(info["summary"])
            lines.append("")
        lines.append("| Key | Type | Default | Allowed | Description |")
        lines.append("| --- | ---- | ------- | ------- | ----------- |")
        lines.extend(prop_rows(classes, section + ":", info["props"]))
        lines.append("")

    # credential types
    lines.append("## `CredProx:Credentials` (per credential)")
    lines.append("")
    lines.append("One sub-section per credential name. `Type` selects the options "
                 "below; every key of the chosen type binds under the credential's "
                 "sub-section. Unknown keys refuse startup.")
    lines.append("")
    for type_name in sorted(cred_types):
        typ = cred_types[type_name]
        info = classes.get(typ)
        lines.append("### Type `" + type_name + "` (`" + typ + "`)")
        lines.append("")
        if info and info["summary"]:
            lines.append(info["summary"])
            lines.append("")
        if info:
            lines.append("| Key | Type | Default | Allowed | Description |")
            lines.append("| --- | ---- | ------- | ------- | ----------- |")
            lines.extend(prop_rows(classes, "", info["props"]))
        lines.append("")

    # dictionary sections
    lines.append("## Dictionary sections")
    lines.append("")
    for name in sorted(set(DICT_BINDERS) | {"Callers", "KillSwitch"}):
        if name == "Callers":
            render_callers(lines)
            continue
        if name == "KillSwitch":
            render_kill_switch(lines)
            continue
        lines.append("### `CredProx:" + name + "`")
        lines.append("")
        lines.append(DICT_SUMMARIES[name])
        lines.append("")
        keys = dict_keys(DICT_BINDERS[name])
        if keys:
            lines.append("Fixed keys: " + ", ".join("`" + k + "`" for k in keys) + ".")
            lines.append("")
    return "\n".join(lines) + "\n"


def main():
    check = "--check" in sys.argv
    classes = parse_options_classes()
    sections = parse_section_bindings()
    cred_types = parse_credential_types()
    core_sections = parse_core_sections()
    text = render(classes, sections, cred_types, core_sections)
    if check:
        if not os.path.exists(OUT):
            print("config-reference: missing " + os.path.relpath(OUT, ROOT))
            return 1
        committed = read(OUT)
        if committed != text:
            print("config-reference: docs/reference/configuration.md is stale; "
                  "run python3 build/config-reference.py")
            return 1
        print("config-reference: up to date")
        return 0
    os.makedirs(os.path.dirname(OUT), exist_ok=True)
    with open(OUT, "w", encoding="utf-8") as fh:
        fh.write(text)
    print("config-reference: wrote " + os.path.relpath(OUT, ROOT))
    return 0


if __name__ == "__main__":
    sys.exit(main())