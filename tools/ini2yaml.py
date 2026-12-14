#!/usr/bin/env python3
"""Convert a Subconverter .ini config into a Clash Party YAML override file."""

from __future__ import annotations

import argparse
import posixpath
import re
import sys
from pathlib import Path
from urllib.parse import urlparse

BUILTIN_TARGETS = {"DIRECT", "REJECT", "REJECT-DROP", "PASS"}
HEALTHCHECK_TYPES = {"url-test", "fallback", "load-balance"}
PCRE_LOOKAROUND_RE = re.compile(r"\(\?(?:!|=|<!|<=)")
NEG_LOOKAHEAD_PREFIX_RE = re.compile(
    r"^\^?\(\?!\.\*(?:\(\?:([^)]+)\)|([^)]+))\)"
)
SIMPLE_LOOKBEHIND_RE = re.compile(r"\(\?<!([^)]+)\)")


def parse_remote_spec(spec: str) -> tuple[str, str, int]:
    """Parse `<prefix>:<url>,<interval>` into `(behavior, url, interval)`."""
    if spec.startswith("clash-domain:"):
        behavior = "domain"
        rest = spec[len("clash-domain:") :]
    elif spec.startswith("clash-ipcidr:"):
        behavior = "ipcidr"
        rest = spec[len("clash-ipcidr:") :]
    elif spec.startswith("clash-classic:"):
        behavior = "classical"
        rest = spec[len("clash-classic:") :]
    else:
        behavior = "classical"
        rest = spec

    interval = 3600
    url = rest
    if "," in rest:
        maybe_url, maybe_interval = rest.rsplit(",", 1)
        if maybe_interval.strip().isdigit():
            url = maybe_url.strip()
            interval = int(maybe_interval.strip())
    return behavior, url.strip(), interval


def detect_format(url: str) -> str:
    """Determine Mihomo rule-provider format from the URL extension."""
    path = urlparse(url).path.lower()
    if path.endswith(".mrs"):
        return "mrs"
    if path.endswith((".yaml", ".yml")):
        return "yaml"
    return "text"


def make_provider_name(
    url: str,
    behavior: str,
    fmt: str,
    existing_by_key: dict[tuple[str, str, str], str],
    used_names: set[str],
) -> str:
    """Create a deterministic, collision-free provider name for a rule URL."""
    key = (url, behavior, fmt)
    if key in existing_by_key:
        return existing_by_key[key]

    filename = posixpath.basename(urlparse(url).path)
    stem = posixpath.splitext(filename)[0] or "ruleset"
    base = re.sub(r"[^A-Za-z0-9_-]+", "_", stem).strip("_") or "ruleset"

    candidate = base
    suffix = 2
    while candidate in used_names:
        candidate = f"{base}_{suffix}"
        suffix += 1

    used_names.add(candidate)
    existing_by_key[key] = candidate
    return candidate


def convert_pcre_to_re2(pattern: str) -> tuple[str | None, str | None]:
    """Convert a Subconverter PCRE node filter to Mihomo Go RE2 (filter, exclude_filter)."""
    expr = pattern.strip()
    case_prefix = ""
    if expr.startswith("(?i)"):
        case_prefix = "(?i)"
        expr = expr[4:]

    exclude_expr: str | None = None
    m = NEG_LOOKAHEAD_PREFIX_RE.match(expr)
    if m:
        exclude_raw = m.group(1) if m.group(1) is not None else m.group(2)
        exclude_expr = f"{case_prefix}{exclude_raw}"
        expr = expr[m.end() :]
    elif expr.startswith("^"):
        expr = expr[1:]

    if expr.startswith(".*"):
        expr = expr[2:]

    def _replace_lookbehind(match: re.Match[str]) -> str:
        alts = match.group(1).split("|")
        if all(len(item) == 1 for item in alts):
            escaped = "".join(re.escape(ch) if ch in r"^-[]" else ch for ch in alts)
            return f"(?:^|[^{escaped}])"
        raise ValueError(f"Unsupported lookbehind in regex: {pattern}")

    expr = SIMPLE_LOOKBEHIND_RE.sub(_replace_lookbehind, expr)

    filter_expr: str | None = None
    if expr and expr != ".*":
        filter_expr = f"{case_prefix}{expr}"

    return filter_expr, exclude_expr


def parse_proxy_group(line_value: str) -> dict:
    """Parse a `custom_proxy_group` value into a Mihomo proxy-group dict."""
    parts = line_value.split("`")
    if len(parts) < 3:
        raise ValueError(f"Invalid custom_proxy_group: {line_value}")

    name = parts[0].strip()
    group_type = parts[1].strip()
    tokens = parts[2:]

    proxies: list[str] = []
    regex_parts: list[str] = []
    health_url: str | None = None
    interval: int | None = None
    tolerance: int | None = None

    idx = 0
    while idx < len(tokens):
        token = tokens[idx].strip()
        if not token:
            idx += 1
            continue
        if token.startswith("[]"):
            proxies.append(token[2:])
        elif group_type in HEALTHCHECK_TYPES and token.startswith(("http://", "https://")):
            health_url = token
            if idx + 1 < len(tokens):
                timing = tokens[idx + 1].strip().split(",")
                if timing and timing[0]:
                    interval = int(timing[0])
                if len(timing) >= 3 and timing[2]:
                    tolerance = int(timing[2])
                idx += 1
        else:
            regex_parts.append(token)
        idx += 1

    group: dict = {"name": name, "type": group_type}
    if proxies:
        group["proxies"] = proxies

    if regex_parts:
        combined_regex = "`".join(regex_parts)
        filter_expr, exclude_expr = convert_pcre_to_re2(combined_regex)
        group["include-all"] = True
        if filter_expr:
            group["filter"] = filter_expr
        if exclude_expr:
            group["exclude-filter"] = exclude_expr

    if health_url:
        group["url"] = health_url
    if interval is not None:
        group["interval"] = interval
    if tolerance is not None:
        group["tolerance"] = tolerance

    return group


def parse_ini(ini_path: Path) -> tuple[list[dict], dict[str, dict], list[str]]:
    """Parse `[custom]` rulesets and proxy groups from a Subconverter .ini file."""
    in_custom = False
    rules: list[str] = []
    providers: dict[str, dict] = {}
    provider_by_key: dict[tuple[str, str, str], str] = {}
    used_names: set[str] = set()
    proxy_groups: list[dict] = []

    raw_text = ini_path.read_text(encoding="utf-8")
    for raw_line in raw_text.splitlines():
        line = raw_line.strip()
        if not line or line.startswith((";", "#")):
            continue
        if line.startswith("[") and line.endswith("]"):
            in_custom = line.lower() == "[custom]"
            continue
        if not in_custom or "=" not in line:
            continue

        key, value = line.split("=", 1)
        key = key.strip()
        value = value.strip()

        if key == "ruleset":
            group, spec = value.split(",", 1)
            group = group.strip()
            spec = spec.strip()
            if spec.startswith("[]"):
                inline = spec[2:].strip()
                if inline == "FINAL":
                    rules.append(f"MATCH,{group}")
                else:
                    segments = [seg.strip() for seg in inline.split(",")]
                    if segments[-1] == "no-resolve":
                        rules.append(
                            ",".join([*segments[:-1], group, "no-resolve"])
                        )
                    else:
                        rules.append(",".join([*segments, group]))
            else:
                behavior, url, interval = parse_remote_spec(spec)
                fmt = detect_format(url)
                provider_name = make_provider_name(
                    url, behavior, fmt, provider_by_key, used_names
                )
                if provider_name not in providers:
                    providers[provider_name] = {
                        "type": "http",
                        "behavior": behavior,
                        "format": fmt,
                        "url": url,
                        "interval": interval,
                    }
                rules.append(f"RULE-SET,{provider_name},{group}")
        elif key == "custom_proxy_group":
            proxy_groups.append(parse_proxy_group(value))

    return proxy_groups, providers, rules


def validate_config(
    proxy_groups: list[dict], providers: dict[str, dict], rules: list[str]
) -> None:
    """Validate RE2 regex compatibility and cross-references across groups, providers, and rules."""
    group_names = {group["name"] for group in proxy_groups}
    valid_targets = group_names | BUILTIN_TARGETS

    for group in proxy_groups:
        for field in ("filter", "exclude-filter"):
            pattern = group.get(field)
            if not pattern:
                continue
            if PCRE_LOOKAROUND_RE.search(pattern):
                raise ValueError(
                    f"Group '{group['name']}' {field} contains unsupported lookaround: {pattern}"
                )
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError(
                    f"Group '{group['name']}' {field} failed regex compile: {pattern} ({exc})"
                ) from exc

        for proxy_ref in group.get("proxies", []):
            if proxy_ref not in valid_targets:
                raise ValueError(
                    f"Group '{group['name']}' references unknown proxy/group '{proxy_ref}'"
                )

    for rule in rules:
        parts = rule.split(",")
        if parts[0] == "RULE-SET":
            if len(parts) < 3:
                raise ValueError(f"Invalid RULE-SET rule: {rule}")
            provider_name, target = parts[1], parts[2]
            if provider_name not in providers:
                raise ValueError(f"Rule references unknown provider '{provider_name}'")
        elif parts[0] == "MATCH":
            target = parts[1]
        else:
            target = parts[-2] if parts[-1] == "no-resolve" else parts[-1]

        if target not in valid_targets:
            raise ValueError(f"Rule '{rule}' references unknown target '{target}'")


def yaml_scalar(value: str | int | bool, force_quote: bool = False) -> str:
    """Format a scalar value as clean YAML, single-quoting strings when needed."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)

    needs_quote = force_quote or not value
    if not needs_quote:
        lower = value.lower()
        if lower in {"true", "false", "null", "yes", "no", "on", "off", "~"}:
            needs_quote = True
        elif value[0] in "-?:,[]{}#&*!|>'\"%@`" or value != value.strip():
            needs_quote = True
        elif any(ch in value for ch in (": ", " #", "'", '"', "\\", "\n")):
            needs_quote = True

    if needs_quote:
        escaped = value.replace("'", "''")
        return f"'{escaped}'"
    return value


def render_yaml(
    source_name: str,
    proxy_groups: list[dict],
    providers: dict[str, dict],
    rules: list[str],
    mode: str = "override",
) -> str:
    """Render Clash Party override or standard Mihomo YAML content."""
    if mode == "mihomo":
        lines = [
            f"# Auto-generated from {source_name} by tools/ini2yaml.py (Standard Mihomo template for Sub-Store / OpenClash).",
            f"# Do not edit manually; update {source_name} instead.",
            "",
            "mixed-port: 7890",
            "allow-lan: true",
            "mode: rule",
            "log-level: info",
            "ipv6: false",
            "geodata-mode: true",
            "proxies: []",
            "",
            "proxy-groups:",
        ]
        providers_key = "rule-providers:"
        rules_key = "rules:"
    else:
        lines = [
            f"# Auto-generated from {source_name} by tools/ini2yaml.py for Clash Party YAML override.",
            f"# Do not edit manually; update {source_name} instead.",
            "",
            "proxy-groups!:",
        ]
        providers_key = "rule-providers!:"
        rules_key = "rules!:"

    for group in proxy_groups:
        lines.append(f"  - name: {yaml_scalar(group['name'])}")
        lines.append(f"    type: {yaml_scalar(group['type'])}")
        if "proxies" in group:
            lines.append("    proxies:")
            for item in group["proxies"]:
                lines.append(f"      - {yaml_scalar(item)}")
        if group.get("include-all"):
            lines.append("    include-all: true")
        if "filter" in group:
            lines.append(f"    filter: {yaml_scalar(group['filter'], force_quote=True)}")
        if "exclude-filter" in group:
            lines.append(
                f"    exclude-filter: {yaml_scalar(group['exclude-filter'], force_quote=True)}"
            )
        if "url" in group:
            lines.append(f"    url: {yaml_scalar(group['url'])}")
        if "interval" in group:
            lines.append(f"    interval: {yaml_scalar(group['interval'])}")
        if "tolerance" in group:
            lines.append(f"    tolerance: {yaml_scalar(group['tolerance'])}")

    lines.extend(["", providers_key])
    for name, cfg in providers.items():
        lines.append(f"  {yaml_scalar(name)}:")
        lines.append(f"    type: {yaml_scalar(cfg['type'])}")
        lines.append(f"    behavior: {yaml_scalar(cfg['behavior'])}")
        lines.append(f"    format: {yaml_scalar(cfg['format'])}")
        lines.append(f"    url: {yaml_scalar(cfg['url'])}")
        lines.append(f"    interval: {yaml_scalar(cfg['interval'])}")

    lines.extend(["", rules_key])
    for rule in rules:
        lines.append(f"  - {yaml_scalar(rule)}")

    lines.append("")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Convert a Subconverter .ini file to a Clash Party YAML override."
    )
    parser.add_argument(
        "--mode",
        choices=["override", "mihomo"],
        default="override",
        help="Output format: 'override' (Clash Party ! keys) or 'mihomo' (standard Mihomo template)",
    )
    parser.add_argument(
        "input_ini",
        nargs="?",
        default="office.ini",
        help="Input .ini file path (default: office.ini)",
    )
    parser.add_argument(
        "output_yaml",
        nargs="?",
        default="office.yaml",
        help="Output .yaml file path (default: office.yaml)",
    )
    args = parser.parse_args(argv)

    input_path = Path(args.input_ini)
    output_path = Path(args.output_yaml)

    proxy_groups, providers, rules = parse_ini(input_path)
    validate_config(proxy_groups, providers, rules)
    rendered = render_yaml(input_path.name, proxy_groups, providers, rules, mode=args.mode)

    with output_path.open("w", encoding="utf-8", newline="\n") as fh:
        fh.write(rendered)

    print(
        f"Generated {output_path} ({len(proxy_groups)} groups, "
        f"{len(providers)} rule-providers, {len(rules)} rules)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
