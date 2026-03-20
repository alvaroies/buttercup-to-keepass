#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
Convierte un CSV exportado desde Buttercup a KeePass XML (2.x) nativo.

Uso:
    python buttercup_to_keepass_kp2xml.py input.csv output.xml

Importación en KeePass:
    File -> Import -> KeePass XML (2.x)

Características:
- Reconstruye grupos y subgrupos reales.
- Exporta a la estructura XML nativa de KeePass 2.x.
- Conserva UUIDs de Buttercup convirtiéndolos a Base64.
- Guarda campos estándar como String: Title/UserName/Password/URL/Notes.
- Guarda los campos extra de Buttercup como custom strings de KeePass.
- Mantiene fechas razonables en el bloque Times.

Notas:
- Esto genera XML plano de KeePass 2.x, no un .kdbx cifrado.
- Si quieres un .kdbx real, habría que usar una librería específica o KeePass/KPScript.
"""

from __future__ import annotations

import base64
import csv
import sys
import uuid
from pathlib import Path
from typing import Dict, List, Optional
import xml.etree.ElementTree as ET
from xml.dom import minidom


APP_NAME = "ButtercupToKeePassXML"
APP_VERSION = "1.0"

DEFAULT_ICON_ID_GROUP = "48"   # carpeta
DEFAULT_ICON_ID_ENTRY = "0"    # llave
DEFAULT_TIME = "2026-03-20T00:00:00Z"
DEFAULT_EXPIRE_TIME = "2999-12-28T23:59:59Z"
NEVER_EXPIRES = "False"


STANDARD_STRING_KEYS = {
    "Title",
    "UserName",
    "Password",
    "URL",
    "Notes",
}


def normalize_key(key: Optional[str]) -> str:
    if key is None:
        return ""
    return key.replace("\ufeff", "").strip()


def clean_value(value: Optional[str]) -> str:
    if value is None:
        return ""
    return value.strip()


def read_csv_rows(csv_path: Path) -> tuple[list[dict], list[str]]:
    with csv_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        if reader.fieldnames is None:
            raise ValueError("El CSV no tiene cabecera.")

        headers = [normalize_key(h) for h in reader.fieldnames]
        rows: list[dict] = []

        for row in reader:
            normalized = {normalize_key(k): clean_value(v) for k, v in row.items()}
            rows.append(normalized)

    return rows, headers


def choose_first_nonempty(row: dict, keys: list[str]) -> str:
    for key in keys:
        value = row.get(key, "")
        if value:
            return value
    return ""


def build_group_maps(rows: list[dict]) -> tuple[Dict[str, str], Dict[str, str]]:
    group_names: Dict[str, str] = {}
    group_parents: Dict[str, str] = {}

    for row in rows:
        if row.get("!type") != "group":
            continue

        gid = row.get("!group_id", "")
        gname = row.get("!group_name", "")
        gparent = row.get("!group_parent", "")

        if gid:
            group_names[gid] = gname
            group_parents[gid] = gparent

    return group_names, group_parents


def build_group_path(
    group_id: str,
    group_names: Dict[str, str],
    group_parents: Dict[str, str],
    cache: Dict[str, list[str]],
) -> list[str]:
    if not group_id or group_id == "0":
        return []

    if group_id in cache:
        return cache[group_id]

    seen = set()
    parts: list[str] = []
    current = group_id

    while current and current != "0":
        if current in seen:
            raise ValueError(f"Ciclo detectado en la jerarquía de grupos: {current}")
        seen.add(current)

        name = group_names.get(current, "")
        if name:
            parts.append(name)

        current = group_parents.get(current, "")

    parts.reverse()
    cache[group_id] = parts
    return parts


def uuid_to_base64(uuid_text: str) -> str:
    """
    KeePass XML (2.x) usa UUID en Base64.
    Si el UUID del CSV no es válido, genera uno nuevo.
    """
    try:
        u = uuid.UUID(uuid_text.strip())
    except Exception:
        u = uuid.uuid4()
    return base64.b64encode(u.bytes).decode("ascii")


def new_uuid_b64() -> str:
    return base64.b64encode(uuid.uuid4().bytes).decode("ascii")


def normalize_time_candidate(value: str) -> str:
    v = value.strip()
    if not v:
        return DEFAULT_TIME

    if len(v) == 10 and v.count("-") == 2:
        return f"{v}T00:00:00Z"

    if "T" in v and not v.endswith("Z") and "+" not in v and v.count("-") >= 2:
        return v + "Z"

    return v


def pick_time(row: dict) -> str:
    candidates = [
        "updated_at",
        "updated",
        "modified",
        "lastmodtime",
        "created_at",
        "created",
        "creationtime",
    ]

    for key in candidates:
        value = row.get(key, "")
        if value:
            return normalize_time_candidate(value)

    return DEFAULT_TIME


def add_text_element(parent: ET.Element, tag: str, text: str = "") -> ET.Element:
    elem = ET.SubElement(parent, tag)
    elem.text = text
    return elem


def add_string(parent: ET.Element, key: str, value: str, protect_in_memory: bool = False) -> None:
    s = ET.SubElement(parent, "String")
    add_text_element(s, "Key", key)
    value_elem = add_text_element(s, "Value", value)
    if protect_in_memory:
        value_elem.set("ProtectInMemory", "True")


def add_times(parent: ET.Element, time_value: str) -> None:
    times = ET.SubElement(parent, "Times")
    add_text_element(times, "CreationTime", time_value)
    add_text_element(times, "LastModificationTime", time_value)
    add_text_element(times, "LastAccessTime", time_value)
    add_text_element(times, "ExpiryTime", DEFAULT_EXPIRE_TIME)
    add_text_element(times, "Expires", NEVER_EXPIRES)
    add_text_element(times, "UsageCount", "0")
    add_text_element(times, "LocationChanged", time_value)


def add_meta(root: ET.Element, db_name: str) -> None:
    meta = ET.SubElement(root, "Meta")
    add_text_element(meta, "Generator", f"{APP_NAME} {APP_VERSION}")
    add_text_element(meta, "DatabaseName", db_name)
    add_text_element(meta, "DatabaseNameChanged", DEFAULT_TIME)
    add_text_element(meta, "DatabaseDescription", "Importado desde Buttercup CSV")
    add_text_element(meta, "DatabaseDescriptionChanged", DEFAULT_TIME)
    add_text_element(meta, "DefaultUserName", "")
    add_text_element(meta, "DefaultUserNameChanged", DEFAULT_TIME)
    add_text_element(meta, "MaintenanceHistoryDays", "365")
    add_text_element(meta, "Color", "")
    add_text_element(meta, "MasterKeyChanged", DEFAULT_TIME)
    add_text_element(meta, "MasterKeyChangeRec", "-1")
    add_text_element(meta, "MasterKeyChangeForce", "-1")
    add_text_element(meta, "RecycleBinEnabled", "False")
    add_text_element(meta, "RecycleBinUUID", base64.b64encode(b"\x00" * 16).decode("ascii"))
    add_text_element(meta, "RecycleBinChanged", DEFAULT_TIME)
    add_text_element(meta, "EntryTemplatesGroup", base64.b64encode(b"\x00" * 16).decode("ascii"))
    add_text_element(meta, "EntryTemplatesGroupChanged", DEFAULT_TIME)
    add_text_element(meta, "HistoryMaxItems", "10")
    add_text_element(meta, "HistoryMaxSize", "6291456")
    add_text_element(meta, "LastSelectedGroup", base64.b64encode(b"\x00" * 16).decode("ascii"))
    add_text_element(meta, "LastTopVisibleGroup", base64.b64encode(b"\x00" * 16).decode("ascii"))

    mp = ET.SubElement(meta, "MemoryProtection")
    add_text_element(mp, "ProtectTitle", "False")
    add_text_element(mp, "ProtectUserName", "False")
    add_text_element(mp, "ProtectPassword", "True")
    add_text_element(mp, "ProtectURL", "False")
    add_text_element(mp, "ProtectNotes", "False")


def ensure_group_nodes(
    root_group: ET.Element,
    group_path: list[str],
    group_node_map: dict[tuple[str, ...], ET.Element],
) -> ET.Element:
    current_parent = root_group
    current_path: list[str] = []

    for part in group_path:
        current_path.append(part)
        key = tuple(current_path)

        if key not in group_node_map:
            group_elem = ET.SubElement(current_parent, "Group")
            add_text_element(group_elem, "UUID", new_uuid_b64())
            add_text_element(group_elem, "Name", part)
            add_text_element(group_elem, "Notes", "")
            add_text_element(group_elem, "IconID", DEFAULT_ICON_ID_GROUP)
            add_times(group_elem, DEFAULT_TIME)
            add_text_element(group_elem, "IsExpanded", "True")
            add_text_element(group_elem, "EnableAutoType", "null")
            add_text_element(group_elem, "EnableSearching", "null")
            add_text_element(group_elem, "LastTopVisibleEntry", base64.b64encode(b"\x00" * 16).decode("ascii"))

            group_node_map[key] = group_elem

        current_parent = group_node_map[key]

    return current_parent


def collect_custom_fields(row: dict, headers: list[str], consumed_keys: set[str]) -> list[tuple[str, str]]:
    custom_fields: list[tuple[str, str]] = []

    for h in headers:
        key = normalize_key(h)
        if not key or key in consumed_keys:
            continue

        value = row.get(key, "")
        if value:
            custom_fields.append((key, value))

    return custom_fields


def add_entry(parent_group: ET.Element, row: dict, headers: list[str]) -> None:
    title = choose_first_nonempty(row, ["title"])
    username = choose_first_nonempty(row, ["username", "username2", "email"])
    password = choose_first_nonempty(row, ["password"])
    url = choose_first_nonempty(row, ["url", "web", "Web"])
    notes = choose_first_nonempty(row, ["notes", "Notas", "NOTA", "Texto"])

    entry_uuid_b64 = uuid_to_base64(row.get("id", ""))
    time_value = pick_time(row)

    consumed = {
        "!type",
        "!group_id",
        "!group_name",
        "!group_parent",
        "id",
        "title",
        "username",
        "username2",
        "email",
        "password",
        "url",
        "web",
        "Web",
        "notes",
        "Notas",
        "NOTA",
        "Texto",
        "updated_at",
        "updated",
        "modified",
        "lastmodtime",
        "created_at",
        "created",
        "creationtime",
    }

    custom_fields = collect_custom_fields(row, headers, consumed)

    entry = ET.SubElement(parent_group, "Entry")
    add_text_element(entry, "UUID", entry_uuid_b64)
    add_text_element(entry, "IconID", DEFAULT_ICON_ID_ENTRY)
    add_times(entry, time_value)

    add_string(entry, "Title", title)
    add_string(entry, "UserName", username)
    add_string(entry, "Password", password, protect_in_memory=True)
    add_string(entry, "URL", url)
    add_string(entry, "Notes", notes)

    for k, v in custom_fields:
        if k in STANDARD_STRING_KEYS:
            continue
        add_string(entry, k, v)

    ET.SubElement(entry, "History")


def indent_xml(elem: ET.Element, level: int = 0) -> None:
    indent = "\n" + ("  " * level)
    if len(elem):
        if not elem.text or not elem.text.strip():
            elem.text = indent + "  "
        for child in elem:
            indent_xml(child, level + 1)
        if not elem[-1].tail or not elem[-1].tail.strip():
            elem[-1].tail = indent
    if level and (not elem.tail or not elem.tail.strip()):
        elem.tail = indent


def convert_buttercup_to_keepass_xml2(input_csv: Path, output_xml: Path) -> int:
    rows, headers = read_csv_rows(input_csv)
    group_names, group_parents = build_group_maps(rows)
    group_cache: dict[str, list[str]] = {}

    kp = ET.Element("KeePassFile")
    add_meta(kp, input_csv.stem)

    root = ET.SubElement(kp, "Root")

    root_group = ET.SubElement(root, "Group")
    add_text_element(root_group, "UUID", new_uuid_b64())
    add_text_element(root_group, "Name", input_csv.stem or "Import")
    add_text_element(root_group, "Notes", "")
    add_text_element(root_group, "IconID", DEFAULT_ICON_ID_GROUP)
    add_times(root_group, DEFAULT_TIME)
    add_text_element(root_group, "IsExpanded", "True")
    add_text_element(root_group, "EnableAutoType", "null")
    add_text_element(root_group, "EnableSearching", "null")
    add_text_element(root_group, "LastTopVisibleEntry", base64.b64encode(b"\x00" * 16).decode("ascii"))

    group_node_map: dict[tuple[str, ...], ET.Element] = {}
    count = 0

    for row in rows:
        if row.get("!type") != "entry":
            continue

        group_id = row.get("!group_id", "")
        group_path = build_group_path(group_id, group_names, group_parents, group_cache)
        parent_group = ensure_group_nodes(root_group, group_path, group_node_map)
        add_entry(parent_group, row, headers)
        count += 1

    ET.SubElement(root, "DeletedObjects")

    indent_xml(kp)
    xml_bytes = ET.tostring(kp, encoding="utf-8")
    pretty = minidom.parseString(xml_bytes).toprettyxml(indent="  ", encoding="utf-8")
    pretty_text = b"\n".join(line for line in pretty.splitlines() if line.strip()) + b"\n"

    with output_xml.open("wb") as f:
        f.write(pretty_text)

    return count


def main() -> int:
    if len(sys.argv) != 3:
        print("Uso: python buttercup_to_keepass_kp2xml.py input.csv output.xml", file=sys.stderr)
        return 1

    input_csv = Path(sys.argv[1])
    output_xml = Path(sys.argv[2])

    if not input_csv.exists():
        print(f"No existe el archivo de entrada: {input_csv}", file=sys.stderr)
        return 1

    try:
        count = convert_buttercup_to_keepass_xml2(input_csv, output_xml)
    except Exception as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    print(f"Convertidas {count} entradas.")
    print(f"XML generado: {output_xml}")
    print("Importa en KeePass con: File -> Import -> KeePass XML (2.x)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
