from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from typing import Any


INVALID_XML_TAG = re.compile(r"^(?:xml|[\d.\-]).*$|.*[^\w.\-].*", re.IGNORECASE)


def _safe_tag(name: str) -> str:
    if not name or INVALID_XML_TAG.match(name):
        return "item"
    return name


def _append_json_value(parent: ET.Element, key: str, value: Any) -> None:
    tag = _safe_tag(key)
    if isinstance(value, dict):
        child = ET.SubElement(parent, tag)
        for k, v in value.items():
            _append_json_value(child, k, v)
    elif isinstance(value, list):
        for item in value:
            slot = ET.SubElement(parent, tag)
            if isinstance(item, dict):
                for k, v in item.items():
                    _append_json_value(slot, k, v)
            elif isinstance(item, list):
                for sub in item:
                    _append_json_value(slot, "item", sub)
            else:
                slot.text = _primitive_text(item)
    else:
        child = ET.SubElement(parent, tag)
        child.text = _primitive_text(value)


def _primitive_text(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, bool):
        return "true" if value else "false"
    return str(value)


def deployment_json_to_object_node(deployment: dict[str, Any]) -> ET.Element:
    """Mirror Jackson XmlMapper JsonNode → XML: root JSON object becomes <ObjectNode>."""
    root = ET.Element("ObjectNode")
    for k, v in deployment.items():
        _append_json_value(root, k, v)
    return root


def build_security_xml(
    deployment: dict[str, Any],
    sec_inspector: dict[str, Any] | None = None,
) -> str:
    """Build <Security> document matching sec-score Java layout."""
    dep_el = deployment_json_to_object_node(deployment)
    parts: list[str] = [
        "<?xml version='1.0' encoding='UTF-8'?>",
        "<Security>",
        "<deployment>",
        ET.tostring(dep_el, encoding="unicode"),
        "</deployment>",
    ]
    if sec_inspector is not None:
        ins_el = deployment_json_to_object_node(sec_inspector)
        parts.append("<sec-inspector>")
        parts.append(ET.tostring(ins_el, encoding="unicode"))
        parts.append("</sec-inspector>")
    parts.append("</Security>")
    return "".join(parts)
