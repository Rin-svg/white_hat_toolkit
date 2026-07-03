"""Génération de rapport Markdown consolidé à partir des résultats des autres modules."""
import datetime
import json


def render_markdown(title: str, sections: dict) -> str:
    """sections: dict {nom_section: data (dict/list/str)} -> rapport Markdown complet."""
    lines = [f"# {title}", "", f"_Généré le {datetime.datetime.now().isoformat(timespec='seconds')}_", ""]
    for name, data in sections.items():
        lines.append(f"## {name}")
        lines.append("")
        if isinstance(data, (dict, list)):
            lines.append("```json")
            lines.append(json.dumps(data, ensure_ascii=False, indent=2, default=str))
            lines.append("```")
        else:
            lines.append(str(data))
        lines.append("")
    return "\n".join(lines)


def save_report(content: str, path: str):
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)
