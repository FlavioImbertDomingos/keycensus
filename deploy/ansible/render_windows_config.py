"""Render the Windows role's config without Ansible, from its defaults and optional overrides as JSON.

CI uses it to run on a Windows runner the same commands the role runs over WinRM:

    python render_windows_config.py '{"keycensus_windows_files_paths": ["C:\\\\ProgramData"]}' > keycensus.yml
"""

import json
import sys
from pathlib import Path

import jinja2
import yaml

ROLE = Path(__file__).parent / "roles" / "keycensus_windows"


def render(overrides: dict) -> str:
    values = yaml.safe_load((ROLE / "vars" / "main.yml").read_text())
    for k, v in yaml.safe_load((ROLE / "defaults" / "main.yml").read_text()).items():
        other = v[3:-3] if isinstance(v, str) and v.startswith("{{ ") else None
        if not (isinstance(v, str) and "{{" in v):
            values[k] = v
        elif other in values:  # a default that is one of the role's own lists
            values[k] = values[other]
    values.update(overrides, inventory_hostname="ci")
    env = jinja2.Environment(undefined=jinja2.StrictUndefined, keep_trailing_newline=True, trim_blocks=True)
    env.filters["to_json"] = json.dumps  # trim_blocks and to_json as Ansible has them
    return env.from_string((ROLE / "templates" / "keycensus.yml.j2").read_text()).render(**values)


if __name__ == "__main__":
    sys.stdout.write(render(json.loads(sys.argv[1]) if len(sys.argv) > 1 else {}))
