"""Carry explicit uv dependency selections into pip-interface qualification."""
from pathlib import Path
import tomllib


def selected(project):
    values=tomllib.loads(Path(project).read_text()).get('tool',{}).get('uv',{}).get('override-dependencies',[])
    if (not isinstance(values,list) or any(not isinstance(v,str) or not v.strip()
            or '\n' in v or '\r' in v or v.lstrip().startswith('-') for v in values)):
        raise ValueError('Explicit one-line uv override requirements required')
    return values


if __name__ == '__main__':
    project = Path(__file__).resolve().parents[1] / 'core/user-service/pyproject.toml'
    for value in selected(project):
        print(value)
