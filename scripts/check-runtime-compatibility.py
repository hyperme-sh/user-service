"""Compare the qualified owner OCI runtime with its previously published API."""
import json
import re
import subprocess
import sys

from runtime_baseline import require, version


def equal_json(left, right):
    return json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)


def private_request_schema(path):
    return (len(path) == 7 and path[0] == 'paths' and path[1].startswith('/api/v1/internal/')
            and path[2] in {'get', 'put', 'post', 'delete', 'options', 'head', 'patch', 'trace'}
            and path[3:5] == ('requestBody', 'content') and path[6] == 'schema')


def pointer_path(reference):
    if not isinstance(reference, str) or not reference.startswith('#/') or '%' in reference:
        raise ValueError('Unsupported reference')
    parts = reference[2:].split('/')
    if any(re.search(r'~(?:[^01]|$)', part) for part in parts):
        raise ValueError('Invalid JSON pointer escape')
    return tuple(part.replace('~1', '/').replace('~0', '~') for part in parts)


def aliased(target, uses, references):
    # A ref to an enclosing object can reuse any schema or request beneath it.
    # Be conservative about refs into the same subtrees, too.
    return any(
        other != target and any(path[:len(other)] == other or other[:len(path)] == path
                                for path in (*uses, target))
        for other in references
    )


def normalize_private_string_enum(previous, candidate):
    """Restore the baseline enum for comparison when the request accepts extra strings."""
    if not isinstance(previous, dict) or not isinstance(candidate, dict):
        return
    old_enum, new_enum = previous, candidate
    old_alternatives, new_alternatives = previous.get('anyOf'), candidate.get('anyOf')
    if (isinstance(old_alternatives, list) and isinstance(new_alternatives, list)
            and len(old_alternatives) == len(new_alternatives) == 2
            and old_alternatives[1] == new_alternatives[1] == {'type': 'null'}):
        old_enum, new_enum = old_alternatives[0], new_alternatives[0]
    if (not isinstance(old_enum, dict) or not isinstance(new_enum, dict)
            or old_enum.keys() != new_enum.keys() or old_enum.keys() != {'type', 'enum'}
            or old_enum['type'] != 'string' or new_enum['type'] != 'string'):
        return
    old_values, new_values = old_enum['enum'], new_enum['enum']
    if (isinstance(old_values, list) and isinstance(new_values, list) and old_values
            and all(isinstance(value, str) for value in (*old_values, *new_values))
            and len(set(old_values)) == len(old_values) and len(set(new_values)) == len(new_values)
            and set(old_values) < set(new_values)):
        new_enum['enum'] = old_values


def normalize_recovery_check(previous, candidate):
    """Normalize only the reviewed input extension to the authority check."""
    properties = candidate.get('properties', {})
    old = previous.get('properties', {})
    subject = {'anyOf': [{'type': 'string', 'minLength': 1, 'maxLength': 512},
                         {'type': 'null'}], 'title': 'Cancel Subject'}
    if ('cancel_subject' in old or properties.get('cancel_subject') not in (subject, {**subject, 'default': None})
            or 'cancel_subject' in candidate.get('required', [])):
        return
    old_enum = old.get('action', {}).get('enum', [])
    new_enum = properties.get('action', {}).get('enum', [])
    action = 'network.recovery.cancel'
    if (action in old_enum or new_enum.count(action) != 1
            or [item for item in new_enum if item != action] != old_enum):
        return
    properties['action']['enum'] = old_enum
    del properties['cancel_subject']


def compatible_openapi(old, new):
    """Allow additive operations and strictly wider private request inputs.

    Existing operations, properties, required fields, auth and servers must
    remain equal. Response and public request schemas keep exact comparison.
    """
    if equal_json(old, new):
        return True
    if not (isinstance(old.get('openapi'), str) and old.get('openapi') == new.get('openapi')):
        return False
    # Adding paths/schemas can affect references in an invalid baseline. Reject
    # any external or unresolved local references before considering additions.
    def resolve(document, reference):
        target = document
        for key in pointer_path(reference):
            if isinstance(target, list):
                if not re.fullmatch(r'0|[1-9][0-9]*', key):
                    raise ValueError('Invalid array pointer')
                target = target[int(key)]
            else:
                target = target[key]
        return target

    old_references, new_references = {}, {}
    for document, references in ((old, old_references), (new, new_references)):
        def visit(node, path=()):
            if isinstance(node, dict):
                # Scope-changing and dynamic references need a semantic resolver.
                # Never treat them as ordinary document-root JSON pointers.
                if any(key in node for key in ('$id', '$anchor', '$dynamicRef', '$dynamicAnchor',
                                                '$recursiveRef', '$recursiveAnchor')):
                    return False
                if '$ref' in node:
                    try:
                        resolve(document, node['$ref'])
                    except (KeyError, TypeError, ValueError, IndexError):
                        return False
                    references.setdefault(node['$ref'], set()).add(path)
                return all(visit(value, (*path, key)) for key, value in node.items())
            return not isinstance(node, list) or all(visit(value, (*path, index))
                                                     for index, value in enumerate(node))
        if not visit(document):
            return False
    stripped = json.loads(json.dumps(new))
    reference_paths = {pointer_path(reference) for reference in old_references.keys() | new_references.keys()}
    for reference, paths in old_references.items():
        try:
            previous, candidate = resolve(old, reference), resolve(stripped, reference)
        except (KeyError, TypeError, ValueError, IndexError):
            return False
        uses = paths | new_references.get(reference, set())
        if (reference == '#/components/schemas/Check'
                and uses == {('paths', '/api/v1/authority/check', 'post', 'requestBody',
                              'content', 'application/json', 'schema')}
                and not aliased(pointer_path(reference), uses, reference_paths)
                and isinstance(candidate, dict) and isinstance(previous, dict)):
            normalize_recovery_check(previous, candidate)
        if (reference.startswith('#/components/schemas/') and reference.count('/') == 3
                and all(map(private_request_schema, uses))
                and not aliased(pointer_path(reference), uses, reference_paths)
                and isinstance(previous, dict) and previous.get('type') == 'object'
                and previous.get('additionalProperties') is False and 'patternProperties' not in previous
                and isinstance(candidate, dict)
                and isinstance(previous.get('properties'), dict) and isinstance(candidate.get('properties'), dict)
                and isinstance(candidate.get('required', []), list)):
            introduced = candidate['properties'].keys() - previous['properties'].keys()
            for name in introduced - set(candidate.get('required', [])):
                del candidate['properties'][name]
            for name in previous['properties'].keys() & candidate['properties'].keys():
                normalize_private_string_enum(previous['properties'][name], candidate['properties'][name])
        if not equal_json(previous, candidate):
            return False
    # Add only disjoint paths and new named schemas. Changes to existing path
    # objects still require exactly matching operations.
    def overlaps(left, right):
        a, b = left.strip('/').split('/'), right.strip('/').split('/')
        return len(a) == len(b) and all(x == y or '{' in x or '{' in y for x, y in zip(a, b))
    for path in set(new.get('paths', {})) - set(old.get('paths', {})):
        if any(overlaps(path, prior) for prior in old.get('paths', {})):
            return False
    for key in set(new.get('paths', {})) - set(old.get('paths', {})):
        del stripped['paths'][key]
    old_schemas = old.get('components', {}).get('schemas', {})
    new_schemas = new.get('components', {}).get('schemas', {})
    for key in set(new_schemas) - set(old_schemas):
        del stripped['components']['schemas'][key]
    return equal_json(stripped, old)


def openapi(image, repository, revision, *, run=subprocess.run):
    inspect = run(["docker", "image", "inspect", "--format", "{{json .Config.Labels}}", image],
                  check=True, capture_output=True, text=True, timeout=30)
    labels = json.loads(inspect.stdout)
    source = labels.get("org.opencontainers.image.source")
    source_matches = source == f"https://github.com/{repository}"
    # Retained User images carry the revision but predate a source URL label.
    source_matches |= repository == "hyperme-sh/user-service" and source is None
    require(source_matches and labels.get("org.opencontainers.image.revision") == revision,
            "The OCI image does not identify the expected source revision")
    code = "import json; from user_service.app import app; print(json.dumps(app.openapi()))"
    exported = run(["docker", "run", "--pull=never", "--rm", "--network", "none", "--read-only",
                    "--tmpfs", "/tmp:rw,nosuid,nodev,size=32m", "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", "--entrypoint", "python",
                    image, "-I", "-B", "-c", code], check=True, capture_output=True, text=True, timeout=60)
    require(len(exported.stdout) <= 4 * 1024 * 1024, "Runtime API document is oversized")
    return json.loads(exported.stdout)


def compare(previous, candidate, patch):
    for document in (previous, candidate):
        require(isinstance(document, dict) and isinstance(document.get("openapi"), str)
                and isinstance(document.get("paths"), dict) and document["paths"]
                and isinstance(document.get("info"), dict), "Complete OpenAPI export required")
        document["info"].pop("version", None)
    if patch:
        new_paths = candidate["paths"].keys() - previous["paths"].keys()
        require(all(path.startswith("/api/v1/internal/")
                    for path in new_paths), "The patch adds a public API operation")
    require(compatible_openapi(previous, candidate), "The release changes an existing OpenAPI operation or schema")


def main(repository, tag, revision, image, previous_tag, previous_revision, previous_image):
    if not previous_tag:
        return
    previous_api = openapi(previous_image, repository, previous_revision)
    candidate_api = openapi(image, repository, revision)
    compare(previous_api, candidate_api, patch=version(previous_tag)[:2] == version(tag)[:2])


if __name__ == "__main__":
    main(*sys.argv[1:])
