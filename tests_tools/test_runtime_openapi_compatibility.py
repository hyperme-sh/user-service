"""Exercise the release check with additive private requests and actual breaks."""
from copy import deepcopy
import importlib.util
from pathlib import Path
import sys
import unittest


scripts = Path(__file__).resolve().parents[1] / "scripts"
sys.path.insert(0, str(scripts))
try:
    spec = importlib.util.spec_from_file_location("runtime_openapi", scripts / "check-runtime-compatibility.py")
    policy = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(policy)
finally:
    sys.path.remove(str(scripts))


class OpenAPICompatibility(unittest.TestCase):
    def setUp(self):
        ref = {"$ref": "#/components/schemas/Query"}
        self.operation = {
            "requestBody": {"content": {"application/json": {"schema": ref}}},
            "responses": {"200": {"description": "Accepted"}},
        }
        self.path = "/api/v1/internal/key-authority"
        self.before = {
            "openapi": "3.1.0",
            "info": {"title": "User", "version": "0.2.0"},
            "paths": {self.path: {"post": self.operation}},
            "components": {"schemas": {"Query": {
                "type": "object", "additionalProperties": False,
                "properties": {"subject": {"type": "string"}}, "required": ["subject"],
            }}},
        }
        self.after = deepcopy(self.before)
        self.after["info"]["version"] = "0.2.1"
        self.query = self.after["components"]["schemas"]["Query"]
        self.query["properties"]["deployment_operation"] = {"type": "string", "enum": ["contacts", "squad-roster"]}

    def test_optional_field_in_closed_private_request_is_compatible(self):
        policy.compare(self.before, self.after, patch=True)

    def test_optional_field_is_refused_when_schema_is_shared_with_public_request(self):
        self.before["paths"]["/api/v1/public"] = {"post": self.operation}
        self.after["paths"]["/api/v1/public"] = {"post": deepcopy(self.operation)}
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_optional_field_is_refused_when_schema_is_shared_with_response(self):
        response = {"description": "Accepted", "content": {
            "application/json": {"schema": {"$ref": "#/components/schemas/Query"}},
        }}
        for document in (self.before, self.after):
            document["paths"][self.path]["post"]["responses"]["200"] = deepcopy(response)
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_recovery_check_is_exclusive_to_the_public_request(self):
        endpoint = '/api/v1/authority/check'
        ref = {'$ref': '#/components/schemas/Check'}
        before = deepcopy(self.before)
        operation = before['paths'].pop(self.path)['post']
        operation['requestBody']['content']['application/json']['schema'] = ref
        before['paths'][endpoint] = {'post': operation}
        schema = before['components']['schemas'].pop('Query')
        schema['properties']['action'] = {'type': 'string', 'enum': ['network.admin'], 'title': 'Action'}
        before['components']['schemas']['Check'] = schema
        after = deepcopy(before)
        properties = after['components']['schemas']['Check']['properties']
        properties['action']['enum'].append('network.recovery.cancel')
        properties['cancel_subject'] = {'anyOf': [{'type': 'string', 'minLength': 1, 'maxLength': 512},
                                                   {'type': 'null'}], 'default': None, 'title': 'Cancel Subject'}
        policy.compare(before, after, patch=True)
        for doc in (before, after):
            doc['paths'][endpoint]['post']['responses']['200']['content'] = {'application/json': {'schema': ref}}
        with self.assertRaisesRegex(ValueError, 'existing OpenAPI'):
            policy.compare(before, after, patch=True)

    def test_indirect_response_reference_is_refused(self):
        private_body_schema = (
            "#/paths/~1api~1v1~1internal~1key-authority/post/requestBody/content/application~1json/schema"
        )
        response = {"description": "Accepted", "content": {
            "application/json": {"schema": {"$ref": private_body_schema}},
        }}
        for document in (self.before, self.after):
            document["paths"][self.path]["post"]["responses"]["200"] = deepcopy(response)
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_reference_to_enclosing_request_body_is_refused(self):
        for document in (self.before, self.after):
            document["paths"]["/api/v1/public"] = {"post": {
                "requestBody": {"$ref": "#/paths/~1api~1v1~1internal~1key-authority/post/requestBody"},
                "responses": {"200": {"description": "Accepted"}},
            }}
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_new_required_field_or_existing_field_change_is_refused(self):
        required = deepcopy(self.after)
        required["components"]["schemas"]["Query"]["required"].append("deployment_operation")
        self.query["properties"]["subject"]["minLength"] = 1
        for candidate in (required, self.after):
            with self.subTest(candidate=candidate), self.assertRaisesRegex(ValueError, "existing OpenAPI"):
                policy.compare(deepcopy(self.before), candidate, patch=True)

    def add_nullable_request_enum(self):
        field = {
            "anyOf": [
                {"type": "string", "enum": ["contacts", "squad-roster"]},
                {"type": "null"},
            ],
            "default": None,
        }
        self.before["components"]["schemas"]["Query"]["properties"]["deployment_operation"] = deepcopy(field)
        self.query["properties"]["deployment_operation"] = field
        return field["anyOf"][0]["enum"]

    def test_nullable_private_request_enum_accepts_another_string(self):
        self.add_nullable_request_enum().append("s3rch-site")
        policy.compare(self.before, self.after, patch=True)

    def test_private_request_enum_rejects_replacement(self):
        values = self.add_nullable_request_enum()
        values[0] = "s3rch-site"
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_private_request_enum_expansion_does_not_allow_a_new_constraint(self):
        self.add_nullable_request_enum().append("s3rch-site")
        self.query["properties"]["deployment_operation"]["anyOf"][0]["maxLength"] = 8
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_shared_response_enum_still_requires_an_exact_match(self):
        self.add_nullable_request_enum().append("s3rch-site")
        response = {
            "description": "Accepted",
            "content": {"application/json": {"schema": {"$ref": "#/components/schemas/Query"}}},
        }
        for document in (self.before, self.after):
            document["paths"][self.path]["post"]["responses"]["200"] = deepcopy(response)
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_constraining_a_property_in_an_open_schema_is_refused(self):
        self.before["components"]["schemas"]["Query"]["additionalProperties"] = True
        self.query["additionalProperties"] = True
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_constraining_a_property_previously_accepted_by_pattern_is_refused(self):
        for document in (self.before, self.after):
            document["components"]["schemas"]["Query"]["patternProperties"] = {"^deployment_": {}}
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)

    def test_extension_with_an_unknown_reference_is_refused(self):
        self.query["properties"]["deployment_operation"] = {"$ref": "#/components/schemas/Missing"}
        with self.assertRaisesRegex(ValueError, "existing OpenAPI"):
            policy.compare(self.before, self.after, patch=True)


if __name__ == "__main__":
    unittest.main()
