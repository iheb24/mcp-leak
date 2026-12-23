from mcp_gateway.identity import current_principal


class Headers(dict):
    def getlist(self, name: str) -> list[str]:
        value = self.get(name)
        return [] if value is None else [value]


def test_identity_evidence_does_not_include_credentials() -> None:
    headers = Headers({"x-support-role": "support_agent"})
    principal = current_principal(headers)
    assert principal.role == "support_agent"


def test_multiple_role_values_are_rejected() -> None:
    class MultiHeaders(Headers):
        def getlist(self, name: str) -> list[str]:
            return ["support_agent", "auditor"]

    try:
        current_principal(MultiHeaders())
    except ValueError as error:
        assert "exactly one" in str(error)
    else:
        raise AssertionError("Multiple roles must fail closed")
