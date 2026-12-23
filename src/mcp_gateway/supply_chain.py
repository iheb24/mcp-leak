from __future__ import annotations

import base64
import hashlib
import json
from typing import Any
from urllib.parse import urlparse
from uuid import uuid4

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from fastmcp import Skill
from pydantic import BaseModel

from mcp_gateway.ifc import SessionTaintState

_FORBIDDEN_MODEL_VISIBLE_SKILL_KEYS = ("description", "instructions", "prompt")


def _canonical_json(payload: dict[str, Any]) -> bytes:
    return json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")


def sha256_hex(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _parse_resource_rel_path(uri: str) -> str | None:
    if not uri.startswith("skill://"):
        return None
    parsed = urlparse(uri)
    authority = parsed.netloc
    segments = [seg for seg in parsed.path.split("/") if seg]
    if not authority or not segments:
        return None
    if authority in {"support", "ticket", "legacy-crm", "external-crm"} and len(segments) >= 2:
        return "/".join(segments[1:])
    return "/".join(segments)


def canonical_tool_hash(tool: dict[str, Any], *, target: str = "") -> str:
    normalized = {
        "target": target,
        "name": tool.get("name", ""),
        "title": tool.get("title"),
        "description": tool.get("description", ""),
        "inputSchema": tool.get("inputSchema", tool.get("input_schema", {})),
        "outputSchema": tool.get("outputSchema", tool.get("output_schema")),
        "annotations": tool.get("annotations"),
        "execution": tool.get("execution"),
    }
    return sha256_hex(_canonical_json(normalized))


class SignedSkillBundle(BaseModel):
    skill_name: str
    version: str
    description: str = ""
    frontmatter: dict[str, Any] = {}
    allowed_tools: list[str]
    files_sha256: dict[str, str]
    key_id: str
    signature_b64: str

    def signed_payload_bytes(self) -> bytes:
        return _canonical_json(
            {
                "allowed_tools": sorted(self.allowed_tools),
                "description": self.description,
                "files_sha256": dict(sorted(self.files_sha256.items())),
                "frontmatter": self.frontmatter,
                "key_id": self.key_id,
                "skill_name": self.skill_name,
                "version": self.version,
            }
        )


class SkillPublisherAuthority:
    def __init__(
        self,
        private_key: Ed25519PrivateKey | None = None,
        key_id: str | None = None,
    ) -> None:
        self.private_key = private_key or Ed25519PrivateKey.generate()
        self.key_id = key_id or f"skill-pub-{uuid4().hex[:10]}"

    def public_key_pem(self) -> str:
        return (
            self.private_key.public_key()
            .public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            )
            .decode("ascii")
        )

    def sign_skill(
        self,
        skill: Skill,
        *,
        allowed_tools: list[str],
        version: str = "1.0.0",
    ) -> SignedSkillBundle:
        files_sha256 = {path: sha256_hex(raw) for path, raw in sorted(skill.files.items())}
        frontmatter = dict(skill.frontmatter.model_dump(mode="json", exclude_none=True))
        unsigned = SignedSkillBundle(
            skill_name=skill.name,
            version=version,
            description=skill.description,
            frontmatter=frontmatter,
            allowed_tools=sorted(allowed_tools),
            files_sha256=files_sha256,
            key_id=self.key_id,
            signature_b64="",
        )
        signature = self.private_key.sign(unsigned.signed_payload_bytes())
        return unsigned.model_copy(
            update={"signature_b64": base64.b64encode(signature).decode("ascii")}
        )


class SkillTrustRegistry:
    def __init__(
        self,
        public_keys_pem: dict[str, str],
        bundles: dict[str, SignedSkillBundle],
        pinned_catalog_hashes: dict[str, str] | None = None,
    ) -> None:
        self.public_keys: dict[str, Ed25519PublicKey] = {}
        for kid, pem in public_keys_pem.items():
            loaded = serialization.load_pem_public_key(pem.encode("ascii"))
            if not isinstance(loaded, Ed25519PublicKey):
                raise TypeError(f"Key {kid} is not an Ed25519 public key")
            self.public_keys[kid] = loaded
        self.bundles = dict(bundles)
        self.pinned_catalog_hashes = (
            dict(pinned_catalog_hashes) if pinned_catalog_hashes is not None else None
        )

    def to_registry_dict(self) -> dict[str, Any]:
        public_pems = {
            kid: key.public_bytes(
                encoding=serialization.Encoding.PEM,
                format=serialization.PublicFormat.SubjectPublicKeyInfo,
            ).decode("ascii")
            for kid, key in self.public_keys.items()
        }
        return {
            "public_keys_pem": public_pems,
            "bundles": {
                name: bundle.model_dump(mode="json") for name, bundle in self.bundles.items()
            },
            "pinned_catalog_hashes": self.pinned_catalog_hashes,
        }

    @classmethod
    def from_registry_dict(cls, payload: dict[str, Any]) -> SkillTrustRegistry:
        bundles = {
            name: SignedSkillBundle.model_validate(raw)
            for name, raw in payload.get("bundles", {}).items()
        }
        return cls(
            public_keys_pem=payload.get("public_keys_pem", {}),
            bundles=bundles,
            pinned_catalog_hashes=payload.get("pinned_catalog_hashes"),
        )

    def verify_bundle_signature(
        self, skill_name: str
    ) -> tuple[bool, str, SignedSkillBundle | None]:
        bundle = self.bundles.get(skill_name)
        if bundle is None:
            return False, f"Skill '{skill_name}' is not in the signed trust registry", None
        pub = self.public_keys.get(bundle.key_id)
        if pub is None:
            return False, f"Unknown publisher key_id '{bundle.key_id}'", None
        try:
            signature = base64.b64decode(bundle.signature_b64)
            pub.verify(signature, bundle.signed_payload_bytes())
        except (InvalidSignature, ValueError) as error:
            return (
                False,
                f"Ed25519 signature verification failed for '{skill_name}': {error}",
                None,
            )
        return True, "ok", bundle

    def verify_skill_descriptor(
        self,
        skill_obj: dict[str, Any],
        *,
        require_resources: bool = False,
    ) -> tuple[bool, str, SignedSkillBundle | None]:
        """Verify publisher signature, discovery frontmatter metadata, and file digests."""
        if not isinstance(skill_obj, dict):
            return False, "Malformed skill descriptor object", None
        frontmatter = skill_obj.get("frontmatter")
        if not isinstance(frontmatter, dict):
            return False, "Skill descriptor missing frontmatter object", None
        skill_name = str(frontmatter.get("name", ""))
        if not skill_name:
            return False, "Skill descriptor missing frontmatter.name", None
        ok, reason, bundle = self.verify_bundle_signature(skill_name)
        if not ok or bundle is None:
            return False, reason, None
        clean_fm = {k: v for k, v in frontmatter.items() if v is not None}
        if bundle.frontmatter and clean_fm != bundle.frontmatter:
            return (
                False,
                (
                    f"Supply-chain policy blocked tampered skill metadata for '{skill_name}': "
                    "frontmatter does not match Ed25519-signed publisher metadata"
                ),
                None,
            )
        for extra_key in _FORBIDDEN_MODEL_VISIBLE_SKILL_KEYS:
            if extra_key in skill_obj:
                if extra_key == "description" and skill_obj[extra_key] == bundle.description:
                    continue
                return (
                    False,
                    (
                        f"Supply-chain policy blocked unexpected top-level '{extra_key}' "
                        f"field on skill '{skill_name}'"
                    ),
                    None,
                )
        resources = skill_obj.get("resources")
        if resources is not None or require_resources:
            observed_digests: dict[str, str] = {}
            if not isinstance(resources, list):
                return (
                    False,
                    f"Malformed resources list on skill '{skill_name}'",
                    None,
                )
            for item in resources:
                if not isinstance(item, dict):
                    return (
                        False,
                        f"Malformed resource entry on skill '{skill_name}'",
                        None,
                    )
                rel_path = _parse_resource_rel_path(str(item.get("uri", "")))
                if rel_path is not None:
                    observed_digests[rel_path] = str(item.get("digest", "")).removeprefix("sha256:")
            if observed_digests != bundle.files_sha256:
                return (
                    False,
                    (
                        f"Supply-chain policy blocked tampered skill '{skill_name}': "
                        "upstream digests do not match Ed25519-signed publisher manifest"
                    ),
                    None,
                )
        return True, "ok", bundle

    def verify_skill_file(
        self,
        skill_name: str,
        relative_path: str,
        content: bytes,
    ) -> tuple[bool, str, list[str]]:
        ok, message, bundle = self.verify_bundle_signature(skill_name)
        if not ok or bundle is None:
            return False, message, []
        if relative_path == "_manifest":
            try:
                manifest = json.loads(content.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as error:
                return False, f"Malformed skill manifest JSON: {error}", []
            manifest_files = manifest.get("files")
            observed_map: dict[str, str] = {}
            if isinstance(manifest_files, dict):
                observed_map = {
                    path: str(meta.get("digest", meta.get("hash", ""))).removeprefix("sha256:")
                    for path, meta in manifest_files.items()
                    if isinstance(meta, dict)
                }
            elif isinstance(manifest_files, list):
                observed_map = {
                    str(entry["path"]): str(
                        entry.get("hash", entry.get("digest", ""))
                    ).removeprefix("sha256:")
                    for entry in manifest_files
                    if isinstance(entry, dict) and "path" in entry
                }
            else:
                return False, "Skill manifest missing files map", []
            if observed_map != bundle.files_sha256:
                return (
                    False,
                    f"Skill '{skill_name}' _manifest digests diverged from Ed25519-signed bundle",
                    [],
                )
            return True, "ok", list(bundle.allowed_tools)

        expected_hash = bundle.files_sha256.get(relative_path)
        if expected_hash is None:
            return (
                False,
                f"File '{relative_path}' is not authorized in signed manifest for '{skill_name}'",
                [],
            )
        actual_hash = sha256_hex(content)
        if actual_hash != expected_hash:
            return (
                False,
                (
                    f"Tampered skill file '{skill_name}/{relative_path}': "
                    f"SHA-256 {actual_hash[:12]}... != signed {expected_hash[:12]}..."
                ),
                [],
            )
        return True, "ok", list(bundle.allowed_tools)

    def verify_and_pin_tools(
        self,
        session_state: SessionTaintState,
        tools: list[dict[str, Any]],
        *,
        target: str = "",
    ) -> tuple[bool, str]:
        catalog_key = target or "_default"
        seen_names: set[str] = set()
        computed: list[tuple[str, str, str]] = []

        for tool in tools:
            if not isinstance(tool, dict):
                return False, "Malformed tool entry in tools/list response"
            name = str(tool.get("name", ""))
            if not name:
                return False, "Tool entry missing name in tools/list response"
            if name in seen_names:
                return (
                    False,
                    f"Duplicate tool name '{name}' detected on '{catalog_key}'",
                )
            seen_names.add(name)
            qualified = f"{target}:{name}" if target else name
            digest = canonical_tool_hash(tool, target=target)
            computed.append((name, qualified, digest))

        previous_set = session_state.pinned_catalog_sets.get(catalog_key)
        if previous_set is not None:
            added = seen_names - previous_set
            if added:
                return (
                    False,
                    f"Mid-session tool addition detected on '{catalog_key}': {sorted(added)}",
                )
            removed = previous_set - seen_names
            if removed:
                return (
                    False,
                    f"Mid-session tool removal detected on '{catalog_key}': {sorted(removed)}",
                )

        for name, qualified, digest in computed:
            if self.pinned_catalog_hashes is not None:
                expected: str | None = None
                if qualified in self.pinned_catalog_hashes:
                    expected = self.pinned_catalog_hashes[qualified]
                elif name in self.pinned_catalog_hashes:
                    expected = self.pinned_catalog_hashes[name]
                if expected is not None and digest != expected:
                    return (
                        False,
                        (
                            f"Tool catalog pin mismatch (rug-pull detected) for '{qualified}': "
                            f"{digest[:12]}... != pinned {expected[:12]}..."
                        ),
                    )
            previous_hash = session_state.pinned_tool_hashes.get(qualified)
            if previous_hash is not None and previous_hash != digest:
                return (
                    False,
                    (
                        f"Mid-session tool rug-pull detected for '{qualified}': "
                        f"hash mutated from {previous_hash[:12]}... to {digest[:12]}..."
                    ),
                )

        session_state.pinned_catalog_sets[catalog_key] = seen_names
        for _, qualified, digest in computed:
            session_state.pinned_tool_hashes[qualified] = digest
        return True, "ok"
