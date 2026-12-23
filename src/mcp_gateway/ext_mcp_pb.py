from __future__ import annotations

from typing import Any

from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, struct_pb2

_PACKAGE = "agentgateway.dev.ext_mcp"
_PROTO_NAME = "agentgateway/dev/ext_mcp/ext_mcp.proto"


def _field(
    msg: descriptor_pb2.DescriptorProto,
    *,
    name: str,
    number: int,
    label: int,
    field_type: int,
    type_name: str | None = None,
    oneof_index: int | None = None,
    proto3_optional: bool = False,
) -> None:
    f = msg.field.add()
    f.name = name
    f.number = number
    f.label = label
    f.type = field_type
    if type_name is not None:
        f.type_name = type_name
    if oneof_index is not None:
        f.oneof_index = oneof_index
    if proto3_optional:
        f.proto3_optional = True


def _build_classes() -> dict[str, type[Any]]:
    fd = descriptor_pb2.FieldDescriptorProto
    pool = descriptor_pool.DescriptorPool()

    struct_file_proto = descriptor_pb2.FileDescriptorProto()
    struct_pb2.DESCRIPTOR.CopyToProto(struct_file_proto)
    pool.Add(struct_file_proto)

    file_proto = descriptor_pb2.FileDescriptorProto()
    file_proto.name = _PROTO_NAME
    file_proto.package = _PACKAGE
    file_proto.syntax = "proto3"
    file_proto.dependency.append(struct_pb2.DESCRIPTOR.name)

    mcp_header = file_proto.message_type.add()
    mcp_header.name = "McpHeader"
    _field(mcp_header, name="key", number=1, label=fd.LABEL_OPTIONAL, field_type=fd.TYPE_STRING)
    _field(mcp_header, name="value", number=2, label=fd.LABEL_OPTIONAL, field_type=fd.TYPE_STRING)

    header_mutation = file_proto.message_type.add()
    header_mutation.name = "HeaderMutation"
    _field(
        header_mutation,
        name="set_headers",
        number=1,
        label=fd.LABEL_REPEATED,
        field_type=fd.TYPE_MESSAGE,
        type_name=f".{_PACKAGE}.McpHeader",
    )
    _field(
        header_mutation,
        name="remove_headers",
        number=2,
        label=fd.LABEL_REPEATED,
        field_type=fd.TYPE_STRING,
    )

    pass_msg = file_proto.message_type.add()
    pass_msg.name = "Pass"

    auth_err = file_proto.message_type.add()
    auth_err.name = "AuthorizationError"
    _field(
        auth_err, name="status_code", number=1, label=fd.LABEL_OPTIONAL, field_type=fd.TYPE_UINT32
    )
    _field(auth_err, name="message", number=2, label=fd.LABEL_OPTIONAL, field_type=fd.TYPE_STRING)
    opt_oneof = auth_err.oneof_decl.add()
    opt_oneof.name = "_mcp_error"
    _field(
        auth_err,
        name="mcp_error",
        number=3,
        label=fd.LABEL_OPTIONAL,
        field_type=fd.TYPE_BYTES,
        oneof_index=0,
        proto3_optional=True,
    )

    mcp_req = file_proto.message_type.add()
    mcp_req.name = "McpRequest"
    _field(
        mcp_req,
        name="service_names",
        number=1,
        label=fd.LABEL_REPEATED,
        field_type=fd.TYPE_STRING,
    )
    _field(mcp_req, name="method", number=2, label=fd.LABEL_OPTIONAL, field_type=fd.TYPE_STRING)
    _field(
        mcp_req,
        name="metadata_context",
        number=3,
        label=fd.LABEL_OPTIONAL,
        field_type=fd.TYPE_MESSAGE,
        type_name=".google.protobuf.Struct",
    )
    req_opt = mcp_req.oneof_decl.add()
    req_opt.name = "_mcp_request"
    _field(
        mcp_req,
        name="mcp_request",
        number=4,
        label=fd.LABEL_OPTIONAL,
        field_type=fd.TYPE_BYTES,
        oneof_index=0,
        proto3_optional=True,
    )
    _field(
        mcp_req,
        name="headers",
        number=5,
        label=fd.LABEL_REPEATED,
        field_type=fd.TYPE_MESSAGE,
        type_name=f".{_PACKAGE}.McpHeader",
    )

    mcp_resp = file_proto.message_type.add()
    mcp_resp.name = "McpResponse"
    _field(
        mcp_resp,
        name="service_names",
        number=1,
        label=fd.LABEL_REPEATED,
        field_type=fd.TYPE_STRING,
    )
    _field(mcp_resp, name="method", number=2, label=fd.LABEL_OPTIONAL, field_type=fd.TYPE_STRING)
    _field(
        mcp_resp,
        name="metadata_context",
        number=3,
        label=fd.LABEL_OPTIONAL,
        field_type=fd.TYPE_MESSAGE,
        type_name=".google.protobuf.Struct",
    )
    _field(
        mcp_resp,
        name="mcp_response",
        number=4,
        label=fd.LABEL_OPTIONAL,
        field_type=fd.TYPE_BYTES,
    )

    for res_name in ("McpRequestResult", "McpResponseResult"):
        res_msg = file_proto.message_type.add()
        res_msg.name = res_name
        oneof = res_msg.oneof_decl.add()
        oneof.name = "result"
        _field(
            res_msg,
            name="pass",
            number=1,
            label=fd.LABEL_OPTIONAL,
            field_type=fd.TYPE_MESSAGE,
            type_name=f".{_PACKAGE}.Pass",
            oneof_index=0,
        )
        _field(
            res_msg,
            name="mutated",
            number=2,
            label=fd.LABEL_OPTIONAL,
            field_type=fd.TYPE_BYTES,
            oneof_index=0,
        )
        _field(
            res_msg,
            name="error",
            number=3,
            label=fd.LABEL_OPTIONAL,
            field_type=fd.TYPE_MESSAGE,
            type_name=f".{_PACKAGE}.AuthorizationError",
            oneof_index=0,
        )
        _field(
            res_msg,
            name="header_mutation",
            number=4,
            label=fd.LABEL_OPTIONAL,
            field_type=fd.TYPE_MESSAGE,
            type_name=f".{_PACKAGE}.HeaderMutation",
        )
        _field(
            res_msg,
            name="dynamic_metadata",
            number=5,
            label=fd.LABEL_OPTIONAL,
            field_type=fd.TYPE_MESSAGE,
            type_name=".google.protobuf.Struct",
        )

    svc = file_proto.service.add()
    svc.name = "ExtMcp"
    m_req = svc.method.add()
    m_req.name = "CheckRequest"
    m_req.input_type = f".{_PACKAGE}.McpRequest"
    m_req.output_type = f".{_PACKAGE}.McpRequestResult"
    m_resp = svc.method.add()
    m_resp.name = "CheckResponse"
    m_resp.input_type = f".{_PACKAGE}.McpResponse"
    m_resp.output_type = f".{_PACKAGE}.McpResponseResult"

    pool.Add(file_proto)
    names = (
        "McpHeader",
        "HeaderMutation",
        "Pass",
        "AuthorizationError",
        "McpRequest",
        "McpResponse",
        "McpRequestResult",
        "McpResponseResult",
    )
    return {
        name: message_factory.GetMessageClass(pool.FindMessageTypeByName(f"{_PACKAGE}.{name}"))
        for name in names
    }


_CLASSES = _build_classes()

McpHeader: type[Any] = _CLASSES["McpHeader"]
HeaderMutation: type[Any] = _CLASSES["HeaderMutation"]
Pass: type[Any] = _CLASSES["Pass"]
AuthorizationError: type[Any] = _CLASSES["AuthorizationError"]
McpRequest: type[Any] = _CLASSES["McpRequest"]
McpResponse: type[Any] = _CLASSES["McpResponse"]
McpRequestResult: type[Any] = _CLASSES["McpRequestResult"]
McpResponseResult: type[Any] = _CLASSES["McpResponseResult"]

SERVICE_NAME = f"{_PACKAGE}.ExtMcp"
