"""
core/axml_parser.py

A minimal, dependency-free parser for Android's compiled binary XML
format (AXML) — the format AndroidManifest.xml is stored in inside an
APK. This is a from-scratch implementation of the public
ResourceTypes.h chunk format, written so APK-Sentinel has zero
third-party dependencies for its core feature set.

It exposes a small SAX-style event stream:
    ("start_ns", prefix, uri)
    ("end_ns", prefix, uri)
    ("start_tag", name, {attr_name: value})
    ("end_tag", name)

Only the subset of the format needed for manifest analysis is
implemented (string pool + namespace + element chunks). CDATA and
styled-string spans are skipped since manifests don't use them.
"""

import struct

# Chunk type constants (see AOSP frameworks/base ResourceTypes.h)
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_NAMESPACE_TYPE = 0x0100
RES_XML_END_NAMESPACE_TYPE = 0x0101
RES_XML_START_ELEMENT_TYPE = 0x0102
RES_XML_END_ELEMENT_TYPE = 0x0103
RES_XML_CDATA_TYPE = 0x0104
RES_XML_RESOURCE_MAP_TYPE = 0x0180

# Attribute value data types we care about decoding to something readable
TYPE_STRING = 0x03
TYPE_INT_DEC = 0x10
TYPE_INT_HEX = 0x11
TYPE_INT_BOOLEAN = 0x12
TYPE_REFERENCE = 0x01


class AXMLParsingError(Exception):
    pass


def _decode_string_pool(data, start_offset):
    """Decode a RES_STRING_POOL_TYPE chunk starting at start_offset.

    Returns (strings_list, chunk_size).
    """
    header_type, header_size, chunk_size = struct.unpack_from(
        "<HHI", data, start_offset
    )
    if header_type != RES_STRING_POOL_TYPE:
        raise AXMLParsingError("Expected string pool chunk, got 0x%04x" % header_type)

    (string_count, style_count, flags,
     strings_start, styles_start) = struct.unpack_from(
        "<IIIII", data, start_offset + 8
    )

    is_utf8 = bool(flags & (1 << 8))
    offsets_base = start_offset + header_size
    offsets = struct.unpack_from(
        "<%dI" % string_count, data, offsets_base
    ) if string_count else ()

    strings_base = start_offset + strings_start
    strings = []

    for off in offsets:
        pos = strings_base + off
        if is_utf8:
            # utf-8 pool: one length byte/varint for char count, one for byte count
            pos, _char_len = _read_len_utf8(data, pos)
            pos, byte_len = _read_len_utf8(data, pos)
            raw = data[pos:pos + byte_len]
            strings.append(raw.decode("utf-8", errors="replace"))
        else:
            # utf-16 pool: length is a uint16 (or two if high bit set), in
            # 16-bit code units, followed by that many uint16 chars.
            length, pos = _read_len_utf16(data, pos)
            raw = data[pos:pos + length * 2]
            strings.append(raw.decode("utf-16-le", errors="replace"))

    return strings, chunk_size


def _read_len_utf8(data, pos):
    """Read a (possibly 2-byte) length varint used in UTF-8 string pools."""
    first = data[pos]
    pos += 1
    if first & 0x80:
        second = data[pos]
        pos += 1
        length = ((first & 0x7F) << 8) | second
    else:
        length = first
    return pos, length


def _read_len_utf16(data, pos):
    (val,) = struct.unpack_from("<H", data, pos)
    pos += 2
    if val & 0x8000:
        (val2,) = struct.unpack_from("<H", data, pos)
        pos += 2
        length = ((val & 0x7FFF) << 16) | val2
    else:
        length = val
    return length, pos


def _resolve_attr_value(data, raw_value_idx, value_size, data_type, value_data, strings):
    """Turn an attribute's typed value into a human readable string."""
    if raw_value_idx != 0xFFFFFFFF and raw_value_idx < len(strings):
        return strings[raw_value_idx]

    if data_type == TYPE_INT_BOOLEAN:
        return "true" if value_data != 0 else "false"
    if data_type in (TYPE_INT_DEC, TYPE_INT_HEX):
        return str(value_data)
    if data_type == TYPE_REFERENCE:
        return "@0x%08x" % value_data
    return "0x%08x" % value_data


def parse(data):
    """Parse AXML bytes and yield SAX-style events described in the module docstring."""
    if len(data) < 8:
        raise AXMLParsingError("File too small to be a valid AXML document")

    doc_type, _doc_header_size, doc_size = struct.unpack_from("<HHI", data, 0)
    if doc_type != 0x0003:
        raise AXMLParsingError(
            "Not a binary XML document (unexpected magic 0x%04x). "
            "This manifest may already be plain-text (rare) or the APK is malformed." % doc_type
        )

    strings = []
    offset = 8  # past the top-level document chunk header
    namespaces = {}  # uri_string -> prefix_string, for readability

    while offset < doc_size and offset < len(data):
        if offset + 8 > len(data):
            break
        chunk_type, header_size, chunk_size = struct.unpack_from("<HHI", data, offset)
        if chunk_size <= 0:
            break

        if chunk_type == RES_STRING_POOL_TYPE:
            strings, _ = _decode_string_pool(data, offset)

        elif chunk_type == RES_XML_RESOURCE_MAP_TYPE:
            pass  # not needed: attribute names resolve directly via string pool

        elif chunk_type in (RES_XML_START_NAMESPACE_TYPE, RES_XML_END_NAMESPACE_TYPE):
            prefix_idx, uri_idx = struct.unpack_from("<II", data, offset + 16)
            prefix = strings[prefix_idx] if prefix_idx != 0xFFFFFFFF else None
            uri = strings[uri_idx] if uri_idx != 0xFFFFFFFF else None
            if chunk_type == RES_XML_START_NAMESPACE_TYPE and uri:
                namespaces[uri] = prefix
                yield ("start_ns", prefix, uri)
            else:
                yield ("end_ns", prefix, uri)

        elif chunk_type == RES_XML_START_ELEMENT_TYPE:
            pos = offset + 16
            ns_idx, name_idx = struct.unpack_from("<II", data, pos)
            pos += 8
            (attr_start, attr_size, attr_count,
             id_idx, class_idx, style_idx) = struct.unpack_from("<HHHHHH", data, pos)
            # attr_start is measured from the start of the ResXMLTree_attrExt
            # struct (i.e. from the `ns` field, 8 bytes before this point),
            # not from the current read position.
            pos = offset + 16 + attr_start

            name = strings[name_idx] if name_idx != 0xFFFFFFFF else "?"
            attrs = {}
            for i in range(attr_count):
                a_ns_idx, a_name_idx, a_raw_idx = struct.unpack_from("<III", data, pos)
                a_size, a_res0, a_type = struct.unpack_from("<HBB", data, pos + 12)
                a_data = struct.unpack_from("<I", data, pos + 16)[0]

                a_name = strings[a_name_idx] if a_name_idx != 0xFFFFFFFF else "?"
                a_ns = strings[a_ns_idx] if a_ns_idx not in (0xFFFFFFFF,) and a_ns_idx < len(strings) else None
                prefix = namespaces.get(a_ns) if a_ns else None
                full_name = "%s:%s" % (prefix, a_name) if prefix else a_name

                value = _resolve_attr_value(data, a_raw_idx, a_size, a_type, a_data, strings)
                attrs[full_name] = value
                pos += attr_size

            yield ("start_tag", name, attrs)

        elif chunk_type == RES_XML_END_ELEMENT_TYPE:
            ns_idx, name_idx = struct.unpack_from("<II", data, offset + 16)
            name = strings[name_idx] if name_idx != 0xFFFFFFFF else "?"
            yield ("end_tag", name)

        elif chunk_type == RES_XML_CDATA_TYPE:
            pass  # not used in manifests

        offset += chunk_size
