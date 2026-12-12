"""Read the binary manifest fields needed for single-APK intake."""

import struct

from . import progress


ANDROID = "http://schemas.android.com/apk/res/android"
NO_STRING = 0xFFFFFFFF
XML = 0x0003
STRING_POOL = 0x0001
START_ELEMENT = 0x0102
END_ELEMENT = 0x0103
UTF8 = 0x100
TYPE_STRING = 0x03
TYPE_BOOLEAN = 0x12


def chunk_header(data, offset, limit):
    kind, header_size, size = struct.unpack_from("<HHI", data, offset)
    if not 8 <= header_size <= size <= limit - offset:
        raise ValueError("Invalid binary XML chunk size")
    return kind, offset + header_size, offset + size


class StringPool:
    def __init__(self, data, offset, table, end):
        if table < offset + 28:
            raise ValueError("Invalid string pool header")
        count, styles, flags, strings, style_start = struct.unpack_from(
            "<5I", data, offset + 8
        )
        self.start = offset + strings
        self.end = offset + style_start if style_start else end
        if not table + 4 * (count + styles) <= self.start <= self.end <= end:
            raise ValueError("Invalid string pool bounds")
        self.data = data
        self.table = table
        self.count = count
        self.utf8 = bool(flags & UTF8)

    def length(self, offset, width):
        flag = 1 << (8 * width - 1)
        value = self.code_unit(offset, width)
        offset += width
        if value & flag:
            value = ((value & (flag - 1)) << (8 * width)) | self.code_unit(
                offset, width
            )
            offset += width
        return value, offset

    def code_unit(self, offset, width):
        if offset + width > self.end:
            raise ValueError("Truncated string pool entry")
        return int.from_bytes(self.data[offset:offset + width], "little")

    def get(self, index):
        if index == NO_STRING:
            return None
        if index >= self.count:
            raise ValueError("Invalid string pool reference")
        offset = self.start + struct.unpack_from(
            "<I", self.data, self.table + index * 4
        )[0]
        if self.utf8:
            _, offset = self.length(offset, 1)
            size, offset = self.length(offset, 1)
            width, encoding = 1, "utf-8"
        else:
            length, offset = self.length(offset, 2)
            size, width, encoding = length * 2, 2, "utf-16-le"
        if self.code_unit(offset + size, width) != 0:
            raise ValueError("Unterminated string pool entry")
        return self.data[offset:offset + size].decode(encoding)


def element_attributes(data, body, end, strings):
    start, size, count = struct.unpack_from("<HHH", data, body + 8)
    first = body + start
    if start < 20 or size < 20 or first + count * size > end:
        raise ValueError("Invalid element attributes")
    attributes = {}
    for index in range(count):
        namespace, name, raw, value_size, _, kind, value = struct.unpack_from(
            "<IIIHBBI", data, first + index * size
        )
        if value_size != 8:
            raise ValueError("Invalid attribute value")
        key = (strings.get(namespace), strings.get(name))
        if key in attributes or key[1] is None:
            raise ValueError("Invalid attribute name")
        if kind == TYPE_STRING:
            value = strings.get(value)
        elif kind == TYPE_BOOLEAN:
            value = bool(value)
        else:
            value = strings.get(raw)
        attributes[key] = value
    return attributes


def split_reason(data):
    """Validate the element structure and return a split diagnostic, if any."""
    kind, offset, limit = chunk_header(data, 0, len(data))
    if kind != XML or limit != len(data):
        raise ValueError("Expected a binary AndroidManifest.xml")

    strings = None
    root_seen = False
    elements = []
    reason = None
    progress.update("Checking binary manifest (bytes)", offset, limit, force=True)
    while offset < limit:
        kind, body, end = chunk_header(data, offset, limit)
        if kind == STRING_POOL:
            if strings is not None:
                raise ValueError("Duplicate manifest string pool")
            strings = StringPool(data, offset, body, end)
        elif kind in (START_ELEMENT, END_ELEMENT):
            minimum_size = 20 if kind == START_ELEMENT else 8
            if strings is None or body - offset < 16 or end - body < minimum_size:
                raise ValueError("Invalid manifest element")
            namespace_ref, name_ref = struct.unpack_from("<II", data, body)
            namespace, name = strings.get(namespace_ref), strings.get(name_ref)
            if name is None:
                raise ValueError("Invalid manifest element name")
            element = (namespace, name)
            if kind == END_ELEMENT:
                if not elements or elements.pop() != element:
                    raise ValueError("Mismatched manifest element")
            else:
                attributes = element_attributes(data, body, end, strings)
                if not elements:
                    if root_seen or element != (None, "manifest"):
                        raise ValueError("Expected one manifest root")
                    if not attributes.get((None, "package")):
                        raise ValueError("Missing manifest package name")
                    root_seen = True
                    if (attributes.get((None, "split"))
                            or (None, "configForSplit") in attributes
                            or attributes.get((ANDROID, "isFeatureSplit"))):
                        reason = "APK declares a split manifest"
                    elif (attributes.get((ANDROID, "isSplitRequired"))
                          or attributes.get((ANDROID, "requiredSplitTypes"))):
                        reason = "Base APK declares required splits"
                elif len(elements) == 1 and element == (None, "uses-split"):
                    reason = reason or "APK declares a split dependency"
                elements.append(element)
        offset = end
        progress.update("Checking binary manifest (bytes)", offset, limit)

    if not root_seen or elements:
        raise ValueError("Incomplete manifest element structure")
    progress.update("Checking binary manifest (bytes)", offset, limit, final=True)
    return reason
